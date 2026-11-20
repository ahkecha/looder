#include "gate.h"
#include "pe.h"
#ifdef TEST_BUILD
#include <stdio.h>
#include <stdlib.h>
#define GDBG(...) do { if (getenv("GDBG")) fprintf(stderr, __VA_ARGS__); } while (0)
#else
#define GDBG(...) do { } while (0)
#endif

/*
 * AnchorGate implementation.  See gate.h for the model.
 *
 * The builder is deliberately paranoid about the image: every export array is
 * validated by pe_export_dir(), every name and every stub is bounds-checked
 * before it is read, and a stub is only admitted when it contains the
 * `0f 05 c3` sequence inside the scan window.
 */

/* Find `0f 05 c3` within GATE_STUB_SCAN bytes; return offset or -1. */
static int find_syscall_ret(const u8 *p, u32 avail)
{
    u32 i;
    if (avail > GATE_STUB_SCAN) avail = GATE_STUB_SCAN;
    for (i = 0; i + 2 < avail; i++)
        if (p[i] == 0x0F && p[i + 1] == 0x05 && p[i + 2] == 0xC3)
            return (int)i;
    return -1;
}

/* ---- ordering ------------------------------------------------------ */

static void sort_by_rva(GATE_ENTRY *a, u32 n)
{
    u32 i, j;
    for (i = 1; i < n; i++) {
        GATE_ENTRY key = a[i];
        j = i;
        while (j > 0 && a[j - 1].rva > key.rva) {
            a[j] = a[j - 1];
            j--;
        }
        a[j] = key;
    }
}

/*
 * Modal RVA delta.  Windows pads every stub to the same stride (16 or 32
 * bytes), so holes show up as integer multiples of the modal value.  A build
 * that changes the padding changes the mode, not the algorithm.
 */
static u32 modal_stride(const GATE_ENTRY *a, u32 n)
{
    u16 hist[512];
    u32 i, best = 0, best_count = 0;

    for (i = 0; i < 512; i++) hist[i] = 0;
    for (i = 0; i + 1 < n; i++) {
        u32 d = a[i + 1].rva - a[i].rva;
        if (d && d < 512) hist[d]++;
    }
    for (i = 1; i < 512; i++) {
        if (hist[i] > best_count) { best_count = hist[i]; best = i; }
    }
    return best;
}

/* ---- build --------------------------------------------------------- */

int gate_build(ptr mod, GATE *g)
{
    MY_EXPORT_DIRECTORY *ed;
    DWORD                image_size, dir_start, dir_size, i;
    const u8            *image, *image_end;
    DWORD               *fa, *fn_names;
    u16                 *fo;
    u32                  n = 0;

    if (!g) return 0;
    g->mod = mod;
    g->count = 0;
    g->stride = 0;
    g->base = 0;
    g->have_base = 0;
    g->anchors = 0;

    if (!pe_export_dir(mod, &ed, &image_size, &dir_start, &dir_size)) return 0;

    image     = (const u8 *)mod;
    image_end = image + image_size;

    fa       = (DWORD *)(image + ed->AddressOfFunctions);
    fn_names = (DWORD *)(image + ed->AddressOfNames);
    fo       = (u16   *)(image + ed->AddressOfNameOrdinals);

    for (i = 0; i < ed->NumberOfNames && n < GATE_MAX; i++) {
        const char *name;
        DWORD       rva;
        u16         ord;
        int         off, dup;
        u32         k;

        GDBG("i=%u nameRva=%x\n",i,fn_names[i]);
        if (fn_names[i] >= image_size) continue;
        name = (const char *)(image + fn_names[i]);
        if (name[0] != 'N' || name[1] != 't') continue;
        /* name must terminate inside the image */
        {
            const u8 *s = (const u8 *)name;
            while (s < image_end && *s) s++;
            if (s >= image_end) continue;
        }

        ord = fo[i];
        if (ord >= ed->NumberOfFunctions) continue;
        rva = fa[ord];
        if (!rva || rva >= image_size) continue;
        /* forwarded exports point into the export directory: no stub */
        if (rva >= dir_start && rva < dir_start + dir_size) continue;
        if (rva + 3 >= image_size) continue;

        off = find_syscall_ret(image + rva, image_size - rva);
        if (off < 0) { GDBG("noscan %s\n",name); continue; }

        /* the same stub is often aliased under several names: keep one */
        dup = 0;
        for (k = 0; k < n; k++)
            if (g->e[k].rva == rva) { dup = 1; break; }
        if (dup) { GDBG("dup at %u rva=%x\n",i,rva); continue; }

        {
            GATE_ENTRY *e = &g->e[n];
            DWORD       ssn = 0;
            ptr         gadget = 0;

            e->rva         = rva;
            e->name_hash   = hash_api(name);
            e->name        = name;
            e->syscall_off = (u8)off;
            e->gap_before  = 0;
            e->conf        = 0;
            e->own         = 0;
            e->ssn         = 0;
            e->own_ssn     = 0;

            /* A clean stub is a vote, never the authority. */
            if (resolve_stub_ex((ptr)(image + rva), &ssn, &gadget)
                && (u32)((const u8 *)gadget - (image + rva)) == (u32)off) {
                e->own      = 1;
                e->ssn      = ssn;
                e->own_ssn  = ssn;
                g->anchors++;
            }
            GDBG("add %u rva=%x own=%u\n",i,rva,e->own);
            n++;
        }
    }

    GDBG("n=%u names=%u\n",n,ed->NumberOfNames);
    if (n < 8) return 0;
    sort_by_rva(g->e, n);
    g->count  = n;
    g->stride = modal_stride(g->e, n);
    if (g->stride < 8) g->stride = 16;

    /* gaps_before from stride multiples */
    {
        u32 prev = 0;
        for (i = 0; i < g->count; i++) {
            if (i == 0) { g->e[i].gap_before = 0; prev = g->e[i].rva; continue; }
            {
                u32 d = g->e[i].rva - prev;
                u32 steps = (d + g->stride / 2) / g->stride;
                if (!steps) steps = 1;
                g->e[i].gap_before = (u16)(steps - 1);
            }
            prev = g->e[i].rva;
        }
    }

    /* a clean first stub seeds the base; poisoning is corrected in fill() */
    for (i = 0; i < g->count; i++) {
        if (g->e[i].own) { g->base = g->e[i].own_ssn; g->have_base = 1; break; }
    }
    gate_fill(g);
    return (int)g->count;
}

/* ---- model --------------------------------------------------------- */

ptr gate_syscall_at(const GATE *g, int idx)
{
    if (!g || idx < 0 || (u32)idx >= g->count) return 0;
    return (ptr)((const u8 *)g->mod + g->e[idx].rva + g->e[idx].syscall_off);
}

int gate_find(const GATE *g, DWORD name_hash)
{
    u32 i;
    if (!g) return -1;
    for (i = 0; i < g->count; i++)
        if (g->e[i].name_hash == name_hash) return (int)i;
    return -1;
}

void gate_fill(GATE *g)
{
    u32 i, cum = 0;
    int vote[17];
    int best_vote = 0, best_delta = 0;

    if (!g || !g->count) return;

    /*
     * Majority vote on the seed: if a stub's imm was forged, the honest
     * stubs outvote it and the base shifts back.  A single poisoned stub
     * can therefore not move the table.
     */
    if (g->have_base) {
        int v;
        for (v = 0; v < 17; v++) vote[v] = 0;
        for (i = 0; i < g->count; i++) {
            cum += g->e[i].gap_before;
            if (g->e[i].own) {
                int d = (int)g->e[i].own_ssn - (int)(g->base + cum + i);
                if (d >= -8 && d <= 8) vote[d + 8]++;
            }
        }
        for (v = 0; v < 17; v++)
            if (vote[v] > best_vote) { best_vote = vote[v]; best_delta = v - 8; }
        if (best_delta < 0) g->base -= (u32)(-best_delta);
        else if (best_delta > 0) g->base += (u32)best_delta;
    }

    cum = 0;
    for (i = 0; i < g->count; i++) {
        GATE_ENTRY *e = &g->e[i];
        u32 value = g->base + cum + e->gap_before + i;
        int left = -1, right = -1;
        u32 j;

        cum += e->gap_before;

        if (!g->have_base) {
            e->conf = e->own ? 60 : 0;
            e->ssn  = e->own ? e->own_ssn : GATE_BASE_UNKNOWN;
            continue;
        }

        for (j = i; j-- > 0; ) if (g->e[j].own) { left = (int)j; break; }
        for (j = i + 1; j < g->count; j++) if (g->e[j].own) { right = (int)j; break; }

        if (e->own) {
            /* value is authoritative after the vote; a mismatch is forgery */
            e->ssn  = value;
            e->conf = (e->own_ssn == value) ? 100 : 60;
        } else {
            e->ssn = value;
            if (left >= 0 && right >= 0) {
                u32 cum_l = 0, cum_r = 0;
                for (j = (u32)left; j <= i; j++) cum_l += g->e[j].gap_before;
                for (j = (u32)i; j <= (u32)right; j++) cum_r += g->e[j].gap_before;
                cum_l -= g->e[left].gap_before;
                cum_r -= e->gap_before;
                {
                    u32 from_left  = g->e[left].ssn  + cum_l + (i - (u32)left);
                    u32 from_right = g->e[right].ssn - cum_r - ((u32)right - i);
                    e->conf = (from_left == from_right) ? 95 : 80;
                }
            } else if (left >= 0 || right >= 0) {
                e->conf = 85;
            } else {
                e->conf = 70;
            }
        }
    }
}

int gate_calibrate(GATE *g, int idx, u32 true_ssn)
{
    u32 cum = 0;
    int i;
    if (!g || idx < 0 || (u32)idx >= g->count) return 0;
    for (i = 0; i < idx; i++) cum += g->e[i].gap_before;
    g->base = true_ssn - cum - (u32)idx;
    g->have_base = 1;
    gate_fill(g);
    return 1;
}

/* host tests use this to assert the sort/stride model directly */


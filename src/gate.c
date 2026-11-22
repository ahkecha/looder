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
 * AnchorGate implementation.  See gate.h for the model and confidence codes.
 *
 * The builder is deliberately paranoid about the image: every export array is
 * validated by pe_export_dir(), every name and every stub is bounds-checked
 * before it is read, and a stub is only admitted when it contains the
 * `0f 05 c3` sequence inside the scan window.
 *
 * The fundamental formula:
 *
 *   SSN(i) = base + i + sum(gap_before[0..i])
 *
 * where the sum includes gap_before[i] itself.  At i=0, gap_before[0]=0
 * always, so SSN(0)=base.
 *
 * Base is established by majority vote over all clean anchors' implications:
 *
 *   candidate_base(anchor_i) = own_ssn[i] - i - sum(gap_before[0..i])
 *
 * This is computed at the final sort order, after RVAs and gaps are known,
 * so it is independent of which anchor happens to be encountered first.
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

/* ---- stride inference ---------------------------------------------- */

/*
 * Compute and validate the primitive stride.
 *
 * The modal adjacent delta in [1, GATE_STRIDE_HIST_MAX-1] is the stride
 * candidate.  That range covers every observed Windows stride (16 and 32)
 * and several multiples; larger deltas are multi-stride gaps, not stride
 * candidates.  Requires at least GATE_MIN_VALID_PAIRS modal-range pairs.
 *
 * On ntdll, Nt* stubs are padded to a fixed stride (16 or 32 bytes on all
 * shipped builds).  Most adjacent pairs have delta == stride (no gap), and
 * pairs spanning a missing syscall have delta == k*stride (k-1 gaps).  The
 * mode therefore reliably recovers the primitive stride.
 *
 * Validation classifies EVERY adjacent delta, including deltas larger than
 * the histogram range.  A delta is compatible when d % mode is within
 * mode/4 of zero.  Large multiples (e.g. 0x10020 with stride 32) are valid
 * gaps; large non-multiples are outliers.  Deltas are never silently
 * skipped.  Up to GATE_STRIDE_MAX_BAD non-conforming deltas are tolerated
 * for unusual non-syscall Nt* entries.
 *
 * A delta that would imply more than GATE_MAX_GAP_STEPS stride slots is
 * rejected as unrepresentable (gap_before is u16), rather than truncated.
 *
 * Returns 0 if:
 *   - fewer than GATE_MIN_VALID_PAIRS modal-range adjacent pairs exist
 *   - the modal delta is 0 or below GATE_STRIDE_MIN
 *   - more than GATE_STRIDE_MAX_BAD deltas are non-multiples of the mode
 *   - any delta implies more than 65535 missing slots
 *
 * On a tie for most-common delta, the smallest value wins.  This is the
 * conservative choice: it can under-count gaps, and the anchor vote then
 * refuses a base when the resulting model contradicts the immediates.
 */
#define GATE_STRIDE_HIST_MAX 512   /* histogram covers deltas 1..511 */
#define GATE_STRIDE_MIN        8
#define GATE_STRIDE_MAX_BAD    4   /* tolerate this many non-conforming deltas */
#define GATE_MIN_VALID_PAIRS   3   /* minimum modal-range pairs for a reliable mode */
#define GATE_MAX_GAP_STEPS 0x10000u /* gap_before = steps-1 must fit u16 */

static u32 compute_stride(const GATE_ENTRY *a, u32 n)
{
    u16 hist[GATE_STRIDE_HIST_MAX];
    u32 i, mode, tol, bad = 0, valid_pairs = 0, best_count = 0;

    if (n < 2) return 0;

    for (i = 0; i < GATE_STRIDE_HIST_MAX; i++) hist[i] = 0;
    for (i = 0; i + 1 < n; i++) {
        u32 d = a[i + 1].rva - a[i].rva;
        if (d && d < GATE_STRIDE_HIST_MAX) { hist[d]++; valid_pairs++; }
    }

    if (valid_pairs < GATE_MIN_VALID_PAIRS) return 0;

    /* Find mode; ascending iteration gives smallest delta on tie */
    mode = 0;
    for (i = 1; i < GATE_STRIDE_HIST_MAX; i++) {
        if (hist[i] > best_count) { best_count = hist[i]; mode = i; }
    }

    if (!mode || mode < GATE_STRIDE_MIN) return 0;

    /* Validate every delta, including multi-stride gaps. */
    tol = mode / 4;
    if (!tol) tol = 1;
    for (i = 0; i + 1 < n; i++) {
        u32 d = a[i + 1].rva - a[i].rva;
        u64 steps;

        if (!d || d < GATE_STRIDE_MIN) { bad++; continue; }
        {
            u32 rem = d % mode;
            if (rem > tol && rem < mode - tol) bad++;
        }
        steps = ((u64)d + mode / 2) / mode;
        if (steps > GATE_MAX_GAP_STEPS) {
            GDBG("compute_stride: delta %u implies %llu slots, rejecting\n",
                 d, (unsigned long long)steps);
            return 0;
        }
    }
    if (bad > GATE_STRIDE_MAX_BAD) {
        GDBG("compute_stride: %u bad deltas, rejecting stride %u\n", bad, mode);
        return 0;
    }
    return mode;
}

/* ---- base vote ----------------------------------------------------- */

/*
 * Establish the base by majority vote over all clean anchors.
 * For each anchor at rank i with cumulative gap sum cum_i:
 *   candidate_base = own_ssn[i] - i - cum_i
 *
 * The histogram covers bases 0..GATE_BASE_HIST-1.  An anchor whose immediate
 * cannot imply a valid base (own_ssn < predicted, or candidate >=
 * GATE_BASE_HIST) is contradictory evidence, not noise: it still counts
 * toward the denominator but casts no vote.  This makes a table with many
 * impossible anchors fail closed instead of letting a small honest subset
 * claim consensus.
 *
 * When total < GATE_MIN_ANCHORS_FOR_CONSENSUS, the base is accepted but marked
 * GATE_BASE_SINGLE only if every anchor agrees.
 *
 * A clear majority is required for GATE_BASE_CONSENSUS: the winning base
 * must have > total/2 votes.  When anchors disagree, base_prov is left
 * GATE_BASE_NONE so gate_fill assigns conf=0 to all entries.
 */
#define GATE_BASE_HIST 1024

static int gate_vote_base(GATE *g)
{
    u16 hist[GATE_BASE_HIST];
    u32 i, cum = 0, best_count = 0, best_base = 0, j;
    int total = 0;

    for (j = 0; j < GATE_BASE_HIST; j++) hist[j] = 0;

    for (i = 0; i < g->count; i++) {
        cum += g->e[i].gap_before;   /* cum = sum(gap_before[0..i]) */
        if (!g->e[i].own) continue;
        total++;                     /* every anchor counts, even contradictions */
        {
            u32 predicted = i + cum;  /* i + sum(gap_before[0..i]) */
            u32 cand;
            if (g->e[i].own_ssn < predicted) {
                /* Impossible base (negative) — contradictory, casts no vote */
                GDBG("anchor %u: own_ssn %u < predicted %u, contradiction\n",
                     i, g->e[i].own_ssn, predicted);
                continue;
            }
            cand = g->e[i].own_ssn - predicted;
            if (cand >= GATE_BASE_HIST) {
                /* Out-of-histogram base — contradictory for this model */
                GDBG("anchor %u: candidate base %u out of range\n", i, cand);
                continue;
            }
            hist[cand]++;
        }
    }

    if (!total) { g->base_prov = GATE_BASE_NONE; return 0; }

    for (j = 0; j < GATE_BASE_HIST; j++) {
        if (hist[j] > best_count) { best_count = hist[j]; best_base = j; }
    }

    if ((u32)total < GATE_MIN_ANCHORS_FOR_CONSENSUS) {
        /*
         * Fewer than GATE_MIN_ANCHORS_FOR_CONSENSUS anchors.  Accept only when
         * every anchor agrees (best_count == total).  Two or more anchors
         * that disagree are contradictory evidence — not a single-anchor
         * situation — so we refuse rather than pick the lower-valued winner.
         */
        if ((u32)best_count < (u32)total) {
            GDBG("gate_vote_base: %d anchors disagree, refusing base\n", total);
            g->base_prov = GATE_BASE_NONE;
            return 0;
        }
        GDBG("gate_vote_base: %d anchor(s), accepting base %u as SINGLE\n",
             total, best_base);
        g->base     = best_base;
        g->base_prov = GATE_BASE_SINGLE;
        return 1;
    }

    /*
     * Require a strict majority (> total/2).  With one poisoned anchor
     * among many honest ones the honest majority wins cleanly.  When the
     * table is split (e.g., half say base=0, half say base=5) we refuse
     * rather than guess.
     */
    if (best_count * 2 <= (u32)total) {
        GDBG("gate_vote_base: no majority (%u / %d), refusing base\n",
             best_count, total);
        g->base_prov = GATE_BASE_NONE;
        return 0;
    }

    g->base     = best_base;
    g->base_prov = GATE_BASE_CONSENSUS;
    return 1;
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
    g->mod        = mod;
    g->count      = 0;
    g->stride     = 0;
    g->have_stride = 0;
    g->base       = 0;
    g->base_prov  = GATE_BASE_NONE;
    g->anchors    = 0;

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

        GDBG("i=%u nameRva=%x\n", i, fn_names[i]);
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
        if (off < 0) { GDBG("noscan %s\n", name); continue; }

        /* the same stub is often aliased under several names: keep one */
        dup = 0;
        for (k = 0; k < n; k++)
            if (g->e[k].rva == rva) { dup = 1; break; }
        if (dup) { GDBG("dup at %u rva=%x\n", i, rva); continue; }

        {
            GATE_ENTRY *e = &g->e[n];
            DWORD       ssn    = 0;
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
            e->probed      = 0;

            /*
             * A clean stub contributes an anchor for the majority vote.
             * own_ssn is the stub's immediate; it is never the final word —
             * gate_vote_base() determines the consensus base and gate_fill()
             * re-derives every SSN from that consensus.
             */
            if (resolve_stub_ex((ptr)(image + rva), &ssn, &gadget)
                && (u32)((const u8 *)gadget - (image + rva)) == (u32)off) {
                e->own     = 1;
                e->own_ssn = ssn;
                g->anchors++;
            }
            GDBG("add %u rva=%x own=%u\n", i, rva, e->own);
            n++;
        }
    }

    GDBG("n=%u names=%u\n", n, ed->NumberOfNames);
    if (n < 8) return 0;
    sort_by_rva(g->e, n);
    g->count  = n;
    g->stride = compute_stride(g->e, n);
    g->have_stride = g->stride ? 1 : 0;

    if (!g->have_stride) {
        /* Stride is unknown or unreliable: set all gap_before=0 and bail.
         * gate_fill() will assign conf=0/GATE_BASE_UNKNOWN to every entry. */
        GDBG("gate_build: stride invalid, all gap_before=0\n");
        for (i = 0; i < g->count; i++) g->e[i].gap_before = 0;
        gate_vote_base(g);  /* still run to surface diagnostic, but fill overrides */
        gate_fill(g);
        return (int)g->count;
    }

    /* gaps_before from stride multiples */
    {
        u32 prev = 0;
        for (i = 0; i < g->count; i++) {
            if (i == 0) { g->e[i].gap_before = 0; prev = g->e[i].rva; continue; }
            {
                u32 d      = g->e[i].rva - prev;
                u64 steps  = ((u64)d + g->stride / 2) / g->stride;
                if (!steps) steps = 1;
                /* compute_stride() rejects unrepresentable gaps; clamp is
                 * defensive so a future caller cannot truncate silently. */
                if (steps > GATE_MAX_GAP_STEPS) steps = GATE_MAX_GAP_STEPS;
                g->e[i].gap_before = (u16)(steps - 1);
            }
            prev = g->e[i].rva;
        }
    }

    /* Establish base via majority vote; gate_fill computes all SSNs */
    gate_vote_base(g);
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

/*
 * Recompute SSNs and confidence values from the established base.
 *
 * SSN formula:  SSN(i) = base + i + cum[i]
 *   where cum[i] = sum(gap_before[0..i])
 *
 * Without a valid stride or base, every entry gets conf=0; a low confidence
 * must never be silently promoted to a usable SSN by the caller.
 *
 * When base_prov == GATE_BASE_SINGLE, all conf values are additionally
 * capped at GATE_CONF_ONE_SIDE to prevent single-anchor reconstructions
 * from appearing as fully proven.
 *
 * Confidence codes (see gate.h for the named constants):
 *   GATE_CONF_PROVEN    = 100   own anchor, own_ssn agrees with model
 *   GATE_CONF_BRACKETED =  95   between two proven anchors, both sides agree
 *   GATE_CONF_ONE_SIDE  =  85   adjacent to exactly one proven anchor
 *   GATE_CONF_BASE_ONLY =  70   model only, no nearby anchor
 *   0                           no base or no stride; SSN = GATE_BASE_UNKNOWN
 */
void gate_fill(GATE *g)
{
    u32 i, cum = 0;

    if (!g || !g->count) return;

    for (i = 0; i < g->count; i++) {
        GATE_ENTRY *e = &g->e[i];
        u32 value;
        int left = -1, right = -1;
        u32 j;

        cum += e->gap_before;   /* cum = sum(gap_before[0..i]) after this line */
        value = g->base + i + cum;

        if (!g->have_stride || g->base_prov == GATE_BASE_NONE) {
            e->conf = 0;
            e->ssn  = GATE_BASE_UNKNOWN;
            continue;
        }

        /* Find nearest proven anchors on each side */
        for (j = i; j-- > 0; ) if (g->e[j].own && g->e[j].conf == GATE_CONF_PROVEN) { left  = (int)j; break; }
        for (j = i + 1; j < g->count; j++) if (g->e[j].own && g->e[j].conf == GATE_CONF_PROVEN) { right = (int)j; break; }

        if (e->own && e->own_ssn == value) {
            /* Anchor agrees with the consensus model: fully proven */
            e->ssn  = value;
            e->conf = GATE_CONF_PROVEN;
        } else if (e->own) {
            /*
             * Anchor disagrees: it was outvoted.  The model's prediction is
             * still used (the base was established by the honest majority),
             * but the anchor itself is tainted.  Treat like a non-anchor.
             */
            e->ssn = value;
            goto compute_bracket_conf;
        } else {
            e->ssn = value;
            compute_bracket_conf:
            if (left >= 0 && right >= 0) {
                /* Verify bracket consistency:
                 * expected SSN from left anchor:  SSN(left) + (i-left) + gaps(left+1..i)
                 * expected SSN from right anchor: SSN(right) - (right-i) - gaps(i+1..right)
                 */
                u32 gaps_li = 0, gaps_ir = 0, from_left, from_right;
                for (j = (u32)left + 1; j <= i;          j++) gaps_li += g->e[j].gap_before;
                for (j = i + 1;         j <= (u32)right; j++) gaps_ir += g->e[j].gap_before;
                from_left  = g->e[left].ssn  + (i - (u32)left)  + gaps_li;
                from_right = g->e[right].ssn - ((u32)right - i) - gaps_ir;
                e->conf = (from_left == from_right && from_left == value)
                          ? GATE_CONF_BRACKETED : GATE_CONF_ONE_SIDE;
            } else if (left >= 0 || right >= 0) {
                e->conf = GATE_CONF_ONE_SIDE;
            } else {
                e->conf = GATE_CONF_BASE_ONLY;
            }
        }

        /* Single-anchor reconstructions: cap confidence at ONE_SIDE.
         * This prevents a sole uncorroborated anchor from appearing as
         * fully proven to callers that check conf == GATE_CONF_PROVEN. */
        if (g->base_prov == GATE_BASE_SINGLE && e->conf > GATE_CONF_ONE_SIDE)
            e->conf = (u8)GATE_CONF_ONE_SIDE;
    }
}

int gate_calibrate(GATE *g, int idx, u32 true_ssn, GATE_BASE_PROV prov)
{
    u32 cum = 0;
    u32 i;
    if (!g || idx < 0 || (u32)idx >= g->count) return 0;
    /*
     * SSN(idx) = base + idx + sum(gap_before[0..idx])
     *   => base = true_ssn - idx - sum(gap_before[0..idx])
     *
     * Note: the sum includes gap_before[idx], not just gap_before[0..idx-1].
     * The original code omitted gap_before[idx], which produced a wrong base
     * whenever the target entry had a gap before it.
     */
    for (i = 0; i <= (u32)idx; i++) cum += g->e[i].gap_before;
    if (true_ssn < (u32)idx + cum) return 0;   /* overflow-safe reject */
    g->base      = true_ssn - (u32)idx - cum;
    g->base_prov = prov;
    gate_fill(g);
    return 1;
}

/* host tests use this to assert the sort/stride model directly */

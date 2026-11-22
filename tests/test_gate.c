/*
 * test_gate.c — host-only unit tests for AnchorGate.
 *
 * All tests use a synthetic in-memory image; no Windows runtime is required.
 *
 * Test accounting: every CHECK() call increments exactly one of *pass or
 * *fail.  check_all() reports per-entry failures and counts them correctly.
 * No test block unconditionally increments *pass.
 */
#include <string.h>
#include <stdio.h>
#include "gate.h"
#include "pe.h"
#include "winstructs.h"

/* ------------------------------------------------------------------ */
/* CHECK macro: every assertion                                        */
/* ------------------------------------------------------------------ */
#define CHECK(cond, msg, ...)                                              \
    do {                                                                   \
        if (cond) {                                                        \
            (*pass)++;                                                     \
        } else {                                                           \
            printf("FAIL %s:%d: " msg "\n", __func__, __LINE__,           \
                   ##__VA_ARGS__);                                         \
            (*fail)++;                                                     \
        }                                                                  \
    } while (0)

/* ------------------------------------------------------------------ */
/* Synthetic ntdll-like image builder                                  */
/* ------------------------------------------------------------------ */

#define T_MAX_N   20
#define T_BASE    0x500
/* Large enough for the unrepresentable-gap tests: a delta of ~0x210000 at
 * stride 32 implies more than 65535 missing slots. */
#define IMG_SIZE  0x300000

static unsigned char g_img[IMG_SIZE];
static char          g_names[T_MAX_N][24];

/*
 * Put a standard NT stub at byte offset `byte_off` in g_img.
 * If hook != 0, write a jmp-to-thunk (0xE9 ...) instead.
 */
static void put_stub_at(u32 byte_off, int ssn, int hook)
{
    u8 *p = g_img + byte_off;
    /*
     * Always write the complete clean stub first so the `0f 05 c3` bytes at
     * offset +8 are present.  This matches the real hook-storm scenario where
     * only the first 5 bytes of each stub are overwritten by the jmp; the
     * `syscall; ret` body is preserved and gate_build still finds it.
     */
    p[0] = 0x4C; p[1] = 0x8B; p[2] = 0xD1;
    p[3] = 0xB8;
    p[4] = (u8)(ssn);        p[5] = (u8)(ssn >> 8);
    p[6] = (u8)(ssn >> 16);  p[7] = (u8)(ssn >> 24);
    p[8] = 0x0F; p[9] = 0x05; p[10] = 0xC3;

    if (hook) {
        /* Overwrite bytes 0-4 with jmp-to-thunk (models a 5-byte inline hook) */
        long rel = (long)(g_img + 0x800) - (long)(p + 5);
        p[0] = 0xE9;
        p[1] = (u8)rel; p[2] = (u8)(rel >> 8);
        p[3] = (u8)(rel >> 16); p[4] = (u8)(rel >> 24);
    }
}

/*
 * Build a synthetic image with n entries, stride bytes between stubs.
 * gap_mask: bit i set → entry i has a gap before it (a missing syscall).
 * hook_mask: bit i set → entry i is hooked (jmp-to-thunk).
 * forged[i] != -1 → entry i gets that SSN instead of the computed one.
 *
 * The correct SSN for entry i = base_ssn + i + (number of set bits in
 * gap_mask for bits 0..i).
 *
 * Returns the number of entries, and writes the name strings into g_names.
 */
/* Initialise the PE headers, export-directory scaffolding and hook thunk.
 * The caller fills in NumberOfFunctions/NumberOfNames and the entry arrays. */
static void init_image(void)
{
    MY_DOS_HEADER       *dos;
    MY_NT_HEADERS       *nt;
    MY_EXPORT_DIRECTORY *ed;

    memset(g_img, 0, sizeof(g_img));

    /* thunk: xor eax,eax; ret */
    g_img[0x800] = 0x31; g_img[0x801] = 0xC0; g_img[0x802] = 0xC3;

    dos            = (MY_DOS_HEADER *)g_img;
    dos->e_magic   = MY_DOS_SIGNATURE;
    dos->e_lfanew  = 0x40;
    nt             = (MY_NT_HEADERS *)(g_img + 0x40);
    nt->Signature  = MY_NT_SIGNATURE;
    nt->FileHeader.Machine = 0x8664;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(MY_OPTIONAL_HEADER);
    nt->OptionalHeader.Magic            = 0x20B;
    nt->OptionalHeader.SizeOfImage      = sizeof(g_img);
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1B0;
    nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].Size           = 0x100;

    ed = (MY_EXPORT_DIRECTORY *)(g_img + 0x1B0);
    ed->AddressOfFunctions    = 0x1D8;
    ed->AddressOfNameOrdinals = 0x210;
    ed->AddressOfNames        = 0x240;
}

static int build_image_ex(int n, u32 stride, u32 gap_mask, u32 hook_mask,
                           int base_ssn, const int *forged)
{
    MY_EXPORT_DIRECTORY *ed;
    DWORD *fa, *fn_names;
    u16   *fo;
    int    i, cum_gaps = 0;

    if (n > T_MAX_N || n < 1) return 0;
    init_image();

    ed = (MY_EXPORT_DIRECTORY *)(g_img + 0x1B0);
    ed->NumberOfFunctions    = (DWORD)n;
    ed->NumberOfNames        = (DWORD)n;

    fa       = (DWORD *)(g_img + 0x1D8);
    fo       = (u16   *)(g_img + 0x210);
    fn_names = (DWORD *)(g_img + 0x240);

    cum_gaps = 0;
    for (i = 0; i < n; i++) {
        u32 rva;
        int ssn, hooked;
        /* gap: an extra stride gap before entry i */
        if (i > 0 && (gap_mask & (1u << (unsigned)i))) cum_gaps++;
        ssn    = base_ssn + i + cum_gaps;
        hooked = (hook_mask & (1u << (unsigned)i)) ? 1 : 0;

        if (forged && forged[i] >= 0) ssn = forged[i];

        rva = T_BASE + (u32)i * stride + (u32)cum_gaps * stride;
        put_stub_at(rva, ssn, hooked);

        fa[i]       = rva;
        fo[i]       = (u16)i;
        fn_names[i] = 0x340 + (DWORD)i * 24;
        snprintf(g_names[i], sizeof(g_names[i]), "NtFake%02d", i);
        memcpy(g_img + 0x340 + i * 24, g_names[i], strlen(g_names[i]) + 1);
    }
    return n;
}

/*
 * Build an image with explicit RVAs.  SSNs are base_ssn + i (no gap model);
 * this is used only for stride-inference tests where the SSN vote is not
 * under test.  rvas[] must be ascending and each stub must fit in g_img.
 */
static int build_image_rvas(int n, const u32 *rvas, int base_ssn)
{
    MY_EXPORT_DIRECTORY *ed;
    DWORD *fa, *fn_names;
    u16   *fo;
    int    i;

    if (n > T_MAX_N || n < 1) return 0;
    init_image();

    ed = (MY_EXPORT_DIRECTORY *)(g_img + 0x1B0);
    ed->NumberOfFunctions = (DWORD)n;
    ed->NumberOfNames     = (DWORD)n;

    fa       = (DWORD *)(g_img + 0x1D8);
    fo       = (u16   *)(g_img + 0x210);
    fn_names = (DWORD *)(g_img + 0x240);

    for (i = 0; i < n; i++) {
        put_stub_at(rvas[i], base_ssn + i, 0);
        fa[i]       = rvas[i];
        fo[i]       = (u16)i;
        fn_names[i] = 0x340 + (DWORD)i * 24;
        snprintf(g_names[i], sizeof(g_names[i]), "NtFake%02d", i);
        memcpy(g_img + 0x340 + i * 24, g_names[i], strlen(g_names[i]) + 1);
    }
    return n;
}

/* Convenience: n entries, stride 0x20, no gaps, no hooks, forged=NULL */
static int build_image(int n, int hook_all)
{
    u32 hmask = hook_all ? (u32)((1u << (unsigned)n) - 1) : 0;
    return build_image_ex(n, 0x20, 0, hmask, 0, NULL);
}

/* ------------------------------------------------------------------ */
/* check_all: verify every entry's SSN, properly count pass/fail      */
/* ------------------------------------------------------------------ */
/* declared below */
static GATE g;

static void check_all(const char *what, int n_entries, int base_ssn,
                      u32 gap_mask, int *pass, int *fail)
{
    int i, cum = 0;
    for (i = 0; i < n_entries; i++) {
        int idx  = gate_find(&g, hash_api(g_names[i]));
        int want;
        if (i > 0 && (gap_mask & (1u << (unsigned)i))) cum++;
        want = base_ssn + i + cum;
        if (idx < 0) {
            printf("FAIL %s: %s not found in table\n", what, g_names[i]);
            (*fail)++;
            continue;
        }
        if ((int)g.e[idx].ssn != want) {
            printf("FAIL %s: %s ssn=%u want=%d conf=%u\n",
                   what, g_names[i], g.e[idx].ssn, want, g.e[idx].conf);
            (*fail)++;
        } else {
            (*pass)++;
        }
    }
}

/* defined above check_all */

/* ================================================================== */
/* Test cases                                                          */
/* ================================================================== */

/*
 * T1: clean table with no gaps — every entry should reconstruct exactly.
 */
static void test_clean_table(int *pass, int *fail)
{
    int r = build_image(12, 0);
    CHECK(r == 12, "build returned %d", r);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.stride == 0x20, "stride=%u", g.stride);
    CHECK(g.base_prov != GATE_BASE_NONE, "base_prov=NONE");
    CHECK(g.base == 0, "base=%u", g.base);
    CHECK(g.anchors == 12, "anchors=%u", g.anchors);
    check_all("clean", 12, 0, 0, pass, fail);
    CHECK(g.e[0].conf == GATE_CONF_PROVEN, "e[0].conf=%u", g.e[0].conf);
    CHECK(g.e[6].conf == GATE_CONF_PROVEN, "e[6].conf=%u", g.e[6].conf);
}

/*
 * T2: single missing syscall at position 6 — gap_before[6] = 1,
 * entries 0-5 have SSN=index, entries 6-11 have SSN=index+1.
 */
static void test_single_gap(int *pass, int *fail)
{
    int r;
    build_image_ex(12, 0x20, 1u << 6, 0, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.stride == 0x20, "stride=%u", g.stride);
    CHECK(g.e[6].gap_before == 1, "gap_before=%u", g.e[6].gap_before);
    CHECK(g.base == 0, "base=%u", g.base);
    check_all("single_gap", 12, 0, 1u << 6, pass, fail);
}

/*
 * T3: multiple missing syscalls at positions 3, 7, 10.
 */
static void test_multi_gap(int *pass, int *fail)
{
    u32 gmask = (1u << 3) | (1u << 7) | (1u << 10);
    int r;
    build_image_ex(12, 0x20, gmask, 0, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.base == 0, "base=%u", g.base);
    check_all("multi_gap", 12, 0, gmask, pass, fail);
}

/*
 * T4: stride 16 — gate_build should detect the smaller stride correctly.
 */
static void test_stride16(int *pass, int *fail)
{
    int r;
    build_image_ex(12, 0x10, 0, 0, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.stride == 0x10, "stride=%u", g.stride);
    check_all("stride16", 12, 0, 0, pass, fail);
}

/*
 * T5: base not zero — a non-zero base_ssn argument so the first entry has
 * SSN=5.  The vote must recover base=5 regardless of which anchor is first.
 */
static void test_nonzero_base(int *pass, int *fail)
{
    int r;
    build_image_ex(12, 0x20, 0, 0, 5, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.base_prov != GATE_BASE_NONE, "base_prov=NONE");
    CHECK(g.base == 5, "base=%u", g.base);
    check_all("nonzero_base", 12, 5, 0, pass, fail);
}

/*
 * T6: anchor at rank zero only — hook all stubs except the first one.
 * The vote has exactly one anchor; it must establish the base as SINGLE.
 */
static void test_anchor_at_rank0(int *pass, int *fail)
{
    u32 hmask = (u32)(((1u << 12) - 1) ^ 1u);  /* all hooked except entry 0 */
    int r;
    build_image_ex(12, 0x20, 0, hmask, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.base_prov != GATE_BASE_NONE, "base_prov=NONE");
    CHECK(g.base == 0, "base=%u", g.base);
    CHECK(g.anchors == 1, "anchors=%u", g.anchors);
    /* Single anchor → GATE_BASE_SINGLE; conf capped at ONE_SIDE */
    CHECK(g.base_prov == GATE_BASE_SINGLE, "base_prov=%d (expected SINGLE)", g.base_prov);
    check_all("anchor_rank0", 12, 0, 0, pass, fail);
}

/*
 * T7: anchor far into the table (rank 10 out of 12).
 * This exercises the base-from-anchor formula for a non-zero rank.
 * Bug B: the original code set base = own_ssn[10] = 10, not 0.
 * With a single anchor the base_prov is SINGLE; conf is capped at ONE_SIDE.
 */
static void test_anchor_far(int *pass, int *fail)
{
    /* Hook all entries except rank 10 */
    u32 hmask = (u32)(((1u << 12) - 1) ^ (1u << 10));
    int r, idx;
    build_image_ex(12, 0x20, 0, hmask, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.base_prov != GATE_BASE_NONE, "base_prov=NONE with anchor at rank 10");
    CHECK(g.base == 0, "base=%u (expected 0 for anchor at rank 10, ssn=10)", g.base);
    /* All entries should reconstruct with correct SSNs */
    check_all("anchor_far", 12, 0, 0, pass, fail);
    /* Single anchor → conf capped at GATE_CONF_ONE_SIDE, not PROVEN */
    idx = gate_find(&g, hash_api("NtFake10"));
    if (idx >= 0)
        CHECK(g.e[idx].conf == GATE_CONF_ONE_SIDE,
              "anchor_far conf=%u (expected GATE_CONF_ONE_SIDE with single anchor)",
              g.e[idx].conf);
    else
        CHECK(0, "NtFake10 not found");
}

/*
 * T8: anchor far into table with a gap before it.
 * Entry 10 has a gap before it (gap_mask bit 10 set) so its SSN = 11.
 * The base must still come out as 0.
 */
static void test_anchor_far_with_gap(int *pass, int *fail)
{
    u32 gmask = 1u << 10;
    u32 hmask = (u32)(((1u << 12) - 1) ^ (1u << 10));
    int r;
    build_image_ex(12, 0x20, gmask, hmask, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.base_prov != GATE_BASE_NONE, "base_prov=NONE with gapped anchor");
    CHECK(g.base == 0, "base=%u (expected 0)", g.base);
    check_all("anchor_far_gap", 12, 0, gmask, pass, fail);
}

/*
 * T9: single forged immediate — one stub has the wrong SSN; the honest
 * majority must outvote it and the base stays correct.
 */
static void test_single_forged(int *pass, int *fail)
{
    int r;
    int forged[12];
    int i;
    for (i = 0; i < 12; i++) forged[i] = -1;  /* -1 = use computed SSN */
    forged[3] = 99;  /* corrupt entry 3's immediate */
    build_image_ex(12, 0x20, 0, 0, 0, forged);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.base_prov != GATE_BASE_NONE, "base_prov=NONE after single forged");
    CHECK(g.base == 0, "base=%u after single forged", g.base);
    /* The forged entry should NOT shift all others */
    check_all("single_forged", 12, 0, 0, pass, fail);
}

/*
 * T10: minority of forged anchors (3 out of 12).
 * Honest majority (9) must win.
 */
static void test_minority_forged(int *pass, int *fail)
{
    int r;
    int forged[12];
    int i;
    for (i = 0; i < 12; i++) forged[i] = -1;
    forged[1] = 50; forged[5] = 60; forged[9] = 70;
    build_image_ex(12, 0x20, 0, 0, 0, forged);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.base_prov != GATE_BASE_NONE, "base_prov=NONE after minority forged");
    CHECK(g.base == 0, "base=%u after minority forged", g.base);
    check_all("minority_forged", 12, 0, 0, pass, fail);
}

/*
 * T11: majority of forged anchors (8 out of 12).
 * The honest minority (4) cannot win.  base_prov must be CONSENSUS.
 * This is the key contradiction-rejection test.
 */
static void test_majority_forged(int *pass, int *fail)
{
    int r;
    int forged[12];
    int i;
    for (i = 0; i < 12; i++) forged[i] = i + 50;  /* all forged to base=50 */
    /* Leave 3 honest */
    forged[2] = -1; forged[7] = -1; forged[11] = -1;
    build_image_ex(12, 0x20, 0, 0, 0, forged);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    /*
     * 9 anchors say base=50, 3 say base=0.  The majority wins: base=50.
     * With a true majority (>50%) the vote must resolve to one winner.
     */
    CHECK(g.base_prov != GATE_BASE_NONE, "base_prov=NONE (majority should win)");
    CHECK(g.base == 50, "base=%u (expected 50 from forged majority)", g.base);
}

/*
 * T12: contradictory anchors — two equally-sized groups disagree.
 * 6 say base=0, 6 say base=5.  No clear majority → base_prov=NONE.
 */
static void test_contradictory_anchors(int *pass, int *fail)
{
    int r;
    int forged[12];
    int i;
    for (i = 0; i < 12; i++) forged[i] = -1;
    /* Entries 6-11 get SSN = i+5 (base 5), entries 0-5 keep SSN = i (base 0) */
    for (i = 6; i < 12; i++) forged[i] = i + 5;
    build_image_ex(12, 0x20, 0, 0, 0, forged);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    /* Split 6/6: no majority */
    CHECK(g.base_prov == GATE_BASE_NONE,
          "base_prov=%d despite contradiction (expected NONE)", g.base_prov);
    /* All entries should have conf=0 */
    for (i = 0; i < 12; i++)
        CHECK(g.e[i].conf == 0, "e[%d].conf=%u (expected 0, no base)", i, g.e[i].conf);
}

/*
 * T13: all stubs hooked — gate_build returns a table but base_prov=NONE
 * and all entries have conf=0 and ssn=GATE_BASE_UNKNOWN.
 */
static void test_all_hooked(int *pass, int *fail)
{
    int r, i;
    build_image(12, 1);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.anchors == 0, "anchors=%u (expected 0)", g.anchors);
    CHECK(g.base_prov == GATE_BASE_NONE, "base_prov=%d (expected NONE)", g.base_prov);
    for (i = 0; i < 12; i++) {
        CHECK(g.e[i].conf == 0,
              "e[%d].conf=%u (expected 0, no base)", i, g.e[i].conf);
        CHECK(g.e[i].ssn == GATE_BASE_UNKNOWN,
              "e[%d].ssn=%u (expected GATE_BASE_UNKNOWN)", i, g.e[i].ssn);
    }
}

/*
 * T14: gate_calibrate with anchor at rank 0 — SSN=0, base must be 0.
 */
static void test_calibrate_rank0(int *pass, int *fail)
{
    int r, idx;
    build_image(12, 1);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    idx = gate_find(&g, hash_api("NtFake00"));
    CHECK(idx >= 0, "NtFake00 not found");
    if (idx >= 0) {
        r = gate_calibrate(&g, idx, 0, GATE_BASE_PROBED);
        CHECK(r, "calibrate failed");
        CHECK(g.base == 0, "base=%u (expected 0)", g.base);
        check_all("calibrate_rank0", 12, 0, 0, pass, fail);
    }
}

/*
 * T15: gate_calibrate with anchor far into the table (rank 8, SSN=8).
 * Bug B/gate_calibrate fix: the formula must include gap_before[idx].
 */
static void test_calibrate_rank8(int *pass, int *fail)
{
    int r, idx;
    build_image(12, 1);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    idx = gate_find(&g, hash_api("NtFake08"));
    CHECK(idx >= 0, "NtFake08 not found");
    if (idx >= 0) {
        r = gate_calibrate(&g, idx, 8, GATE_BASE_PROBED);  /* SSN for rank 8 is 8 (no gaps) */
        CHECK(r, "calibrate failed");
        CHECK(g.base == 0, "base=%u (expected 0)", g.base);
        check_all("calibrate_rank8", 12, 0, 0, pass, fail);
    }
}

/*
 * T16: gate_calibrate at an entry with gap_before > 0.
 * Entry 6 has gap_before=1, so its SSN is 7.  gate_calibrate(6, 7) must
 * produce base=0.  Bug fix: original code omitted gap_before[idx].
 */
static void test_calibrate_with_gap(int *pass, int *fail)
{
    u32 gmask = 1u << 6;
    u32 hmask = (u32)((1u << 12) - 1);  /* all hooked */
    int r, idx;
    build_image_ex(12, 0x20, gmask, hmask, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    idx = gate_find(&g, hash_api("NtFake06"));
    CHECK(idx >= 0, "NtFake06 not found");
    if (idx >= 0) {
        r = gate_calibrate(&g, idx, 7, GATE_BASE_PROBED);  /* SSN for entry 6 with 1 gap = 7 */
        CHECK(r, "calibrate failed");
        CHECK(g.base == 0, "base=%u (expected 0 with gap at entry 6)", g.base);
        check_all("calibrate_gap", 12, 0, gmask, pass, fail);
    }
}

/*
 * T17: partial hooking (hook 4 entries out of 12).
 * The 8 clean anchors should still vote correctly.
 */
static void test_partial_hook(int *pass, int *fail)
{
    u32 hmask = (1u << 2) | (1u << 5) | (1u << 8) | (1u << 11);
    int r;
    build_image_ex(12, 0x20, 0, hmask, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.base_prov != GATE_BASE_NONE, "base_prov=NONE after partial hook");
    CHECK(g.base == 0, "base=%u", g.base);
    CHECK(g.anchors == 8, "anchors=%u (expected 8)", g.anchors);
    check_all("partial_hook", 12, 0, 0, pass, fail);
}

/*
 * T18: duplicate RVA (export alias) — gate_build must deduplicate and
 * return n-1 entries.
 */
static void test_duplicate_rva(int *pass, int *fail)
{
    int r;
    DWORD *fa;
    build_image(12, 0);
    /* Make entry 5 point to the same RVA as entry 4 */
    fa    = (DWORD *)(g_img + 0x1D8);
    fa[5] = fa[4];
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 11, "gate_build returned %d (expected 11 after dedup)", r);
}

/*
 * T19: non-syscall Nt-prefixed export — an entry without `0f 05 c3` must
 * be filtered.  We use stride 0x80 (> GATE_STUB_SCAN=64) so the scan for
 * entry 3 cannot accidentally reach entry 4's syscall bytes, then zero out
 * the full 64-byte scan window for entry 3.
 */
static void test_non_syscall_nt(int *pass, int *fail)
{
    int r;
    u32 rva;
    DWORD *fa;
    build_image_ex(12, 0x80, 0, 0, 0, NULL);  /* stride > GATE_STUB_SCAN */
    fa  = (DWORD *)(g_img + 0x1D8);
    rva = fa[3];
    /* Zero the entire scan window so `0f 05 c3` cannot be found */
    memset(g_img + rva, 0x90, GATE_STUB_SCAN);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 11, "gate_build returned %d (expected 11)", r);
}

/*
 * T20: irregular RVA spacing — entries displaced so that bad deltas exceed
 * GATE_STRIDE_MAX_BAD=4.  The stride is rejected (have_stride=0) and
 * gate_fill assigns conf=0 / ssn=GATE_BASE_UNKNOWN to every entry.
 *
 * We displace odd entries by 12 bytes, creating alternating deltas of 44
 * and 20 against a natural stride of 32.  With mode=32 and tol=8, both
 * 44 (rem=12>8 and 12<24) and 20 (rem=20>8 and 20<24) are bad.  Displacing
 * entries 1,3,5 creates 6 bad deltas out of 11 — above the threshold of 4.
 */
static void test_irregular_spacing(int *pass, int *fail)
{
    int r, i;
    build_image(12, 0);
    /* Displace entries 1,3,5 by 12 bytes (not a multiple of stride 32) */
    {
        DWORD *fa = (DWORD *)(g_img + 0x1D8);
        for (i = 1; i <= 5; i += 2) {
            u32 old_rva = fa[i];
            u32 new_rva = old_rva + 12;
            /* Copy stub to new location, clear old location */
            memcpy(g_img + new_rva, g_img + old_rva, 16);
            memset(g_img + old_rva, 0, 11);
            fa[i] = new_rva;
        }
    }
    r = gate_build((ptr)g_img, &g);
    CHECK(r > 0, "gate_build returned %d (expected > 0)", r);
    /* Invalid stride → have_stride=0 → all entries must have conf=0 */
    CHECK(!g.have_stride, "have_stride=%u (expected 0 for irregular spacing)", g.have_stride);
    for (i = 0; i < r; i++) {
        CHECK(g.e[i].conf == 0,
              "e[%d].conf=%u (expected 0, invalid stride)", i, g.e[i].conf);
        CHECK(g.e[i].ssn == GATE_BASE_UNKNOWN,
              "e[%d].ssn=%u (expected GATE_BASE_UNKNOWN)", i, g.e[i].ssn);
    }
}

/*
 * T21: invalid PE buffer — gate_build must return 0 without crashing.
 */
static void test_invalid_pe(int *pass, int *fail)
{
    memset(g_img, 0xAB, 64);
    CHECK(gate_build((ptr)g_img, &g) == 0, "garbage accepted");
}

/*
 * T22: too few valid entries (fewer than 8) — gate_build must return 0.
 */
static void test_too_few_entries(int *pass, int *fail)
{
    int r;
    build_image(4, 0);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 0, "gate_build returned %d (expected 0 for 4 entries)", r);
}

/*
 * T23: forwarded export — an RVA pointing inside the export directory
 * must be filtered out.
 */
static void test_forwarded_export(int *pass, int *fail)
{
    int r;
    DWORD *fa;
    build_image(12, 0);
    fa = (DWORD *)(g_img + 0x1D8);
    /* Point entry 2 into the export directory (0x1B0..0x2B0) */
    fa[2] = 0x1C0;
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 11, "gate_build returned %d (expected 11, forward filtered)", r);
}

/*
 * T24: immutability of geometry under stub-immediate changes.
 * Changing the mov-eax immediate must not change gap_before or the
 * relative SSN order.  This is the core property that separates
 * AnchorGate from immediate-scanning resolvers.
 */
static void test_geometry_immutable(int *pass, int *fail)
{
    int r;
    u32 gap_before_before[T_MAX_N];
    u32 i;

    build_image_ex(12, 0x20, (1u << 4) | (1u << 9), 0, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build (before corruption) returned %d", r);
    for (i = 0; i < g.count; i++) gap_before_before[i] = g.e[i].gap_before;

    /* Corrupt all stub immediates to nonsense values */
    {
        DWORD *fa = (DWORD *)(g_img + 0x1D8);
        for (i = 0; i < 12; i++) {
            u8 *p = g_img + fa[i] + 4;  /* byte 4 is first byte of imm32 */
            p[0] = 0xFF; p[1] = 0xFE; p[2] = 0xFD; p[3] = 0xFC;
        }
    }
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build (after corruption) returned %d", r);
    for (i = 0; i < (u32)r; i++) {
        CHECK(g.e[i].gap_before == gap_before_before[i],
              "gap_before[%u] changed: %u → %u",
              i, gap_before_before[i], g.e[i].gap_before);
    }
}

/*
 * T25: gate_find returns -1 for unknown hash.
 */
static void test_find_unknown(int *pass, int *fail)
{
    build_image(8, 0);
    gate_build((ptr)g_img, &g);
    CHECK(gate_find(&g, 0xDEADBEEFu) == -1, "find non-existent should be -1");
    CHECK(gate_find(NULL, 0) == -1, "find with NULL gate should be -1");
}

/*
 * T26: gate_calibrate underflow guard.
 * Calibrating with true_ssn < idx + cum_gaps must return 0 (no crash).
 */
static void test_calibrate_underflow(int *pass, int *fail)
{
    int r;
    build_image(12, 1);  /* all hooked so base_prov=NONE */
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    /* Entry 8 has rank 8 and no gaps; asking for SSN=1 implies base = 1-8 = negative */
    r = gate_calibrate(&g, 8, 1, GATE_BASE_PROBED);
    CHECK(r == 0, "calibrate underflow should return 0 (got %d)", r);
}

/*
 * T27: conf=0 entries must not be promoted past GATE_CONF_MIN.
 * Without a base, every entry's conf must stay at 0.
 */
static void test_no_base_no_conf(int *pass, int *fail)
{
    int r, i;
    build_image(12, 1);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.base_prov == GATE_BASE_NONE, "base_prov=%d (all stubs hooked)", g.base_prov);
    for (i = 0; i < 12; i++) {
        CHECK(g.e[i].conf < GATE_CONF_MIN,
              "e[%d].conf=%u is above GATE_CONF_MIN despite no base",
              i, g.e[i].conf);
    }
}

/* ================================================================== */
/* Issue A regression tests — stride validity                         */
/* ================================================================== */

/*
 * T28: stride 16 is accepted and have_stride=1.
 */
static void test_stride_valid_16(int *pass, int *fail)
{
    int r;
    build_image_ex(12, 0x10, 0, 0, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.have_stride, "have_stride=0 for valid stride 16");
    CHECK(g.stride == 0x10, "stride=%u (expected 16)", g.stride);
    check_all("stride_valid_16", 12, 0, 0, pass, fail);
}

/*
 * T29: stride 32 is accepted and have_stride=1.
 */
static void test_stride_valid_32(int *pass, int *fail)
{
    int r;
    build_image_ex(12, 0x20, 0, 0, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.have_stride, "have_stride=0 for valid stride 32");
    CHECK(g.stride == 0x20, "stride=%u (expected 32)", g.stride);
    check_all("stride_valid_32", 12, 0, 0, pass, fail);
}

/*
 * T30: missing slots (gaps) do not invalidate the stride.
 */
static void test_stride_missing_slots(int *pass, int *fail)
{
    u32 gmask = (1u << 2) | (1u << 5) | (1u << 9);
    int r;
    build_image_ex(12, 0x20, gmask, 0, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.have_stride, "have_stride=0 for valid stride with gaps");
    CHECK(g.stride == 0x20, "stride=%u", g.stride);
    check_all("stride_missing_slots", 12, 0, gmask, pass, fail);
}

/*
 * T31: many consecutive missing slots do not invalidate the stride.
 */
static void test_stride_many_missing(int *pass, int *fail)
{
    u32 gmask = (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7);
    int r;
    build_image_ex(12, 0x20, gmask, 0, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.have_stride, "have_stride=0 for valid stride (many consecutive gaps)");
    check_all("stride_many_missing", 12, 0, gmask, pass, fail);
}

/*
 * T32: a single bad delta (within GATE_STRIDE_MAX_BAD=4) is tolerated.
 * Displacing entry 5 by 12 bytes creates 2 bad deltas (pairs 4→5 and 5→6).
 */
static void test_stride_one_bad_delta(int *pass, int *fail)
{
    int r;
    DWORD *fa;
    build_image_ex(12, 0x20, 0, 0, 0, NULL);
    fa = (DWORD *)(g_img + 0x1D8);
    {
        u32 old_rva = fa[5];
        u32 new_rva = old_rva + 12;
        memcpy(g_img + new_rva, g_img + old_rva, 16);
        memset(g_img + old_rva, 0, 11);
        fa[5] = new_rva;
    }
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.have_stride, "have_stride=0 with 2 bad deltas (should pass, threshold=4)");
}

/*
 * T33: more than GATE_STRIDE_MAX_BAD bad deltas → stride rejected.
 * Displacing entries 1,3,5 by 12 bytes creates 6 bad deltas against
 * mode=32, which exceeds the threshold of 4.
 */
static void test_stride_many_bad_deltas(int *pass, int *fail)
{
    int r, i;
    DWORD *fa;
    build_image_ex(12, 0x20, 0, 0, 0, NULL);
    fa = (DWORD *)(g_img + 0x1D8);
    for (i = 1; i <= 5; i += 2) {
        u32 old_rva = fa[i];
        u32 new_rva = old_rva + 12;
        memcpy(g_img + new_rva, g_img + old_rva, 16);
        memset(g_img + old_rva, 0, 11);
        fa[i] = new_rva;
    }
    r = gate_build((ptr)g_img, &g);
    CHECK(r > 0, "gate_build returned %d", r);
    CHECK(!g.have_stride,
          "have_stride=%u (expected 0 for >4 bad deltas)", g.have_stride);
}

/*
 * T34: all deltas are out of the [1,511] histogram range (stride=512)
 * → fewer than GATE_MIN_VALID_PAIRS valid pairs → stride rejected.
 */
static void test_stride_no_valid_modal(int *pass, int *fail)
{
    int r;
    build_image_ex(12, 0x200, 0, 0, 0, NULL);  /* 0x200=512: d >= 512, excluded */
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(!g.have_stride,
          "have_stride=%u (expected 0: no valid pairs in histogram)", g.have_stride);
}

/*
 * T35: invalid stride → gate_fill produces conf=0 / ssn=GATE_BASE_UNKNOWN.
 */
static void test_stride_invalid_produces_no_ssn(int *pass, int *fail)
{
    int r, i;
    DWORD *fa;
    build_image_ex(12, 0x20, 0, 0, 0, NULL);
    fa = (DWORD *)(g_img + 0x1D8);
    /* Create >4 bad deltas */
    for (i = 1; i <= 5; i += 2) {
        u32 old_rva = fa[i];
        u32 new_rva = old_rva + 12;
        memcpy(g_img + new_rva, g_img + old_rva, 16);
        memset(g_img + old_rva, 0, 11);
        fa[i] = new_rva;
    }
    r = gate_build((ptr)g_img, &g);
    CHECK(r > 0, "gate_build returned %d", r);
    CHECK(!g.have_stride, "have_stride not 0 for invalid stride");
    for (i = 0; i < r; i++) {
        CHECK(g.e[i].conf == 0,
              "e[%d].conf=%u (expected 0, invalid stride)", i, g.e[i].conf);
        CHECK(g.e[i].ssn == GATE_BASE_UNKNOWN,
              "e[%d].ssn=%u (expected GATE_BASE_UNKNOWN)", i, g.e[i].ssn);
    }
}

/* ================================================================== */
/* Round 4 — stride edge cases and vote denominator                   */
/* ================================================================== */

/*
 * T40: an oversized delta that is an exact multiple of the stride is a
 * valid multi-stride gap.  It must be validated (not silently skipped),
 * accepted, and represented in gap_before.
 */
static void test_stride_oversized_multiple_accepted(int *pass, int *fail)
{
    u32 rvas[12];
    int i, r;

    for (i = 0; i < 5; i++) rvas[i] = 0x500 + (u32)i * 0x20;
    for (i = 5; i < 12; i++) rvas[i] = 0x105A0 + (u32)(i - 5) * 0x20;
    /* delta entry 4 -> entry 5 = 0x10020 = 2049 * 32 */

    build_image_rvas(12, rvas, 0);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "oversized_multiple gate_build=%d", r);
    CHECK(g.have_stride, "oversized_multiple have_stride=0 (expected 1)");
    CHECK(g.stride == 0x20, "oversized_multiple stride=%u", g.stride);
    CHECK(g.e[5].gap_before == 2048,
          "oversized_multiple gap_before[5]=%u (expected 2048)",
          g.e[5].gap_before);
    /*
     * The tail anchors do not account for the 2048-slot gap, so they
     * contradict the model.  Every anchor now counts in the denominator:
     * 5 honest vs 7 contradictory -> no majority -> fail closed.
     */
    CHECK(g.base_prov == GATE_BASE_NONE,
          "oversized_multiple base_prov=%d (expected NONE)",
          (int)g.base_prov);
}

/*
 * T41: an oversized delta that is NOT a multiple of the stride is one bad
 * delta.  One is within GATE_STRIDE_MAX_BAD, so the stride is accepted; the
 * contradictory tail anchors still force base_prov=NONE.
 */
static void test_stride_oversized_nonmultiple_tolerated(int *pass, int *fail)
{
    u32 rvas[12];
    int i, r;

    for (i = 0; i < 5; i++) rvas[i] = 0x500 + (u32)i * 0x20;
    for (i = 5; i < 12; i++) rvas[i] = 0x105A1 + (u32)(i - 5) * 0x20;
    /* delta entry 4 -> entry 5 = 0x10021, remainder 1 mod 32 */

    build_image_rvas(12, rvas, 0);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "oversized_nonmultiple gate_build=%d", r);
    CHECK(g.have_stride, "oversized_nonmultiple have_stride=0 (expected 1)");
    CHECK(g.stride == 0x20, "oversized_nonmultiple stride=%u", g.stride);
    CHECK(g.e[5].gap_before == 2048,
          "oversized_nonmultiple gap_before[5]=%u (expected 2048)",
          g.e[5].gap_before);
    CHECK(g.base_prov == GATE_BASE_NONE,
          "oversized_nonmultiple base_prov=%d (expected NONE)",
          (int)g.base_prov);
}

/*
 * T42: more than GATE_STRIDE_MAX_BAD oversized non-multiple deltas must
 * reject the stride.  Seven 0x40021-byte deltas (remainder 1 mod 32) exceed
 * the tolerance of 4.
 */
static void test_stride_oversized_nonmultiple_rejected(int *pass, int *fail)
{
    u32 rvas[12];
    int i, r;

    for (i = 0; i < 5; i++) rvas[i] = 0x500 + (u32)i * 0x20;
    rvas[5]  = 0x405AC;
    rvas[6]  = 0x805D8;
    rvas[7]  = 0xC0604;
    rvas[8]  = 0x100630;
    rvas[9]  = 0x14065C;
    rvas[10] = 0x180688;
    rvas[11] = 0x1C06B4;
    /* each delta from entry 4 onward is 0x4002C, remainder 12 mod 32;
     * tol is 8, so these are bad (8 < 12 < 24) */

    build_image_rvas(12, rvas, 0);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "oversized_rejected gate_build=%d", r);
    CHECK(!g.have_stride,
          "oversized_rejected have_stride=%u (expected 0)", g.have_stride);
    for (i = 0; i < r; i++) {
        CHECK(g.e[i].conf == 0,
              "oversized_rejected e[%d].conf=%u (expected 0)", i, g.e[i].conf);
        CHECK(g.e[i].ssn == GATE_BASE_UNKNOWN,
              "oversized_rejected e[%d].ssn=%u (expected UNKNOWN)",
              i, g.e[i].ssn);
    }
}

/*
 * T43: a delta that would imply more than 65535 missing slots cannot be
 * represented in the u16 gap_before field.  The stride must be rejected,
 * not silently truncated.  0x210000 / 32 = 67584 slots > 65536.
 */
static void test_stride_gap_unrepresentable(int *pass, int *fail)
{
    u32 rvas[12];
    int i, r;

    for (i = 0; i < 5; i++) rvas[i] = 0x500 + (u32)i * 0x20;
    for (i = 5; i < 12; i++) rvas[i] = 0x210500 + (u32)(i - 5) * 0x20;

    build_image_rvas(12, rvas, 0);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gap_unrepresentable gate_build=%d", r);
    CHECK(!g.have_stride,
          "gap_unrepresentable have_stride=%u (expected 0)", g.have_stride);
}

/*
 * T44: modal tie.  Five 16-byte deltas and five 32-byte deltas tie for the
 * mode.  The documented policy is that the smallest delta wins (16).
 */
static void test_stride_modal_tie_smallest(int *pass, int *fail)
{
    static const u32 rvas[11] = {
        0x500, 0x510, 0x530, 0x540, 0x560, 0x570,
        0x590, 0x5A0, 0x5C0, 0x5D0, 0x5F0
    };
    int r;

    build_image_rvas(11, rvas, 0);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 11, "modal_tie gate_build=%d", r);
    CHECK(g.have_stride, "modal_tie have_stride=0 (expected 1)");
    CHECK(g.stride == 0x10,
          "modal_tie stride=%u (expected 16: smallest wins)", g.stride);
}

/*
 * T45: anchors that imply an impossible (negative) base are contradictory
 * evidence and must count toward the vote denominator.  Five honest anchors
 * (base 0) plus seven impossible anchors must yield GATE_BASE_NONE, not a
 * consensus from the five honest votes alone.
 */
static void test_underflow_anchors_count_as_contradiction(int *pass, int *fail)
{
    int forged[12];
    int i, r;

    for (i = 0; i < 12; i++) forged[i] = -1;
    for (i = 5; i < 12; i++) forged[i] = 0;  /* own_ssn 0 < predicted rank */

    build_image_ex(12, 0x20, 0, 0, 0, forged);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "underflow_contradiction gate_build=%d", r);
    CHECK(g.base_prov == GATE_BASE_NONE,
          "underflow_contradiction base_prov=%d (expected NONE)",
          (int)g.base_prov);
    for (i = 0; i < 12; i++)
        CHECK(g.e[i].conf == 0,
              "underflow_contradiction e[%d].conf=%u (expected 0)",
              i, g.e[i].conf);
}

/*
 * T46: a minority of impossible anchors does not prevent an honest
 * consensus.  Nine honest anchors outvote three impossible ones; the
 * reconstructed SSNs must still be correct.
 */
static void test_underflow_minority_tolerated(int *pass, int *fail)
{
    int forged[12];
    int i, r;

    for (i = 0; i < 12; i++) forged[i] = -1;
    for (i = 9; i < 12; i++) forged[i] = 0;

    build_image_ex(12, 0x20, 0, 0, 0, forged);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "underflow_minority gate_build=%d", r);
    CHECK(g.base_prov == GATE_BASE_CONSENSUS,
          "underflow_minority base_prov=%d (expected CONSENSUS)",
          (int)g.base_prov);
    CHECK(g.base == 0, "underflow_minority base=%u", g.base);
    check_all("underflow_minority", 12, 0, 0, pass, fail);
}

/* ================================================================== */
/* Issue B regression tests — probe semantics                         */
/* ================================================================== */

/*
 * T36: gate_calibrate must NOT set own=1; only gate_build sets own.
 * Simulates the host-side logic: calibrate from a probe result and verify
 * that own stays 0 for the calibrated entry (gate_build never saw a clean
 * stub for it, since we used all-hooked).
 */
static void test_probe_does_not_set_own(int *pass, int *fail)
{
    int r, idx;
    build_image(12, 1);  /* all stubs hooked */
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    idx = gate_find(&g, hash_api("NtFake05"));
    CHECK(idx >= 0, "NtFake05 not found");
    if (idx >= 0) {
        int cr = gate_calibrate(&g, idx, 5, GATE_BASE_PROBED);
        CHECK(cr, "gate_calibrate failed");
        /* own must remain 0: not set by gate_calibrate, only by gate_build */
        CHECK(g.e[idx].own == 0,
              "own=%u (must be 0 after calibrate, only gate_build sets own)",
              g.e[idx].own);
        /* Base is established by the calibration */
        CHECK(g.base_prov != GATE_BASE_NONE, "base_prov=NONE after calibrate");
        CHECK(g.base_prov == GATE_BASE_PROBED,
              "base_prov=%d (expected GATE_BASE_PROBED)", g.base_prov);
    }
}

/* ================================================================== */
/* Issue C regression tests — single-anchor trust level               */
/* ================================================================== */

/*
 * T37: single anchor → base_prov=SINGLE, max conf capped at ONE_SIDE.
 * With only one clean stub, the conf for every entry must be ≤ ONE_SIDE.
 */
static void test_single_anchor_capped_conf(int *pass, int *fail)
{
    int r, i;
    /* Only entry 5 is clean, all others hooked → single anchor */
    u32 hmask = (u32)(((1u << 12) - 1) ^ (1u << 5));
    build_image_ex(12, 0x20, 0, hmask, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "gate_build returned %d", r);
    CHECK(g.base_prov == GATE_BASE_SINGLE,
          "base_prov=%d (expected SINGLE for one anchor)", g.base_prov);
    CHECK(g.base == 0, "base=%u", g.base);
    for (i = 0; i < 12; i++) {
        CHECK(g.e[i].conf <= GATE_CONF_ONE_SIDE,
              "e[%d].conf=%u (expected <= GATE_CONF_ONE_SIDE=%u with single anchor)",
              i, g.e[i].conf, (unsigned)GATE_CONF_ONE_SIDE);
    }
}

/*
 * T38 (extra): two disagreeing anchors must not produce a usable base.
 *
 * With exactly two clean stubs having different implied bases, neither is
 * a "single uncorroborated anchor" — they actively contradict each other.
 * base_prov must be GATE_BASE_NONE and all conf must be 0.
 */
static void test_two_conflicting_anchors(int *pass, int *fail)
{
    int r, i;
    int forged[12];
    for (i = 0; i < 12; i++) forged[i] = -1;
    /* Hook all entries except ranks 1 and 5; give them conflicting bases */
    /* rank 1 clean: ssn=1 → base=0; rank 5 clean: forged ssn=10 → base=5 */
    forged[5] = 10;
    {
        u32 hmask = (u32)(((1u << 12) - 1) ^ ((1u << 1) | (1u << 5)));
        build_image_ex(12, 0x20, 0, hmask, 0, forged);
    }
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "two_conflict gate_build=%d", r);
    CHECK(g.base_prov == GATE_BASE_NONE,
          "two_conflict base_prov=%d (expected NONE)", (int)g.base_prov);
    for (i = 0; i < 12; i++)
        CHECK(g.e[i].conf == 0,
              "two_conflict e[%d].conf=%u (expected 0)", i, g.e[i].conf);
}

/* ================================================================== */
/* Issue D regression tests — stride ambiguity                        */
/* ================================================================== */

/*
 * T39: stride ambiguity resolved by anchor votes.
 *
 * Both images have the same RVA layout (12 entries separated by 64 bytes),
 * so they are geometrically identical.  The disambiguation comes from the
 * anchor immediates:
 *
 * Case 1 (stride=64, no gaps):  SSNs are 0,1,2,...,11.
 *   Each anchor implies candidate_base = i - i = 0.  Unanimous → CONSENSUS.
 *
 * Case 2 (stride=32, gap before every entry after first):  SSNs are 0,2,4,...
 *   With stride inferred as 64 (same modal), gap_before=0 for all.
 *   Each anchor implies candidate_base = 2i - i = i (different for each i).
 *   No majority → base_prov=NONE (contradictory votes).
 *
 * This demonstrates that the anchor vote correctly selects the right model
 * even when the RVA pattern alone is geometrically ambiguous.
 */
/*
 * T38: stride ambiguity detection.
 *
 * A delta of 64 bytes is consistent with two interpretations:
 *   (a) stride=64, no missing slots — SSNs increase by 1 per export.
 *   (b) stride=32, one missing slot between every export — SSNs increase by 2.
 *
 * AnchorGate does NOT attempt to resolve this ambiguity by trying alternative
 * stride models.  It selects the modal delta (64) as the stride and runs the
 * anchor-immediate vote.  In case (a) the vote agrees; in case (b) every
 * anchor votes for a different base, producing no majority and GATE_BASE_NONE.
 *
 * This test verifies the fail-closed behavior: ambiguous geometry that cannot
 * be confirmed by a consistent anchor vote produces no usable SSNs.
 * It does NOT demonstrate disambiguation between the two interpretations.
 */
static void test_stride_ambiguity_detection(int *pass, int *fail)
{
    int r, i;

    /* Case 1: stride=64, no gaps — 12 anchors all vote base=0 → CONSENSUS */
    build_image_ex(12, 64, 0, 0, 0, NULL);
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "case1 gate_build returned %d", r);
    CHECK(g.base_prov == GATE_BASE_CONSENSUS,
          "case1 base_prov=%d (expected CONSENSUS)", (int)g.base_prov);
    CHECK(g.base == 0, "case1 base=%u (expected 0)", g.base);
    check_all("stride_ambig_case1", 12, 0, 0, pass, fail);

    /*
     * Case 2: stride=32, gap before every entry (1..11) — same 64-byte RVA
     * spacing as case 1.  The modal stride is again 64.  But with stride=64
     * assumed, every anchor's own_ssn (0,2,4,...) implies a different base
     * (0, 1-1=0 would be stride=32... actually each entry i has
     *  own_ssn = 2*i; predicted rank offset = i + i gaps = 2i; cand_base=0 for
     *  all — wait, let me think again).
     *
     * With stride=64 inferred, all gap_before=0.  For entry i:
     *   predicted rank offset = i + 0 = i
     *   own_ssn = 2*i (since each pair has one missing slot: ssn = 0 + i + i)
     *   cand_base = 2i - i = i
     * So anchor 0→base=0, anchor 1→base=1, anchor 2→base=2 … no majority.
     * Result: GATE_BASE_NONE, all conf=0.
     */
    {
        u32 all_gaps = 0;
        for (i = 1; i < 12; i++) all_gaps |= (1u << (unsigned)i);
        build_image_ex(12, 32, all_gaps, 0, 0, NULL);
    }
    r = gate_build((ptr)g_img, &g);
    CHECK(r == 12, "case2 gate_build returned %d", r);
    CHECK(g.base_prov == GATE_BASE_NONE,
          "case2 base_prov=%d (expected NONE, ambiguous votes)", (int)g.base_prov);
    for (i = 0; i < 12; i++)
        CHECK(g.e[i].conf == 0,
              "case2 e[%d].conf=%u (expected 0, no base)", i, g.e[i].conf);
}

/* ================================================================== */
/* Entry point                                                         */
/* ================================================================== */

void run_gate_tests(int *pass, int *fail)
{
    test_clean_table(pass, fail);
    test_single_gap(pass, fail);
    test_multi_gap(pass, fail);
    test_stride16(pass, fail);
    test_nonzero_base(pass, fail);
    test_anchor_at_rank0(pass, fail);
    test_anchor_far(pass, fail);
    test_anchor_far_with_gap(pass, fail);
    test_single_forged(pass, fail);
    test_minority_forged(pass, fail);
    test_majority_forged(pass, fail);
    test_contradictory_anchors(pass, fail);
    test_all_hooked(pass, fail);
    test_calibrate_rank0(pass, fail);
    test_calibrate_rank8(pass, fail);
    test_calibrate_with_gap(pass, fail);
    test_partial_hook(pass, fail);
    test_duplicate_rva(pass, fail);
    test_non_syscall_nt(pass, fail);
    test_irregular_spacing(pass, fail);
    test_invalid_pe(pass, fail);
    test_too_few_entries(pass, fail);
    test_forwarded_export(pass, fail);
    test_geometry_immutable(pass, fail);
    test_find_unknown(pass, fail);
    test_calibrate_underflow(pass, fail);
    test_no_base_no_conf(pass, fail);
    /* Issue A: stride validity */
    test_stride_valid_16(pass, fail);
    test_stride_valid_32(pass, fail);
    test_stride_missing_slots(pass, fail);
    test_stride_many_missing(pass, fail);
    test_stride_one_bad_delta(pass, fail);
    test_stride_many_bad_deltas(pass, fail);
    test_stride_no_valid_modal(pass, fail);
    test_stride_invalid_produces_no_ssn(pass, fail);
    /* Round 4: stride edge cases and vote denominator */
    test_stride_oversized_multiple_accepted(pass, fail);
    test_stride_oversized_nonmultiple_tolerated(pass, fail);
    test_stride_oversized_nonmultiple_rejected(pass, fail);
    test_stride_gap_unrepresentable(pass, fail);
    test_stride_modal_tie_smallest(pass, fail);
    test_underflow_anchors_count_as_contradiction(pass, fail);
    test_underflow_minority_tolerated(pass, fail);
    /* Issue B: probe semantics */
    test_probe_does_not_set_own(pass, fail);
    /* Issue C: single-anchor trust */
    test_single_anchor_capped_conf(pass, fail);
    /* Issue D: stride ambiguity */
    test_two_conflicting_anchors(pass, fail);
    test_stride_ambiguity_detection(pass, fail);
}

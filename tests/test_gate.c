#include <string.h>
#include <stdio.h>
#include "gate.h"
#include "pe.h"
#include "winstructs.h"

/* ------------------------------------------------------------------ */
/* Synthetic ntdll-like image                                          */
/* ------------------------------------------------------------------ */

#define T_N     12
#define T_BASE  0x500
#define T_STRIDE 0x20

static unsigned char g_img[0x2000];
static char          g_names[T_N][16];

static void put_stub(int i, int ssn)
{
    u8 *p = g_img + T_BASE + (u32)i * T_STRIDE;
    if (i >= 6) p += T_STRIDE;            /* hole: one missing syscall */
    p[0] = 0x4C; p[1] = 0x8B; p[2] = 0xD1;
    p[3] = 0xB8;
    p[4] = (u8)(ssn);
    p[5] = (u8)(ssn >> 8);
    p[6] = (u8)(ssn >> 16);
    p[7] = (u8)(ssn >> 24);
    p[8] = 0x0F; p[9] = 0x05; p[10] = 0xC3;
}

static void build_image(int hook_all)
{
    MY_DOS_HEADER       *dos;
    MY_NT_HEADERS       *nt;
    MY_EXPORT_DIRECTORY *ed;
    DWORD *fa, *fn_names;
    u16   *fo;
    int    i;

    memset(g_img, 0, sizeof(g_img));

    dos          = (MY_DOS_HEADER *)g_img;
    dos->e_magic = MY_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;
    nt           = (MY_NT_HEADERS *)(g_img + 0x40);
    nt->Signature = MY_NT_SIGNATURE;
    nt->FileHeader.Machine = 0x8664;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(MY_OPTIONAL_HEADER);
    nt->OptionalHeader.Magic = 0x20B;
    nt->OptionalHeader.SizeOfImage = sizeof(g_img);
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;

    /* export dir 0x1B0; arrays 0x1D8/0x210/0x230; strings 0x340; stubs 0x500 */
    nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1B0;
    nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].Size = 0x100;

    ed = (MY_EXPORT_DIRECTORY *)(g_img + 0x1B0);
    ed->NumberOfFunctions = T_N;
    ed->NumberOfNames     = T_N;
    ed->AddressOfFunctions    = 0x1D8;
    ed->AddressOfNameOrdinals = 0x210;
    ed->AddressOfNames        = 0x230;

    fa       = (DWORD *)(g_img + 0x1D8);
    fo       = (u16   *)(g_img + 0x210);
    fn_names = (DWORD *)(g_img + 0x230);

    for (i = 0; i < T_N; i++) {
        snprintf(g_names[i], sizeof(g_names[i]), "NtFake%02d", i);
        /* ssn skips 6: after the hole every number shifts by one */
        put_stub(i, i < 6 ? i : i + 1);
        fa[i] = T_BASE + (u32)i * T_STRIDE + (i >= 6 ? T_STRIDE : 0);
        fo[i] = (u16)i;
        fn_names[i] = 0x340 + (DWORD)i * 16;
        memcpy(g_img + 0x340 + i * 16, g_names[i], strlen(g_names[i]) + 1);
    }

    /* thunk for the hooked variant: xor eax,eax; ret */
    g_img[0x800] = 0x31; g_img[0x801] = 0xC0; g_img[0x802] = 0xC3;

    if (hook_all) {
        for (i = 0; i < T_N; i++) {
            u8 *p = g_img + fa[i];
            long rel = (long)(g_img + 0x800) - (long)(p + 5);
            p[0] = 0xE9;
            p[1] = (u8)rel; p[2] = (u8)(rel >> 8);
            p[3] = (u8)(rel >> 16); p[4] = (u8)(rel >> 24);
        }
    }
}

static GATE g;

static void check_all(const char *what)
{
    int i;
    for (i = 0; i < T_N; i++) {
        int idx = gate_find(&g, hash_api(g_names[i]));
        int want = i < 6 ? i : i + 1;
        if (idx < 0) { printf("FAIL %s: %s not found\n", what, g_names[i]); return; }
        if ((int)g.e[idx].ssn != want)
            printf("FAIL %s: %s ssn=%d want %d conf=%d\n",
                   what, g_names[i], (int)g.e[idx].ssn, want, g.e[idx].conf);
    }
}

void run_gate_tests(int *pass, int *fail)
{
    int r;

    /* --- clean table: geometry wins, gap is counted --- */
    build_image(0);
    r = gate_build((ptr)g_img, &g);
    if (r != T_N) { printf("FAIL gate_build returned %d\n", r); (*fail)++; return; }
    (*pass)++;
    if (g.stride != T_STRIDE) { printf("FAIL stride %u\n", g.stride); (*fail)++; }
    else (*pass)++;
    if (g.e[6].gap_before != 1) { printf("FAIL gap_before %u\n", g.e[6].gap_before); (*fail)++; }
    else (*pass)++;
    check_all("clean");
    if (g.e[3].conf == 100) (*pass)++;
    else { printf("FAIL clean conf %u\n", g.e[3].conf); (*fail)++; }
    *pass += T_N;

    /* --- forged immediate on one stub: majority vote restores the base --- */
    build_image(0);
    g_img[T_BASE + 3 * T_STRIDE + 4] = 0xEE;  /* NtFake03 imm byte */
    r = gate_build((ptr)g_img, &g);
    if (r == T_N) (*pass)++; else { printf("FAIL forged build\n"); (*fail)++; }
    check_all("forged");
    *pass += T_N;

    /* --- every stub hooked: no anchors at all --- */
    build_image(1);
    r = gate_build((ptr)g_img, &g);
    if (r == T_N) (*pass)++; else { printf("FAIL hooked build\n"); (*fail)++; }
    if (g.anchors == 0) (*pass)++; else { printf("FAIL anchors=%u\n", g.anchors); (*fail)++; }
    {
        int idx = gate_find(&g, hash_api("NtFake00"));
        if (gate_calibrate(&g, idx, 0)) (*pass)++;
        else { printf("FAIL calibrate\n"); (*fail)++; }
    }
    check_all("hooked");
    *pass += T_N;

    /* --- duplicates of the same stub are collapsed --- */
    build_image(0);
    ((DWORD *)(g_img + 0x1D8))[5] = ((DWORD *)(g_img + 0x1D8))[4]; /* alias name 4 */
    r = gate_build((ptr)g_img, &g);
    if (r == T_N - 1) (*pass)++;
    else { printf("FAIL dedupe count %d\n", r); (*fail)++; }

    /* --- a non-PE buffer is rejected --- */
    memset(g_img, 0xAB, 64);
    if (gate_build((ptr)g_img, &g) == 0) (*pass)++;
    else { printf("FAIL garbage accepted\n"); (*fail)++; }
}

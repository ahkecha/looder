/*
 * test_pe_map.c — host-only tests for the raw-PE image mapper.
 *
 * The synthetic images use FileAlignment=0x200 / SectionAlignment=0x1000 so
 * that raw offsets and RVAs differ.  That is the case the mapper exists for:
 * gate_build() must see section content at VirtualAddress, not at
 * PointerToRawData.
 *
 * The identity variant uses FileAlignment=SectionAlignment=0x1000, matching
 * the Windows 11 26100 ntdll layout where raw offsets happen to equal RVAs.
 */
#include <string.h>
#include <stdio.h>

#include "types.h"
#include "winstructs.h"
#include "pe_map.h"
#include "gate.h"
#include "pe.h"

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

#define T_IMAGE_SIZE  0x4000u
#define T_HEADERS     0x400u
#define T_FILE_SIZE   0x3400u
#define T_IDENT_SIZE  0x6000u
#define T_N           12

static u8  g_pe[T_IDENT_SIZE];
static u32 g_pe_size;

static void wr32(u8 *p, u32 v)
{
    p[0] = (u8)(v);
    p[1] = (u8)(v >> 8);
    p[2] = (u8)(v >> 16);
    p[3] = (u8)(v >> 24);
}

static void put_stub(u8 *p, u32 ssn)
{
    p[0] = 0x4C; p[1] = 0x8B; p[2] = 0xD1; p[3] = 0xB8;
    wr32(p + 4, ssn);
    p[8] = 0x0F; p[9] = 0x05; p[10] = 0xC3;
    memset(p + 11, 0xCC, 0x20 - 11);
}

static void make_name(char out[16], int i)
{
    memcpy(out, "NtTest", 6);
    out[6] = (char)('0' + (i / 10) % 10);
    out[7] = (char)('0' + i % 10);
    out[8] = '\0';
}

static MY_SECTION_HEADER *section_table(void)
{
    MY_NT_HEADERS *nt = (MY_NT_HEADERS *)(g_pe + 0x80);
    return (MY_SECTION_HEADER *)(g_pe + 0x80 + 4 + sizeof(MY_FILE_HEADER)
                                 + nt->FileHeader.SizeOfOptionalHeader);
}

/*
 * Build a two-section PE:
 *   .rdata  VA 0x1000  export directory + tables + names
 *   .text   VA 0x2000  12 NtTestNN stubs, stride 32, SSN = index
 *
 * identity=0: raw offsets 0x400/0x1400, file size 0x3400 (< SizeOfImage).
 * identity=1: raw offsets 0x1000/0x2000, file size 0x4000 (== SizeOfImage).
 */
static void build_pe(int identity)
{
    MY_DOS_HEADER       *dos;
    MY_NT_HEADERS       *nt;
    MY_SECTION_HEADER   *sec;
    MY_EXPORT_DIRECTORY *ed;
    u8                  *rdata, *text;
    u32                  rdata_raw = identity ? 0x1000u : 0x400u;
    u32                  text_raw  = identity ? 0x2000u : 0x1400u;
    u32                  hdrs      = identity ? 0x1000u : T_HEADERS;
    u32                  fsize     = text_raw + 0x2000u;
    int                  i;

    memset(g_pe, 0, sizeof(g_pe));
    g_pe_size = fsize;

    dos           = (MY_DOS_HEADER *)g_pe;
    dos->e_magic  = MY_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    nt = (MY_NT_HEADERS *)(g_pe + 0x80);
    nt->Signature = MY_NT_SIGNATURE;
    nt->FileHeader.Machine              = 0x8664;
    nt->FileHeader.NumberOfSections     = 2;
    nt->FileHeader.SizeOfOptionalHeader = (u16)sizeof(MY_OPTIONAL_HEADER);
    nt->FileHeader.Characteristics      = 0x2022;
    nt->OptionalHeader.Magic            = 0x20B;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment    = identity ? 0x1000 : 0x200;
    nt->OptionalHeader.SizeOfImage      = T_IMAGE_SIZE;
    nt->OptionalHeader.SizeOfHeaders    = hdrs;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1000;
    nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].Size           = 0x100;

    sec = section_table();
    memcpy(sec[0].Name, ".rdata\0\0", 8);
    sec[0].VirtualSize      = 0x1000;
    sec[0].VirtualAddress   = 0x1000;
    sec[0].SizeOfRawData    = 0x1000;
    sec[0].PointerToRawData = rdata_raw;
    sec[0].Characteristics  = 0x40000040;

    memcpy(sec[1].Name, ".text\0\0\0", 8);
    sec[1].VirtualSize      = 0x2000;
    sec[1].VirtualAddress   = 0x2000;
    sec[1].SizeOfRawData    = 0x2000;
    sec[1].PointerToRawData = text_raw;
    sec[1].Characteristics  = 0x60000020;

    rdata = g_pe + rdata_raw;      /* VA 0x1000 */
    text  = g_pe + text_raw;       /* VA 0x2000 */

    ed = (MY_EXPORT_DIRECTORY *)rdata;
    ed->Name                 = 0x1100;
    ed->NumberOfFunctions    = T_N;
    ed->NumberOfNames        = T_N;
    ed->AddressOfFunctions   = 0x1120;
    ed->AddressOfNames       = 0x1160;
    ed->AddressOfNameOrdinals= 0x11A0;

    memcpy(rdata + 0x100, "test.dll", 9);

    {
        DWORD *fa = (DWORD *)(rdata + 0x120);
        DWORD *fn = (DWORD *)(rdata + 0x160);
        u16   *fo = (u16   *)(rdata + 0x1A0);
        for (i = 0; i < T_N; i++) {
            char name[16];
            fa[i] = 0x2000 + (u32)i * 0x20;
            fn[i] = 0x11C0 + (u32)i * 16;
            fo[i] = (u16)i;
            make_name(name, i);
            memcpy(rdata + 0x1C0 + (u32)i * 16, name, strlen(name) + 1);
            put_stub(text + (u32)i * 0x20, (u32)i);
        }
    }
}

static void check_gate(const PE_MAP *m, int *pass, int *fail)
{
    GATE g;
    int  r, i;

    r = gate_build((ptr)m->image, &g);
    CHECK(r == T_N, "gate_build returned %d (expected %d)", r, T_N);
    if (r != T_N) return;

    for (i = 0; i < T_N; i++) {
        char name[16];
        int  idx;
        make_name(name, i);
        idx = gate_find(&g, hash_api(name));
        if (idx < 0) {
            CHECK(0, "%s not found", name);
            continue;
        }
        CHECK(g.e[idx].ssn == (u32)i,
              "%s ssn=%u (expected %d)", name, g.e[idx].ssn, i);
    }
}

/* ------------------------------------------------------------------ */
/* Valid layouts                                                       */
/* ------------------------------------------------------------------ */

static void test_map_raw_valid(int *pass, int *fail)
{
    PE_MAP m;
    PE_MAP_STATUS st;

    build_pe(0);
    st = pe_map_open(g_pe, g_pe_size, &m);
    CHECK(st == PE_MAP_OK, "status=%s", pe_map_status_str(st));
    if (st != PE_MAP_OK) return;

    CHECK(m.layout == PE_LAYOUT_RAW, "layout=%s", pe_layout_str(m.layout));
    CHECK(m.image_size == T_IMAGE_SIZE, "image_size=%u", m.image_size);
    CHECK(m.sections == 2, "sections=%u", m.sections);
    CHECK(m.image[0] == 'M' && m.image[1] == 'Z', "DOS header not copied");
    CHECK(m.image[0x2008] == 0x0F && m.image[0x2009] == 0x05,
          "stub not copied to RVA 0x2000");
    CHECK(m.nt_stubs == T_N, "nt_stubs=%u", m.nt_stubs);
    check_gate(&m, pass, fail);
    pe_map_close(&m);
}

static void test_map_identity(int *pass, int *fail)
{
    PE_MAP m;
    PE_MAP_STATUS st;

    build_pe(1);
    st = pe_map_open(g_pe, g_pe_size, &m);
    CHECK(st == PE_MAP_OK, "status=%s", pe_map_status_str(st));
    if (st != PE_MAP_OK) return;

    CHECK(m.layout == PE_LAYOUT_IDENTITY, "layout=%s", pe_layout_str(m.layout));
    CHECK(m.image_size == T_IMAGE_SIZE, "image_size=%u", m.image_size);
    check_gate(&m, pass, fail);
    pe_map_close(&m);
}

/*
 * An identity-laid-out raw file may be smaller than SizeOfImage: only the
 * bytes covered by SizeOfHeaders and the sections exist on disk.  The mapper
 * must still produce a full SizeOfImage buffer.
 */
static void test_map_identity_small_file(int *pass, int *fail)
{
    PE_MAP m;
    PE_MAP_STATUS st;

    build_pe(1);
    ((MY_NT_HEADERS *)(g_pe + 0x80))->OptionalHeader.SizeOfImage = 0x6000;
    st = pe_map_open(g_pe, g_pe_size, &m);
    CHECK(st == PE_MAP_OK, "status=%s", pe_map_status_str(st));
    if (st != PE_MAP_OK) return;

    CHECK(m.layout == PE_LAYOUT_IDENTITY, "layout=%s", pe_layout_str(m.layout));
    CHECK(m.image_size == 0x6000, "image_size=%u", m.image_size);
    CHECK(m.image[T_IMAGE_SIZE] == 0, "tail of image not zero-filled");
    check_gate(&m, pass, fail);
    pe_map_close(&m);
}

/* Identity layout whose section data extends past EOF must fail closed. */
static void test_map_identity_raw_oob(int *pass, int *fail)
{
    PE_MAP m;
    PE_MAP_STATUS st;

    build_pe(1);
    st = pe_map_open(g_pe, g_pe_size - 0x1000, &m);
    CHECK(st == PE_MAP_ERR_FILE_TOO_SMALL,
          "identity file truncated inside .text accepted (status=%s)",
          pe_map_status_str(st));
    if (st == PE_MAP_OK) pe_map_close(&m);
}

static void test_map_image(int *pass, int *fail)
{
    PE_MAP raw, img;
    PE_MAP_STATUS st;

    build_pe(0);
    st = pe_map_open(g_pe, g_pe_size, &raw);
    CHECK(st == PE_MAP_OK, "raw status=%s", pe_map_status_str(st));
    if (st != PE_MAP_OK) return;
    CHECK(raw.layout == PE_LAYOUT_RAW, "raw layout=%s", pe_layout_str(raw.layout));

    /* Feed the mapped image back in.  The section headers still contain the
     * original raw offsets, so this exercises the RAW-vs-IMAGE probe. */
    st = pe_map_open(raw.image, raw.image_size, &img);
    CHECK(st == PE_MAP_OK, "image status=%s", pe_map_status_str(st));
    if (st == PE_MAP_OK) {
        CHECK(img.layout == PE_LAYOUT_IMAGE, "layout=%s", pe_layout_str(img.layout));
        CHECK(img.image_size == T_IMAGE_SIZE, "image_size=%u", img.image_size);
        check_gate(&img, pass, fail);
        pe_map_close(&img);
    }
    pe_map_close(&raw);
}

static void test_map_ambiguous(int *pass, int *fail)
{
    PE_MAP m;
    PE_MAP_STATUS st;

    /*
     * Build a buffer that parses under both interpretations but disagrees
     * on the stub bytes.
     *
     * Copy .rdata and .text to their RVAs (0x1000 / 0x2000) while leaving
     * the original raw copies at 0x400 / 0x1400 intact.  Both translations
     * now find a valid export table with 12 stubs.  Corrupt the immediate of
     * the first stub in the image copy only: the two interpretations then
     * yield different SSNs, so the mapper must refuse rather than guess.
     */
    build_pe(0);
    /* Relocate the raw .text copy past the end of the image so the two
     * layouts can coexist in one buffer without overlapping. */
    memmove(g_pe + 0x4000, g_pe + 0x1400, 0x2000);
    section_table()[1].PointerToRawData = 0x4000;
    memmove(g_pe + 0x1000, g_pe + 0x400, 0x1000);
    memmove(g_pe + 0x2000, g_pe + 0x4000, 0x2000);
    wr32(g_pe + 0x2000 + 4, 0x1234);
    g_pe_size = 0x6000;

    st = pe_map_open(g_pe, g_pe_size, &m);
    CHECK(st == PE_MAP_ERR_LAYOUT_AMBIGUOUS,
          "status=%s (expected LAYOUT_AMBIGUOUS)", pe_map_status_str(st));
    if (st == PE_MAP_OK) pe_map_close(&m);
}

/* ------------------------------------------------------------------ */
/* Malformed inputs                                                    */
/* ------------------------------------------------------------------ */

static void test_map_truncated_dos(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    CHECK(pe_map_open(g_pe, 32, &m) == PE_MAP_ERR_FILE_TOO_SMALL,
          "32-byte input accepted");
}

static void test_map_truncated_nt(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_DOS_HEADER *)g_pe)->e_lfanew = 0x33F0;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_NT_TRUNCATED,
          "truncated NT headers accepted");
}

static void test_map_bad_dos_magic(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_DOS_HEADER *)g_pe)->e_magic = 0;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_DOS_MAGIC,
          "bad DOS magic accepted");
}

static void test_map_bad_lfanew(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_DOS_HEADER *)g_pe)->e_lfanew = 0x20;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_LFANEW,
          "low e_lfanew accepted");
}

static void test_map_bad_nt_magic(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_NT_HEADERS *)(g_pe + 0x80))->Signature = 0;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_NT_MAGIC,
          "bad NT magic accepted");
}

static void test_map_bad_opt_magic(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_NT_HEADERS *)(g_pe + 0x80))->OptionalHeader.Magic = 0x10B;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_OPT_MAGIC,
          "PE32 optional header accepted");
}

static void test_map_bad_opt_size(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_NT_HEADERS *)(g_pe + 0x80))->FileHeader.SizeOfOptionalHeader = 0x10;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_OPT_SIZE,
          "undersized optional header accepted");
}

static void test_map_opt_header_oob(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_NT_HEADERS *)(g_pe + 0x80))->FileHeader.SizeOfOptionalHeader = 0xFFF0;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_OPT_SIZE,
          "optional header past EOF accepted");
}

static void test_map_size_image_too_large(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_NT_HEADERS *)(g_pe + 0x80))->OptionalHeader.SizeOfImage =
        PE_MAP_MAX_IMAGE + 1;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_SIZE_IMAGE,
          "oversized SizeOfImage accepted");
}

static void test_map_size_headers_zero(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_NT_HEADERS *)(g_pe + 0x80))->OptionalHeader.SizeOfHeaders = 0;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_SIZE_HEADERS,
          "zero SizeOfHeaders accepted");
}

static void test_map_size_headers_too_large(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_NT_HEADERS *)(g_pe + 0x80))->OptionalHeader.SizeOfHeaders = 0x8000;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_SIZE_HEADERS,
          "SizeOfHeaders > SizeOfImage accepted");
}

static void test_map_zero_sections(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_NT_HEADERS *)(g_pe + 0x80))->FileHeader.NumberOfSections = 0;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_SECTIONS,
          "zero sections accepted");
}

static void test_map_section_table_oob(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_NT_HEADERS *)(g_pe + 0x80))->FileHeader.NumberOfSections = 50;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_SECTION_TABLE,
          "section table past headers accepted");
}

static void test_map_section_raw_oob(int *pass, int *fail)
{
    PE_MAP m;
    MY_SECTION_HEADER *sec;
    build_pe(0);
    sec = section_table();
    sec[1].PointerToRawData = 0x2000;   /* 0x2000+0x2000 > file size */
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_SECTION_RANGE,
          "raw range past EOF accepted");
}

static void test_map_section_raw_overflow(int *pass, int *fail)
{
    PE_MAP m;
    MY_SECTION_HEADER *sec;
    build_pe(0);
    sec = section_table();
    sec[1].PointerToRawData = 0xFFFFFFF0u;
    sec[1].SizeOfRawData    = 0x20;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_SECTION_RANGE,
          "raw range integer overflow accepted");
}

static void test_map_virtual_exceeds_image(int *pass, int *fail)
{
    PE_MAP m;
    MY_SECTION_HEADER *sec;
    build_pe(0);
    sec = section_table();
    sec[1].VirtualAddress = 0x3000;    /* 0x3000+0x2000 > 0x4000 */
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_SECTION_RANGE,
          "virtual range past SizeOfImage accepted");
}

static void test_map_section_overlap(int *pass, int *fail)
{
    PE_MAP m;
    MY_SECTION_HEADER *sec;
    build_pe(0);
    sec = section_table();
    sec[1].VirtualAddress = 0x1800;    /* overlaps .rdata 0x1000..0x2000 */
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_SECTION_OVERLAP,
          "overlapping virtual sections accepted");
}

static void test_map_header_overlap(int *pass, int *fail)
{
    PE_MAP m;
    MY_SECTION_HEADER *sec;
    build_pe(0);
    sec = section_table();
    sec[1].VirtualAddress = 0x200;     /* inside SizeOfHeaders=0x400 */
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_SECTION_OVERLAP,
          "section overlapping headers accepted");
}

static void test_map_no_export(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_NT_HEADERS *)(g_pe + 0x80))
        ->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_NO_EXPORT,
          "missing export directory accepted");
}

static void test_map_export_oob(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_NT_HEADERS *)(g_pe + 0x80))
        ->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x3FF0;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_EXPORT,
          "export directory past SizeOfImage accepted");
}

static void test_map_export_too_small(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    ((MY_NT_HEADERS *)(g_pe + 0x80))
        ->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].Size = 8;
    CHECK(pe_map_open(g_pe, g_pe_size, &m) == PE_MAP_ERR_EXPORT,
          "undersized export directory accepted");
}

static void test_map_file_too_large(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    /* The size check happens before any read, so passing a small buffer with
     * an oversized declared length is safe. */
    CHECK(pe_map_open(g_pe, PE_MAP_MAX_FILE + 1, &m) == PE_MAP_ERR_FILE_TOO_LARGE,
          "oversized file accepted");
}

static void test_map_null_args(int *pass, int *fail)
{
    PE_MAP m;
    build_pe(0);
    CHECK(pe_map_open(NULL, 0, &m) == PE_MAP_ERR_ARG, "NULL data accepted");
    CHECK(pe_map_open(g_pe, g_pe_size, NULL) == PE_MAP_ERR_ARG, "NULL out accepted");
}

static void test_map_close_null(int *pass, int *fail)
{
    (void)fail;
    pe_map_close(NULL);
    (*pass)++;
}

/* ------------------------------------------------------------------ */
/* Entry point                                                         */
/* ------------------------------------------------------------------ */

void run_pe_map_tests(int *pass, int *fail)
{
    test_map_raw_valid(pass, fail);
    test_map_identity(pass, fail);
    test_map_identity_small_file(pass, fail);
    test_map_identity_raw_oob(pass, fail);
    test_map_image(pass, fail);
    test_map_ambiguous(pass, fail);

    test_map_truncated_dos(pass, fail);
    test_map_truncated_nt(pass, fail);
    test_map_bad_dos_magic(pass, fail);
    test_map_bad_lfanew(pass, fail);
    test_map_bad_nt_magic(pass, fail);
    test_map_bad_opt_magic(pass, fail);
    test_map_bad_opt_size(pass, fail);
    test_map_opt_header_oob(pass, fail);
    test_map_size_image_too_large(pass, fail);
    test_map_size_headers_zero(pass, fail);
    test_map_size_headers_too_large(pass, fail);
    test_map_zero_sections(pass, fail);
    test_map_section_table_oob(pass, fail);
    test_map_section_raw_oob(pass, fail);
    test_map_section_raw_overflow(pass, fail);
    test_map_virtual_exceeds_image(pass, fail);
    test_map_section_overlap(pass, fail);
    test_map_header_overlap(pass, fail);
    test_map_no_export(pass, fail);
    test_map_export_oob(pass, fail);
    test_map_export_too_small(pass, fail);
    test_map_file_too_large(pass, fail);
    test_map_null_args(pass, fail);
    test_map_close_null(pass, fail);
}

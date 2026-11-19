#include <string.h>
#include <stdio.h>
#include "pe.h"
#include "winstructs.h"

/* ------------------------------------------------------------------ */
/* Test framework                                                       */
/* ------------------------------------------------------------------ */

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL [%s:%d] %s\n", __FILE__, __LINE__, msg); g_fail++; } \
} while (0)

/* ------------------------------------------------------------------ */
/* hash_api tests                                                       */
/* ------------------------------------------------------------------ */

static void test_hash_api(void)
{
    /* Same string hashes to same value */
    CHECK(hash_api("ntdll.dll") == hash_api("ntdll.dll"),
          "hash_api: same input, same output");

    /* Case-insensitive for ASCII letters */
    CHECK(hash_api("NTDLL.DLL") == hash_api("ntdll.dll"),
          "hash_api: case-insensitive (all caps)");
    CHECK(hash_api("NtAllocateVirtualMemory") == hash_api("ntallocatevirtualmemory"),
          "hash_api: case-insensitive (mixed)");
    CHECK(hash_api("KERNEL32.DLL") == hash_api("kernel32.dll"),
          "hash_api: kernel32 case-insensitive");

    /* Dots and digits are unaffected by | 0x20 */
    CHECK(hash_api("ntdll.dll") != hash_api("ntdll"),
          "hash_api: extension matters");

    /* Different strings hash differently (with high probability) */
    CHECK(hash_api("NtAllocateVirtualMemory") != hash_api("NtFreeVirtualMemory"),
          "hash_api: distinct functions differ");
    CHECK(hash_api("ntdll.dll") != hash_api("kernel32.dll"),
          "hash_api: distinct modules differ");

    /* Empty string */
    CHECK(hash_api("") == 5381,
          "hash_api: empty string is seed value 5381");

    /* Forwarded-export leaf append: KERNEL32 + .dll == kernel32.dll hash */
    {
        char buf[72] = "KERNEL32.dll";
        CHECK(hash_api(buf) == hash_api("kernel32.dll"),
              "hash_api: forwarded leaf + .dll matches PEB module name");
    }
}

/* ------------------------------------------------------------------ */
/* decode_insn_len tests                                                */
/* ------------------------------------------------------------------ */

static void test_decode_insn_len(void)
{
    /* Single-byte instructions */
    { u8 b[] = {0xC3};         CHECK(decode_insn_len(b, 1) == 1, "decode: RET (C3)"); }
    { u8 b[] = {0x90};         CHECK(decode_insn_len(b, 1) == 1, "decode: NOP (90)"); }
    { u8 b[] = {0x55};         CHECK(decode_insn_len(b, 1) == 1, "decode: PUSH RBP (55)"); }

    /* 2-byte: SYSCALL (0F 05) */
    { u8 b[] = {0x0F, 0x05};   CHECK(decode_insn_len(b, 2) == 2, "decode: SYSCALL (0F 05)"); }

    /* MOV EAX, imm32 (B8 xx xx xx xx) — 5 bytes */
    { u8 b[] = {0xB8, 0x01, 0x00, 0x00, 0x00};
      CHECK(decode_insn_len(b, 5) == 5, "decode: MOV EAX, imm32"); }

    /* MOV RAX, imm64 with REX.W prefix — 10 bytes */
    { u8 b[] = {0x48, 0xB8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
      CHECK(decode_insn_len(b, 10) == 10, "decode: REX.W MOV RAX, imm64"); }

    /* MOV R10, RCX (4C 8B D1) — 3 bytes, REX + MOV + ModRM */
    { u8 b[] = {0x4C, 0x8B, 0xD1};
      CHECK(decode_insn_len(b, 3) == 3, "decode: MOV R10,RCX (4C 8B D1)"); }

    /* Canonical NT stub: 4C 8B D1, B8 xx xx xx xx, 0F 05, C3 */
    {
        u8 stub[] = {
            0x4C, 0x8B, 0xD1,              /* mov r10, rcx    (3) */
            0xB8, 0x09, 0x00, 0x00, 0x00,  /* mov eax, 9      (5) */
            0x0F, 0x05,                    /* syscall         (2) */
            0xC3                           /* ret             (1) */
        };
        int off = 0;
        int l;
        l = decode_insn_len(stub + off, sizeof(stub) - off); CHECK(l == 3, "stub[0]: mov r10,rcx"); off += l;
        l = decode_insn_len(stub + off, sizeof(stub) - off); CHECK(l == 5, "stub[1]: mov eax,imm"); off += l;
        l = decode_insn_len(stub + off, sizeof(stub) - off); CHECK(l == 2, "stub[2]: syscall");     off += l;
        l = decode_insn_len(stub + off, sizeof(stub) - off); CHECK(l == 1, "stub[3]: ret");
    }

    /* Truncated input → 0 */
    { u8 b[] = {0x0F};         CHECK(decode_insn_len(b, 1) == 0, "decode: truncated 2-byte"); }
    { u8 b[] = {0xB8, 0x01};   CHECK(decode_insn_len(b, 2) == 0, "decode: truncated imm32"); }

    /* Zero avail → 0 */
    { u8 b[] = {0x90};         CHECK(decode_insn_len(b, 0) == 0, "decode: zero avail"); }

    /* Short JMP (EB rel8) — 2 bytes */
    { u8 b[] = {0xEB, 0x05};   CHECK(decode_insn_len(b, 2) == 2, "decode: JMP rel8 (EB)"); }

    /* JMP rel32 (E9) — 5 bytes */
    { u8 b[] = {0xE9, 0x00, 0x00, 0x00, 0x00};
      CHECK(decode_insn_len(b, 5) == 5, "decode: JMP rel32 (E9)"); }

    /* ADD RAX, RBX with REX (48 01 D8) — 3 bytes */
    { u8 b[] = {0x48, 0x01, 0xD8};
      CHECK(decode_insn_len(b, 3) == 3, "decode: REX ADD RAX,RBX"); }
}

/* ------------------------------------------------------------------ */
/* resolve_stub_ex tests (synthetic stub bytes)                         */
/* ------------------------------------------------------------------ */

static void test_resolve_stub_ex(void)
{
    /* Canonical stub: mov r10,rcx / mov eax,N / syscall; ret */
    u8 stub[] = {
        0x4C, 0x8B, 0xD1,              /* mov r10, rcx */
        0xB8, 0x27, 0x00, 0x00, 0x00,  /* mov eax, 0x27 */
        0x0F, 0x05,                    /* syscall       */
        0xC3                           /* ret           */
    };
    DWORD ssn    = 0;
    ptr   gadget = 0;
    int   r;

    /* follow_stub returns the same pointer for a stub with no JMP prefix */
    CHECK(follow_stub((ptr)stub) == (ptr)stub,
          "follow_stub: no-JMP stub returns same address");

    r = resolve_stub_ex((ptr)stub, &ssn, &gadget);
    CHECK(r == 1,            "resolve_stub_ex: canonical stub returns 1");
    CHECK(ssn == 0x27,       "resolve_stub_ex: correct SSN extracted");
    CHECK(gadget == (ptr)(stub + 8), "resolve_stub_ex: gadget points to syscall byte");

    /* Stub with wrong final byte — should not match.
     * Padded to 64 bytes of 0x00 so the fallback scanner (which reads
     * up to 48 bytes) does not read off the end of the array and
     * accidentally find a 0xC3 byte in adjacent memory. */
    {
        u8 bad[64];
        DWORD s2 = 0; ptr g2 = 0;
        memset(bad, 0, sizeof(bad));
        bad[0] = 0x4C; bad[1] = 0x8B; bad[2] = 0xD1;
        bad[3] = 0xB8; bad[4] = 0x01;
        bad[8] = 0x0F; bad[9] = 0x05;
        bad[10] = 0xCC; /* int3 instead of ret */
        CHECK(resolve_stub_ex((ptr)bad, &s2, &g2) == 0,
              "resolve_stub_ex: int3 instead of ret → 0");
    }
}

/* ------------------------------------------------------------------ */
/* Synthetic PE tests                                                   */
/* ------------------------------------------------------------------ */

/*
 * Build a minimal in-memory PE image with one export ("TestFunction").
 * Layout:
 *   [0x000] DOS header  (e_magic=MZ, e_lfanew=0x40)
 *   [0x040] NT headers  (sig=PE, x64 machine)
 *   [0x0E8] Export directory
 *   [0x11C] AddressOfFunctions[0] = 0x200 (RVA of "function body")
 *   [0x120] AddressOfNameOrdinals[0] = 0
 *   [0x122] AddressOfNames[0] = RVA of name string
 *   [0x126] Name string "TestFunction\0"
 */

/* We build it as a flat byte buffer; all RVAs are relative to &g_pe[0]. */
static unsigned char g_pe[0x300];

static void build_synthetic_pe(void)
{
    MY_DOS_HEADER    *dos;
    MY_NT_HEADERS    *nt;
    MY_EXPORT_DIRECTORY *ed;
    DWORD *fa, *fn_names;
    u16   *fo;

    memset(g_pe, 0, sizeof(g_pe));

    dos            = (MY_DOS_HEADER *)g_pe;
    dos->e_magic   = MY_DOS_SIGNATURE;  /* MZ */
    dos->e_lfanew  = 0x40;

    nt             = (MY_NT_HEADERS *)(g_pe + 0x40);
    nt->Signature  = MY_NT_SIGNATURE;   /* PE\0\0 */
    nt->FileHeader.Machine            = 0x8664; /* x64 */
    nt->FileHeader.SizeOfOptionalHeader = sizeof(MY_OPTIONAL_HEADER);
    nt->OptionalHeader.Magic          = 0x20B;  /* PE32+ */
    nt->OptionalHeader.SizeOfImage    = sizeof(g_pe);
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;

    /* Export directory at RVA 0xE8, size covers through the name string */
    nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0xE8;
    nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].Size           = 0x80;

    ed = (MY_EXPORT_DIRECTORY *)(g_pe + 0xE8);
    ed->NumberOfFunctions = 1;
    ed->NumberOfNames     = 1;
    ed->Base              = 1;

    /* AddressOfFunctions at 0x11C: holds RVA 0x200 */
    ed->AddressOfFunctions    = 0x11C;
    /* AddressOfNameOrdinals at 0x120 */
    ed->AddressOfNameOrdinals = 0x120;
    /* AddressOfNames at 0x122 — wait, that's only 2 bytes gap, need alignment */
    /* Use 0x124 for name RVA array */
    ed->AddressOfNames        = 0x124;

    fa       = (DWORD *)(g_pe + 0x11C);
    fa[0]    = 0x200;  /* function RVA — outside export dir */

    fo       = (u16 *)(g_pe + 0x120);
    fo[0]    = 0;      /* ordinal 0 */

    fn_names = (DWORD *)(g_pe + 0x124);
    fn_names[0] = 0x128;  /* RVA of name string */

    /* Name string at 0x128 */
    memcpy(g_pe + 0x128, "TestFunction", 13);
}

static void test_resolve_function_synthetic(void)
{
    build_synthetic_pe();

    /* Should resolve "TestFunction" to base + 0x200 */
    {
        ptr result = resolve_function((ptr)g_pe, hash_api("TestFunction"));
        CHECK(result == (ptr)(g_pe + 0x200),
              "resolve_function: found TestFunction at correct RVA");
    }

    /* Wrong name: should return NULL */
    {
        ptr result = resolve_function((ptr)g_pe, hash_api("NoSuchFunction"));
        CHECK(result == 0,
              "resolve_function: unknown name returns NULL");
    }
}

static void test_bad_pe(void)
{
    /* Bad DOS magic */
    {
        unsigned char bad[0x100];
        memset(bad, 0, sizeof(bad));
        bad[0] = 0x4D; bad[1] = 0x5B; /* MZ corrupted */
        CHECK(resolve_function((ptr)bad, hash_api("Anything")) == 0,
              "resolve_function: bad DOS magic → NULL");
    }

    /* NULL module */
    {
        CHECK(resolve_function(0, hash_api("Anything")) == 0,
              "resolve_function: NULL module → NULL");
    }

    /* Zero export directory RVA */
    {
        unsigned char buf[sizeof(g_pe)];
        MY_NT_HEADERS *nt;
        memcpy(buf, g_pe, sizeof(buf));
        nt = (MY_NT_HEADERS *)(buf + 0x40);
        nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0;
        CHECK(resolve_function((ptr)buf, hash_api("TestFunction")) == 0,
              "resolve_function: zero export RVA → NULL");
    }

    /* NumberOfRvaAndSizes == 0 */
    {
        unsigned char buf[sizeof(g_pe)];
        MY_NT_HEADERS *nt;
        memcpy(buf, g_pe, sizeof(buf));
        nt = (MY_NT_HEADERS *)(buf + 0x40);
        nt->OptionalHeader.NumberOfRvaAndSizes = 0;
        CHECK(resolve_function((ptr)buf, hash_api("TestFunction")) == 0,
              "resolve_function: NumberOfRvaAndSizes=0 → NULL");
    }

    /* SizeOfImage == 0 — new bounds check rejects it */
    {
        unsigned char buf[sizeof(g_pe)];
        MY_NT_HEADERS *nt;
        memcpy(buf, g_pe, sizeof(buf));
        nt = (MY_NT_HEADERS *)(buf + 0x40);
        nt->OptionalHeader.SizeOfImage = 0;
        CHECK(resolve_function((ptr)buf, hash_api("TestFunction")) == 0,
              "resolve_function: SizeOfImage=0 → NULL");
    }

    /* e_lfanew too small (overlaps DOS header) */
    {
        unsigned char buf[sizeof(g_pe)];
        MY_DOS_HEADER *dos;
        memcpy(buf, g_pe, sizeof(buf));
        dos = (MY_DOS_HEADER *)buf;
        dos->e_lfanew = 4; /* inside the DOS header */
        CHECK(resolve_function((ptr)buf, hash_api("TestFunction")) == 0,
              "resolve_function: e_lfanew too small → NULL");
    }

    /* e_lfanew unreasonably large */
    {
        unsigned char buf[sizeof(g_pe)];
        MY_DOS_HEADER *dos;
        memcpy(buf, g_pe, sizeof(buf));
        dos = (MY_DOS_HEADER *)buf;
        dos->e_lfanew = 0x20000;
        CHECK(resolve_function((ptr)buf, hash_api("TestFunction")) == 0,
              "resolve_function: e_lfanew > 0x10000 → NULL");
    }

    /* Export directory RVA beyond SizeOfImage */
    {
        unsigned char buf[sizeof(g_pe)];
        MY_NT_HEADERS *nt;
        memcpy(buf, g_pe, sizeof(buf));
        nt = (MY_NT_HEADERS *)(buf + 0x40);
        nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress =
            nt->OptionalHeader.SizeOfImage; /* == SizeOfImage, out of bounds */
        CHECK(resolve_function((ptr)buf, hash_api("TestFunction")) == 0,
              "resolve_function: export dir RVA == SizeOfImage → NULL");
    }

    /* Ordinal index >= NumberOfFunctions */
    {
        unsigned char buf[sizeof(g_pe)];
        MY_EXPORT_DIRECTORY *ed;
        memcpy(buf, g_pe, sizeof(buf));
        ed = (MY_EXPORT_DIRECTORY *)(buf + 0xE8);
        ed->NumberOfFunctions = 0; /* ordinal 0 now out of range */
        CHECK(resolve_function((ptr)buf, hash_api("TestFunction")) == 0,
              "resolve_function: ordinal >= NumberOfFunctions → NULL");
    }

    /* AddressOfNames array would overflow image */
    {
        unsigned char buf[sizeof(g_pe)];
        MY_EXPORT_DIRECTORY *ed;
        memcpy(buf, g_pe, sizeof(buf));
        ed = (MY_EXPORT_DIRECTORY *)(buf + 0xE8);
        /* Place names array near the end, so names_count * 4 overflows */
        ed->AddressOfNames = sizeof(g_pe) - 2;
        CHECK(resolve_function((ptr)buf, hash_api("TestFunction")) == 0,
              "resolve_function: AddressOfNames array overflows image → NULL");
    }

    /* SizeOfImage = 0 — same guard used in CollectStubGadgets/CollectRetGadgets */
    {
        unsigned char buf[sizeof(g_pe)];
        MY_NT_HEADERS *nt;
        memcpy(buf, g_pe, sizeof(buf));
        nt = (MY_NT_HEADERS *)(buf + 0x40);
        nt->OptionalHeader.SizeOfImage = 0;
        CHECK(resolve_function((ptr)buf, hash_api("TestFunction")) == 0,
              "resolve_function: SizeOfImage=0 → NULL");
    }

    /* e_lfanew negative (signed 32-bit, treated as < sizeof(MY_DOS_HEADER)) */
    {
        unsigned char buf[sizeof(g_pe)];
        MY_DOS_HEADER *dos;
        memcpy(buf, g_pe, sizeof(buf));
        dos = (MY_DOS_HEADER *)buf;
        dos->e_lfanew = -1;
        CHECK(resolve_function((ptr)buf, hash_api("TestFunction")) == 0,
              "resolve_function: e_lfanew negative → NULL");
    }

    /* e_lfanew = 0 (zero, also < sizeof(MY_DOS_HEADER)) */
    {
        unsigned char buf[sizeof(g_pe)];
        MY_DOS_HEADER *dos;
        memcpy(buf, g_pe, sizeof(buf));
        dos = (MY_DOS_HEADER *)buf;
        dos->e_lfanew = 0;
        CHECK(resolve_function((ptr)buf, hash_api("TestFunction")) == 0,
              "resolve_function: e_lfanew=0 → NULL");
    }
}

/* ------------------------------------------------------------------ */
/* follow_stub displacement tests                                       */
/* ------------------------------------------------------------------ */

static void test_follow_stub_displacement(void)
{
    /* No JMP: returns input unchanged (covered in resolve_stub_ex tests too) */
    {
        u8 code[] = {0x4C, 0x8B, 0xD1, 0xC3};
        CHECK(follow_stub((ptr)code) == (ptr)code,
              "follow_stub: non-JMP returns input unchanged");
    }

    /* Relative JMP with zero displacement — should follow to code+5 */
    {
        u8 code[6] = {0xE9, 0x00, 0x00, 0x00, 0x00, 0x4C};
        /* E9 disp32=0: target = (code+5) + 0 = code+5 (the 0x4C byte, not a JMP) */
        CHECK(follow_stub((ptr)code) == (ptr)(code + 5),
              "follow_stub: relative JMP disp=0 is followed");
    }

    /* Relative JMP with large positive displacement (> 512 MiB) — must NOT follow */
    {
        /* 0x30201000 = 806420480 > 0x20000000 (536870912) */
        u8 code[5] = {0xE9, 0x00, 0x10, 0x20, 0x30};
        /* Displacement check breaks the hop loop; follow_stub returns code itself */
        CHECK(follow_stub((ptr)code) == (ptr)code,
              "follow_stub: JMP with large positive displacement is NOT followed");
    }

    /* Relative JMP with large negative displacement (< -512 MiB) — must NOT follow */
    {
        /* 0x80000000 as i32 = -2147483648 < -0x20000000 */
        u8 code[5] = {0xE9, 0x00, 0x00, 0x00, 0x80};
        CHECK(follow_stub((ptr)code) == (ptr)code,
              "follow_stub: JMP with large negative displacement is NOT followed");
    }
}

/*
 * Regression notes for looder.c functions (CollectStubGadgets, CollectRetGadgets,
 * PickExport, CheckImageIntegrity, ApplyPatch, ShadowStackLikely,
 * CallShellcodeFakeStack) — these call Windows syscalls or contain x64 ABI-specific
 * assembly and cannot be exercised in the host test suite.  Integration coverage
 * lives in the Windows VM validation step (make && winrm upload + run).
 *
 * The PE bounds tests above share the same e_lfanew / SizeOfImage / export-array
 * validation patterns as those functions, providing host-side confidence that
 * the guard logic is correct.
 *
 * Windows-only regression items:
 *   1A  ApplyPatch: original bytes captured before write; RevertPatches restores them.
 *       Partial writes rolled back before slow-path retry.
 *   1B  ShadowStackLikely: GetProcessMitigationPolicy called with 4 args (usize last),
 *       policy 15, u32 buffer, bit 0 checked.  Returns tri-state: 1/0/-1.
 *       Caller sets CET-safe path for both 1 (confirmed) and -1 (unknown).
 *   1C  CallShellcodeFakeStack: XMM6-XMM15 saved/restored; CALL site 16-byte aligned.
 *   1D  CollectStubGadgets/CollectRetGadgets: SizeOfOptionalHeader validated;
 *       section-table extent checked before loop; VA+VirtualSize overflow checked.
 *   1D  PickExport: 32-bit overflow in expRva+sizeof(dir) check fixed.
 *   2   LoaderMain: ExecuteShellcode result propagated to NtTerminateProcess exit code.
 *   2   SpawnDetachedChild: WAIT_OBJECT_0 (child exited) no longer treated as failure.
 *   2   RevertPatches failures always set LOADER_ECLEAN regardless of execution result.
 */

/* ------------------------------------------------------------------ */
/* Entry                                                                */
/* ------------------------------------------------------------------ */

void run_pe_tests(int *pass, int *fail)
{
    test_hash_api();
    test_decode_insn_len();
    test_resolve_stub_ex();
    test_follow_stub_displacement();
    test_resolve_function_synthetic();
    test_bad_pe();
    *pass += g_pass;
    *fail += g_fail;
}

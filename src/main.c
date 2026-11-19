/*
 * looder — Windows x64 internals research harness.
 *
 * Demonstrates:
 *   - PEB walking to enumerate loaded modules without import table entries.
 *   - Export-directory resolution to locate NT functions by name hash.
 *   - Syscall stub parsing to extract SSNs at runtime.
 *   - Direct syscall invocation via a resolved ntdll gadget.
 *
 * No AMSI/ETW patching, no anti-debug, no evasion, no payload execution.
 */

#include "types.h"
#include "winstructs.h"
#include "pe.h"
#include "syscall.h"
#include "cmdline.h"

/* ---- Minimal write-to-stderr without CRT ---- */

static void write_str(const char *s);
static void write_hex64(u64 v);
static void write_u32(u32 v);

/* ================================================================== */
/* Output                                                               */
/* ================================================================== */

/*
 * Write a NUL-terminated string to stderr via NtWriteFile.
 *
 * We resolve NtWriteFile only once and cache it; on first call we walk
 * the PEB to find ntdll, then resolve the export.  If resolution fails
 * we fall back silently (the harness still runs correctly without output).
 */

typedef NTSTATUS (*fn_write_file)(ptr, ptr, ptr, ptr, ptr, ptr, ULONG, ptr, ptr);

static fn_write_file  g_write_file   = 0;
static ptr            g_stderr_handle = 0;

/* NtCurrentProcess / NtCurrentThread pseudo-handles */
#define NT_CURRENT_PROCESS_HANDLE ((ptr)(uptr)(u64)(-1))
#define STDERR_HANDLE_VALUE       ((ptr)(uptr)(u64)(-12)) /* STD_ERROR_HANDLE index */

static void init_output(void)
{
    /*
     * GetStdHandle equivalent: on Windows the PEB's ProcessParameters
     * contains the standard handles.  We read them from there to avoid
     * needing kernel32.
     *
     * PEB → ProcessParameters (offset 0x20 on x64) →
     *   StandardError at offset 0x50 within CURDIR/params block.
     * Layout: RTL_USER_PROCESS_PARAMETERS
     *   0x00 MaximumLength
     *   ...
     *   0x10 StandardInput  (handle)
     *   0x18 StandardOutput (handle)
     *   0x20 StandardError  (handle)
     *
     * Actual offsets in _RTL_USER_PROCESS_PARAMETERS on x64:
     *   StandardInput  = 0x20
     *   StandardOutput = 0x28
     *   StandardError  = 0x30
     */
    MY_PEB *peb = (MY_PEB *)get_peb();
    if (peb && peb->ProcessParameters) {
        u8 *params = (u8 *)peb->ProcessParameters;
        g_stderr_handle = *(ptr *)(params + 0x30);
    }

    {
        ptr ntdll = get_module_by_hash(hash_api("ntdll.dll"));
        if (ntdll) {
            ptr fn = resolve_function(ntdll, hash_api("NtWriteFile"));
            g_write_file = (fn_write_file)fn;
        }
    }
}

typedef struct {
    ULONG_PTR Information;
    NTSTATUS  Status;
} IO_STATUS_BLOCK;

static void write_str(const char *s)
{
    const char *p  = s;
    usize        n  = 0;
    IO_STATUS_BLOCK iosb;

    if (!g_write_file || !g_stderr_handle) return;
    while (p[n]) n++;
    if (!n) return;
    iosb.Status      = 0;
    iosb.Information = 0;
    g_write_file(g_stderr_handle, 0, 0, 0, &iosb, (ptr)s, (ULONG)n, 0, 0);
}

static void write_hex64(u64 v)
{
    char buf[19];
    int  i;
    buf[0] = '0'; buf[1] = 'x';
    for (i = 0; i < 16; i++) {
        u8 nib = (u8)((v >> (60 - i * 4)) & 0xF);
        buf[2 + i] = (char)(nib < 10 ? '0' + nib : 'a' + nib - 10);
    }
    buf[18] = '\0';
    write_str(buf);
}

static void write_u32(u32 v)
{
    char buf[12];
    int  i = 10;
    buf[11] = '\0';
    if (v == 0) { write_str("0"); return; }
    while (v && i >= 0) {
        buf[i--] = (char)('0' + v % 10);
        v /= 10;
    }
    write_str(buf + i + 1);
}

/* ================================================================== */
/* Module enumeration                                                   */
/* ================================================================== */

static void enumerate_modules(int verbose)
{
    MY_PEB          *peb;
    MY_PEB_LDR_DATA *ldr;
    PLIST_ENTRY      head, cur;
    int              guard = 0;

    peb = (MY_PEB *)get_peb();
    if (!peb || !peb->Ldr) {
        write_str("[!] PEB->Ldr is null\n");
        return;
    }
    ldr  = (MY_PEB_LDR_DATA *)peb->Ldr;
    head = &ldr->InMemoryOrder;
    cur  = head->Flink;

    write_str("[*] Loaded modules (from PEB InMemoryOrder list):\n");
    while (cur && cur != head && guard++ < 256) {
        MY_LDR_ENTRY *e = (MY_LDR_ENTRY *)((u8 *)cur
            - __builtin_offsetof(MY_LDR_ENTRY, InMemoryOrder));
        if (e->BaseDllName.Buffer) {
            char name[64];
            int  i = 0;
            const u16 *w = e->BaseDllName.Buffer;
            while (i < 63 && w[i] && (i * 2) < (int)e->BaseDllName.Length) {
                name[i] = (char)w[i];
                i++;
            }
            name[i] = '\0';
            write_str("    ");
            write_str(name);
            if (verbose) {
                write_str(" @ ");
                write_hex64((u64)(uptr)e->DllBase);
            }
            write_str("\n");
        }
        cur = cur->Flink;
    }
}

/* ================================================================== */
/* Syscall resolution and demonstration                                 */
/* ================================================================== */

/*
 * NT functions we resolve and demonstrate.  Using plaintext names —
 * no encoding table, no obfuscation.
 */
static const char * const k_target_funcs[] = {
    "NtAllocateVirtualMemory",
    "NtFreeVirtualMemory",
    "NtQueryInformationProcess",
    0
};

static void resolve_and_print_syscalls(ptr ntdll)
{
    int i;
    write_str("[*] Syscall numbers from ntdll stubs:\n");
    for (i = 0; k_target_funcs[i]; i++) {
        NT_SYSCALL sc;
        write_str("    ");
        write_str(k_target_funcs[i]);
        write_str(" = ");
        if (resolve_nt_function(ntdll, k_target_funcs[i], &sc)) {
            write_str("SSN ");
            write_u32(sc.ssn);
            write_str(", gadget @ ");
            write_hex64((u64)(uptr)sc.gadget);
            write_str("\n");
        } else {
            write_str("<not resolved>\n");
        }
    }
}

/* ================================================================== */
/* Memory allocation test                                              */
/* ================================================================== */

/*
 * Allocate a small buffer via direct syscall, write a known pattern,
 * verify it, then free it.  This exercises the full path without
 * executing any externally-supplied code.
 */
#define TEST_PATTERN 0xA5
#define TEST_SIZE    0x1000u

static void run_memory_test(ptr ntdll)
{
    NT_SYSCALL sc_alloc, sc_free;
    ptr        buf  = 0;
    usize      size = TEST_SIZE;
    NTSTATUS   st;
    int        ok = 1;
    usize      i;

    write_str("[*] Memory allocation test:\n");

    if (!resolve_nt_function(ntdll, "NtAllocateVirtualMemory", &sc_alloc) ||
        !resolve_nt_function(ntdll, "NtFreeVirtualMemory",     &sc_free)) {
        write_str("    [!] Could not resolve syscalls\n");
        return;
    }

    st = nt_allocate(&sc_alloc, &buf, &size, PAGE_READWRITE,
                     MEM_COMMIT | MEM_RESERVE);
    if (!NT_SUCCESS(st) || !buf) {
        write_str("    [!] NtAllocateVirtualMemory failed\n");
        return;
    }
    write_str("    allocated ");
    write_u32((u32)size);
    write_str(" bytes at ");
    write_hex64((u64)(uptr)buf);
    write_str("\n");

    /* Write pattern */
    for (i = 0; i < size; i++) ((u8 *)buf)[i] = TEST_PATTERN;

    /* Verify */
    for (i = 0; i < size; i++) {
        if (((u8 *)buf)[i] != TEST_PATTERN) { ok = 0; break; }
    }
    write_str(ok ? "    pattern verify: OK\n" : "    pattern verify: FAIL\n");

    /* Zero before freeing — no residual data */
    for (i = 0; i < size; i++) ((volatile u8 *)buf)[i] = 0;

    st = nt_free(&sc_free, buf);
    write_str(NT_SUCCESS(st) ? "    NtFreeVirtualMemory: OK\n"
                             : "    NtFreeVirtualMemory: FAIL\n");
}

/* ================================================================== */
/* Entry point                                                          */
/* ================================================================== */

/*
 * loader_exit — terminate the process cleanly.
 *
 * A no-CRT Windows entry point must not return: there is no valid return
 * address on the stack at process startup.  We resolve ExitProcess from
 * kernel32 via the same PEB/export path used everywhere else.  If that
 * fails (which should never happen on a normal Windows system), we trap.
 */
#ifdef LOADER_NO_CRT
static void __attribute__((noreturn)) loader_exit(i32 code)
{
    ptr k32 = get_module_by_hash(hash_api("kernel32.dll"));
    if (k32) {
        ptr fn = resolve_function(k32, hash_api("ExitProcess"));
        if (fn) {
            typedef void (*fn_ep)(DWORD);
            ((fn_ep)fn)((DWORD)code);
        }
    }
    __builtin_trap();
}
#endif /* LOADER_NO_CRT */

static void print_help(void)
{
    write_str("looder — Windows x64 internals research harness\n");
    write_str("\n");
    write_str("Usage: looder.exe [--verbose] [--help]\n");
    write_str("\n");
    write_str("  --verbose   show module base addresses\n");
    write_str("  --help      show this message\n");
    write_str("\n");
    write_str("Output goes to stderr.\n");
}

void LoaderMain(void)
{
    ptr   ntdll;
    int   verbose;
    const char *cmdline;

    init_output();

    /* GetCommandLineA — resolve via PEB/export, returns ANSI string */
    {
        ptr k32 = get_module_by_hash(hash_api("kernel32.dll"));
        if (k32) {
            ptr fn = resolve_function(k32, hash_api("GetCommandLineA"));
            if (fn) {
                typedef const char *(*fn_gcl)(void);
                cmdline = ((fn_gcl)fn)();
            } else {
                cmdline = "";
            }
        } else {
            cmdline = "";
        }
    }

    if (cmdline_has_flag(cmdline, "--help")) {
        print_help();
#ifdef LOADER_NO_CRT
        loader_exit(0);
#else
        return;
#endif
    }
    verbose = cmdline_has_flag(cmdline, "--verbose");

    write_str("[looder] Windows x64 internals research harness\n");

    ntdll = get_module_by_hash(hash_api("ntdll.dll"));
    if (!ntdll) {
        write_str("[!] ntdll not found in PEB module list\n");
#ifdef LOADER_NO_CRT
        loader_exit(1);
#else
        return;
#endif
    }
    write_str("[*] ntdll base: ");
    write_hex64((u64)(uptr)ntdll);
    write_str("\n");

    enumerate_modules(verbose);
    resolve_and_print_syscalls(ntdll);
    run_memory_test(ntdll);

    write_str("[*] done\n");
#ifdef LOADER_NO_CRT
    loader_exit(0);
#endif
}

#ifdef LOADER_NO_CRT
/*
 * Process entry point.
 *
 * A Windows executable entry point receives control directly from the
 * process loader, not via a call with a valid return address.  Executing
 * RET here would jump to whatever happened to be on the stack at startup,
 * which is undefined.
 *
 * LoaderMain() calls loader_exit(), which calls ExitProcess, so control
 * never returns here.  The UD2 is a defensive trap in case something goes
 * wrong before loader_exit is reached.
 */
__asm__(
    ".text\n"
    ".globl mainCRTStartup\n"
    ".intel_syntax noprefix\n"
    "mainCRTStartup:\n"
    "    and  rsp, -16\n"
    "    sub  rsp, 0x28\n"   /* shadow space per Windows x64 ABI */
    "    call LoaderMain\n"
    "    ud2\n"               /* should never reach here */
    ".att_syntax\n"
);
#else
int main(void)
{
    LoaderMain();
    return 0;
}
#endif

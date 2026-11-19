#include "syscall.h"

/* ================================================================== */
/* DoSyscall6 assembly stub                                            */
/*                                                                     */
/* Windows x64 syscall calling convention:                             */
/*   rcx = arg1  rdx = arg2  r8 = arg3   r9 = arg4                    */
/*   [rsp+0x28] = arg5  [rsp+0x30] = arg6  (after the call frame)     */
/*                                                                     */
/* Our C signature is:                                                 */
/*   do_syscall6(ssn, gadget, a1, a2, a3, a4, a5, a6)                 */
/*   rcx=ssn   rdx=gadget  r8=a1  r9=a2  [rsp+0x28]=a3 ...           */
/*                                                                     */
/* We call the gadget with a plain CALL so the return address from     */
/* this function sits on the stack at kernel entry.  The call trace    */
/* shows the real caller — no spoofing.                                */
/* ================================================================== */

#ifndef TEST_BUILD
__asm__(
    ".text\n"
    ".globl do_syscall6\n"
    ".intel_syntax noprefix\n"
    "do_syscall6:\n"
    /* rcx = ssn, rdx = gadget, r8 = a1, r9 = a2 */
    /* [rsp+0x28] = a3, [rsp+0x30] = a4, [rsp+0x38] = a5, [rsp+0x40] = a6 */
    "    mov  r11, rdx\n"           /* save gadget */
    "    mov  r10, r8\n"            /* syscall arg1 (NT convention: r10 = rcx) */
    "    mov  rax, r9\n"
    "    mov  rdx, rax\n"           /* syscall arg2 */
    "    mov  r8,  qword ptr [rsp+0x28]\n"  /* syscall arg3 */
    "    mov  r9,  qword ptr [rsp+0x30]\n"  /* syscall arg4 */
    "    mov  rax, qword ptr [rsp+0x38]\n"
    "    mov  qword ptr [rsp+0x20], rax\n"  /* syscall arg5 */
    "    mov  rax, qword ptr [rsp+0x40]\n"
    "    mov  qword ptr [rsp+0x28], rax\n"  /* syscall arg6 */
    /* Build SSN in eax from two byte moves (avoids `mov eax, imm32` signature) */
    "    xor  eax, eax\n"
    "    mov  al,  cl\n"
    "    mov  ah,  ch\n"
    "    call r11\n"
    "    ret\n"
    ".att_syntax\n"
);
#else
/* Stub for host test builds — syscalls cannot run on the host */
NTSTATUS do_syscall6(DWORD ssn, ptr gadget,
                     ULONG64 a1, ULONG64 a2,
                     ULONG64 a3, ULONG64 a4,
                     ULONG64 a5, ULONG64 a6)
{
    (void)ssn; (void)gadget;
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    return -1; /* STATUS_NOT_IMPLEMENTED */
}
#endif /* TEST_BUILD */

/* ================================================================== */
/* Resolve NT function by plaintext name                               */
/* ================================================================== */

int resolve_nt_function(ptr ntdll, const char *name, NT_SYSCALL *out)
{
    ptr fn;
    out->valid = 0;
    fn = resolve_function(ntdll, hash_api(name));
    if (!fn) return 0;
    if (!resolve_stub_ex(fn, &out->ssn, &out->gadget)) return 0;
    out->valid = 1;
    return 1;
}

/* ================================================================== */
/* Syscall wrappers                                                     */
/* ================================================================== */

/*
 * NtCurrentProcess pseudo-handle: (HANDLE)-1 == 0xFFFFFFFFFFFFFFFF
 * on 64-bit Windows.
 */
#define NT_CURRENT_PROCESS ((ptr)(uptr)(ULONG64)(-1))

NTSTATUS nt_allocate(NT_SYSCALL *sc, ptr *base, usize *size,
                     ULONG protect, ULONG type)
{
    if (!sc->valid) return -1;
    return do_syscall6(sc->ssn, sc->gadget,
                       (ULONG64)(uptr)NT_CURRENT_PROCESS,
                       (ULONG64)(uptr)base,
                       0,
                       (ULONG64)(uptr)size,
                       (ULONG64)type,
                       (ULONG64)protect);
}

NTSTATUS nt_free(NT_SYSCALL *sc, ptr base)
{
    usize sz = 0;
    if (!sc->valid) return -1;
    return do_syscall6(sc->ssn, sc->gadget,
                       (ULONG64)(uptr)NT_CURRENT_PROCESS,
                       (ULONG64)(uptr)&base,
                       (ULONG64)(uptr)&sz,
                       (ULONG64)MEM_RELEASE,
                       0, 0);
}

NTSTATUS nt_query_process(NT_SYSCALL *sc, DWORD info_class,
                          ptr info, ULONG info_len, ULONG *ret_len)
{
    if (!sc->valid) return -1;
    return do_syscall6(sc->ssn, sc->gadget,
                       (ULONG64)(uptr)NT_CURRENT_PROCESS,
                       (ULONG64)info_class,
                       (ULONG64)(uptr)info,
                       (ULONG64)info_len,
                       (ULONG64)(uptr)ret_len,
                       0);
}

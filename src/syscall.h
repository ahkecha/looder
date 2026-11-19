#ifndef LOODER_SYSCALL_H
#define LOODER_SYSCALL_H

#include "types.h"
#include "pe.h"

/*
 * DoSyscall6 — invoke a Windows NT syscall by its SSN using a resolved
 * "syscall; ret" gadget from ntdll.
 *
 * Windows x64 syscall calling convention:
 *   rcx = arg1, rdx = arg2, r8 = arg3, r9 = arg4
 *   [rsp+0x20] = arg5, [rsp+0x28] = arg6
 *
 * The gadget parameter must point to a "0F 05 C3" (syscall; ret) sequence
 * inside ntdll, obtained from resolve_stub_ex().
 *
 * This is a plain call — no stack spoofing, no ret-gadget rotation.
 * The call appears in call stacks exactly as it is.
 */
NTSTATUS do_syscall6(DWORD ssn, ptr gadget,
                     ULONG64 a1, ULONG64 a2,
                     ULONG64 a3, ULONG64 a4,
                     ULONG64 a5, ULONG64 a6);

/*
 * Resolved syscall context for a single NT function.
 * Populated by resolve_nt_function().
 */
typedef struct {
    DWORD ssn;
    ptr   gadget;
    int   valid;
} NT_SYSCALL;

/*
 * Resolve an NT function by plaintext name from ntdll, then extract
 * its SSN and "syscall; ret" gadget address.
 *
 * Returns 1 on success, 0 on failure (function not found or stub
 * does not match the expected shape).
 */
int resolve_nt_function(ptr ntdll, const char *name, NT_SYSCALL *out);

/* ------------------------------------------------------------------ */
/* Syscall wrappers                                                     */
/* ------------------------------------------------------------------ */

/*
 * NtAllocateVirtualMemory — allocate virtual memory in the current process.
 *
 * Equivalent to:
 *   NtAllocateVirtualMemory(NtCurrentProcess(), base, 0, size, type, protect)
 *
 * On success *base is the allocated address and *size is the actual size.
 */
NTSTATUS nt_allocate(NT_SYSCALL *sc, ptr *base, usize *size,
                     ULONG protect, ULONG type);

/*
 * NtFreeVirtualMemory — release a virtual memory region.
 *
 * Equivalent to:
 *   NtFreeVirtualMemory(NtCurrentProcess(), &base, &zero, MEM_RELEASE)
 */
NTSTATUS nt_free(NT_SYSCALL *sc, ptr base);

/*
 * NtQueryInformationProcess — query information about the current process.
 *
 * info_class: one of the PROCESSINFOCLASS values (e.g. 0 = ProcessBasicInformation).
 */
NTSTATUS nt_query_process(NT_SYSCALL *sc, DWORD info_class,
                          ptr info, ULONG info_len, ULONG *ret_len);

#endif /* LOODER_SYSCALL_H */

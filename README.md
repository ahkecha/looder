# looder

A Windows x64 internals research harness.

This project demonstrates selected Windows execution mechanisms using only code reachable without an import table: PEB walking, PE export resolution, syscall stub parsing, and direct NT syscall invocation. It does not perform any payload execution, security-control bypass, or evasion.

---

## Research motivation

Understanding how Windows EDR products observe process execution requires understanding what the kernel and loaded modules expose. This project makes those mechanisms explicit and reproducible:

- How does a process find its own loaded modules without calling `GetModuleHandle`?
- How are NT system call numbers assigned to functions in ntdll stubs?
- What does it mean to invoke a syscall "directly" and what does the kernel actually see?
- How does the Windows x64 ABI constrain what a function may and must preserve?

The answers are more interesting when confirmed by working code rather than documentation alone.

---

## What it does

When run on Windows x64, `looder.exe`:

1. Walks the PEB `InMemoryOrder` module list to enumerate loaded DLLs.
2. Resolves `NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, and `NtQueryInformationProcess` by hashing their export names in ntdll.
3. Parses each function's stub to extract its syscall service number (SSN) and the address of the `syscall; ret` sequence.
4. Allocates a small private buffer via direct syscall, writes a known byte pattern to it, verifies the pattern, and frees the buffer.
5. Reports all findings to stderr.
6. Exits.

No code is decrypted or executed. No security controls are modified.

---

## Architecture

```
src/
  types.h        Primitive type aliases (u8, u32, u64, uptr, …)
  winstructs.h   Windows structure layouts (PEB, TEB, PE headers, …)
  pe.h / pe.c    PE parsing, export resolution, instruction length decoder
  syscall.h / .c Syscall stub parser, DoSyscall6 assembly, NT wrappers
  cmdline.h / .c Command-line flag parsing
  main.c         Research harness entry point

tests/
  run_tests.c    Test runner
  test_pe.c      PE parsing and instruction decoder tests
  test_cmdline.c Command-line parser tests
```

The PE parsing and command-line code is portable C with no Windows dependencies and compiles and tests on macOS and Linux.

---

## Windows internals concepts demonstrated

**PEB / TEB structure**

The Process Environment Block is accessible via `GS:0x60` on x64. Its `Ldr` pointer leads to a doubly-linked list of `LDR_DATA_TABLE_ENTRY` nodes, each carrying the base address and name of a loaded module. This is how `GetModuleHandle` works internally and how the linker resolves imports at process start.

**PE export resolution**

Each DLL's export directory contains three parallel arrays: function RVAs, name strings, and name ordinals. A name lookup hashes the query and walks the name array. Some entries are "forwarded exports" — the RVA falls inside the export directory and the bytes are `"MODULE.FunctionName"` redirecting to another DLL.

**Syscall stubs**

NT functions in ntdll are thin stubs of the form:
```
4C 8B D1          mov r10, rcx
B8 xx xx xx xx    mov eax, <SSN>
0F 05             syscall
C3                ret
```
The SSN identifies the kernel service. `NtAllocateVirtualMemory` on a given Windows build always has the same SSN; between builds it may differ.

**Direct syscall**

Calling the stub with `call` causes the kernel to see the ntdll address as the return address. Calling the `0F 05` sequence directly causes the kernel to see the caller's address instead. Both are observable to kernel-mode telemetry; neither is hidden from the kernel.

**Windows x64 ABI**

The Windows x64 calling convention requires 32 bytes of "shadow space" above the return address before each call. Integer arguments go in RCX, RDX, R8, R9, then the stack. RBX, RBP, RDI, RSI, R12–R15, and XMM6–XMM15 are nonvolatile and must be preserved across calls. The syscall instruction uses a parallel convention: the kernel expects the first argument in R10 (not RCX), and the SSN in EAX.

---

## Platform requirements

- **Target**: Windows x64 (Windows 10 or later recommended)
- **Cross-compiler**: `x86_64-w64-mingw32-gcc` (mingw-w64)
  - macOS: `brew install mingw-w64`
  - Debian/Ubuntu: `apt install gcc-mingw-w64-x86-64`
- **Host tests**: any C99 compiler (`cc`, `clang`, `gcc`)

---

## Build

```sh
# Windows binary (requires mingw-w64)
make

# Windows binary with debug symbols and no optimisation
make debug

# Host-side unit tests (no Windows required)
make test

# Remove build outputs
make clean
```

If `x86_64-w64-mingw32-gcc` is not installed, `make` and `make debug` report the missing compiler and exit non-zero. `make test` works on any POSIX host.

---

## Testing

```sh
make test
```

Tests cover:

- `hash_api`: case-insensitive hashing, distinct inputs produce distinct hashes, forwarded-export leaf normalization.
- `decode_insn_len`: single-byte opcodes, REX prefixes, ModRM/SIB, truncated input, the canonical NT stub byte sequence.
- `resolve_stub_ex`: correct SSN and gadget extraction from a synthetic stub; non-matching stub returns 0.
- `resolve_function`: name lookup in a synthetic PE; unknown name returns NULL; bad magic returns NULL; zero export RVA returns NULL.
- `cmdline_has_flag`: present / absent, word boundaries, case sensitivity, repeated flags, NULL inputs, quoted paths.

Tests do not require Windows and do not execute any Windows system calls.

---

## Known limitations

- **No runtime Windows validation**: the Windows binary is built and cross-compilation is verified, but runtime behaviour can only be confirmed on a Windows system. The SSN extraction, PEB walking, and direct syscall all require Windows x64.
- **SSNs are build-specific**: syscall service numbers vary between Windows versions and even cumulative updates. The harness reports whatever value it reads from the running system; there is no hardcoded table.
- **Output requires stderr**: the harness resolves `NtWriteFile` to write output. If ntdll is unavailable or corrupted the binary exits silently.
- **Forwarded exports**: the forwarded-export resolver appends `.dll` to the module leaf name before looking it up in the PEB. This covers the common case (`KERNEL32.dll`, `ntdll.dll`). DLLs forwarded via API-set names (`api-ms-win-*.dll`) are not followed.
- **No unwind metadata**: the no-CRT build emits no `.pdata` section. Stack unwinding through frames the harness establishes will fail. This is a known constraint of a nostdlib binary on Windows.

---

## What this project does NOT do

- Execute shellcode or any externally-supplied code.
- Patch, bypass, or disable AMSI, ETW, or any other security control.
- Attempt to conceal itself from EDR products, kernel callbacks, or memory scanners.
- Rotate syscall gadgets to obscure call-graph telemetry.
- Fabricate execution stacks or modify TEB stack metadata.
- Perform anti-debugging or anti-analysis checks.
- Spawn child processes or inject into other processes.
- Persist across reboots or modify the registry.

---

## Research scope and responsible use

This project is intended for security researchers, students, and engineers who want to understand Windows internals at a low level. The techniques demonstrated here are documented in public Microsoft documentation, academic papers, and open-source security tooling.

The code should not be used to bypass security controls on systems you do not own or have explicit written authorisation to test. Building a more capable loader, implant, or evasion tool from this codebase would contradict its purpose and is outside its intended scope.

---

## License

No license file is present in this repository. All rights reserved pending a decision on licensing terms.

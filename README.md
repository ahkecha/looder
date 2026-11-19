# looder

Windows x64 loader. Decrypts an RC4 blob embedded in the binary and runs it. Written to evaluate a custom EDR — the goal was to strip every signal that fires unconditionally on any direct-syscall loader, not to be a generic framework.

Single source file (`src/looder.c`), no imports, no CRT.

```
make            # looder.exe  (~24 KB, 0 DLL imports)
make debug      # looder_debug.exe  (symbols, no optimisation)
make trace      # looder_trace.exe  (prints each stage to stderr)
make test       # host-side unit tests (no Windows required)
```

---

## Flags

| flag | effect |
|---|---|
| _(none)_ | run the payload in this process |
| `--detach` | spawn a detached child to run it, exit immediately |
| `--no-patch` | skip the AMSI/ETW patches |
| `--quiet` | no anti-debug checks, no patches |
| `--no-spoof` | use a plain `call` instead of the `jmp` + ret-gadget chain |

---

## What it does

**1. Payload runs from an image-backed page**

The decrypted payload sits in `.bss`, page-aligned. The `NtProtect` that makes it executable hits an image page, not a private allocation. Private executable memory is the loudest signal a loader can produce; this avoids it entirely.

**2. Syscall gadget rotation**

Instead of allocating a private `syscall; ret` stub (itself a signature — private executable memory whose entire content is `syscall`), the loader scans ntdll for the canonical stub pattern and builds a pool of up to 64 real addresses. The pool rotates on every call so no single address accumulates in the call graph.

**3. RSP spoof**

The syscall gadget is entered with `jmp`, so no return address from this module sits on the stack at kernel entry. The 8 bytes that `call` would have used are filled with an ntdll `ret` address instead. CET shadow stacks make the extra `ret` illegal, so the loader checks the process mitigation policy and falls back to a plain `call` when needed.

**4. ETW before AMSI, both reverted**

ETW is patched first so the loader's own actions go unrecorded. The patches are written with `NtWriteVirtualMemory` without opening the page up — writing a read-only page of your own process works without `NtProtect`, which removes the "code page flipped to RWX" step that products look for. Both patches are taken back out as soon as the payload returns, leaving no standing evidence.

**5. Clean process tree**

Process creation hits `PsSetCreateProcessNotifyRoutine` in the kernel regardless of what userland does, so a child process is always visible. The payload runs in this process by default. `--detach` is there for when the shell prompt needs to come back immediately; the cost is documented.

**6. Fabricated stack**

A private allocation the size of the real thread stack, filled with 18 frames: shadow space, a saved-RBP chain, and return addresses pulled from real ntdll and kernel32 exports. The TEB `StackBase`/`StackLimit` are patched to match while the payload runs and restored on return.

**7. Everything else**

API names are encoded in a table (generated fresh by `src/encgen.py` on each build) and decoded one at a time through a `volatile` pointer — without this, the optimizer folds the decode into a constant and writes the plaintext name as an immediate in `.text`. The syscall stub builds the SSN from two byte moves instead of `mov eax, imm32`. Decoy allocations carry a copy of the encrypted blob as content and stay live across the run. Anti-debug: PEB flags, debug port, debug object, debug flags, hardware breakpoints, timing oracle (100 ms window, wall clock + cycle ratio), image integrity check.

---

## What it cannot touch

The kernel layer. `ProcessInstrumentationCallback` fires on every syscall regardless of how it was invoked. `PsSetCreateProcessNotifyRoutine`, `ObRegisterCallbacks`, kernel ETW and minifilters all operate below anything userland can reach. The payload's own behaviour — network, injection, child processes — is entirely visible. File and reputation heuristics apply to the binary itself: it's unsigned, imports nothing, and decrypts an embedded blob, which is a recognisable shape even without a signature hit.

---

## Payload

The embedded blob is RC4 with the static `MAIN_KEY` in `src/looder.c`. Use `tools/encrypt_shellcode.py` to produce a linkable `.c` file from a raw `.bin`:

```bash
python3 tools/encrypt_shellcode.py payload.bin -o src/payload.c
make
```

Options:

| flag | effect |
|---|---|
| `-o PATH` | output path (default: `<input>.c`) |
| `-k HEX` | 16-byte RC4 key as hex (default: `MAIN_KEY` from `looder.c`) |

`src/payload.c` ships as an empty stub (`encrypted_shellcode_len = 0`).  Running the loader with an empty payload is **not** a no-op — it performs the full startup sequence (syscall init, CET check, seed, ETW/AMSI patches if not `--no-patch`, anti-debug checks if not `--quiet`) before `DecryptPayload` returns a decryption failure and the loader exits with `LOADER_EPAYLOAD` (-3) rather than 0.  The exit code is propagated to `NtTerminateProcess`, so the parent process sees a non-zero result.

The payload area is `0x2000` bytes — adjust `PAYLOAD_AREA_SIZE` in `src/looder.c` for larger payloads (must remain a multiple of the page size).

---

## `make trace`

Builds with `-DLOADER_TRACE`, which prints each stage to stderr. Useful for seeing exactly where a run stops on a given machine.

---

## Architecture

```
src/
  looder.c       Main loader (no imports, no CRT)
  pe.c / pe.h    PE parsing: PEB walk, export resolution, instruction decoder, stub SSN extractor
  cmdline.c / .h Command-line flag parser
  encgen.py      Generates src/names_enc.h with fresh encoding constants each build
  names_enc.h    Auto-generated; do not edit
  payload.c      Encrypted shellcode blob (replace with encrypt_shellcode.py output)

tools/
  encrypt_shellcode.py  RC4-encrypt a .bin and write a payload.c

tests/
  run_tests.c    Test runner
  test_pe.c      PE parsing and instruction decoder tests (62 tests)
  test_cmdline.c Command-line parser tests
```

The PE parsing and command-line code is portable C with no Windows dependencies and compiles and tests on macOS and Linux.

---

## Exit codes

`LoaderMain` propagates `ExecuteShellcode`'s return value to `NtTerminateProcess`:

| Code | Value | Meaning |
|---|---|---|
| `LOADER_OK`      |  0 | Payload executed and returned |
| `LOADER_EINIT`   | -1 | Syscall initialisation failed |
| `LOADER_EUNSAFE` | -2 | Anti-debug check fired |
| `LOADER_EPAYLOAD`| -3 | Decryption failed (wrong key or empty payload) |
| `LOADER_ESTACK`  | -4 | Fake-stack allocation failed |
| `LOADER_EPROT`   | -5 | `NtProtect` on the payload area failed |
| `LOADER_ECLEAN`  | -6 | Payload ran but one or more patches could not be reverted |

---

## Runtime validation

Confirmed on Windows 11 / Server 2025 (Build 26100) using the research harness (pre-payload-restore binary):

```
[*] ntdll base: 0x00007fff5cc60000
[*] Loaded modules:
    looder.exe, ntdll.dll, KERNEL32.DLL, KERNELBASE.dll
[*] Syscall numbers from ntdll stubs:
    NtAllocateVirtualMemory = SSN 24, gadget @ 0x00007fff5cdc2052
    NtFreeVirtualMemory = SSN 30, gadget @ 0x00007fff5cdc2112
    NtQueryInformationProcess = SSN 25, gadget @ 0x00007fff5cdc2072
[*] Memory allocation: allocated 4096 bytes, pattern verify OK, free OK
```

PEB walk, export resolution, SSN extraction, and direct-syscall alloc/free all confirmed working on this build.

---

## Known limitations

- **SSNs are build-specific**: syscall service numbers vary between Windows versions and cumulative updates. The SSN pool is extracted at runtime; there is no hardcoded table.
- **Forwarded exports**: the forwarded-export resolver appends `.dll` to the module leaf name. DLLs forwarded via API-set names (`api-ms-win-*.dll`) are not followed.
- **No unwind metadata**: the no-CRT build emits no `.pdata` section. Stack unwinding through frames the loader establishes will fail. This is a known constraint of a `-nostdlib` binary on Windows.
- **Instruction length decoder is limited**: `decode_insn_len` covers the encodings found in NT syscall stubs and function epilogues. It is not a general-purpose x64 disassembler.

---

## License

No license file is present in this repository. All rights reserved pending a decision on licensing terms.

---

## Disclaimer

RC4 is a well-known cipher and is flagged by most AV/EDR products out of the box  this is expected and by design (the project exists to study those detections, not evade all of them). No effort has been made to substitute a less-detected cipher.

This project is published for **educational and authorized research purposes only**. The authors are not responsible for any misuse, damage, or legal consequences arising from use of this code. Use it only on systems and environments you own or have explicit written permission to test.

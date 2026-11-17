# looder

Windows x64 loader. Decrypts an RC4 blob embedded in the binary and runs it. Written to evaluate a custom EDR — the goal was to strip every signal that fires unconditionally on any direct-syscall loader, not to be a generic framework.

Single source file, no imports, no CRT.

```
make            # looder.exe  (~24 KB, 0 DLL imports)
make crt        # looder_crt.exe  (ordinary mingw build, ~160 KB)
make trace      # looder_trace.exe  (prints each stage to stderr)
```

## Flags

| flag | effect |
|---|---|
| _(none)_ | run the payload in this process |
| `--detach` | spawn a detached child to run it, exit immediately |
| `--no-patch` | skip the AMSI/ETW patches |
| `--quiet` | no anti-debug checks, no patches |
| `--no-spoof` | use a plain `call` instead of the `jmp` + ret-gadget chain |

## What it does

**1. Payload runs from an image-backed page**

The decrypted payload sits in `.bss`, page-aligned. The `NtProtect` that makes it executable hits an image page, not a private allocation. Private executable memory is the loudest signal a loader can produce; this avoids it entirely.

**2. Syscall gadgets from ntdll**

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

API names are encoded in a table and decoded one at a time through a `volatile` pointer (without this, the optimizer folds the decode into a constant and writes the plaintext name as an immediate in `.text`). The syscall stub builds the SSN from two byte moves instead of `mov eax, imm32`. Decoy allocations carry a copy of the encrypted blob as content and stay live across the run. Anti-debug: PEB flags, debug port, debug object, debug flags, hardware breakpoints, timing oracle (100 ms window, wall clock + cycle ratio), image integrity check.

## What it cannot touch

The kernel layer. `ProcessInstrumentationCallback` fires on every syscall regardless of how it was invoked. `PsSetCreateProcessNotifyRoutine`, `ObRegisterCallbacks`, kernel ETW and minifilters all operate below anything userland can reach. The payload's own behaviour — network, injection, child processes — is entirely visible. File and reputation heuristics apply to the binary itself: it's unsigned, imports nothing, and decrypts an embedded blob, which is a recognisable shape even without a signature hit.

## Payload

The embedded blob is RC4 with the static `MAIN_KEY` in `looder.c`. To use your own payload:

```python
import struct

KEY = bytes([0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe,
             0x13,0x37,0x42,0x42,0x99,0x88,0x77,0x66])

def rc4(key, data):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for b in data:
        i = (i+1)&0xFF; j = (j+S[i])&0xFF; S[i],S[j]=S[j],S[i]
        out.append(b ^ S[(S[i]+S[j])&0xFF])
    return bytes(out)

blob = rc4(KEY, open("payload.bin","rb").read())
print('"%s"' % "".join("\\x%02x" % b for b in blob))
```

Paste the output into the `encrypted_shellcode[]` array at the bottom of `looder.c` and update `encrypted_shellcode_len`.

The payload area is `0x2000` bytes. Adjust `PAYLOAD_AREA_SIZE` in `looder.c` for larger payloads (must stay a multiple of the page size).

## `make trace`

Builds with `-DLOADER_TRACE`, which prints each stage to stderr. Useful for seeing exactly where a run stops on a given machine.

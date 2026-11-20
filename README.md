# looder

A Windows x64 shellcode loader whose syscall numbers are reconstructed from
ntdll's **export geometry**, not from its stub bytes.

Hell's Gate reads each stub's `mov eax, imm32`. Halo's Gate reads the same
bytes from a neighbour. FreshyCalls sorts exports and uses the index. All three
give a different answer the moment ntdll is hooked, reordered or padded, and
FreshyCalls is off by one for every missing syscall.

**AnchorGate** never reads a stub to *learn* a number. On Windows, `Nt*` stubs
are laid out in ascending syscall order at a fixed stride; a syscall that is
missing from the export table leaves a stride-sized hole. That makes the whole
table a monotone function of RVA:

```
SSN(entry) = base + holes_before(entry) + index(entry)
```

`holes_before` is recovered from RVA deltas alone. `base` comes from one clean
stub if one exists — or from a single live probe if every stub is hooked. Each
number is then **proven by execution** before the payload runs: the loader
calls the candidate SSN with a known signature and keeps the one the kernel
answers correctly. Coverage below a confidence floor is a hard failure, not a
guess.

The demo below overwrites the first five bytes of **every** stub in ntdll. The
classic resolver dies at init. AnchorGate resolves all 490 functions, proves
all eight it uses, and runs the payload.

```
$ looder.exe --hook-storm --gate-stub --ret   # Hell's Gate style
init failed                                       exit -1

$ looder.exe --hook-storm --ret               # AnchorGate
[trace] hook storm: 490 written, 490 visible
[trace] gate: base calibrated at rank 15 (base 0)
[trace] gate: NtAllocateVirtualMemory proven at ssn 24 (rank 24)
[trace] gate: NtProtectVirtualMemory proven at ssn 80 (rank 80)
...
[trace] payload returned rax=2a                   exit 42
```

```
make            # looder.exe      (~38 KB, 0 DLL imports)
make demo       # rebuild src/payload.c from tools/make_demo.py
make trace      # looder_trace.exe, direct-syscall logging
make test       # host unit tests, no Windows required (115)
```

The repo ships with the demo payload compiled in: nine instructions that
return 42. `looder.exe --quiet --ret` exits `42`, which proves the payload ran
and returned through the fabricated stack.

## How AnchorGate differs

| | learns SSNs from | survives a hooked stub | gaps in the syscall table | hardcoded table | verified before use |
|---|---|---|---|---|---|
| Hell's Gate | this stub's `mov eax` | no | yes | no | no |
| Halo's Gate | nearest clean neighbour, ±n | partially (needs a clean neighbour) | yes | no | no |
| FreshyCalls | export sort index | yes (never reads bytes) | **no** — index drifts | no | no |
| Crystal Palace | generated PIC stubs | depends on generator | yes | table baked in | no |
| **AnchorGate** | **RVA geometry + one probe** | **yes** | **yes, counted** | **no** | **yes, by execution** |

AnchorGate is not an anti-hook trick on its own; it is what lets the rest of
the loader keep working when the table has been tampered with, and it fails
closed instead of shipping a plausible wrong syscall number.

```
gate_build()    enumerate Nt* exports, keep real stubs, sort by RVA,
                count holes from stride multiples
gate_fill()     derive every SSN; a majority vote across clean stubs stops
                a single forged immediate from moving the base
gate_verify()   call the candidate outwards from the model's answer; the
                nearest SSN returning the signature status becomes an anchor
```

`--gate-report` prints the whole table with per-entry confidence; `--gate-stub`
switches back to the classic resolver so the two can be compared on the same
machine.

```
$ looder.exe --quiet --hook-storm --gate-report
storm check: 490/490 stubs still carry 0xE9
100 ssn=0 own proven NtAccessCheck
...
490 entries, 0 clean stubs, base 0, 0 below floor
```

## What it does with the numbers

The loader's own shape is deliberately quiet, and the payload runs from an
image-backed page:

1. **Image-backed payload.** The decrypted payload lands in `.bss`. The
   `NtProtect` that makes it executable hits an image page, never a private
   allocation — no private executable memory to scan.
2. **Gadget rotation.** Every syscall goes through a real `syscall; ret` inside
   ntdll, drawn from a 64-entry pool. No stub is allocated, nothing is RWX.
   Both pools live in stub *bodies* (`syscall` and the `ret` after it), so a
   5-byte prefix hook cannot break them.
3. **RSP spoof.** The gadget is entered with `jmp`, so no return address from
   this module is on the stack at kernel entry; the slot a `call` would use is
   filled with an ntdll `ret` address. Shadow stacks reject the extra `ret`, so
   the process mitigation policy is queried and a plain `call` is used when
   CET is on or unknown.
4. **ETW before AMSI, both reverted.** Patches are written with
   `NtWriteVirtualMemory` without opening the page, then restored when the
   payload returns.
5. **Fabricated stack.** A private region the size of the real stack with 18
   frames, a saved-RBP chain and ntdll/kernel32 return addresses; TEB
   `StackBase`/`StackLimit` are swapped for the duration and restored after.
6. **No plaintext names.** API names are encoded per build; the decoder runs
   through a `volatile` pointer so the optimiser cannot fold them back into
   `.text`. SSNs are assembled from two byte moves, not `mov eax, imm32`.
7. **Decoys, anti-debug, self-check.** Same-shaped allocations with encrypted
   blob content stay live across the run; PEB flags, debug port/object/flags,
   hardware breakpoints, a 100 ms timing oracle and an image integrity check
   all have to pass.

## What it cannot touch

The kernel. `ProcessInstrumentationCallback` sees every syscall regardless of
how it was made. `PsSetCreateProcessNotifyRoutine`, `ObRegisterCallbacks`,
kernel ETW and minifilters all sit below userland. The payload's own behaviour
is fully visible, and file/reputation heuristics still apply to an unsigned,
import-less binary that decrypts an embedded blob.

RC4 is used as-is; it is a known flag for most engines by design.

## Flags

| flag | effect |
|---|---|
| _(none)_ | run the payload in this process |
| `--ret` | exit with the payload's `rax` |
| `--detach` | spawn a detached child, exit |
| `--no-patch` | skip the AMSI/ETW patches |
| `--quiet` | no anti-debug, no patches |
| `--no-spoof` | plain `call` instead of the spoof chain |
| `--gate-stub` | classic per-stub resolver (Hell's Gate style) |
| `--no-probe` | trust the model, skip execution probes |
| `--gate-report` | print the gate table and exit |
| `--hook-storm` | hook every ntdll stub, then re-resolve |

## Payload

The payload must be position-independent x64. Replace the demo with your own:

```
python3 tools/encrypt_shellcode.py payload.bin -o src/payload.c
make
```

`-k HEX` sets a 16-byte RC4 key; `MAIN_KEY` in `src/looder.c` must match. The
payload area is `0x2000` bytes (`PAYLOAD_AREA_SIZE`, keep it page-aligned).
Decryption also requires eight decodable instructions so a wrong key usually
fails loudly instead of jumping into noise.

## Exit codes

| code | meaning |
|---|---|
| 0 | ran and returned |
| -1 | syscall initialisation / gate confidence failure |
| -2 | anti-debug fired |
| -3 | decryption failed |
| -4 | fake stack allocation failed |
| -5 | payload page could not be made executable |
| -6 | a patch could not be reverted |

`--ret` replaces the success code with the payload's `rax`.

## Architecture

```
src/
  looder.c        loader, anti-debug, patches, decoys, fake stack, logger
  gate.c / gate.h AnchorGate: export geometry, confidence, calibration
  pe.c / pe.h     bounded PE parsing, export resolution, decoder, stub parser
  cmdline.c / .h  flag parser
  encgen.py       regenerates names_enc.h with fresh constants per build
  payload.c       encrypted demo blob (replace it)
tools/
  encrypt_shellcode.py   RC4 -> linkable .c
  make_demo.py           assemble the 42-returning demo
tests/
  test_pe.c       PE parsing, decoder, stub parser (69 checks)
  test_gate.c     geometry, holes, hook survival, poisoning (26)
  test_cmdline.c  flag parser (20)
```

`make test` = 115 checks, no Windows needed. CI cross-compiles and asserts the
binary has no import descriptors.

## Validation

Windows 11 Pro 26100 x64, mingw-w64 build, WinRM-driven:

- clean: `--ret` → 42, `--hook-storm --ret` → 42, `--gate-report` shows 489
  clean stubs and base 0
- all 490 stubs hooked: 0 clean stubs, base calibrated by probe, 8/8 used
  functions proven at the correct SSN, payload → 42, 0 entries below floor
- same hook storm with `--gate-stub`: init failure, exit -1

## Known limitations

- **Stride assumption.** The model needs stubs to be evenly padded. Every
  shipped build so far pads to 16 or 32 bytes and leaves holes of whole
  multiples; a build that packed stubs irregularly would lower confidence and
  the probe still has the final say.
- **The first stub is assumed to be SSN 0** only when *no* stub is readable;
  the probe calibrates outwards from there and rejects non-matching answers.
- **Probes execute real syscalls.** Seven signatures are used (invalid handle,
  invalid class, zero-size allocation). A wrong candidate is still a real
  syscall with the same argument shape.
- **SSNs are build-specific** and always resolved at runtime; nothing is
  hardcoded.
- **Forwarded exports** resolving through `api-ms-win-*` names are not
  followed.
- **No unwind metadata**: `-nostdlib` emits none that covers loader frames.
- The instruction-length decoder covers NT stubs and epilogues, not x64 in
  general.

## License

MIT. For educational and authorised research.

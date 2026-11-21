# looder

A Windows x64 shellcode loader whose syscall numbers are reconstructed from
ntdll's **export geometry**, not from its stub bytes.

Hell's Gate reads each stub's `mov eax, imm32`. Halo's Gate reads the same
bytes from a neighbour. FreshyCalls sorts exports and uses the index. All three
give a different answer the moment ntdll is hooked, reordered or padded, and
FreshyCalls is off by one for every missing syscall.

**AnchorGate** reconstructs SSNs from the RVA layout of `Nt*` exports — the
stride between stubs and the number of slots that are missing. On Windows,
`Nt*` stubs are laid out in ascending syscall order at a fixed stride; a
syscall that is missing from the export table leaves a stride-sized hole.
That makes the whole table a monotone function of RVA:

```
SSN(entry) = base + holes_before(entry) + index(entry)
```

`holes_before` is recovered from RVA deltas alone. `base` is established by
majority vote over all clean stubs if any exist — or by a single bounded live
probe if every stub is hooked. The layout is never read to *learn* a number;
stubs are only read as anchors for the vote and as probe targets for
corroboration. Coverage below a confidence floor is a hard failure, not a
guess.

The demo below overwrites the first five bytes of **every** stub in ntdll. The
classic resolver dies at init. AnchorGate resolves all 490 functions and runs
the payload.

```
$ looder.exe --hook-storm --gate-stub --ret   # Hell's Gate style
init failed                                       exit -1

$ looder.exe --hook-storm --ret               # AnchorGate
[trace] hook storm: 490 written, 490 visible
[trace] gate: base calibrated at rank 15 (base 0 prov=PROBED delta 0)
[trace] gate: NtAllocateVirtualMemory geom_conf=70 probe_corr=1 (span 0)
[trace] gate: NtProtectVirtualMemory geom_conf=70 probe_corr=1 (span 0)
...
[trace] payload returned rax=2a                   exit 42
```

```
make            # looder.exe      (~38 KB, 0 DLL imports)
make demo       # rebuild src/payload.c from tools/make_demo.py
make trace      # looder_trace.exe, direct-syscall logging
make test       # host unit tests, no Windows required (526)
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
| **AnchorGate** | **RVA geometry + anchor vote** | **yes** | **yes, counted** | **no** | **corroborated by probe** |

AnchorGate is not an anti-hook trick on its own; it is what lets the rest of
the loader keep working when the table has been tampered with, and it fails
closed instead of shipping a plausible wrong syscall number.

```
gate_build()    enumerate Nt* exports, keep real stubs, sort by RVA,
                count holes from stride multiples; majority vote over
                clean stub immediates establishes the base
gate_fill()     derive every SSN and assign confidence; single-anchor
                reconstructions are capped at GATE_CONF_ONE_SIDE
gate_verify()   probe the candidate SSN; a matching kernel response
                corroborates the geometric model (not a proof)
```

`--gate-report` prints the whole table with per-entry confidence; `--gate-stub`
switches back to the classic resolver so the two can be compared on the same
machine.

```
$ looder.exe --quiet --hook-storm --gate-report
storm check: 490/490 stubs still carry 0xE9
70 ssn=0 own NtAccessCheck
...
490 entries, 0 clean stubs, base 0, 0 below floor
```

## Trust model

AnchorGate assigns one of three trust levels to every SSN it uses:

**Reconstructed** (`base_prov=CONSENSUS`, conf ≥ BRACKETED):
The base was established by a strict majority of clean stub immediates
(≥ `GATE_MIN_ANCHORS_FOR_STRIDE` agreeing anchors). The SSN is derived from
geometry and is consistent with multiple independent anchors. This is the
strongest reconstruction confidence available without live execution.

**Corroborated** (`base_prov=PROBED` or `SINGLE`, conf ≥ ONE_SIDE):
Either the base came from a single uncorroborated anchor (all other stubs
hooked), or it was established by a live probe result. Single-anchor
reconstructions are capped at `GATE_CONF_ONE_SIDE` (85) to prevent them
from appearing as fully proven. A matching probe response means the kernel
returned the expected status for that argument shape, which is consistent
with the geometric prediction but not cryptographically unique.

**Independently validated** (would require external ground truth):
Comparing AnchorGate's predictions against pristine on-disk ntdll images
using `tools/validate_corpus.py`. This is the only fully independent
check and requires images that have not been modified in memory.

The confidence floor (`GATE_CONF_MIN` = 50) is a hard gate: entries below
it are never used, and the loader exits with `LOADER_EINIT` if any required
function falls below the floor.

## Limitations

- **Stride assumption.** The model requires stubs to be evenly padded.
  Every shipped build so far pads to 16 or 32 bytes. A build with truly
  irregular spacing is detected (`have_stride=0`) and rejected: all entries
  get `conf=0` and `ssn=GATE_BASE_UNKNOWN`.
- **Stride ambiguity.** An RVA delta of D is geometrically consistent with
  stride=D (no gaps) or stride=D/k (k−1 gaps per pair). AnchorGate resolves
  this ambiguity through the anchor vote: if the stub immediates vote for a
  consistent base, the correct model wins; if they vote for contradictory
  bases, the geometry is classified as ambiguous and no SSNs are assigned.
- **Single-anchor trust.** When only one clean stub exists, the base is
  accepted as `GATE_BASE_SINGLE` and all confidence values are capped at
  `GATE_CONF_ONE_SIDE`. The SSNs are usable (above the floor of 50) but
  less reliable than a consensus-based reconstruction.
- **Probe non-uniqueness.** The expected kernel status codes chosen for
  probing are distinctive for the specific argument shapes used, but are
  not guaranteed unique across all syscall numbers. A matching status is
  treated as *corroboration*, not independent proof. Probes sharing a
  status code (e.g., NtClose and NtWriteVirtualMemory both return
  STATUS_INVALID_HANDLE) cannot be distinguished from each other; they
  are reliable only when the geometric model already places them at the
  correct rank.
- **First SSN not 0.** The all-hooked calibration search is bounded at
  ±`GATE_PROBE_RANGE` (32) from the geometric estimate. If the first
  Nt export is at SSN > 32, the search fails closed rather than guessing.
  All tested Windows 10/11 builds start at SSN 0.
- **Forwarded exports** resolving through `api-ms-win-*` names are not
  followed.
- **No unwind metadata**: `-nostdlib` emits none that covers loader frames.
- The instruction-length decoder covers NT stubs and epilogues, not x64 in
  general.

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
  validate_corpus.py     independent oracle: compare predictions vs on-disk ntdll
tests/
  test_pe.c       PE parsing, decoder, stub parser (69 checks)
  test_gate.c     geometry, holes, hook survival, poisoning, stride validity,
                  probe semantics, single-anchor trust, ambiguity (38 tests)
  test_cmdline.c  flag parser (20 checks)
```

`make test` = 526 checks, no Windows needed. CI cross-compiles and asserts the
binary has no import descriptors.

## Validation

Windows 11 Pro 26100 x64, mingw-w64 build, WinRM-driven:

- clean: `--ret` → 42, `--hook-storm --ret` → 42, `--gate-report` shows 489
  clean stubs and base 0
- all 490 stubs hooked: 0 clean stubs, base calibrated by probe (prov=PROBED),
  8/8 used functions corroborated at the correct SSN, payload → 42,
  0 entries below floor
- same hook storm with `--gate-stub`: init failure, exit -1

For multi-build validation against pristine ntdll images, see
`tools/validate_corpus.py`.

## License

MIT. For educational and authorised research.

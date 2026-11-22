# Round 4 reproducibility report

## Code under audit

| item | value |
|---|---|
| audited commit | `8494a7caf134dd2572a8712211061219e518469a` |
| parent | `6cd17170c22bb6e8348948af18b623dae14bd4e3` |
| host | Linux aarch64 |
| scope | correctness/validation only; no new loader, stealth, evasion or bypass features |
| production runtime loader | mapped-image path unchanged; `tools/pe_map.c` is host-only tooling |

`src/names_enc.h` is regenerated on every Windows build, so `looder.exe` hashes
change from build to build by design. The hashes below are from the final build
of the audited commit during this run.

## Toolchain

```
cc (Debian 15.2.0-17) 15.2.0
x86_64-w64-mingw32-gcc (GCC) 15-win32
Python 3.13.12
pefile 2024.8.26
ruby 3.3.8 (2025-04-09 revision b200bad6cd) [aarch64-linux-gnu]
git 2.53.0
```

## Build commands

```
git checkout 8494a7caf134dd2572a8712211061219e518469a
make clean
make
make trace
make gate_dump
```

Cross-compilation output (zero warnings; `-Werror` is enabled):

```
python3 src/encgen.py > src/names_enc.h
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -Werror -fno-builtin -fno-stack-protector -DLOADER_NO_CRT -nostdlib -Isrc -e mainCRTStartup -o looder.exe src/looder.c src/pe.c src/gate.c src/cmdline.c src/payload.c
python3 src/encgen.py > src/names_enc.h
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -Werror -DLOADER_TRACE -Isrc -o looder_trace.exe src/looder.c src/pe.c src/gate.c src/cmdline.c src/payload.c
cc -O2 -Wall -Wextra -Werror -DTEST_BUILD -Isrc -Itools -o tools/gate_dump \
    tools/gate_dump.c tools/pe_map.c tools/sha256.c src/gate.c src/pe.c
```

## Host tests

```
make check          # test + test-validator
make fuzz-map       # sanitizer fuzz of tools/pe_map (default input below)
```

Output:

```
=== pe map tests ===

720 passed, 0 failed
...
python3 tests/test_validator.py

28 passed, 0 failed
```

`make fuzz-map` performs 20,000 truncated/bit-flipped mutations of the 26100
image plus 5,000 random buffers under ASan+UBSan, then prints `fuzz done` with no
sanitizer diagnostics. The same 720-check suite also passes under ASan+UBSan:

```
cc -O1 -g -Wall -Wextra -Werror -DTEST_BUILD -fsanitize=address,undefined \
    -fno-omit-frame-pointer -Isrc -Itools -o /tmp/run_tests_asan \
    tests/run_tests.c tests/test_pe.c tests/test_cmdline.c tests/test_gate.c \
    tests/test_pe_map.c src/pe.c src/cmdline.c src/gate.c tools/pe_map.c
ASAN_OPTIONS=detect_leaks=1 /tmp/run_tests_asan     # 720 passed, 0 failed
```

`tests/test_validator.py` uses synthetic PE images. It is a mapper/validator
unit test suite, **not** corpus validation. It includes a deliberately
corrupted `NtTest05` SSN immediate and verifies the validator reports a
per-entry audit record with the oracle and predicted values.

## Raw on-disk corpus validation

Input: `/tmp/corpus/ntdll_26100.dll` (not shipped in the repo).

```
python3 tools/validate_corpus.py /tmp/corpus/ntdll_26100.dll --json /tmp/val26100_final.json
```

```
====================================================================
SUMMARY
Images processed:        1
Images passed:           1
Images failed:           0
Comparable entries:      489
Correct:                 489
SSN mismatches:          0
Total divergences:       0
No prediction:           0
No ground truth:         1
C-only entries:          0
Oracle-only entries:     5
RVA mismatches:          0
Overall accuracy:        100.0%
RESULT: PASS
```

Auditable fields from `/tmp/val26100_final.json`:

| field | value |
|---|---|
| validator version | `4.0.0` |
| `c_tool_version` | `4.0.0` |
| `validator_layout` / `c_layout` | `raw` |
| `c_mapper_status` | `OK` |
| `input_sha256` | `651ac9041af8e6b5ebd331d53163244c0a27d36d1433f0f15cac1f28c5f2e82c` |
| `c_mapped_sha256` | `4ecb0110ecf52f319bf26887c7b152ca47f30748eb600516a4dbf1006fa662fa` |
| `validator_image_sha256` | `4ecb0110ecf52f319bf26887c7b152ca47f30748eb600516a4dbf1006fa662fa` |
| `c_gate_build_ret` / `c_count` | 490 / 490 |
| `c_stride` / `c_have_stride` | 32 / 1 |
| `c_base` / `c_base_prov` / `c_anchors` | 0 / `CONSENSUS` / 489 |

The independent reconstruction and the C mapper produce byte-identical mapped
images (`c_mapped_sha256 == validator_image_sha256`). That equivalence is a
precondition for calling this independent validation, not an assumption.

Deliberate corruption of a known SSN in the same image
(`NtAcceptConnectPort`, immediate `2` -> `4098`) produces:

```
  Correct:            488/489 comparable
  SSN mismatches:     1
    NtAcceptConnectPort rva=0x161d80: C=2 oracle=4098 kind=ssn_mismatch
RESULT: FAIL                      (validator exit status 1)
```

Corrupt image SHA-256:
`f17a7d9513afa02c086d8ce1a9b79acb1ba607c651a4bb79bad863b0edd64dd2`.

## Runtime validation (Windows 11 Pro 26100 x64)

Environment: VM at `192.168.11.179:5985` (WinRM, `admin`/`admin`), host HTTP
server at `192.168.11.108:6666` serving `/tmp/www/`. WinRM helper:

```ruby
require 'winrm'
c = WinRM::Connection.new(endpoint: 'http://192.168.11.179:5985/wsman',
                          user: 'admin', password: 'admin')
r = nil
c.shell(:powershell) { |s| r = s.run(ENV['CMD'] || 'whoami') }
STDOUT.write(r.stdout.to_s); STDERR.write(r.stderr.to_s)
exit(r.exitcode.to_i)
```

The production and trace binaries were served over HTTP and downloaded into
`C:\Windows\Temp\r4\` by `round4.ps1`, then executed:

| command | observed result |
|---|---|
| `looder.exe --ret` | exit `42` |
| `looder.exe --hook-storm --ret` | exit `42` |
| `looder.exe --gate-report` | `490 entries, 489 clean stubs, base 0, 0 below floor`; exit `0` |
| `looder_trace.exe --hook-storm --ret` | base calibrated at rank 15, `base 0 prov=PROBED`, all 7 probeable used functions corroborated, `payload returned rax=2a`, reports `exit code 42` |
| `looder.exe --hook-storm --gate-stub --ret` | exit `-1` (init failure, fail-closed) |

The diagnostic `looder_trace.exe` exits with `0xC0000005` during CRT teardown
after a hook storm even though it reports `exit code 42` internally. This is a
pre-existing property of the `-DLOADER_TRACE` build: the same behavior was
reproduced with the trace binary built from parent commit `2f1333c`. The
production `-nostdlib` build exits via a direct syscall and returns `42`.

## Artifact hashes (final build of audited commit)

```
8415e3f9b057b35f41a56ffed72a7c07f4e1b56589c4890f32ac06e1935fa3b5  looder.exe
18ac9673886b1a5af9f65175eb4cc96e0ebd95e759fe0a34067021a166e76a7e  looder_trace.exe
9be744e95bbf4a963c53b5c686a08ff47c2c5b70977c9504192d1a2bff5a0733  tools/gate_dump
651ac9041af8e6b5ebd331d53163244c0a27d36d1433f0f15cac1f28c5f2e82c  /tmp/corpus/ntdll_26100.dll
```

## Explicitly untested / assumptions

- Only **one** raw on-disk corpus image was validated (Windows 11 build 26100).
  Other Windows builds and patch levels are untested; the 100.0% result is not
  cross-build reliability evidence.
- Runtime tests used one VM snapshot. No cross-VM or cross-patch-level matrix.
- The stride model assumes the modal adjacent `Nt*` RVA delta is the primitive
  stride; larger multiples are treated as gaps. Ambiguity is detected and
  rejected, not resolved by evaluating alternative stride models.
- Probe corroboration means the kernel returned the expected status for a
  shaped argument; it is not cryptographic proof of SSN identity.
- Mapper caps: 256 MB image, 512 MB file, 96 sections, minimum 8 `Nt*` stubs.
  Inputs outside these bounds are rejected deterministically.
- Synthetic mapped-image tests exercise the mapper/validator only; they are
  not corpus validation.
- Anti-debug, stealth and evasion behavior was not re-audited in Round 4; the
  scope was PE layout correctness, safe mapping, independent comparison,
  stride edge cases, and documentation.

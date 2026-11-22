# Corpus

Place pristine **raw on-disk** `ntdll.dll` images here for validation with
`tools/validate_corpus.py`.

The validator also accepts an already-mapped image, but a synthetic
mapped-image test is a mapper/validator unit test, not corpus validation.
Corpus validation means running the tool on real ntdll files from Windows
builds.

## Validated images

| File | Windows version | Build | Input SHA-256 | Nt* exports | Clean stubs | Comparable | Correct | Mismatches |
|---|---|---|---|---|---|---|---|---|
| ntdll_26100.dll | Windows 11 Pro | 26100 | `651ac9041af8e6b5ebd331d53163244c0a27d36d1433f0f15cac1f28c5f2e82c` | 495 | 489 | 489 | 489 | 0 |

Mapped-image SHA-256:
`4ecb0110ecf52f319bf26887c7b152ca47f30748eb600516a4dbf1006fa662fa`

`tools/gate_dump` version 4.0.0, layout `raw`, stride 32, base 0,
`base_prov=CONSENSUS`, 490 entries, 489 anchors.

## Notes

- The input is a raw on-disk PE: `.pdata`, `.00cfg`, `.mrdata`, `.rsrc` and
  `.reloc` have `PointerToRawData != VirtualAddress`. The mapper copies headers
  and sections to their RVAs before `gate_build()` interprets RVAs; the old
  raw-buffer path was only accidentally correct on builds where every
  export-relevant section was identity-laid-out.
- 5 Nt* names are present in the export table but their RVAs contain no
  syscall stub. `gate_build()` skips them; they are reported as oracle-only,
  not counted as correct, and do not fail validation.
- 1 C entry has a syscall stub but no standard `4c 8b d1 b8 <imm32>` immediate.
  It is matched by name and RVA and reported as no-ground-truth.
- 0 C-only entries and 0 RVA mismatches.
- This is one Windows build. It is not cross-build reliability evidence;
  other builds remain untested.

## Running validation

```
make gate_dump
python3 tools/validate_corpus.py tools/corpus/ntdll_26100.dll --json result.json
# or against all DLLs in this directory:
python3 tools/validate_corpus.py --corpus tools/corpus/
```

The validator exits nonzero on mismatches, parse/mapper errors, mapped-image
hash disagreement, C-only entries, RVA mismatches, or zero meaningful
comparisons. The JSON output contains the input SHA-256, C tool version,
independent image SHA-256, and a per-entry audit record for every mismatch.

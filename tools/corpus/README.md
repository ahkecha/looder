# Corpus

Place pristine **raw on-disk** `ntdll.dll` images here for validation with
`tools/validate_corpus.py`.

The validator also accepts an already-mapped image, but a synthetic
mapped-image test is a mapper/validator unit test, not corpus validation.
Corpus validation means running the tool on real ntdll files from Windows
builds.

## Validated images

| File | Windows version | Build | Input SHA-256 | Entries | Anchors | Comparable | Correct | Mismatches | Stride |
|---|---|---|---|---|---|---|---|---|---|
| ntdll_17763.dll | Windows 10 1809 / Server 2019 | 17763 | `645453bde93467f7ddcc438535fec527a66326e0777a91385537b7f340f6af37` | 464 | 463 | 463 | 463 | 0 | 32 |
| ntdll_19041.dll | Windows 10 2004 | 19041 | `96edaf03c5c54e5e0f8892a4944020dc1d4ca8edeb8de3fa1dabf02c61812dda` | 471 | 470 | 470 | 470 | 0 | 32 |
| ntdll_22621.dll | Windows 11 22H2 | 22621 | `1844a0b4abd3051e21c5dd7ecd9b076b3a7e9f0cab810c6dc5a67a12581ad93b` | 486 | 485 | 485 | 485 | 0 | 32 |
| ntdll_26100.dll | Windows 11 24H2 / Server 2025 | 26100 | `651ac9041af8e6b5ebd331d53163244c0a27d36d1433f0f15cac1f28c5f2e82c` | 490 | 489 | 489 | 489 | 0 | 32 |

All four images: 1,707 comparable entries, 1,707 correct (100.0%), 0 mismatches.

Mapped-image SHA-256s:

| Build | Mapped-image SHA-256 |
|---|---|
| 17763 | `9e54ea587edc24877d61db757c34fede2fa77e818f36470394b505ce9878ddaa` |
| 19041 | `4b9a8255f7c19d93a56d384297794f23d4db10b19dc0f4043c83bca007371cbf` |
| 22621 | `c1fd6982fc739f6f37278c737bf653b33a66c3cd9f562ab2bf8107e719727cad` |
| 26100 | `4ecb0110ecf52f319bf26887c7b152ca47f30748eb600516a4dbf1006fa662fa` |

All four images use `base_prov=CONSENSUS`, `base=0`, `stride=32`.
`tools/gate_dump` version 4.0.0, layout `raw`.

## Notes

- The input is a raw on-disk PE: `.pdata`, `.00cfg`, `.mrdata`, `.rsrc` and
  `.reloc` have `PointerToRawData != VirtualAddress`. The mapper copies headers
  and sections to their RVAs before `gate_build()` interprets RVAs; the old
  raw-buffer path was only accidentally correct on builds where every
  export-relevant section was identity-laid-out.
- 5 Nt* names are present in the export table but their RVAs contain no
  syscall stub. `gate_build()` skips them; they are reported as oracle-only,
  not counted as correct, and do not fail validation.
- 1 C entry per image has a syscall stub but no standard `4c 8b d1 b8 <imm32>`
  immediate. It is matched by name and RVA and reported as no-ground-truth.
- 0 C-only entries and 0 RVA mismatches across all images.
- These four images span Windows 10 1809 (2018) through Windows 11 24H2 (2024).
  All use stride=32. Builds predating 17763 and ARM64 builds are untested.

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

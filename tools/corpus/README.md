# Corpus

Place pristine `ntdll.dll` images here for validation with `tools/validate_corpus.py`.

## Validated images

| File | Windows version | Build | SHA-256 | Nt* exports | Clean stubs | Accuracy |
|---|---|---|---|---|---|---|
| ntdll_26100.dll | Windows 11 Pro | 26100 | `651ac904...` | 495 | 489 | **100.0%** |

## Notes

- 5 names present in the oracle but not in the C output: these are exports
  whose RVAs the oracle maps to files but which gate_build filters (forwarded
  exports, duplicate RVAs, or non-syscall stubs).
- 1 entry has no ground truth: one stub whose immediate does not follow the
  standard `4c 8b d1 b8 <imm32> 0f 05 c3` pattern (likely a non-syscall Nt
  export or a thunk).
- The C implementation returns 490 entries; oracle finds 495 unique RVAs in
  the Nt* namespace (5 are filtered by gate_build as expected).

## Running validation

```
make gate_dump
python3 tools/validate_corpus.py tools/corpus/ntdll_26100.dll
# or against all DLLs in this directory:
python3 tools/validate_corpus.py --corpus tools/corpus/
```

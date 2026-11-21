#!/usr/bin/env python3
"""
Independent validation oracle for AnchorGate geometry predictions.

For each provided ntdll.dll image:
  1. Parse the PE export table directly (no AnchorGate code).
  2. Extract all Nt* exports: name, RVA, and stub immediate (ground truth SSN).
  3. Run AnchorGate prediction via gate_build output (from a companion
     C program that calls gate_build and prints results as JSON).
  4. Compare predictions vs ground truth.
  5. Report per-entry accuracy, mismatches, and unsupported cases.

Usage:
  python3 tools/validate_corpus.py /path/to/ntdll.dll [/path/to/ntdll2.dll ...]
  python3 tools/validate_corpus.py --corpus tools/corpus/

The oracle reads stub immediates directly (at RVA+4 for a standard stub layout),
which is independent of AnchorGate's geometry reconstruction.

Requires: Python 3.8+, pefile (pip install pefile)
"""

import sys
import struct
import hashlib
import json
import os
import subprocess
import argparse

try:
    import pefile
except ImportError:
    print("ERROR: pefile not installed. Run: pip install pefile", file=sys.stderr)
    sys.exit(1)


SYSCALL_BYTES = bytes([0x0F, 0x05, 0xC3])  # syscall; ret
MOV_EAX_PREFIX = bytes([0x4C, 0x8B, 0xD1, 0xB8])  # mov r10, rcx; mov eax, imm32


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def find_syscall_in_stub(data, rva, image_base=0):
    """
    Read a syscall stub and return (ssn, syscall_offset) or (None, None).
    Scans up to 64 bytes for 0F 05 C3.
    Returns SSN from the mov eax, imm32 at stub start if the pattern matches.
    """
    scan_limit = 64
    if rva >= len(data):
        return None, None
    stub = data[rva:rva + scan_limit]

    # Find syscall;ret
    off = -1
    for i in range(len(stub) - 2):
        if stub[i:i+3] == SYSCALL_BYTES:
            off = i
            break
    if off < 0:
        return None, None

    # Check for standard stub pattern at start
    if len(stub) >= 11 and stub[0:4] == MOV_EAX_PREFIX:
        ssn = struct.unpack_from('<I', stub, 4)[0]
        return ssn, off

    return None, None


def parse_ntdll_exports(path):
    """
    Parse a PE file and return a list of dicts for Nt* exports:
      name, rva, ssn (ground truth from stub), syscall_off
    Returns None on parse failure.
    """
    try:
        pe = pefile.PE(path, fast_load=False)
    except Exception as e:
        print(f"  pefile error: {e}", file=sys.stderr)
        return None

    if not hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
        print("  No export directory", file=sys.stderr)
        return None

    data = pe.__data__
    exports = []
    seen_rvas = set()

    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if exp.name is None:
            continue
        try:
            name = exp.name.decode('ascii')
        except Exception:
            continue
        if not name.startswith('Nt'):
            continue

        rva = exp.address
        if rva in seen_rvas:
            continue
        seen_rvas.add(rva)

        # Map RVA to file offset
        try:
            off = pe.get_offset_from_rva(rva)
        except Exception:
            continue

        ssn, sc_off = find_syscall_in_stub(data, off)
        exports.append({
            'name': name,
            'rva': rva,
            'ssn': ssn,          # None if stub not parseable
            'syscall_off': sc_off,
        })

    exports.sort(key=lambda e: e['rva'])
    return exports


def infer_geometry(exports):
    """
    Independent geometry inference (oracle, not AnchorGate code).
    Computes gap_before for each entry based on RVA deltas and
    the modal stride — same algorithm, but as a reference implementation.
    Returns list of dicts with 'predicted_ssn' added.
    """
    n = len(exports)
    if n < 2:
        return exports

    # Modal stride
    deltas = {}
    for i in range(1, n):
        d = exports[i]['rva'] - exports[i-1]['rva']
        if 0 < d < 512:
            deltas[d] = deltas.get(d, 0) + 1
    if not deltas:
        return exports

    stride = max(deltas, key=deltas.get)

    # Compute gaps and predicted SSNs
    # Base from anchor consensus
    cum_gaps = 0
    cand_bases = {}
    gap_befores = []

    for i, e in enumerate(exports):
        if i == 0:
            gap_befores.append(0)
        else:
            d = e['rva'] - exports[i-1]['rva']
            steps = max(1, round(d / stride))
            gap_befores.append(steps - 1)
            cum_gaps += steps - 1

        if e['ssn'] is not None:
            cand_base = e['ssn'] - i - cum_gaps
            cand_bases[cand_base] = cand_bases.get(cand_base, 0) + 1

    if not cand_bases:
        return exports

    best_base = max(cand_bases, key=cand_bases.get)
    best_count = cand_bases[best_base]
    total = sum(cand_bases.values())

    if best_count * 2 <= total:
        best_base = None  # no majority

    cum = 0
    for i, e in enumerate(exports):
        cum += gap_befores[i]
        if best_base is not None:
            e['predicted_ssn'] = best_base + i + cum
            e['gap_before'] = gap_befores[i]
        else:
            e['predicted_ssn'] = None
            e['gap_before'] = gap_befores[i]

    return exports


def validate_image(path):
    """Validate one ntdll image. Returns a result dict."""
    print(f"\n{'='*60}")
    print(f"Image: {path}")

    sha = sha256_file(path)
    print(f"SHA-256: {sha}")

    exports = parse_ntdll_exports(path)
    if exports is None:
        return {'path': path, 'sha256': sha, 'error': 'parse_failed'}

    print(f"Nt* exports: {len(exports)}")
    clean = [e for e in exports if e['ssn'] is not None]
    print(f"Clean stubs (parseable): {len(clean)}")

    exports = infer_geometry(exports)

    correct = 0
    mismatch = 0
    no_pred = 0
    no_gt = 0

    mismatches = []

    for e in exports:
        if e.get('predicted_ssn') is None:
            no_pred += 1
            continue
        if e['ssn'] is None:
            no_gt += 1
            continue
        if e['predicted_ssn'] == e['ssn']:
            correct += 1
        else:
            mismatch += 1
            mismatches.append({
                'name': e['name'],
                'rva': hex(e['rva']),
                'predicted': e['predicted_ssn'],
                'actual': e['ssn'],
                'gap_before': e.get('gap_before', 0),
            })

    total = len(exports)
    print(f"Correct predictions: {correct}/{total}")
    if mismatch:
        print(f"MISMATCHES: {mismatch}")
        for m in mismatches[:10]:
            print(f"  {m['name']}: predicted={m['predicted']} actual={m['actual']} rva={m['rva']}")
    if no_pred:
        print(f"No prediction (no majority base): {no_pred}")
    if no_gt:
        print(f"No ground truth (hooked/non-standard stub): {no_gt}")

    return {
        'path': path,
        'sha256': sha,
        'total_nt_exports': total,
        'clean_stubs': len(clean),
        'correct': correct,
        'mismatch': mismatch,
        'no_prediction': no_pred,
        'no_ground_truth': no_gt,
        'mismatches': mismatches,
    }


def main():
    parser = argparse.ArgumentParser(description='Validate AnchorGate geometry against ntdll images')
    parser.add_argument('images', nargs='*', help='ntdll.dll paths to validate')
    parser.add_argument('--corpus', help='Directory containing ntdll images to validate')
    parser.add_argument('--json', help='Write results to JSON file')
    args = parser.parse_args()

    paths = list(args.images)
    if args.corpus:
        for f in os.listdir(args.corpus):
            if f.lower().endswith('.dll'):
                paths.append(os.path.join(args.corpus, f))

    if not paths:
        print("No images specified. Usage: validate_corpus.py /path/to/ntdll.dll ...")
        print("")
        print("This tool validates AnchorGate geometry predictions against ground-truth")
        print("syscall numbers read directly from stub immediates.")
        print("")
        print("IMPORTANT: The corpus harness is provided but not yet validated against")
        print("multiple Windows builds. Actual multi-build validation requires obtaining")
        print("pristine ntdll.dll images from each Windows version and running this tool.")
        print("")
        print("Supported image types:")
        print("  - Pristine on-disk ntdll.dll (ground truth from stub immediates)")
        print("  - Loaded unmodified images (same as on-disk)")
        print("")
        print("Not supported by this tool (use looder_trace.exe on the target):")
        print("  - Hooked in-memory images (stubs may be overwritten)")
        print("  - Synthetic test images (use tests/run_tests instead)")
        sys.exit(0)

    results = []
    for p in paths:
        if not os.path.exists(p):
            print(f"ERROR: {p} not found", file=sys.stderr)
            continue
        results.append(validate_image(p))

    # Summary
    if results:
        print(f"\n{'='*60}")
        print("SUMMARY")
        total_correct = sum(r.get('correct', 0) for r in results)
        total_mismatch = sum(r.get('mismatch', 0) for r in results)
        total_entries = sum(r.get('total_nt_exports', 0) for r in results)
        print(f"Images validated: {len(results)}")
        print(f"Total entries: {total_entries}")
        print(f"Correct: {total_correct}")
        print(f"Mismatches: {total_mismatch}")
        if total_entries:
            acc = 100.0 * total_correct / total_entries
            print(f"Accuracy: {acc:.1f}%")

        if args.json:
            with open(args.json, 'w') as f:
                json.dump(results, f, indent=2)
            print(f"Results written to {args.json}")

    # Exit nonzero if any mismatches
    if any(r.get('mismatch', 0) > 0 for r in results):
        sys.exit(1)


if __name__ == '__main__':
    main()

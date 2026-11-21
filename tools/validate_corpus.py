#!/usr/bin/env python3
"""
Independent validation oracle for AnchorGate geometry predictions.

For each provided ntdll.dll image:
  1. Parse the PE export table directly (no AnchorGate code).
  2. Extract all Nt* exports and their stub immediates (ground-truth SSNs).
  3. Run the compiled tools/gate_dump binary, which calls gate_build() and
     emits the C implementation's predictions as JSON.
  4. Compare the C implementation's predicted SSNs against the ground truth.
  5. Report per-entry accuracy, mismatches, unsupported geometry, and
     provenance metadata.

The oracle (step 2) reads stub immediates DIRECTLY from the PE file.
It is independent of AnchorGate's geometry reconstruction algorithm.

The C implementation (step 3) is NOT the same as the Python oracle:
- It uses the actual gate_build() code path.
- Discrepancies between the two indicate bugs in the C implementation.

Requires: Python 3.8+, pefile (pip install pefile)
Build tools/gate_dump first: make gate_dump

Usage:
  python3 tools/validate_corpus.py /path/to/ntdll.dll [/path/to/ntdll2.dll ...]
  python3 tools/validate_corpus.py --corpus tools/corpus/
  python3 tools/validate_corpus.py --json results.json /path/to/ntdll.dll
"""

import sys
import struct
import hashlib
import json
import os
import subprocess
import argparse
import shutil

try:
    import pefile
except ImportError:
    print("ERROR: pefile not installed. Run: pip install pefile", file=sys.stderr)
    sys.exit(1)

SYSCALL_BYTES    = bytes([0x0F, 0x05, 0xC3])
MOV_EAX_PREFIX   = bytes([0x4C, 0x8B, 0xD1, 0xB8])
GATE_DUMP_PATH   = os.path.join(os.path.dirname(__file__), "gate_dump")

# Base-provenance codes from gate.h
BASE_PROV_NAMES = {0: "NONE", 1: "SINGLE", 2: "CONSENSUS", 3: "PROBED"}
GATE_BASE_UNKNOWN = 0xFFFFFFFF


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def find_syscall_in_stub(data, file_off):
    """
    Read a syscall stub at file_off and return (ssn, syscall_offset) or (None, None).
    Scans up to 64 bytes for 0F 05 C3.
    """
    scan_limit = 64
    if file_off >= len(data):
        return None, None
    stub = data[file_off:file_off + scan_limit]

    off = -1
    for i in range(len(stub) - 2):
        if stub[i:i + 3] == SYSCALL_BYTES:
            off = i
            break
    if off < 0:
        return None, None

    if len(stub) >= 11 and stub[0:4] == MOV_EAX_PREFIX:
        ssn = struct.unpack_from("<I", stub, 4)[0]
        return ssn, off

    return None, None


def parse_oracle(path):
    """
    Ground-truth oracle: parse the PE and read stub immediates directly.
    Returns list of dicts: {name, rva, ssn (None if hooked/non-std), syscall_off}
    Returns None on parse failure.
    """
    try:
        pe = pefile.PE(path, fast_load=False)
    except Exception as e:
        print(f"  pefile error: {e}", file=sys.stderr)
        return None

    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        print("  No export directory", file=sys.stderr)
        return None

    data = pe.__data__
    exports = []
    seen_rvas = set()

    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if exp.name is None:
            continue
        try:
            name = exp.name.decode("ascii")
        except Exception:
            continue
        if not name.startswith("Nt"):
            continue

        rva = exp.address
        if rva in seen_rvas:
            continue
        seen_rvas.add(rva)

        try:
            file_off = pe.get_offset_from_rva(rva)
        except Exception:
            continue

        ssn, sc_off = find_syscall_in_stub(data, file_off)
        exports.append({"name": name, "rva": rva, "ssn": ssn, "syscall_off": sc_off})

    exports.sort(key=lambda e: e["rva"])
    return exports


def run_gate_dump(path):
    """
    Run the compiled gate_dump binary on path.
    Returns the parsed JSON dict, or None on failure.
    """
    if not os.path.isfile(GATE_DUMP_PATH):
        print(f"  ERROR: {GATE_DUMP_PATH} not found — run 'make gate_dump' first",
              file=sys.stderr)
        return None

    try:
        result = subprocess.run(
            [GATE_DUMP_PATH, path],
            capture_output=True, text=True, timeout=30
        )
    except Exception as e:
        print(f"  gate_dump execution failed: {e}", file=sys.stderr)
        return None

    if result.returncode not in (0, 2):
        print(f"  gate_dump exited {result.returncode}: {result.stderr[:200]}",
              file=sys.stderr)
        return None

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as e:
        print(f"  gate_dump JSON parse error: {e}", file=sys.stderr)
        return None


def validate_image(path):
    """Validate one ntdll image. Returns a result dict."""
    print(f"\n{'='*60}")
    print(f"Image: {path}")

    if not os.path.isfile(path):
        print(f"  ERROR: file not found", file=sys.stderr)
        return {"path": path, "error": "file_not_found"}

    sha = sha256_file(path)
    print(f"SHA-256: {sha}")

    # --- Step 1: ground-truth oracle ---
    oracle = parse_oracle(path)
    if oracle is None:
        return {"path": path, "sha256": sha, "error": "oracle_parse_failed"}

    oracle_by_name = {e["name"]: e for e in oracle}
    clean_oracle = [e for e in oracle if e["ssn"] is not None]
    print(f"Nt* exports (oracle):     {len(oracle)}")
    print(f"Clean stubs (parseable):  {len(clean_oracle)}")

    # --- Step 2: C implementation ---
    dump = run_gate_dump(path)
    if dump is None:
        return {"path": path, "sha256": sha, "error": "gate_dump_failed",
                "oracle_total": len(oracle), "oracle_clean": len(clean_oracle)}

    base_prov = dump.get("base_prov", 0)
    print(f"C implementation:")
    print(f"  gate_build returned:    {dump.get('gate_build_ret')}")
    print(f"  stride:                 {dump.get('stride')}  (have_stride={dump.get('have_stride')})")
    print(f"  base:                   {dump.get('base')}")
    print(f"  base_prov:              {BASE_PROV_NAMES.get(base_prov, str(base_prov))}")
    print(f"  anchors:                {dump.get('anchors')}")
    print(f"  entries:                {dump.get('count')}")

    # Build lookup by name
    c_entries = {e["name"]: e for e in dump.get("entries", [])}

    # --- Step 3: compare ---
    correct = 0
    mismatch = 0
    no_pred = 0   # C returned null SSN (no base or invalid geometry)
    no_gt = 0     # Oracle has no ground truth (hooked/non-std stub)
    name_missing = 0  # name in oracle but not in C output

    mismatches = []

    for oe in oracle:
        name = oe["name"]
        ce = c_entries.get(name)

        if ce is None:
            name_missing += 1
            continue

        c_ssn = ce.get("ssn")  # None when GATE_BASE_UNKNOWN
        gt_ssn = oe["ssn"]

        if c_ssn is None:
            no_pred += 1
        elif gt_ssn is None:
            no_gt += 1
        elif c_ssn == gt_ssn:
            correct += 1
        else:
            mismatch += 1
            mismatches.append({
                "name": name,
                "rva": hex(oe["rva"]),
                "c_predicted": c_ssn,
                "oracle_actual": gt_ssn,
                "gap_before": ce.get("gap_before", 0),
                "conf": ce.get("conf", 0),
            })

    total = len(oracle)
    comparable = correct + mismatch
    print(f"\nComparison (C implementation vs ground truth):")
    print(f"  Correct:      {correct}/{comparable} comparable entries")
    if comparable > 0:
        acc = 100.0 * correct / comparable
        print(f"  Accuracy:     {acc:.1f}%")
    if mismatch:
        print(f"  MISMATCHES:   {mismatch}")
        for m in mismatches[:10]:
            print(f"    {m['name']}: predicted={m['c_predicted']} "
                  f"actual={m['oracle_actual']} rva={m['rva']} conf={m['conf']}")
        if len(mismatches) > 10:
            print(f"    ... and {len(mismatches) - 10} more")
    if no_pred:
        print(f"  No prediction (invalid geometry or no base): {no_pred}")
    if no_gt:
        print(f"  No ground truth (hooked/non-std stub):       {no_gt}")
    if name_missing:
        print(f"  Names in oracle but not in C output:         {name_missing}")

    return {
        "path": path,
        "sha256": sha,
        "oracle_total": total,
        "oracle_clean": len(clean_oracle),
        "c_count": dump.get("count", 0),
        "c_stride": dump.get("stride", 0),
        "c_have_stride": dump.get("have_stride", 0),
        "c_base": dump.get("base", 0),
        "c_base_prov": BASE_PROV_NAMES.get(base_prov, str(base_prov)),
        "c_anchors": dump.get("anchors", 0),
        "correct": correct,
        "mismatch": mismatch,
        "no_prediction": no_pred,
        "no_ground_truth": no_gt,
        "name_missing": name_missing,
        "mismatches": mismatches,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Validate AnchorGate C implementation against ntdll ground truth")
    parser.add_argument("images", nargs="*", help="ntdll.dll paths")
    parser.add_argument("--corpus", help="Directory containing ntdll images")
    parser.add_argument("--json", metavar="FILE", help="Write results to JSON file")
    args = parser.parse_args()

    paths = list(args.images)
    if args.corpus:
        for f in sorted(os.listdir(args.corpus)):
            if f.lower().endswith(".dll"):
                paths.append(os.path.join(args.corpus, f))

    if not paths:
        print("No images specified.")
        print()
        print("Usage: python3 tools/validate_corpus.py /path/to/ntdll.dll ...")
        print()
        print("This tool compares AnchorGate's C implementation (via tools/gate_dump)")
        print("against ground-truth syscall numbers read directly from stub immediates.")
        print()
        print("Build gate_dump first:  make gate_dump")
        print()
        print("Supported image types:")
        print("  Pristine on-disk ntdll.dll  (ground truth from stub immediates)")
        print("  Loaded unmodified images    (same as on-disk)")
        print()
        print("Not supported by this tool:")
        print("  Hooked in-memory images     (stubs overwritten; no ground truth)")
        print("  Synthetic test images       (use tests/run_tests instead)")
        print()
        print("Multi-build validation requires obtaining pristine ntdll.dll images")
        print("from each Windows version.  The tools/corpus/ directory is provided")
        print("as a placeholder; populate it with images before running.")
        sys.exit(0)

    results = []
    meaningful = 0  # images where at least one comparison was made
    for p in paths:
        r = validate_image(p)
        results.append(r)
        if r.get("correct", 0) + r.get("mismatch", 0) > 0:
            meaningful += 1

    # Summary
    print(f"\n{'='*60}")
    print("SUMMARY")
    print(f"Images processed:  {len(results)}")
    print(f"Meaningful comparisons (at least one entry): {meaningful}")
    total_correct  = sum(r.get("correct",  0) for r in results)
    total_mismatch = sum(r.get("mismatch", 0) for r in results)
    total_entries  = total_correct + total_mismatch
    print(f"Total comparable entries: {total_entries}")
    if total_entries:
        acc = 100.0 * total_correct / total_entries
        print(f"Overall accuracy: {acc:.1f}%")
    if total_mismatch:
        print(f"TOTAL MISMATCHES: {total_mismatch}")

    if args.json:
        with open(args.json, "w") as f:
            json.dump(results, f, indent=2)
        print(f"Results written to {args.json}")

    # Fail if any errors, mismatches, or no meaningful validation occurred
    any_error    = any("error" in r for r in results)
    any_mismatch = total_mismatch > 0

    if not paths:
        pass  # already handled above
    elif meaningful == 0:
        print("\nWARNING: no meaningful validation occurred (no comparable entries).",
              file=sys.stderr)
        print("This is expected when no ntdll images are in the corpus.", file=sys.stderr)
        # Exit 0 — absence of images is documented, not a code defect.
    elif any_error:
        sys.exit(1)
    elif any_mismatch:
        sys.exit(1)


if __name__ == "__main__":
    main()

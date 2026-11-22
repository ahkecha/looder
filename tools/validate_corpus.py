#!/usr/bin/env python3
"""
Independent validation oracle for AnchorGate geometry predictions.

This tool is deliberately separate from the C implementation:

  * It parses the PE and rebuilds the image layout in Python, using pefile
    only for header/section parsing and its own bounds checks for everything
    it reads.
  * It extracts ground-truth SSNs from stub immediates at RVAs in that
    reconstructed image.  It never calls gate_build() or any other AnchorGate
    code.
  * It runs the compiled tools/gate_dump binary, which is the unchanged
    gate_build() path, and compares the two.

Inputs may be raw on-disk PE files or already-mapped images.  A test that
feeds a synthetic mapped image is a mapper/validator unit test, not corpus
validation: corpus validation means running this tool on real ntdll.dll
files obtained from Windows builds.

Requires: Python 3.8+, pefile (pip install pefile)
Build tools/gate_dump first: make gate_dump

Usage:
  python3 tools/validate_corpus.py /path/to/ntdll.dll [/path/to/ntdll2.dll ...]
  python3 tools/validate_corpus.py --corpus tools/corpus/
  python3 tools/validate_corpus.py --json results.json /path/to/ntdll.dll

Exit status:
  0  every image validated, at least one numeric comparison, no mismatch,
     no enumeration divergence, no parse/mapper/hash error
  1  any of the above failed, or no images were supplied
"""

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys

try:
    import pefile
except ImportError:
    print("ERROR: pefile not installed. Run: pip install pefile", file=sys.stderr)
    sys.exit(1)

VALIDATOR_VERSION = "4.0.0"

SYSCALL_BYTES = b"\x0f\x05\xc3"
MOV_EAX_PREFIX = b"\x4c\x8b\xd1\xb8"

GATE_DUMP_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "gate_dump")

PE_MAP_MAX_IMAGE = 256 * 1024 * 1024
PE_MAP_MAX_FILE = 512 * 1024 * 1024
PE_MAP_MAX_SECTIONS = 96
PE_MAP_MIN_NT_STUBS = 8
PE_MAP_SCAN = 64

BASE_PROV_NAMES = {0: "NONE", 1: "SINGLE", 2: "CONSENSUS", 3: "PROBED"}


class ValidationError(Exception):
    """A structural problem that prevents a trustworthy comparison."""


# ---------------------------------------------------------------------------
# Bounded reads
# ---------------------------------------------------------------------------

def read_u16(buf, off):
    if off < 0 or off + 2 > len(buf):
        raise ValidationError(f"u16 read out of bounds at 0x{off:x}")
    return struct.unpack_from("<H", buf, off)[0]


def read_u32(buf, off):
    if off < 0 or off + 4 > len(buf):
        raise ValidationError(f"u32 read out of bounds at 0x{off:x}")
    return struct.unpack_from("<I", buf, off)[0]


def read_cstr(buf, off):
    """Return the NUL-terminated bytes at off, including the NUL, or None."""
    if off < 0 or off >= len(buf):
        return None
    end = buf.find(b"\x00", off)
    if end < 0:
        return None
    return bytes(buf[off:end + 1])


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# PE geometry (independent of the C mapper)
# ---------------------------------------------------------------------------

def parse_geometry(path):
    """Read the file and validate enough PE structure to map it safely."""
    with open(path, "rb") as f:
        data = f.read()

    if not data:
        raise ValidationError("empty file")
    if len(data) > PE_MAP_MAX_FILE:
        raise ValidationError(
            f"file too large ({len(data)} bytes, max {PE_MAP_MAX_FILE})")

    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as exc:
        raise ValidationError(f"pefile could not parse the image: {exc}")

    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        raise ValidationError("not a PE32+ image (optional header magic != 0x20B)")

    e_lfanew = pe.DOS_HEADER.e_lfanew
    if e_lfanew < 0x40 or e_lfanew > 0x10000:
        raise ValidationError(f"implausible e_lfanew 0x{e_lfanew:x}")

    nsec = pe.FILE_HEADER.NumberOfSections
    if nsec < 1 or nsec > PE_MAP_MAX_SECTIONS:
        raise ValidationError(f"unsupported section count {nsec}")
    if len(pe.sections) != nsec:
        raise ValidationError(
            f"section table declares {nsec} sections but pefile read "
            f"{len(pe.sections)}")
    if pe.OPTIONAL_HEADER.NumberOfRvaAndSizes < 1:
        raise ValidationError("optional header declares no data directories")

    opt_size = pe.FILE_HEADER.SizeOfOptionalHeader
    sec_table = e_lfanew + 4 + 20 + opt_size
    sec_end = sec_table + nsec * 40
    if opt_size < 120:
        raise ValidationError(f"undersized optional header ({opt_size} bytes)")
    if sec_end > len(data):
        raise ValidationError("section table extends past EOF")

    size_image = pe.OPTIONAL_HEADER.SizeOfImage
    size_headers = pe.OPTIONAL_HEADER.SizeOfHeaders
    if size_image == 0 or size_image > PE_MAP_MAX_IMAGE:
        raise ValidationError(f"unsupported SizeOfImage 0x{size_image:x}")
    if size_headers == 0 or size_headers > size_image:
        raise ValidationError(f"invalid SizeOfHeaders 0x{size_headers:x}")
    if size_headers > len(data):
        raise ValidationError("SizeOfHeaders extends past EOF")
    if sec_end > size_headers:
        raise ValidationError("section table extends past SizeOfHeaders")

    try:
        exp = pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]
    except (IndexError, AttributeError):
        raise ValidationError("export data directory is absent")

    export_rva = exp.VirtualAddress
    export_size = exp.Size
    if export_rva == 0:
        raise ValidationError("image has no export directory")
    if export_size < 40:
        raise ValidationError(f"export directory is too small (0x{export_size:x})")
    if export_rva + export_size > size_image:
        raise ValidationError("export directory extends past SizeOfImage")

    sections = []
    raw_ok = True
    all_identity = True
    for i, s in enumerate(pe.sections):
        va = s.VirtualAddress
        vsize = s.Misc_VirtualSize
        raw = s.PointerToRawData
        raw_size = s.SizeOfRawData
        span = max(vsize, raw_size)

        if span:
            if va < size_headers:
                raise ValidationError(
                    f"section {i} overlaps the header region")
            if va + span > size_image:
                raise ValidationError(
                    f"section {i} virtual range extends past SizeOfImage")
            if raw_size and raw + raw_size > len(data):
                raw_ok = False

        if raw_size and raw != va:
            all_identity = False

        sections.append({
            "name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
            "va": va,
            "vsize": vsize,
            "raw": raw,
            "raw_size": raw_size,
            "span": span,
        })

    # Reject overlapping virtual ranges deterministically.
    for i in range(len(sections)):
        a = sections[i]
        if not a["span"]:
            continue
        for j in range(i + 1, len(sections)):
            b = sections[j]
            if not b["span"]:
                continue
            if a["va"] < b["va"] + b["span"] and b["va"] < a["va"] + a["span"]:
                raise ValidationError(
                    f"sections {i} and {j} overlap in the virtual image")

    return {
        "data": data,
        "size_image": size_image,
        "size_headers": size_headers,
        "sections": sections,
        "raw_ok": raw_ok,
        "image_ok": len(data) >= size_image,
        "all_identity": all_identity,
        "export_rva": export_rva,
        "export_size": export_size,
    }


# ---------------------------------------------------------------------------
# Independent image reconstruction
# ---------------------------------------------------------------------------

def build_raw_image(geo):
    img = bytearray(geo["size_image"])
    data = geo["data"]
    img[:geo["size_headers"]] = data[:geo["size_headers"]]
    for s in geo["sections"]:
        if not s["raw_size"]:
            continue
        img[s["va"]:s["va"] + s["raw_size"]] = \
            data[s["raw"]:s["raw"] + s["raw_size"]]
    return bytes(img)


def build_image_copy(geo):
    img = bytearray(geo["size_image"])
    n = min(len(geo["data"]), geo["size_image"])
    img[:n] = geo["data"][:n]
    return bytes(img)


def parse_export(image, geo):
    er = geo["export_rva"]
    size = geo["size_image"]
    if er + 40 > size:
        raise ValidationError("export directory is truncated")
    (name_rva, base, nfunc, nnames,
     fa, fn, fo) = struct.unpack_from("<IIIIIII", image, er + 12)

    if nfunc > 65536 or nnames > 65536:
        raise ValidationError(
            f"implausible export counts (functions={nfunc}, names={nnames})")
    if fa + nfunc * 4 > size:
        raise ValidationError("AddressOfFunctions extends past SizeOfImage")
    if fn + nnames * 4 > size:
        raise ValidationError("AddressOfNames extends past SizeOfImage")
    if fo + nnames * 2 > size:
        raise ValidationError("AddressOfNameOrdinals extends past SizeOfImage")

    return {
        "name_rva": name_rva,
        "base": base,
        "nfunc": nfunc,
        "nnames": nnames,
        "fa": fa,
        "fn": fn,
        "fo": fo,
    }


def probe_export_score(image, geo):
    """Count Nt* exports with a syscall; return 0 if the export table is bad."""
    try:
        ed = parse_export(image, geo)
    except ValidationError:
        return 0

    er = geo["export_rva"]
    es = geo["export_size"]
    size = geo["size_image"]
    score = 0

    for i in range(ed["nnames"]):
        try:
            name_rva = read_u32(image, ed["fn"] + i * 4)
            ordv = read_u16(image, ed["fo"] + i * 2)
            if ordv >= ed["nfunc"]:
                continue
            rva = read_u32(image, ed["fa"] + ordv * 4)
        except ValidationError:
            continue

        if not rva or rva >= size:
            continue
        if er <= rva < er + es:
            continue

        name = read_cstr(image, name_rva)
        if not name or not name.startswith(b"Nt"):
            continue

        stub = image[rva:min(rva + PE_MAP_SCAN, size)]
        if SYSCALL_BYTES in stub:
            score += 1

    return score


def export_content_equal(a, b, geo):
    """Compare every byte gate_build() reads under two candidate layouts."""
    size = geo["size_image"]
    er = geo["export_rva"]
    es = geo["export_size"]

    if a[:geo["size_headers"]] != b[:geo["size_headers"]]:
        return False
    if a[er:er + es] != b[er:er + es]:
        return False

    try:
        ed = parse_export(a, geo)
    except ValidationError:
        return False

    if a[ed["fa"]:ed["fa"] + ed["nfunc"] * 4] != \
            b[ed["fa"]:ed["fa"] + ed["nfunc"] * 4]:
        return False
    if a[ed["fn"]:ed["fn"] + ed["nnames"] * 4] != \
            b[ed["fn"]:ed["fn"] + ed["nnames"] * 4]:
        return False
    if a[ed["fo"]:ed["fo"] + ed["nnames"] * 2] != \
            b[ed["fo"]:ed["fo"] + ed["nnames"] * 2]:
        return False

    for i in range(ed["nnames"]):
        try:
            name_rva = read_u32(a, ed["fn"] + i * 4)
            ordv = read_u16(a, ed["fo"] + i * 2)
        except ValidationError:
            return False

        na = read_cstr(a, name_rva)
        nb = read_cstr(b, name_rva)
        if na is None or nb is None or na != nb:
            return False

        if not na.startswith(b"Nt"):
            continue
        if ordv >= ed["nfunc"]:
            continue

        try:
            rva = read_u32(a, ed["fa"] + ordv * 4)
        except ValidationError:
            return False
        if not rva or rva >= size:
            continue
        if er <= rva < er + es:
            continue

        length = min(PE_MAP_SCAN, size - rva)
        if a[rva:rva + length] != b[rva:rva + length]:
            return False

    return True


def choose_layout(geo):
    """Return (layout_name, image_bytes), mirroring the C mapper's policy."""
    if geo["all_identity"]:
        if not geo["raw_ok"]:
            raise ValidationError(
                "identity layout but a section raw range extends past EOF")
        # Identity uses the same copy as raw: raw offsets equal RVAs.
        return "identity", build_raw_image(geo)

    raw_ok = geo["raw_ok"]
    image_ok = geo["image_ok"]

    if raw_ok and not image_ok:
        return "raw", build_raw_image(geo)
    if not raw_ok and image_ok:
        return "image", build_image_copy(geo)
    if not raw_ok and not image_ok:
        raise ValidationError("neither raw nor mapped interpretation is usable")

    raw_img = build_raw_image(geo)
    img_img = build_image_copy(geo)
    raw_score = probe_export_score(raw_img, geo)
    img_score = probe_export_score(img_img, geo)

    if raw_score >= PE_MAP_MIN_NT_STUBS and raw_score > img_score:
        return "raw", raw_img
    if img_score >= PE_MAP_MIN_NT_STUBS and img_score > raw_score:
        return "image", img_img

    if (raw_score >= PE_MAP_MIN_NT_STUBS
            and img_score >= PE_MAP_MIN_NT_STUBS
            and raw_score == img_score):
        if not export_content_equal(raw_img, img_img, geo):
            raise ValidationError(
                "both raw and mapped interpretations parse but disagree on "
                "export/stub content (ambiguous layout)")
        if len(geo["data"]) > geo["size_image"]:
            return "raw", raw_img
        return "image", img_img

    raise ValidationError(
        f"ambiguous layout (raw score {raw_score}, image score {img_score})")


# ---------------------------------------------------------------------------
# Independent ground truth
# ---------------------------------------------------------------------------

def extract_oracle(image, geo):
    """Read Nt* export names, RVAs, and stub immediates from the image."""
    ed = parse_export(image, geo)
    size = geo["size_image"]
    er = geo["export_rva"]
    es = geo["export_size"]

    entries = []
    seen_rvas = set()

    for i in range(ed["nnames"]):
        name_rva = read_u32(image, ed["fn"] + i * 4)
        ordv = read_u16(image, ed["fo"] + i * 2)
        if ordv >= ed["nfunc"]:
            continue

        rva = read_u32(image, ed["fa"] + ordv * 4)
        if not rva or rva >= size:
            continue
        if er <= rva < er + es:
            continue  # forwarded export: no stub

        raw_name = read_cstr(image, name_rva)
        if raw_name is None or not raw_name.startswith(b"Nt"):
            continue
        try:
            name = raw_name[:-1].decode("ascii")
        except UnicodeDecodeError:
            continue

        if rva in seen_rvas:
            continue
        seen_rvas.add(rva)

        stub = image[rva:min(rva + PE_MAP_SCAN, size)]
        sc_off = stub.find(SYSCALL_BYTES)
        has_syscall = sc_off >= 0
        ssn = None
        if has_syscall and len(stub) >= 8 and stub[:4] == MOV_EAX_PREFIX:
            ssn = struct.unpack_from("<I", stub, 4)[0]

        entries.append({
            "name": name,
            "rva": rva,
            "ssn": ssn,
            "syscall_off": sc_off if has_syscall else None,
            "has_syscall": has_syscall,
        })

    return entries


# ---------------------------------------------------------------------------
# C implementation invocation
# ---------------------------------------------------------------------------

def run_gate_dump(path):
    if not os.path.isfile(GATE_DUMP_PATH):
        raise ValidationError(
            f"{GATE_DUMP_PATH} not found; run 'make gate_dump' first")

    try:
        proc = subprocess.run(
            [GATE_DUMP_PATH, path],
            capture_output=True, text=True, timeout=60)
    except Exception as exc:
        raise ValidationError(f"could not run gate_dump: {exc}")

    if not proc.stdout.strip():
        raise ValidationError(
            f"gate_dump produced no JSON (exit {proc.returncode}): "
            f"{proc.stderr[:300]}")

    try:
        dump = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"gate_dump JSON parse error: {exc}")

    if proc.returncode not in (0, 2, 3):
        raise ValidationError(
            f"gate_dump exited {proc.returncode}: {proc.stderr[:300]}")

    return proc.returncode, dump


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------

def _entry_key(entry):
    return (entry["name"], int(entry["rva"]))


def _audit_record(oe, ce, image):
    rva = int(oe["rva"])
    stub = image[rva:min(rva + PE_MAP_SCAN, len(image))]
    return {
        "name": oe["name"],
        "rva": rva,
        "rva_hex": f"0x{rva:x}",
        "c_ssn": None if ce is None else ce.get("ssn"),
        "oracle_ssn": oe.get("ssn"),
        "c_conf": None if ce is None else ce.get("conf"),
        "c_own": None if ce is None else ce.get("own"),
        "c_own_ssn": None if ce is None else ce.get("own_ssn"),
        "c_gap_before": None if ce is None else ce.get("gap_before"),
        "c_syscall_off": None if ce is None else ce.get("syscall_off"),
        "oracle_syscall_off": oe.get("syscall_off"),
        "oracle_has_syscall": oe.get("has_syscall"),
        "stub_hex": stub.hex(),
    }


def compare(oracle, dump, image):
    c_entries = dump.get("entries", [])
    if not isinstance(c_entries, list):
        raise ValidationError("gate_dump JSON has no entries list")

    for entry in c_entries:
        if not isinstance(entry, dict) or "name" not in entry or "rva" not in entry:
            raise ValidationError("gate_dump entry is missing name or rva")

    c_by_key = {_entry_key(e): e for e in c_entries}

    correct = 0
    ssn_mismatch = 0
    mismatch = 0
    no_prediction = 0
    no_ground_truth = 0
    c_only = 0
    oracle_only = 0
    rva_mismatch = 0

    mismatches = []
    no_pred_entries = []
    no_gt_entries = []
    c_only_entries = []
    oracle_only_entries = []
    rva_mismatches = []

    used_oracle = set()
    used_c = set()

    for oe in oracle:
        key = _entry_key(oe)
        ce = c_by_key.get(key)

        if ce is None:
            alts = [x for x in c_entries if x["name"] == oe["name"]]
            if alts:
                rva_mismatch += 1
                for alt in alts:
                    used_c.add(_entry_key(alt))
                used_oracle.add(key)
                rva_mismatches.append({
                    "name": oe["name"],
                    "oracle_rva": int(oe["rva"]),
                    "oracle_rva_hex": f"0x{int(oe['rva']):x}",
                    "c_rvas": [int(x["rva"]) for x in alts],
                    "c_rvas_hex": [f"0x{int(x['rva']):x}" for x in alts],
                })
                continue

            oracle_only += 1
            rec = _audit_record(oe, None, image)
            oracle_only_entries.append(rec)
            # A modellable export that C omitted is a real divergence.
            if oe["ssn"] is not None or oe["has_syscall"]:
                mismatches.append({
                    **rec,
                    "kind": "oracle_only_modellable",
                })
                mismatch += 1
            continue

        used_oracle.add(key)
        used_c.add(key)

        if oe["ssn"] is None:
            no_ground_truth += 1
            no_gt_entries.append(_audit_record(oe, ce, image))
        elif ce.get("ssn") is None:
            no_prediction += 1
            no_pred_entries.append(_audit_record(oe, ce, image))
        elif int(ce["ssn"]) == int(oe["ssn"]):
            correct += 1
        else:
            ssn_mismatch += 1
            mismatch += 1
            rec = _audit_record(oe, ce, image)
            rec["kind"] = "ssn_mismatch"
            mismatches.append(rec)

    for ce in c_entries:
        key = _entry_key(ce)
        if key in used_c:
            continue
        c_only += 1
        c_only_entries.append({
            "name": ce["name"],
            "rva": int(ce["rva"]),
            "rva_hex": f"0x{int(ce['rva']):x}",
            "c_ssn": ce.get("ssn"),
            "c_conf": ce.get("conf"),
            "c_own": ce.get("own"),
            "c_own_ssn": ce.get("own_ssn"),
            "c_gap_before": ce.get("gap_before"),
            "c_syscall_off": ce.get("syscall_off"),
        })
        # Any C-only entry is an enumeration divergence with no ground truth.
        mismatches.append({
            "kind": "c_only",
            "name": ce["name"],
            "rva": int(ce["rva"]),
            "rva_hex": f"0x{int(ce['rva']):x}",
            "c_ssn": ce.get("ssn"),
            "c_conf": ce.get("conf"),
            "c_own": ce.get("own"),
            "c_own_ssn": ce.get("own_ssn"),
            "c_gap_before": ce.get("gap_before"),
            "c_syscall_off": ce.get("syscall_off"),
        })
        mismatch += 1

    return {
        "oracle_total": len(oracle),
        "oracle_clean": sum(1 for e in oracle if e["ssn"] is not None),
        "c_count": len(c_entries),
        "correct": correct,
        "ssn_mismatch": ssn_mismatch,
        "mismatch": mismatch,
        "no_prediction": no_prediction,
        "no_ground_truth": no_ground_truth,
        "c_only": c_only,
        "oracle_only": oracle_only,
        "rva_mismatch": rva_mismatch,
        "mismatches": mismatches,
        "no_prediction_entries": no_pred_entries,
        "no_ground_truth_entries": no_gt_entries,
        "c_only_entries": c_only_entries,
        "oracle_only_entries": oracle_only_entries,
        "rva_mismatches": rva_mismatches,
    }


# ---------------------------------------------------------------------------
# Per-image validation
# ---------------------------------------------------------------------------

def validate_image(path):
    result = {
        "path": path,
        "validator_version": VALIDATOR_VERSION,
        "ok": False,
        "errors": [],
    }

    print(f"\n{'=' * 68}")
    print(f"Image: {path}")

    if not os.path.isfile(path):
        result["errors"].append("file not found")
        print("  ERROR: file not found", file=sys.stderr)
        return result

    try:
        with open(path, "rb") as f:
            input_sha = hashlib.sha256(f.read()).hexdigest()
        result["input_sha256"] = input_sha
        result["input_size"] = os.path.getsize(path)
        print(f"Input SHA-256: {input_sha}")

        geo = parse_geometry(path)
        layout, image = choose_layout(geo)
        image_sha = sha256_bytes(image)
        result["validator_layout"] = layout
        result["validator_image_sha256"] = image_sha
        result["image_size"] = geo["size_image"]
        print(f"Layout (independent): {layout}")
        print(f"Image SHA-256:        {image_sha}")

        oracle = extract_oracle(image, geo)
        print(f"Nt* exports (oracle): {len(oracle)}")
        print(f"Clean stubs (oracle): {sum(1 for e in oracle if e['ssn'] is not None)}")

        rc, dump = run_gate_dump(path)
        result["c_exit_code"] = rc
        result["c_tool"] = dump.get("tool")
        result["c_tool_version"] = dump.get("version")
        result["c_mapper_status"] = dump.get("mapper_status")
        result["c_layout"] = dump.get("layout")
        result["c_image_size"] = dump.get("image_size")
        result["c_mapped_sha256"] = dump.get("mapped_sha256")
        result["c_gate_build_ret"] = dump.get("gate_build_ret")
        result["c_count"] = dump.get("count")
        result["c_stride"] = dump.get("stride")
        result["c_have_stride"] = dump.get("have_stride")
        result["c_base"] = dump.get("base")
        result["c_base_prov"] = BASE_PROV_NAMES.get(
            dump.get("base_prov"), str(dump.get("base_prov")))
        result["c_anchors"] = dump.get("anchors")

        print("C implementation:")
        print(f"  tool version:        {result['c_tool_version']}")
        print(f"  mapper status:       {result['c_mapper_status']}")
        print(f"  layout:              {result['c_layout']}")
        print(f"  gate_build returned: {result['c_gate_build_ret']}")
        print(f"  stride:              {result['c_stride']} "
              f"(have_stride={result['c_have_stride']})")
        print(f"  base:                {result['c_base']} "
              f"({result['c_base_prov']})")
        print(f"  anchors:             {result['c_anchors']}")
        print(f"  entries:             {result['c_count']}")

        if dump.get("input_sha256") != input_sha:
            raise ValidationError(
                "gate_dump input_sha256 does not match the file")
        if result["c_mapper_status"] != "OK":
            raise ValidationError(
                f"gate_dump mapper rejected the input "
                f"({result['c_mapper_status']})")
        if result["c_layout"] != layout:
            raise ValidationError(
                f"layout disagreement: C={result['c_layout']} "
                f"validator={layout}")
        if result["c_image_size"] != geo["size_image"]:
            raise ValidationError(
                "gate_dump image_size does not match SizeOfImage")
        if result["c_mapped_sha256"] != image_sha:
            raise ValidationError(
                "mapped image hash mismatch: gate_dump and the independent "
                "reconstruction used different bytes")
        if (not isinstance(result["c_gate_build_ret"], int)
                or result["c_gate_build_ret"] <= 0):
            raise ValidationError("gate_build() returned no entries")

        cmp = compare(oracle, dump, image)
        result.update(cmp)

        print("\nComparison (C implementation vs independent oracle):")
        comparable = cmp["correct"] + cmp["ssn_mismatch"]
        print(f"  Correct:            {cmp['correct']}/{comparable} comparable")
        if comparable:
            print(f"  Accuracy:           "
                  f"{100.0 * cmp['correct'] / comparable:.1f}%")
        print(f"  SSN mismatches:     {cmp['ssn_mismatch']}")
        if cmp["mismatch"]:
            print(f"  Total divergences:  {cmp['mismatch']}")
            for m in cmp["mismatches"][:10]:
                print(f"    {m['name']} rva={m['rva_hex']}: "
                      f"C={m['c_ssn']} oracle={m['oracle_ssn']} "
                      f"kind={m.get('kind')}")
            if cmp["mismatch"] > 10:
                print(f"    ... and {cmp['mismatch'] - 10} more")
        print(f"  No prediction:      {cmp['no_prediction']}")
        print(f"  No ground truth:    {cmp['no_ground_truth']}")
        print(f"  C-only entries:     {cmp['c_only']}")
        print(f"  Oracle-only entries:{cmp['oracle_only']}")
        print(f"  RVA mismatches:     {cmp['rva_mismatch']}")

        if comparable == 0:
            raise ValidationError(
                "no meaningful comparisons (no entry had both a C prediction "
                "and an oracle SSN)")
        if cmp["mismatch"]:
            raise ValidationError(
                f"{cmp['mismatch']} mismatch(es) or enumeration divergence(s)")
        if cmp["rva_mismatch"]:
            raise ValidationError(
                f"{cmp['rva_mismatch']} export name(s) matched at a different RVA")
        if cmp["c_only"]:
            raise ValidationError(
                f"{cmp['c_only']} C-only entry/entries with no oracle match")

        result["ok"] = True
        print("  RESULT: PASS")
        return result

    except (ValidationError, OSError, ValueError) as exc:
        result["errors"].append(str(exc))
        print(f"  ERROR: {exc}", file=sys.stderr)
        return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Validate AnchorGate's C implementation against an "
                    "independent PE oracle")
    parser.add_argument("images", nargs="*", help="ntdll.dll or mapped-image paths")
    parser.add_argument("--corpus", help="Directory containing ntdll images")
    parser.add_argument("--json", metavar="FILE", help="Write full results to JSON")
    args = parser.parse_args()

    paths = list(args.images)
    if args.corpus:
        if not os.path.isdir(args.corpus):
            print(f"ERROR: corpus directory not found: {args.corpus}",
                  file=sys.stderr)
            sys.exit(1)
        for name in sorted(os.listdir(args.corpus)):
            if name.lower().endswith(".dll"):
                paths.append(os.path.join(args.corpus, name))

    if not paths:
        print("ERROR: no images supplied.", file=sys.stderr)
        print()
        print("Usage: python3 tools/validate_corpus.py /path/to/ntdll.dll ...")
        print("       python3 tools/validate_corpus.py --corpus tools/corpus/")
        print()
        print("This tool compares AnchorGate's C implementation (via")
        print("tools/gate_dump) against ground-truth syscall numbers read")
        print("independently from stub immediates at RVAs.")
        print()
        print("Build gate_dump first:  make gate_dump")
        print()
        print("Raw on-disk PE files and already-mapped images are accepted.")
        print("A synthetic mapped-image test is a mapper/validator unit test,")
        print("not corpus validation.")
        sys.exit(1)

    results = []
    for path in paths:
        results.append(validate_image(path))

    total_correct = sum(r.get("correct", 0) for r in results)
    total_ssn_mismatch = sum(r.get("ssn_mismatch", 0) for r in results)
    total_mismatch = sum(r.get("mismatch", 0) for r in results)
    total_comparable = total_correct + total_ssn_mismatch
    total_no_pred = sum(r.get("no_prediction", 0) for r in results)
    total_no_gt = sum(r.get("no_ground_truth", 0) for r in results)
    total_c_only = sum(r.get("c_only", 0) for r in results)
    total_oracle_only = sum(r.get("oracle_only", 0) for r in results)
    total_rva = sum(r.get("rva_mismatch", 0) for r in results)

    failed = [r for r in results if not r.get("ok")]
    overall_ok = (not failed) and total_comparable > 0

    print(f"\n{'=' * 68}")
    print("SUMMARY")
    print(f"Images processed:        {len(results)}")
    print(f"Images passed:           {len(results) - len(failed)}")
    print(f"Images failed:           {len(failed)}")
    print(f"Comparable entries:      {total_comparable}")
    print(f"Correct:                 {total_correct}")
    print(f"SSN mismatches:          {total_ssn_mismatch}")
    print(f"Total divergences:       {total_mismatch}")
    print(f"No prediction:           {total_no_pred}")
    print(f"No ground truth:         {total_no_gt}")
    print(f"C-only entries:          {total_c_only}")
    print(f"Oracle-only entries:     {total_oracle_only}")
    print(f"RVA mismatches:          {total_rva}")
    if total_comparable:
        print(f"Overall accuracy:        "
              f"{100.0 * total_correct / total_comparable:.1f}%")
    print(f"RESULT: {'PASS' if overall_ok else 'FAIL'}")

    if args.json:
        payload = {
            "validator": "validate_corpus.py",
            "validator_version": VALIDATOR_VERSION,
            "python_version": sys.version.split()[0],
            "pefile_version": getattr(pefile, "__version__", "unknown"),
            "gate_dump_path": GATE_DUMP_PATH,
            "images": results,
            "summary": {
                "images": len(results),
                "images_passed": len(results) - len(failed),
                "images_failed": len(failed),
                "comparable": total_comparable,
                "correct": total_correct,
                "ssn_mismatch": total_ssn_mismatch,
                "mismatch": total_mismatch,
                "no_prediction": total_no_pred,
                "no_ground_truth": total_no_gt,
                "c_only": total_c_only,
                "oracle_only": total_oracle_only,
                "rva_mismatch": total_rva,
                "ok": overall_ok,
            },
        }
        with open(args.json, "w") as f:
            json.dump(payload, f, indent=2)
        print(f"Results written to {args.json}")

    sys.exit(0 if overall_ok else 1)


if __name__ == "__main__":
    main()

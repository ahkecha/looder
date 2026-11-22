#!/usr/bin/env python3
"""
Synthetic-PE tests for tools/validate_corpus.py.

These are mapper/validator unit tests.  They are NOT corpus validation:
corpus validation runs the tool on real ntdll.dll files obtained from Windows
builds.  The synthetic images here exist to prove that the validator:

  * maps a raw on-disk PE whose raw offsets differ from its RVAs;
  * accepts an already-mapped image;
  * detects a deliberately corrupted SSN immediate;
  * fails closed on malformed input and on an empty input set.

Build tools/gate_dump first: make gate_dump
Run: python3 tests/test_validator.py
"""

import json
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VALIDATOR = os.path.join(ROOT, "tools", "validate_corpus.py")
GATE_DUMP = os.path.join(ROOT, "tools", "gate_dump")

SIZE_IMAGE = 0x4000
SIZE_HEADERS_RAW = 0x400
SIZE_HEADERS_IDENTITY = 0x1000
N = 12
STRIDE = 0x20
BASE_SSN = 0x100

RDATA_VA = 0x1000
TEXT_VA = 0x2000


def put_stub(image, rva, ssn):
    image[rva:rva + 4] = b"\x4c\x8b\xd1\xb8"
    struct.pack_into("<I", image, rva + 4, ssn)
    image[rva + 8:rva + 11] = b"\x0f\x05\xc3"
    image[rva + 11:rva + 0x20] = b"\xcc" * (0x20 - 11)


def build_image(identity=False, corrupt_index=None, corrupt_ssn=None):
    """Build an image-layout buffer, then return (file_bytes, image_bytes)."""
    image = bytearray(SIZE_IMAGE)
    e_lfanew = 0x80
    headers_size = SIZE_HEADERS_IDENTITY if identity else SIZE_HEADERS_RAW
    file_align = 0x1000 if identity else 0x200
    rdata_raw = 0x1000 if identity else 0x400
    text_raw = 0x2000 if identity else 0x1400

    struct.pack_into("<H", image, 0, 0x5A4D)
    struct.pack_into("<i", image, 0x3C, e_lfanew)

    nt = e_lfanew
    struct.pack_into("<I", image, nt, 0x00004550)
    fh = nt + 4
    struct.pack_into("<HHIIIHH", image, fh,
                     0x8664, 2, 0, 0, 0, 240, 0x2022)
    opt = fh + 20

    struct.pack_into("<H", image, opt, 0x20B)
    image[opt + 2] = 14
    struct.pack_into("<III", image, opt + 4, 0, 0, 0)
    struct.pack_into("<II", image, opt + 16, TEXT_VA, TEXT_VA)
    struct.pack_into("<Q", image, opt + 24, 0x180000000)
    struct.pack_into("<II", image, opt + 32, 0x1000, file_align)
    struct.pack_into("<HHHHHH", image, opt + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<I", image, opt + 52, 0)
    struct.pack_into("<III", image, opt + 56, SIZE_IMAGE, headers_size, 0)
    struct.pack_into("<HH", image, opt + 68, 2, 0)
    struct.pack_into("<QQQQ", image, opt + 72,
                     0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", image, opt + 104, 0, 16)
    struct.pack_into("<II", image, opt + 112, RDATA_VA, 0x100)

    sec = opt + 240
    struct.pack_into("<8sIIIIIIHHI", image, sec,
                     b".rdata\x00\x00", 0x1000, RDATA_VA,
                     0x1000, rdata_raw, 0, 0, 0, 0, 0x40000040)
    struct.pack_into("<8sIIIIIIHHI", image, sec + 40,
                     b".text\x00\x00\x00", 0x2000, TEXT_VA,
                     0x2000, text_raw, 0, 0, 0, 0, 0x60000020)

    # Export directory and tables (all RVAs).
    ed = RDATA_VA
    struct.pack_into("<IIIIIIIIII", image, ed,
                     0, 0, 0, 0x1100, 0, N, N,
                     0x1120, 0x1160, 0x11A0)

    image[0x1100:0x1100 + 9] = b"test.dll\x00"

    for i in range(N):
        ssn = corrupt_ssn if i == corrupt_index else BASE_SSN + i
        put_stub(image, TEXT_VA + i * STRIDE, ssn)
        struct.pack_into("<I", image, 0x1120 + i * 4, TEXT_VA + i * STRIDE)
        struct.pack_into("<I", image, 0x1160 + i * 4, 0x11C0 + i * 16)
        struct.pack_into("<H", image, 0x11A0 + i * 2, i)
        name = f"NtTest{i:02d}\x00".encode("ascii")
        image[0x11C0 + i * 16:0x11C0 + i * 16 + len(name)] = name

    if identity:
        file_bytes = bytes(image)
    else:
        file_bytes = bytearray(text_raw + 0x2000)
        file_bytes[:headers_size] = image[:headers_size]
        file_bytes[rdata_raw:rdata_raw + 0x1000] = image[RDATA_VA:RDATA_VA + 0x1000]
        file_bytes[text_raw:text_raw + 0x2000] = image[TEXT_VA:TEXT_VA + 0x2000]

    return bytes(file_bytes), bytes(image)


def run_validator(args):
    return subprocess.run(
        [sys.executable, VALIDATOR, *args],
        capture_output=True, text=True)


def load_json(path):
    with open(path) as f:
        return json.load(f)


class T:
    def __init__(self):
        self.passed = 0
        self.failed = 0

    def check(self, cond, label, detail=""):
        if cond:
            self.passed += 1
        else:
            self.failed += 1
            print(f"FAIL: {label}" + (f" ({detail})" if detail else ""))


def test_raw_pe(t):
    raw, _ = build_image()
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "synthetic_raw.dll")
        out = os.path.join(td, "result.json")
        with open(path, "wb") as f:
            f.write(raw)

        proc = run_validator([path, "--json", out])
        t.check(proc.returncode == 0, "raw PE should pass",
                f"exit={proc.returncode} stderr={proc.stderr[:200]}")
        if not os.path.isfile(out):
            t.check(False, "raw PE JSON written")
            return
        data = load_json(out)
        img = data["images"][0]
        t.check(img["validator_layout"] == "raw",
                "raw PE layout", img.get("validator_layout"))
        t.check(img["correct"] == N, "raw PE correct count",
                str(img.get("correct")))
        t.check(img["mismatch"] == 0, "raw PE no mismatches",
                str(img.get("mismatch")))
        t.check(img["ssn_mismatch"] == 0, "raw PE no SSN mismatches",
                str(img.get("ssn_mismatch")))
        t.check(img["c_mapped_sha256"] == img["validator_image_sha256"],
                "raw PE mapped hash equivalence")
        t.check(img["input_sha256"] == img["c_mapped_sha256"] or
                len(img["input_sha256"]) == 64,
                "raw PE input hash present")


def test_identity_pe(t):
    raw, _ = build_image(identity=True)
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "synthetic_identity.dll")
        out = os.path.join(td, "result.json")
        with open(path, "wb") as f:
            f.write(raw)

        proc = run_validator([path, "--json", out])
        t.check(proc.returncode == 0, "identity PE should pass",
                f"exit={proc.returncode} stderr={proc.stderr[:200]}")
        if os.path.isfile(out):
            img = load_json(out)["images"][0]
            t.check(img["validator_layout"] == "identity",
                    "identity PE layout", img.get("validator_layout"))
            t.check(img["correct"] == N, "identity PE correct count",
                    str(img.get("correct")))


def test_identity_small_file(t):
    raw, _ = build_image(identity=True)
    buf = bytearray(raw)
    # SizeOfImage = 0x6000 while the on-disk file stays 0x4000.  Identity
    # layout is still valid: headers and sections cover every mapped byte.
    struct.pack_into("<I", buf, 0x98 + 56, 0x6000)
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "synthetic_identity_small.dll")
        out = os.path.join(td, "result.json")
        with open(path, "wb") as f:
            f.write(buf)

        proc = run_validator([path, "--json", out])
        t.check(proc.returncode == 0,
                "identity PE smaller than SizeOfImage should pass",
                f"exit={proc.returncode} stderr={proc.stderr[:200]}")
        if os.path.isfile(out):
            img = load_json(out)["images"][0]
            t.check(img["validator_layout"] == "identity",
                    "identity small-file layout", img.get("validator_layout"))
            t.check(img["correct"] == N, "identity small-file correct count",
                    str(img.get("correct")))
            t.check(img["c_mapped_sha256"] == img["validator_image_sha256"],
                    "identity small-file hash equivalence")


def test_mapped_image(t):
    raw, image = build_image()
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "synthetic_mapped.bin")
        out = os.path.join(td, "result.json")
        with open(path, "wb") as f:
            f.write(image)

        proc = run_validator([path, "--json", out])
        t.check(proc.returncode == 0, "mapped image should pass",
                f"exit={proc.returncode} stderr={proc.stderr[:200]}")
        if os.path.isfile(out):
            img = load_json(out)["images"][0]
            t.check(img["validator_layout"] == "image",
                    "mapped image layout", img.get("validator_layout"))
            t.check(img["correct"] == N, "mapped image correct count",
                    str(img.get("correct")))
            t.check(img["c_mapped_sha256"] == img["validator_image_sha256"],
                    "mapped image hash equivalence")


def test_corrupt_ssn(t):
    raw, _ = build_image(corrupt_index=5, corrupt_ssn=0x999)
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "synthetic_corrupt.dll")
        out = os.path.join(td, "result.json")
        with open(path, "wb") as f:
            f.write(raw)

        proc = run_validator([path, "--json", out])
        t.check(proc.returncode != 0, "corrupted SSN must fail validation",
                f"exit={proc.returncode}")
        if not os.path.isfile(out):
            t.check(False, "corrupt SSN JSON written")
            return
        img = load_json(out)["images"][0]
        t.check(img["mismatch"] >= 1, "corrupt SSN mismatch count",
                str(img.get("mismatch")))
        t.check(img["ssn_mismatch"] >= 1, "corrupt SSN numeric mismatch count",
                str(img.get("ssn_mismatch")))

        found = None
        for m in img.get("mismatches", []):
            if m.get("name") == "NtTest05":
                found = m
                break
        t.check(found is not None, "corrupt SSN audit record present")
        if found:
            t.check(found.get("oracle_ssn") == 0x999,
                    "corrupt SSN oracle value", str(found.get("oracle_ssn")))
            t.check(found.get("c_ssn") == BASE_SSN + 5,
                    "corrupt SSN C prediction", str(found.get("c_ssn")))
            t.check(bool(found.get("stub_hex")),
                    "corrupt SSN stub bytes recorded")


def test_truncated(t):
    raw, _ = build_image()
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "truncated.dll")
        with open(path, "wb") as f:
            f.write(raw[:32])

        proc = run_validator([path])
        t.check(proc.returncode != 0, "truncated input must fail",
                f"exit={proc.returncode}")


def test_no_images(t):
    proc = run_validator([])
    t.check(proc.returncode != 0, "no images must fail",
            f"exit={proc.returncode}")


def test_empty_corpus(t):
    with tempfile.TemporaryDirectory() as td:
        proc = run_validator(["--corpus", td])
        t.check(proc.returncode != 0, "empty corpus must fail",
                f"exit={proc.returncode}")


def main():
    if not os.path.isfile(GATE_DUMP):
        print(f"ERROR: {GATE_DUMP} not found; run 'make gate_dump' first",
              file=sys.stderr)
        return 1

    t = T()
    test_raw_pe(t)
    test_identity_pe(t)
    test_identity_small_file(t)
    test_mapped_image(t)
    test_corrupt_ssn(t)
    test_truncated(t)
    test_no_images(t)
    test_empty_corpus(t)

    print(f"\n{t.passed} passed, {t.failed} failed")
    return 0 if t.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

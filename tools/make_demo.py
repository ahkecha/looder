#!/usr/bin/env python3
"""
make_demo.py — build the demo payload and replace src/payload.c.

The demo is nine instructions of position-independent x64: seven NOPs and
`mov eax, 42; ret`.  Run the loader with --quiet --ret and the process exit
code is 42, which proves the payload actually executed and returned through
the fabricated stack.

Requires a cross toolchain (same one the Makefile uses for looder.exe).
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASM = """
.intel_syntax noprefix
.text
.globl demo_entry
demo_entry:
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    mov eax, 42
    ret
"""
CC = os.environ.get("CC_WIN", "x86_64-w64-mingw32-gcc")


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        s = os.path.join(tmp, "demo.S")
        o = os.path.join(tmp, "demo.o")
        b = os.path.join(tmp, "demo.bin")
        with open(s, "w") as f:
            f.write(ASM)
        subprocess.run([CC, "-c", "-o", o, s], check=True)
        subprocess.run(["x86_64-w64-mingw32-objcopy", "-O", "binary", "-j", ".text", o, b], check=True)
        subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "encrypt_shellcode.py"),
             b, "-o", os.path.join(ROOT, "src", "payload.c")],
            check=True,
        )
    print("wrote src/payload.c (demo payload returns 42)")


if __name__ == "__main__":
    main()

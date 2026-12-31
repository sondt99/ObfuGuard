#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Put the CFI this tree emits in front of a real unwinder, and throw through code it is the only description of.

Everything else that checks the compact-to-DWARF translation checks it against a reader: selftest_macho_cfi.py emits a stream and has pyelftools decode it, which catches a stream that says the wrong thing but not a convention that is wrong in the same way at both ends. This checks it against a consequence. Machine code is copied into an anonymous mapping, described only by the CFI survey_macho.cfi_program produces for the compact encoding its prologue corresponds to, registered, and an exception is thrown through it. If the description is wrong the unwinder does not reach the handler, and no amount of agreement between a writer and a reader can make it.

The unwinder is libgcc's, reached through __register_frame on aarch64 Linux, because that is one that can be run here. Apple's offers the same thing through the callback a JIT registers, and the generated program takes whichever it finds, so the macOS job runs this same test against the unwinder that actually matters.

Verified by mutation: a wrong data alignment factor, a CFA at the frame pointer rather than sixteen past it, the return address register described as x29, and dropping the rule for x30 each stop the exception coming back.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent


def which(name: str) -> str | None:
    return shutil.which(name) if name else None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--linker", default=os.environ.get("OBFUGUARD_ARM64_LD",
                                                       "aarch64-linux-gnu-g++"))
    ap.add_argument("--sysroot", default=os.environ.get("OBFUGUARD_ARM64_SYSROOT",
                                                        "/usr/aarch64-linux-gnu"))
    ap.add_argument("--qemu", default="qemu-aarch64")
    args = ap.parse_args()

    if not which(args.linker):
        print(f"skipped: no aarch64 C++ compiler ({args.linker})")
        return 0
    if not which(args.qemu):
        print(f"skipped: no {args.qemu} to run an aarch64 program under")
        return 0

    with tempfile.TemporaryDirectory() as work:
        work = pathlib.Path(work)
        source, binary = work / "dynamic.cpp", work / "dynamic"
        made = subprocess.run([sys.executable, str(HERE / "macho_dynamic_unwind.py"), str(source)],
                              capture_output=True, text=True)
        if made.returncode:
            print(f"  the generator failed: {made.stderr.strip()}")
            return 1
        built = subprocess.run([args.linker, "-std=c++17", "-O1", "-o", str(binary),
                                str(source), "-ldl"], capture_output=True, text=True)
        if built.returncode:
            print(f"  it did not build: {built.stderr.strip()[:400]}")
            return 1
        ran = subprocess.run([args.qemu, "-L", args.sysroot, str(binary)],
                             capture_output=True, text=True, timeout=120)
        out = ran.stdout.strip()
        # 2 is the program saying this unwinder offers no way to register anything, which is an answer and not a failure.
        if ran.returncode == 2:
            print(f"skipped: {out or 'nothing to register a description with'}")
            return 0
        if ran.returncode:
            print(f"  {out or ran.stderr.strip()[:300]}")
            print("the exception did not come back through the copied code")
            return 1
        if "caught 42" not in out:
            print(f"  it exited cleanly but said: {out}")
            return 1
        print("an exception was thrown through machine code in an anonymous mapping and caught, with "
              "the CFI this tree emits for compact encoding 0x04000000 as its only description")
        return 0


if __name__ == "__main__":
    sys.exit(main())

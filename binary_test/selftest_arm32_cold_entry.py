#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""A described range entered below its first instruction, which then unwinds.

Nothing else here produces this shape, and it is the one the junk engine's interior-entry gate exists for. It is not a function called in the middle: entering past a prologue leaves the epilogue popping a frame nobody pushed, and no compiler emits that. What does happen is a cold fragment. A function is split, the cold half gets an `.ARM.exidx` entry of its own and looks exactly like a small function, and control reaches it by a branch at whatever offset that branch names -- carrying the frame the hot half established, which is why the cold half's unwind rules describe that same frame.

So the branch has to be written in assembly, because that is the only way to put a second described range in the middle of one function's control flow. The hot half pushes and branches into the cold half at an offset; the cold half calls something that throws; and the unwinder has to find the cold half's rules at the address it is actually executing.

What this catches, measured: lift the interior-entry gate and leave the rebuilt index saying EXIDX_CANTUNWIND over the range a moved body left, and this prints "terminate called after throwing an instance of 'int'" and aborts. Every structural check passes on that image. Nothing else in the suite notices.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SOURCE = r'''
#include <cstdio>

extern "C" int thrower(int x);
extern "C" int hot(int x);

extern "C" int thrower(int x) {
    if ((x % 5) == 0) throw x;
    return x * 2;
}

asm(".syntax unified\n"
    ".thumb\n"
    ".align 2\n"
    ".global hot\n"
    ".type hot, %function\n"
    ".thumb_func\n"
    ".fnstart\n"
    "hot:\n"
    "  push {r4, r5, lr}\n"
    "  .save {r4, r5, lr}\n"
    "  mov r4, r0\n"
    "  mov r5, r0\n"
    "  b cold_entry\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    ".fnend\n"
    // Between them, a region whose unwind rules differ. Without it the assembler folds the cold entry into the hot one, because adjacent entries with identical opcodes are one entry in .ARM.exidx, and then the cold half is not a described range at all.
    ".align 2\n"
    ".global filler\n"
    ".type filler, %function\n"
    ".thumb_func\n"
    ".fnstart\n"
    "filler:\n"
    "  push {lr}\n"
    "  .save {lr}\n"
    "  nop\n"
    "  pop {pc}\n"
    ".fnend\n"
    ".align 2\n"
    ".global cold\n"
    ".type cold, %function\n"
    ".thumb_func\n"
    ".fnstart\n"
    "cold:\n"
    "  .save {r4, r5, lr}\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "cold_entry:\n"
    "  mov r0, r4\n"
    "  bl thrower\n"
    "  add r0, r0, r5\n"
    "  nop\n"
    "  nop\n"
    "  pop {r4, r5, pc}\n"
    ".fnend\n");

int main(void) {
    long total = 0;
    int caught = 0;
    for (int v = 1; v <= 40; ++v) {
        try {
            total += hot(v);
        } catch (int e) {
            ++caught;
            total += 1000 + e;
        }
    }
    std::printf("total %ld caught %d\n", total, caught);
    return (int)(total & 7);
}
'''


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tool", type=Path, required=True)
    ap.add_argument("--compiler", default="arm-linux-gnueabihf-g++")
    ap.add_argument("--qemu", default="qemu-arm")
    ap.add_argument("--sysroot", default="/usr/arm-linux-gnueabihf")
    ap.add_argument("--verifier-python", default=sys.executable)
    args = ap.parse_args()
    # The tool is run with its own directory as the working directory, so a relative --tool would be looked for inside itself.
    args.tool = args.tool.resolve()

    cc, qemu = shutil.which(args.compiler), shutil.which(args.qemu)
    if not cc or not qemu:
        missing = ", ".join(n for n, p in ((args.compiler, cc), (args.qemu, qemu)) if not p)
        print(f"skipped: {missing} not installed")
        return 0

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "cold.cpp").write_text(SOURCE)
        prog = d / "cold"
        built = subprocess.run([cc, "-O1", "-mthumb", "-o", str(prog), str(d / "cold.cpp")],
                               capture_output=True, text=True)
        if built.returncode != 0:
            print(f"skipped: this toolchain would not build it\n{built.stderr.strip()[:400]}")
            return 0

        before = subprocess.run([qemu, "-L", args.sysroot, str(prog)],
                                capture_output=True, text=True, timeout=120)
        if "caught" not in before.stdout:
            print(f"the program does not work before obfuscation: rc={before.returncode} "
                  f"out={before.stdout!r} err={before.stderr.strip()[:200]!r}")
            return 1

        got = subprocess.run([str(args.tool), "--junk", str(prog)], input="",
                             capture_output=True, text=True, timeout=300,
                             cwd=str(args.tool.parent))
        out = prog.with_name("cold_junk")
        if not out.is_file():
            print(f"the tool wrote no output:\n{got.stdout}\n{got.stderr}")
            return 1
        out.chmod(0o755)

        # The cold half is entered below its top, and it is the reason this exists: if it is refused the program still works and this test says nothing. Two is the hot half and the cold half; the filler is too small to hold a jump.
        import re
        m = re.search(r"Relocated (\d+) of", got.stdout + got.stderr)
        moved = int(m.group(1)) if m else 0
        if moved < 2:
            print(f"only {moved} body/bodies moved, so the range entered below its top was "
                  f"refused and this proves nothing:\n{got.stdout}")
            return 1

        after = subprocess.run([qemu, "-L", args.sysroot, str(out)],
                               capture_output=True, text=True, timeout=120)
        if after.returncode != before.returncode or after.stdout != before.stdout:
            print(f"the obfuscated program behaves differently\n"
                  f"  before: rc={before.returncode} {before.stdout.strip()!r}\n"
                  f"  after:  rc={after.returncode} {after.stdout.strip()!r}\n"
                  f"  {after.stderr.strip()[:200]}")
            return 1

        check = subprocess.run([args.verifier_python,
                                str(Path(__file__).with_name("verify_arm32.py")),
                                str(prog), str(out)], capture_output=True, text=True)
        if check.returncode != 0:
            head = (check.stdout + check.stderr).strip().splitlines()
            print("it runs the same but does not verify: " + (head[0] if head else "?"))
            for line in head[1:6]:
                print(f"  {line[:150]}")
            return 1

        # The same program with no dynamic loader. It has a PT_ARM_EXIDX and never looks at it: its unwinder reads the table between two linker symbols, so with bodies moved it dies in std::terminate on the first throw. Refused by name, by both engines, is the right answer.
        fixed = d / "fixed"
        built = subprocess.run([cc, "-O1", "-mthumb", "-static", "-o", str(fixed),
                                str(d / "cold.cpp")], capture_output=True, text=True)
        if built.returncode != 0:
            print(f"skipped: this toolchain would not link it statically\n"
                  f"{built.stderr.strip()[:400]}")
            return 0
        # And as a static PIE, which not every toolchain can link. The tool only reads it, so the dynamic program with its PT_INTERP struck out is one as far as anything it asks can tell.
        image = bytearray(prog.read_bytes())
        table = int.from_bytes(image[28:32], "little")
        for i in range(int.from_bytes(image[44:46], "little")):
            at = table + i * int.from_bytes(image[42:44], "little")
            if int.from_bytes(image[at:at + 4], "little") == 3:
                image[at:at + 4] = bytes(4)
        pie = d / "pie"
        pie.write_bytes(bytes(image))
        flags = {1: "--cff", 2: "--junk"}
        for static in (fixed, pie):
            if static is pie and int.from_bytes(image[16:18], "little") != 3:
                continue                    # this toolchain does not build PIE by default
            for choice, suffix in ((1, "_cff"), (2, "_junk")):
                got = subprocess.run([str(args.tool), flags[choice], str(static)], input="",
                                     capture_output=True, text=True, timeout=300,
                                     cwd=str(args.tool.parent))
                said = got.stdout + got.stderr
                if static.with_name(static.name + suffix).is_file() or "statically linked" not in said:
                    print(f"a statically linked program ({static.name}) was not refused by name "
                          f"by engine {choice}:\n{said.strip()[-400:]}")
                    return 1

    print(f"a range entered below its first instruction, with an exception raised under it: "
          f"{moved} body/bodies moved and it still prints {before.stdout.strip()!r}; the same "
          f"program linked statically is refused by both engines")
    return 0


if __name__ == "__main__":
    sys.exit(main())

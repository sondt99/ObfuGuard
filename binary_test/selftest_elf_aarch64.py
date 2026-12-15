#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""An aarch64 program must still do the same thing after its bodies move.

The aarch64 engine is not a port of the x86-64 one. Only the half that reads
and rewrites instructions differs, but that half is where every displacement
lives, and on a machine with fixed-width instructions a displacement cannot be
widened in place: b and bl reach 128 MB, b.cond and adr reach 1 MB, tbz
reaches 32 KB. What makes a move possible at all is that a reference INSIDE
the body keeps its displacement when the whole body moves.

adrp is the one that always has to change. It names a 4 KB page relative to
the page it sits in, so moving the instruction changes what it computes even
though its target has not moved -- and getting that arithmetic wrong produces
a pointer into the wrong page rather than a crash, which the program may then
read from happily. So this compares the whole output, not the exit code.

Needs an aarch64 cross-compiler and qemu-aarch64; it skips cleanly without
them rather than reporting a pass it did not earn.
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

SOURCE = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>

/* A switch, so the body holds the shape the engine refuses rather than
   mangles, and the refusal is exercised too. */
int opcode(int op, int a, int b) {
    switch (op) {
    case 0: return a + b;   case 1: return a - b;   case 2: return a * b;
    case 3: return b ? a / b : -1;  case 4: return b ? a % b : -1;
    case 5: return a & b;   case 6: return a | b;   case 7: return a ^ b;
    case 8: return a << (b & 31);   case 9: return a >> (b & 31);
    default: return 0;
    }
}

/* adrp + add, over and over: a table of pointers into .rodata. */
static const char* const kNames[] = { "alpha", "beta", "gamma", "delta" };
const char* name(int i) { return (i >= 0 && i < 4) ? kNames[i] : "none"; }

uint32_t crc32_of(const unsigned char* p, size_t n) {
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i];
        for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xedb88320u & (-(int32_t)(c & 1)));
    }
    return ~c;
}

int run(int seed, int rounds) {
    int acc = seed;
    for (int i = 0; i < rounds; ++i) acc = opcode(i % 10, acc, i + 1) & 0x7fffffff;
    return acc;
}

/* Deep recursion, so the return address path is walked many times. */
int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

/* A long if-else chain: b.cond everywhere, all of it inside one body. */
int bucket(int v) {
    if (v < -100) return 0;  if (v < -50) return 1;   if (v < -20) return 2;
    if (v < -10) return 3;   if (v < -5) return 4;    if (v < 0) return 5;
    if (v == 0) return 6;    if (v < 5) return 7;     if (v < 10) return 8;
    if (v < 20) return 9;    if (v < 50) return 10;   if (v < 100) return 11;
    return 12;
}

int main(void) {
    for (int op = -1; op <= 11; ++op)
        for (int a = -2; a <= 6; ++a)
            for (int b = -2; b <= 6; ++b)
                printf("op %d %d %d = %d\n", op, a, b, opcode(op, a, b));
    for (int i = -1; i <= 5; ++i) printf("name %d = %s\n", i, name(i));
    unsigned char buf[128];
    for (int i = 0; i < 128; ++i) buf[i] = (unsigned char)(i * 11 + 5);
    for (size_t n = 0; n <= 128; ++n) printf("crc %zu = %08x\n", n, crc32_of(buf, n));
    for (int s = -3; s <= 3; ++s)
        for (int r = 0; r <= 40; ++r) printf("run %d %d = %d\n", s, r, run(s, r));
    for (int n = 0; n <= 22; ++n) printf("fib %d = %d\n", n, fib(n));
    for (int v = -150; v <= 150; v += 7) printf("bucket %d = %d\n", v, bucket(v));
    puts("done");
    return 3;
}
"""


def tool_for(name: str) -> str | None:
    return shutil.which(name)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path, help="the built ObfuGuard")
    ap.add_argument("--compiler", default="aarch64-linux-gnu-gcc")
    ap.add_argument("--qemu", default="qemu-aarch64")
    ap.add_argument("--sysroot", default="/usr/aarch64-linux-gnu")
    args = ap.parse_args()
    # The tool runs with its own directory as the working directory, so a
    # relative path would resolve against that one and not against here.
    args.tool = args.tool.resolve()

    cc, qemu = tool_for(args.compiler), tool_for(args.qemu)
    if not cc or not qemu:
        missing = ", ".join(n for n, p in ((args.compiler, cc), (args.qemu, qemu)) if not p)
        print(f"skipped: {missing} not installed")
        return 0

    shapes = [("O2", ["-O2"]), ("O1", ["-O1"]), ("O0", ["-O0"]), ("Os", ["-Os"])]
    failures = checked = 0
    moved_any = False

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "prog.c").write_text(SOURCE)
        for label, flags in shapes:
            # Dynamically linked on purpose: a static program has no
            # PT_GNU_EH_FRAME, so a rebuilt unwind table would be read by
            # nothing and the engine refuses it. That refusal is its own
            # check, below.
            prog = d / f"prog_{label}"
            if subprocess.run([cc, *flags, "-o", str(prog), str(d / "prog.c")],
                              capture_output=True).returncode != 0:
                print(f"  {label:<10} skip  this compiler would not build it")
                continue

            want = subprocess.run([qemu, "-L", args.sysroot, str(prog)],
                                  capture_output=True, text=True, timeout=600)
            if want.returncode != 3:
                print(f"  {label:<10} FAIL  the program does not work before obfuscation "
                      f"(exit {want.returncode})")
                failures += 1
                continue

            proc = subprocess.run([str(args.tool)], input=f"2\n{prog}\n", capture_output=True,
                                  text=True, timeout=900, cwd=str(args.tool.parent))
            log = proc.stdout + proc.stderr
            obf = prog.with_name(prog.name + "_junk")
            if not obf.is_file():
                last = log.strip().splitlines()[-1] if log.strip() else "no output"
                print(f"  {label:<10} FAIL  the tool wrote nothing: {last}")
                failures += 1
                continue
            checked += 1
            obf.chmod(0o755)
            m = re.search(r"Relocated (\d+) of", log)
            if m and int(m.group(1)):
                moved_any = True

            got = subprocess.run([qemu, "-L", args.sysroot, str(obf)],
                                 capture_output=True, text=True, timeout=600)
            if got.returncode != want.returncode or got.stdout != want.stdout:
                first = next((i for i, (x, y) in enumerate(
                    zip(want.stdout.splitlines(), got.stdout.splitlines())) if x != y), None)
                where = f", first difference on line {first + 1}" if first is not None else ""
                print(f"  {label:<10} FAIL  exit {want.returncode} -> "
                      f"{got.returncode}{where}")
                if got.stderr.strip():
                    print(f"  {'':<10}       {got.stderr.strip().splitlines()[0][:110]}")
                failures += 1
                continue

            verify = subprocess.run(
                [sys.executable, str(HERE / "verify_elf.py"), str(prog), str(obf)],
                capture_output=True, text=True, timeout=900)
            if verify.returncode != 0:
                why = [l.strip() for l in verify.stdout.splitlines() if l.strip().startswith("X ")]
                print(f"  {label:<10} FAIL  structure: "
                      f"{why[0][2:] if why else verify.stdout.strip()[-200:]}")
                for extra in why[1:3]:
                    print(f"  {'':<10}       {extra[2:]}")
                failures += 1
                continue
            recovered = next((l.strip() for l in verify.stdout.splitlines()
                              if "recovered from trampolines" in l), "")
            if "bodies recovered from trampolines: 0" in recovered:
                print(f"  {label:<10} FAIL  the verifier found no trampoline to follow, "
                      f"so it checked nothing")
                failures += 1
                continue
            print(f"  {label:<10} ok    {m.group(0) if m else ''} | {recovered.lstrip('- ')}")

        # A statically linked program has no PT_GNU_EH_FRAME. Moving bodies in
        # one and rebuilding a table nothing reads would leave the relocated
        # code with no unwind description at all, so it has to be refused.
        static = d / "prog_static"
        if subprocess.run([cc, "-O2", "-static", "-o", str(static), str(d / "prog.c")],
                          capture_output=True).returncode == 0:
            proc = subprocess.run([str(args.tool)], input=f"2\n{static}\n", capture_output=True,
                                  text=True, timeout=900, cwd=str(args.tool.parent))
            out = static.with_name(static.name + "_junk")
            log = proc.stdout + proc.stderr
            if out.is_file():
                print("  static     FAIL  a program with no PT_GNU_EH_FRAME was written anyway")
                failures += 1
            elif "PT_GNU_EH_FRAME" not in log:
                print(f"  static     FAIL  refused, but not for the right reason: "
                      f"{log.strip().splitlines()[-1][:110]}")
                failures += 1
            else:
                print("  static     ok    refused, and said why")
                checked += 1

    if not checked:
        print("nothing could be built - the test did not run")
        return 2
    if not moved_any:
        print("\nno program had a single body moved - this proves nothing")
        return 1
    print(f"\n{checked} check(s), {failures} failing.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

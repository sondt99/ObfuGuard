#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""A compiled 32-bit ARM program whose functions call each other, flattened and moved and run.

The other tests that run a flattened ARM image write its functions by hand, and none of those called anything. The flattener copied every call as it was, so the call went as far from the new place as it used to go from the old one, and 733 of the 993 bodies it wrote into 22 real libraries were wrong while every check passed. This one is C, built in both instruction sets at five levels, with functions that call, call themselves, call through a pointer, call into libc and leave by a branch. It also walks its own stack from inside them, so that the index has to describe the frames of the new bodies.

A sweep of C++ programs would not do instead: the flattener leaves alone any function with a personality routine.

Usage:
    python3 selftest_arm32_calls.py --tool /path/to/ObfuGuard
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PROGRAM = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unwind.h>
#define APART __attribute__((noinline, noclone))

static _Unwind_Reason_Code step(struct _Unwind_Context *c, void *n) { (void)c; ++*(int *)n; return _URC_NO_REASON; }
APART int frames(void) { int n = 0; _Unwind_Backtrace(step, &n); return n; }

APART int leaf(int v) {
    if (v < -100) return 3;
    if (v < -20) return v * 5;
    if (v < 0) return v ^ 0x55;
    if (v == 0) return 11;
    if (v < 10) return v + 1000;
    if (v < 50) return v * 3 - 1;
    return v & 0x7f;
}
APART unsigned mix(unsigned c, int n) {
    for (int k = 0; k < n; ++k) {
        if (c & 1) c = (c >> 1) ^ 0xedb88320u; else c >>= 1;
        if (c == 77) return 5;
    }
    return c;
}
APART int calls(int a, int b) {
    int r = leaf(a);
    if (r > 10) r += leaf(b); else r -= leaf(a + b);
    if (r & 1) r = (int)mix((unsigned)r, b & 15);
    if (b == 3) r += frames();
    return r + a;
}
APART int itself(int n) {
    if (n < 2) return n;
    int a = itself(n - 1);
    if (a & 1) a += itself(n - 2); else a ^= itself(n - 2) + 1;
    return a;
}
APART int leaves(int n) {
    if (n > 40) return leaf(n - 40);
    if (n & 1) return calls(n, 3);
    return calls(n, 4);
}
APART void show(const char *s, int v) {
    if (v < 0) printf("%s below %d\n", s, v);
    else if (v < 100) printf("%s small %d\n", s, v);
    else printf("%s big %d\n", s, v);
}
APART int letters(const char *s) {
    int n = 0;
    while (*s) {
        if (*s == 'a') n += (int)strlen(s);
        else if (*s == 'b') n ^= atoi(s + 1);
        ++s;
    }
    return n;
}
APART long long wide(long long x, int k) {
    while (k-- > 0) { if (x & 1) x = x * 3 + 1; else x /= 2; if (x == 1) break; }
    return x;
}
APART double power(double x, int k) {
    double r = 1;
    while (k > 0) { if (k & 1) r *= x; x *= x; k >>= 1; if (r > 1e30) return leaf(k); }
    return r;
}
APART int through(int (*f)(int), int n) {
    int r = 0;
    for (int i = 0; i < n; ++i) { int t = f(i - 5); if (t > 1000) r += t; else r ^= t; }
    return r;
}

int main(void) {
    for (int i = -130; i < 130; i += 7) { show("leaf", leaf(i)); show("calls", calls(i, i / 2)); show("leaves", leaves(i)); }
    for (int i = 0; i < 18; ++i) show("itself", itself(i));
    show("letters", letters("bab12abc9b7aa"));
    show("through", through(leaves, 60));    /* and the stack is walked from below this one */
    show("through", through(itself, 20));
    for (int i = 1; i < 40; i += 5) printf("%lld %g %u\n", wide(i * 1234567LL, i), power(1.0 + i / 10.0, i), mix(i * 99991u, i));
    return 9;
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
    tool = args.tool.resolve()
    cc, qemu = shutil.which(args.compiler), shutil.which(args.qemu)
    if not cc or not qemu:
        missing = ", ".join(n for n, p in ((args.compiler, cc), (args.qemu, qemu)) if not p)
        print(f"skipped: {missing} not installed")
        return 0

    here = Path(__file__).resolve().parent
    engines = {1: ("flattened", "_cff", "verify_arm32_cff.py"), 2: ("moved", "_junk", "verify_arm32.py")}
    flags = {1: "--cff", 2: "--junk"}
    taken, images, bad = {1: 0, 2: 0}, {1: 0, 2: 0}, []
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "p.c").write_text(PROGRAM)

        def run(exe: Path) -> tuple[object, str]:
            try:
                r = subprocess.run([qemu, "-L", args.sysroot, str(exe)], capture_output=True, text=True, timeout=60)
            except subprocess.TimeoutExpired:
                return "nothing for 60 s", ""
            return r.returncode, r.stdout

        for isa in ("-marm", "-mthumb"):
            for level in ("-O0", "-O1", "-O2", "-O3", "-Os"):
                exe = d / "p"
                built = subprocess.run([cc, "-x", "c", isa, level, "-funwind-tables", "-o", str(exe), str(d / "p.c")],
                                       capture_output=True, text=True)
                if built.returncode != 0:
                    print(f"skipped: this toolchain would not build it\n{built.stderr.strip()[:600]}")
                    return 0
                before = run(exe)
                if before[0] != 9:
                    print(f"{isa} {level}: the program does not work before the tool has seen it, status {before[0]}")
                    return 1
                for mode, (verb, suffix, verifier) in engines.items():
                    out = d / f"p{suffix}"
                    out.unlink(missing_ok=True)
                    log = subprocess.run([str(tool), flags[mode], str(exe)], input="", text=True,
                                         capture_output=True, timeout=300,
                                         env=dict(os.environ, OBFUGUARD_SEED="7"))
                    if not out.is_file():
                        if log.returncode < 0:
                            bad.append(f"{isa} {level}: the tool died of signal {-log.returncode}")
                        continue                       # nothing here it takes, and it says so
                    out.chmod(0o755)
                    images[mode] += 1
                    count = re.search(r"(?:Flattened|Relocated) (\d+) of", log.stdout + log.stderr)
                    taken[mode] += int(count.group(1)) if count else 0
                    after = run(out)
                    if after != before:
                        bad.append(f"{isa} {level}: {verb}, it ends with {after[0]} after {len(after[1].splitlines())} "
                                   f"of {len(before[1].splitlines())} lines")
                    check = subprocess.run([args.verifier_python, str(here / verifier), str(exe), str(out)],
                                           capture_output=True, text=True)
                    if check.returncode != 0:
                        bad.append(f"{isa} {level}: {verifier} says "
                                   + " / ".join(x.strip() for x in (check.stdout + check.stderr).strip().splitlines()[:3]))
    for mode, (verb, _, _) in engines.items():
        if not taken[mode]:
            bad.append(f"nothing was {verb} in any of the ten images, so nothing was tested")
    if bad:
        print("\n".join(bad))
        return 1
    print(f"a compiled 32-bit ARM program that calls: {taken[1]} bodies flattened in {images[1]} images and "
          f"{taken[2]} moved in {images[2]}, and every one of them prints what it printed before")
    return 0


if __name__ == "__main__":
    sys.exit(main())

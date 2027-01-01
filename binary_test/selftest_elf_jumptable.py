#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""A switch must still reach every one of its cases after the body moves.

A jump table is the one thing in a function body that does not survive being
relocated verbatim: its entries are measured from the table, the table stays
in read-only data, and so every case goes on naming the bytes the body used
to occupy. The engine rebuilds the table beside the moved body and repoints
the instruction that loads it.

What makes this worth a test of its own is how quietly the failure hides. A
binary whose table was rebuilt at the wrong base, or read one entry short,
still starts, still runs main, and still produces correct output for every
case the program happens to take. It breaks on the cases nobody exercised.
So this builds switches whose every case IS exercised, at several
optimisation levels, and compares the whole output rather than the exit code.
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
#include <cstdio>
#include <cstdint>

// A dense switch: the shape that compiles to a table.
static uint64_t dense(int k, uint64_t seed) {
    switch (k) {
        case 0:  return seed + 11;
        case 1:  return seed * 3 + 1;
        case 2:  return seed ^ 0x5a5a;
        case 3:  return seed - 7;
        case 4:  return seed << 1;
        case 5:  return seed >> 2;
        case 6:  return seed * seed % 1009;
        case 7:  return ~seed & 0xffff;
        case 8:  return seed + 101;
        case 9:  return seed * 5;
        case 10: return seed ^ 0x1234;
        case 11: return seed / 3 + 2;
        case 12: return seed % 97;
        case 13: return seed + 0xbeef;
        case 14: return seed * 7 + 3;
        case 15: return seed ^ 0xcafe;
        case 16: return seed - 13;
        case 17: return seed << 2;
        case 18: return seed >> 1;
        case 19: return seed * 11 % 503;
        case 20: return seed + 1;
        case 21: return seed * 13;
        case 22: return seed ^ 0x0f0f;
        case 23: return seed / 5 + 4;
        case 24: return seed % 61;
        case 25: return seed + 0xface;
        case 26: return seed * 17 + 5;
        case 27: return seed ^ 0xdead;
        case 28: return seed - 29;
        case 29: return seed << 3;
        default: return seed * 2 + 9;
    }
}

// Two tables in one body, and a loop around them, so the dispatch is not the
// last thing the function does.
static uint64_t twice(int a, int b, uint64_t seed) {
    uint64_t acc = seed;
    for (int round = 0; round < 3; ++round) {
        switch (a) {
            case 0: acc += 3; break;
            case 1: acc *= 2; break;
            case 2: acc ^= 0x11; break;
            case 3: acc -= 5; break;
            case 4: acc <<= 1; break;
            case 5: acc >>= 1; break;
            case 6: acc += 0x77; break;
            default: acc += 1; break;
        }
        switch (b) {
            case 0: acc ^= 0x22; break;
            case 1: acc += 13; break;
            case 2: acc *= 3; break;
            case 3: acc -= 2; break;
            case 4: acc |= 0x40; break;
            case 5: acc &= 0xfffff; break;
            default: acc += 2; break;
        }
    }
    return acc;
}

// A table reached through a function pointer, which is NOT a switch and must
// not be mistaken for one.
using Fn = uint64_t (*)(uint64_t);
static uint64_t f0(uint64_t v) { return v + 1; }
static uint64_t f1(uint64_t v) { return v * 2; }
static uint64_t f2(uint64_t v) { return v ^ 0x3c; }
static Fn kTable[3] = { f0, f1, f2 };

int main() {
    uint64_t acc = 1;
    // Every case, including the default on both sides of the range.
    for (int k = -3; k < 36; ++k) acc = dense(k, acc) % 1000003;
    for (int a = -1; a < 9; ++a)
        for (int b = -1; b < 8; ++b)
            acc = twice(a, b, acc) % 1000003;
    for (int i = 0; i < 3; ++i) acc = kTable[i](acc) % 1000003;
    std::printf("acc %llu\n", (unsigned long long)acc);
    for (int k = -3; k < 36; ++k)
        std::printf("dense %d -> %llu\n", k, (unsigned long long)dense(k, 12345));
    for (int a = -1; a < 9; ++a)
        for (int b = -1; b < 8; ++b)
            std::printf("twice %d %d -> %llu\n", a, b,
                        (unsigned long long)twice(a, b, 999));
    return 0;
}
"""


def build(src: Path, out: Path, compiler: str, flags: list[str]) -> bool:
    cmd = [compiler, "-std=c++20", *flags, "-o", str(out), str(src)]
    return subprocess.run(cmd, capture_output=True).returncode == 0


def obfuscate(tool: Path, target: Path, engine: str) -> tuple[Path | None, str]:
    flag = "--junk" if engine == "junk" else "--cff"
    proc = subprocess.run([str(tool), flag, str(target)], input="", capture_output=True,
                          text=True, timeout=600, cwd=str(tool.parent))
    out = target.with_name(target.name + f"_{engine}")
    text = proc.stdout + proc.stderr
    return (out if out.is_file() else None), text


def run(binary: Path) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as d:
        staged = Path(d) / binary.name
        shutil.copy2(binary, staged)
        staged.chmod(0o755)
        r = subprocess.run([f"./{staged.name}"], cwd=d, capture_output=True,
                           text=True, timeout=120)
        return r.returncode, r.stdout + r.stderr


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path, help="the built ObfuGuard")
    ap.add_argument("--compiler", default="g++")
    args = ap.parse_args()

    # The tool is run with its own directory as the working directory, so a relative path would be resolved against that and not against here.
    args.tool = args.tool.resolve()
    if not args.tool.is_file():
        print(f"no tool at {args.tool}", file=sys.stderr)
        return 2
    if shutil.which(args.compiler) is None:
        print(f"{args.compiler} is not installed - nothing to build against")
        return 0

    shapes = [
        ("O2", ["-O2"]),
        ("O1", ["-O1"]),
        ("O3", ["-O3"]),
        ("Os", ["-Os"]),
        ("O2-pie", ["-O2", "-fPIE", "-pie"]),
        ("O2-nopie", ["-O2", "-fno-pie", "-no-pie"]),
        # Split hot from cold and the switch body can end up in a fragment with an FDE of its own, entered from the other half.
        ("O2-split", ["-O2", "-freorder-blocks-and-partition"]),
    ]
    failures = 0
    checked = 0
    rebuilt_any = False
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        src = work / "switches.cpp"
        src.write_text(SOURCE)
        for name, flags in shapes:
            target = work / f"sw_{name}"
            if not build(src, target, args.compiler, flags):
                print(f"  {name:<10} skipped, {args.compiler} would not build it")
                continue
            want_code, want_out = run(target)
            for engine in ("junk", "cff"):
              label = f"{name}/{engine}"
              if True:
                obf, log = obfuscate(args.tool, target, engine)
                if obf is None:
                    # Nothing eligible is a result, not a failure: the non-PIE shape puts the only switch out of reach of both engines, and refusing it is what should happen.
                    if "No function could be flattened" in log or "no body was eligible" in log:
                        print(f"  {label:<16} ok    nothing eligible in this shape, "
                              f"and nothing was written")
                        continue
                    print(f"  {label:<16} FAIL  the tool wrote nothing")
                    failures += 1
                    continue
                rebuilt = next((l for l in log.splitlines() if "switch table" in l), "")
                # Not every shape compiles a switch to a table this reads. The non-PIE form indexes eight-byte absolute addresses instead of four-byte deltas, and is not recovered. That is a result worth testing too: what cannot be rebuilt has to be refused, never moved and left pointing at the old bytes.
                refused = 0
                # Two wordings, because two families of engine print this. The PE side says "with an indirect jump"; every ELF flattener says "reached through an indirect jump". Matching only the first made this branch unreachable for the engines this gate is pointed at, and the shapes it was meant to cover passed instead through the early-out above, which only says nothing was written at all.
                m = re.search(r"(\d+) (?:reached through an|with an) indirect jump", log)
                if m:
                    refused = int(m.group(1))
                if not rebuilt and not refused:
                    print(f"  {label:<16} FAIL  no table rebuilt and nothing refused, "
                          f"so the switch was moved unexamined")
                    failures += 1
                    continue
                got_code, got_out = run(obf)
                checked += 1
                if got_code != want_code or got_out != want_out:
                    first = next((i for i, (x, y) in enumerate(
                        zip(want_out.splitlines(), got_out.splitlines())) if x != y), None)
                    where = f", first difference on line {first + 1}" if first is not None else ""
                    print(f"  {label:<16} FAIL  exit {want_code} -> {got_code}{where}")
                    failures += 1
                    continue
                verify = subprocess.run(
                    [sys.executable, str(HERE / "verify_elf.py"), str(target), str(obf)],
                    capture_output=True, text=True, timeout=600)
                if verify.returncode != 0:
                    why = [l.strip() for l in verify.stdout.splitlines()
                           if l.strip().startswith("X ")]
                    print(f"  {label:<16} FAIL  structure: "
                          f"{why[0][2:] if why else verify.stdout.strip()[-200:]}")
                    for extra in why[1:3]:
                        print(f"  {'':<16}       {extra[2:]}")
                    failures += 1
                    continue
                tables = next((l.strip() for l in verify.stdout.splitlines()
                               if "switch tables" in l), "")
                if rebuilt:
                    print(f"  {label:<16} ok    {rebuilt.strip()}  |  {tables}")
                    rebuilt_any = True
                else:
                    print(f"  {label:<16} ok    no table this engine reads; "
                          f"{refused} body/bodies refused rather than moved")

    if not checked:
        print("nothing could be built - the test did not run")
        return 2
    if not rebuilt_any:
        print("\nno shape produced a table the engine rebuilt - this proves nothing")
        return 1
    print(f"\n{checked} shape(s) checked, {failures} failing.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

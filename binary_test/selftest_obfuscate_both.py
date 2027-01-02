#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""The combined option runs both engines, in that order, and leaves one file that still works.

The menu offers one thing, and what it does is not "whichever engine is available": it flattens and then injects, in that order, because the order is not a preference. Over forty x86-64 programs copied, rewritten and run against the original byte for byte, flattening and then injecting left 38 behaving exactly as they had and refused the other two outright; asking for them the other way round, the flattener refused all forty. The junk engine leaves a trampoline at a body's old address, so the prologue ends in a branch, which is the one shape the flattener will not take. On an arm64 library the same asymmetry is a count rather than a refusal -- 789 flattened bodies become 242 if the junk engine goes first.

So what has to hold is not only "a file came out". It is:

  * both engines ran, and the flattener ran first. A combined run that quietly
    did one of them would pass every other check here, which is why the counts
    are read out of the output and the order of the two lines is checked.
  * one file is left, named for the whole job rather than for either engine. Two
    would leave the question of which to ship.
  * the intermediate is gone. It is a half-obfuscated copy of the program, and
    leaving it beside the answer is how the wrong one gets shipped.
  * what was there before is still there. The intermediate has the name --cff
    gives its own result, so for a long time a combined run deleted that one.
  * the program still behaves. Structural checks have passed images that did not
    run before; this one is run.

Asking for either engine alone still works and is checked here too, because the
test suite depends on it and a combined mode that broke --cff would break
everything else silently.

Usage:
    python3 selftest_obfuscate_both.py --tool ./build/ObfuGuard
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Enough shapes that both engines find something: a loop with branches for the flattener, several small bodies for the trampolines, and printing so the behaviour is observable.
SOURCE = r"""
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) static int step(int v, int k) {
    if ((v & 1) == 0) v = v * 3 + k;
    else if ((v & 2) == 0) v ^= 0x5a5a;
    else v = (v >> 1) + k;
    return v;
}

__attribute__((noinline)) static int churn(int seed, int rounds) {
    int v = seed;
    for (int i = 0; i < rounds; i++) {
        switch (i % 4) {
        case 0: v = step(v, 7); break;
        case 1: v = step(v, 11) ^ i; break;
        case 2: v = step(v, 13) + (v >> 3); break;
        default: v = step(v, 17) - i; break;
        }
        if (v == 0) v = seed + i;
    }
    return v;
}

__attribute__((noinline)) static int tally(int n) {
    int t = 0;
    for (int i = 1; i <= n; i++) t += churn(i, i % 9 + 3);
    return t;
}

int main(void) {
    for (int s = 1; s <= 6; s++) printf("%d:%d ", s, churn(s, 40));
    printf("\n%d\n", tally(25));
    return 0;
}
"""

FLATTENED = re.compile(r"Flattened (\d+) of")
RELOCATED = re.compile(r"Relocated (\d+) of")


def build(cc: str, work: Path) -> Path | None:
    src = work / "t.c"
    src.write_text(SOURCE)
    exe = work / "t"
    r = subprocess.run([cc, "-O1", "-fno-inline-functions", "-o", str(exe), str(src)],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0 or not exe.is_file():
        print(f"  could not build the test program with {cc}: "
              f"{(r.stderr or r.stdout).strip().splitlines()[-1:]}")
        return None
    return exe


def run_tool(tool: Path, option: str, target: Path) -> tuple[int, str]:
    r = subprocess.run([str(tool), option, str(target)], input="", capture_output=True,
                       text=True, timeout=900, cwd=str(tool.parent))
    return r.returncode, r.stdout + r.stderr


def behaviour(exe: Path) -> tuple[int, bytes, bytes] | None:
    """Run it as ./name from its own directory, so argv[0] is the same string every time."""
    try:
        r = subprocess.run([f"./{exe.name}"], cwd=str(exe.parent), stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        return None
    return r.returncode, r.stdout, r.stderr


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path)
    ap.add_argument("--cc", default="cc")
    args = ap.parse_args()

    args.tool = args.tool.resolve()
    if not args.tool.is_file():
        print(f"no tool at {args.tool}")
        return 2
    # Exit 2, not 0. run_gates.py reads 2 as "could not run here" and anything else as an answer, so returning 0 from a gate that built nothing would report a pass for a test that never happened.
    if shutil.which(args.cc) is None:
        print(f"  skipped: no {args.cc} on this machine, so there is nothing to build and nothing to run")
        return 2

    failures: list[str] = []
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        exe = build(args.cc, work)
        if exe is None:
            print("  skipped: the test program did not build")
            return 2
        before = behaviour(exe)
        if before is None or before[0] != 0:
            print("  skipped: the test program does not run here, so nothing it is turned "
                  "into can be judged")
            return 2

        # --- both engines, one file ---------------------------------------
        both = work / "both"
        both.mkdir()
        shutil.copy2(exe, both / "t")
        (both / "t").chmod(0o755)
        rc, said = run_tool(args.tool, "--obfuscate", both / "t")

        flattened = FLATTENED.search(said)
        relocated = RELOCATED.search(said)
        if rc != 0:
            failures.append(f"--obfuscate exited {rc}")
        if not flattened or int(flattened.group(1)) == 0:
            failures.append("the combined run flattened nothing, so only one engine ran")
        if not relocated or int(relocated.group(1)) == 0:
            failures.append("the combined run relocated nothing, so only one engine ran")
        # The order is the whole claim, and both counts being non-zero does not establish it.
        if flattened and relocated and flattened.start() > relocated.start():
            failures.append("the junk engine ran before the flattener, which is the order that "
                            "costs the flattener most of its bodies")

        made = sorted(p.name for p in both.iterdir())
        if made != ["t", "t_obf"]:
            failures.append(f"a combined run left {made}, not the input and one answer: "
                            "an intermediate beside the result is how the wrong one gets shipped")

        after = behaviour(both / "t_obf") if (both / "t_obf").is_file() else None
        if after is None:
            failures.append("the combined result does not run")
        elif after != before:
            failures.append(f"the combined result behaves differently: rc {before[0]} -> "
                            f"{after[0]}, {len(before[1])} -> {len(after[1])} bytes of output")

        # --- the results of earlier runs, under the names the two steps use
        earlier = {"t_cff": b"what --cff made", "t_cff_junk": b"what --junk made of that"}
        for name, data in earlier.items():
            (both / name).write_bytes(data)
        rc, _said = run_tool(args.tool, "--obfuscate", both / "t")
        found = {p.name: p.read_bytes() for p in both.iterdir() if p.name not in ("t", "t_obf")}
        if rc != 0 or found != earlier:
            failures.append(f"a combined run beside the results of earlier ones exited {rc} and left {sorted(found)}, or something else in them")

        # --- each engine alone, which the rest of the suite depends on ----
        for option, suffix, pattern in (("--cff", "_cff", FLATTENED),
                                        ("--junk", "_junk", RELOCATED)):
            alone = work / option.lstrip("-")
            alone.mkdir()
            shutil.copy2(exe, alone / "t")
            (alone / "t").chmod(0o755)
            rc, said = run_tool(args.tool, option, alone / "t")
            out = alone / f"t{suffix}"
            if rc != 0 or not out.is_file():
                failures.append(f"{option} alone exited {rc} and left "
                                f"{sorted(p.name for p in alone.iterdir())}")
                continue
            if not pattern.search(said):
                failures.append(f"{option} wrote a file without saying what it did")
            ran = behaviour(out)
            if ran != before:
                failures.append(f"{option} alone changed what the program does")

    for line in failures:
        print(f"  FAIL  {line}")
    if failures:
        print(f"\n{len(failures)} failure(s).")
        return 1
    print("  the combined option flattens, then injects, leaves one file named for the whole job "
          "with no intermediate beside it and no earlier result gone, and the program prints what it printed")
    print("  each engine asked for alone still writes its own output and changes nothing the "
          "program does")
    print("\n1 program checked, 0 failing.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

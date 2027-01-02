#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""OBFUGUARD_SEED must actually pin the output.

Both engines are random by design -- flattening shuffles the dispatcher's
comparison order, junk mode draws the place each moved body gets -- so two runs over the
same input produce different bytes. That is the point of the obfuscation and a
problem for everything around it: CI cannot diff output, a bug that fires once
cannot be made to fire again, and a report of "it crashed" cannot be turned
into a binary to look at.

Four properties, and all four matter:

  same seed, twice        byte-identical output, or the seed is decorative
  two different seeds     different output, or the seed is being ignored
  no seed, twice          different output, or the obfuscation stopped being
                          random for everyone who never sets the variable
  a seed that is not a    a loud warning, because silently falling back to a
  number                  random seed looks repeatable until it is not

Run:  python3 selftest_determinism.py [path/to/ObfuGuard]
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
SEED_PE = REPO / "binary_exeption" / "test_no_pdb.exe"
TIMEOUT = 600

MODES = {"cff": ("--cff", ".cff.exe"), "junk": ("--junk", ".junk.exe")}


def tool_path() -> Path:
    def resolved(value) -> Path:
        return Path(value).expanduser().resolve()

    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        return resolved(sys.argv[1])
    env = os.environ.get("OBFUGUARD_EXE")
    if env:
        return resolved(env)
    for c in (REPO / "build" / "ObfuGuard", REPO / "build" / "Release" / "ObfuGuard.exe"):
        if c.exists():
            return c.resolve()
    sys.exit("ObfuGuard not found; pass its path or set OBFUGUARD_EXE")


def obfuscate(tool: Path, source: Path, mode_name: str, workroot: Path,
              tag: str, seed):
    """Run one pass in its own directory; returns (bytes or None, stdout)."""
    flag, suffix = MODES[mode_name]
    d = workroot / tag
    d.mkdir(parents=True)
    target = d / "t.exe"
    target.write_bytes(source.read_bytes())

    env = dict(os.environ)
    if seed is None:
        env.pop("OBFUGUARD_SEED", None)
    else:
        env["OBFUGUARD_SEED"] = str(seed)

    # On a PE, --junk still asks whether to take every eligible function; --cff asks nothing.
    r = subprocess.run([str(tool), flag, str(target)],
                       input=b"1\n" if flag == "--junk" else b"",
                       capture_output=True, timeout=TIMEOUT, env=env)
    out = (r.stdout + r.stderr).decode("utf-8", "replace")
    produced = d / f"t{suffix}"
    return (produced.read_bytes() if produced.exists() else None), out


def inputs():
    found = [SEED_PE] if SEED_PE.exists() else []
    for folder in sorted(p for p in HERE.iterdir() if p.is_dir()):
        exe = folder / f"{folder.name}.exe"
        if exe.is_file():
            found.append(exe)
        if len(found) >= 3:
            break
    return found


def main() -> int:
    tool = tool_path()
    sources = inputs()
    if not sources:
        sys.exit("no input PE found; expected binary_exeption/test_no_pdb.exe")

    failures = []
    workroot = Path(tempfile.mkdtemp(prefix="obfuguard-determinism-"))
    counter = 0

    def run(source, mode_name, seed):
        nonlocal counter
        counter += 1
        return obfuscate(tool, source, mode_name, workroot,
                         f"{source.stem}_{mode_name}_{counter}", seed)

    try:
        for source in sources:
            for mode_name in MODES:
                first, log = run(source, mode_name, 20261213)
                if first is None:
                    print(f"  skip {source.stem} {mode_name} (produced no output)")
                    continue
                if "[seed] 20261213 (from OBFUGUARD_SEED)" not in log:
                    failures.append(f"{source.stem} {mode_name}: the run did not "
                                    f"report the seed it was given; a log that does "
                                    f"not name the seed cannot be replayed")

                second, _ = run(source, mode_name, 20261213)
                if second != first:
                    size = len(first)
                    differing = (sum(1 for a, b in zip(first, second) if a != b)
                                 if second and len(second) == size else -1)
                    failures.append(f"{source.stem} {mode_name}: the same seed "
                                    f"produced different output ({differing} bytes "
                                    f"differ of {size})")
                    print(f"  FAIL {source.stem} {mode_name}: seed is not pinning output")
                    continue

                other, _ = run(source, mode_name, 777)
                if other == first:
                    failures.append(f"{source.stem} {mode_name}: two different "
                                    f"seeds produced identical output, so the seed "
                                    f"is not reaching this engine")
                    print(f"  FAIL {source.stem} {mode_name}: seed is ignored")
                    continue

                print(f"  ok   {source.stem} {mode_name}: pinned by seed, "
                      f"{len(first)} bytes")

        # Random by default. Junk mode over a real PE draws a place for dozens of functions, so two runs matching would mean the default stopped being random, not that a coin came up the same way twice.
        a, log_a = run(sources[0], "junk", None)
        b, _ = run(sources[0], "junk", None)
        if a is None or b is None:
            print("  skip unseeded comparison (junk mode produced no output)")
        elif a == b:
            failures.append("with no OBFUGUARD_SEED set, two runs produced "
                            "identical output; the obfuscation is no longer "
                            "random for anyone who does not set the variable")
            print("  FAIL unseeded runs are identical")
        else:
            print("  ok   unseeded runs still differ")
        if "(random; set OBFUGUARD_SEED" not in log_a:
            failures.append("an unseeded run did not print the seed it drew, so a "
                            "failure seen once cannot be reproduced")

        bad, log_bad = run(sources[0], "cff", "not-a-number")
        if "Warning: OBFUGUARD_SEED is not a number" not in log_bad:
            failures.append("a malformed OBFUGUARD_SEED was accepted silently; "
                            "the run looks repeatable and is not")
            print("  FAIL malformed seed is ignored silently")
        else:
            print("  ok   malformed seed is reported")
    finally:
        shutil.rmtree(workroot, ignore_errors=True)

    print(f"\n{len(sources)} input(s) x {len(MODES)} engine(s)")
    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  {f}")
        return 1
    print("OBFUGUARD_SEED pins the output, and leaving it unset does not")
    return 0


if __name__ == "__main__":
    sys.exit(main())

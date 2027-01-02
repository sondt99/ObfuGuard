#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Obfuscate output the tool itself produced.

Every other suite hands the tool a PE a compiler made. This one hands it a PE
*it* made -- an image with a section of relocated bodies, a rebuilt
exception directory living in `.0Pdata` rather than `.pdata`, trampolines
where function entries used to be.
Nothing in the corpus looks like that, and it is the one input shape the tool
is guaranteed to meet in the field, because people chain passes.

Some orders are supposed to work, some are supposed to be refused, and some
may do either as long as what they produce is sound. The refusals are the
interesting half:

  cff -> cff    `.0Cff` already exists; the image is already flattened
  cff -> junk   either: flattening moves the bodies it rewrote into a section of
                its own, and junk mode moves bodies out of the primary code
                section and not into it, so what is left for it is whatever
                flattening did not take. On this seed that is one body or none,
                depending on what the junk engine's own choices make of it, and
                none is a refusal with the count and the reason printed rather
                than a silent empty output
  junk -> junk  either: the second pass has .text full of functions the first
                one did not move, which are real work, and the only thing it
                may not touch is what is already relocated

A third pass is refused where a guard applies, and the CHAINS table below is what each one is actually held to.

Every stage that does produce a file is judged against the file it was given,
not against the original: the question at each step is whether that step was
sound, and verify_pe.py's model -- trampolines, relocated sections, an
untouched everything-but-.text -- is pairwise.

Run:  python3 stress_chained.py [path/to/ObfuGuard]
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
SEED = REPO / "binary_exeption" / "test_no_pdb.exe"
TIMEOUT = 600

sys.path.insert(0, str(HERE))

MODE = {"cff": ("--cff", ".cff.exe"), "junk": ("--junk", ".junk.exe")}

# Engines that may find nothing to do partway through a chain and refuse, rather than this meaning the chain broke. Junk mode moves bodies out of the primary code section and not into it, so once flattening has taken what it wanted there may be nothing left.
SOMETIMES_EMPTY = {"junk"}

# (chain, expectation for the LAST stage, why)
CHAINS = [
    (("cff", "cff"), "refused",
     "the second pass finds a .0Cff section and refuses rather than flatten "
     "already-flattened code"),
    (("cff", "junk"), "either",
     "junk mode relocating what flattening left in the primary code section, which on "
     "this seed is one body or none"),
    (("junk", "cff"), "output",
     "flattening bodies that junk mode moved into sections of their own"),
    # These two used to be "refused", for a reason that no longer holds: the first pass spent the section budget, so a second had nowhere to put anything. Packing relocated bodies several to a section freed that budget, and a second junk pass now has room.
    #
    # Refusing anyway would be wrong. After one junk pass .text still holds every function the pass did not move, and those are real work -- it is only the already-relocated bodies that must be left alone, which is now enforced directly by refusing to relocate anything outside the primary code section. So the expectation is "either": produce sound output, or refuse, but never produce unsound output. Each stage is still verified against the file it was handed.
    (("junk", "junk"), "either",
     "the section budget no longer runs out; what the second pass may touch is "
     "bounded by the primary-code-section rule instead"),
    (("cff", "junk", "cff"), "refused", "a third pass hits the .0Cff guard"),
    (("junk", "cff", "junk"), "either", "same as junk -> junk, one pass later"),
]


def tool_path() -> Path:
    # Always absolute. A case that runs the tool from another working directory -- path_relative does, to test a "./t.exe" input -- turns a relative tool path into a FileNotFoundError, and CI invokes these scripts as `./build/ObfuGuard`. Resolving here keeps that from depending on which case happens to run first.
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


def inputs():
    """The seed, plus any corpus binaries that happen to be built.

    On Linux CI the corpus does not exist -- it is MSVC output -- so the seed
    carries the suite there. On a machine that has run build_tests.ps1 the same
    script covers several shapes without being told about them.
    """
    found = [SEED] if SEED.exists() else []
    for folder in sorted(p for p in HERE.iterdir() if p.is_dir()):
        exe = folder / f"{folder.name}.exe"
        if exe.is_file():
            found.append(exe)
        if len(found) >= 3:
            break
    return found


def run_stage(tool: Path, mode_name: str, source: Path):
    """(output path or None, problem or None)."""
    flag, suffix = MODE[mode_name]
    # The junk engine asks one question about a PE -- take every eligible function, or pick by hand -- and that is the whole of what either engine now reads from stdin.
    stdin = b"1\n" if mode_name == "junk" else b""
    try:
        r = subprocess.run([str(tool), flag, str(source)], input=stdin,
                           capture_output=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return None, f"hung >{TIMEOUT}s"
    out = (r.stdout + r.stderr).decode("utf-8", "replace")
    if r.returncode < 0:
        return None, f"died on signal {-r.returncode}"
    if "AddressSanitizer" in out or "runtime error:" in out:
        key = next((l for l in out.splitlines()
                    if "runtime error:" in l or "AddressSanitizer" in l), "")
        return None, f"sanitizer :: {key.strip()[:120]}"
    produced = source.with_name(source.name[:-len(".exe")] + suffix)
    return (produced if produced.exists() else None), None


def check_chain(tool: Path, source: Path, chain, expect, why, workroot: Path):
    """The chain's problems, and what stopped it early if anything did."""
    import verify_pe
    label = " -> ".join(chain)
    d = workroot / f"{source.stem}_{'_'.join(chain)}"
    d.mkdir(parents=True)
    current = d / "t.exe"
    current.write_bytes(source.read_bytes())

    problems, stopped = [], None
    for i, mode_name in enumerate(chain):
        last = i == len(chain) - 1
        produced, problem = run_stage(tool, mode_name, current)
        if problem:
            problems.append(f"{source.stem} [{label}] stage {i + 1} ({mode_name}): "
                            f"{problem}")
            return problems, stopped

        if produced is None:
            if last and expect in ("refused", "either"):
                return problems, stopped             # the expected refusal
            # A stage that is not the last one may still have nothing to do, and saying so is not a failure: what flattening leaves in the primary code section for a junk pass is one body on this seed, or none, so cff -> junk -> cff stops at its second stage about half the time. The engine prints the count and the reason and writes nothing, which is the right answer to an input it cannot work on.
            #
            # It is reported rather than passed over, because a chain that quietly stops early is a chain that has stopped testing what it was written for, and that should be visible in the output and not only in a count of stages.
            if mode_name in SOMETIMES_EMPTY:
                return problems, f"stage {i + 1} ({mode_name}) had nothing to move"
            problems.append(f"{source.stem} [{label}] stage {i + 1} ({mode_name}): "
                            f"produced nothing, but this stage has to work -- {why}")
            return problems, stopped

        res = verify_pe.verify_pair(current, produced)
        for f in res.failures[:3]:
            problems.append(f"{source.stem} [{label}] stage {i + 1} ({mode_name}): "
                            f"output fails the structural gate against its own "
                            f"input: {f}")
        if problems:
            return problems, stopped

        if last and expect == "refused":
            problems.append(f"{source.stem} [{label}]: wrote {produced.name}, but "
                            f"this chain must be refused -- {why}")
        current = produced
    return problems, stopped


def main() -> int:
    tool = tool_path()
    sources = inputs()
    if not sources:
        sys.exit("no input PE found; expected binary_exeption/test_no_pdb.exe")

    failures = []
    stages = 0
    workroot = Path(tempfile.mkdtemp(prefix="obfuguard-chained-"))
    try:
        for source in sources:
            for chain, expect, why in CHAINS:
                stages += len(chain)
                problems, stopped = check_chain(tool, source, chain, expect, why,
                                                workroot)
                label = " -> ".join(chain)
                if problems:
                    failures.extend(problems)
                    print(f"  FAIL {source.stem}: {label}")
                elif stopped:
                    print(f"  ok   {source.stem}: {label}  ({stopped})")
                else:
                    print(f"  ok   {source.stem}: {label}  ({expect})")
    finally:
        import shutil
        shutil.rmtree(workroot, ignore_errors=True)

    print(f"\n{len(sources)} input(s) x {len(CHAINS)} chain(s), {stages} stages")
    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  {f}")
        return 1
    print("every chain either obfuscated soundly at each step or was refused")
    return 0


if __name__ == "__main__":
    sys.exit(main())

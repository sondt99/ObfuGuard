#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Many shapes of real 32-bit ARM program must survive the junk engine.

What this adds over selftest_arm32_synthetic.py and selftest_arm32_run.py, which build their images out of hand-encoded Thumb: those images are written by hand, so they contain the shapes I thought to write. A compiler emits shapes nobody chose -- literal pools in the middle of functions, constants completed by adding the pc, tail calls, switch tables, IT blocks -- and it emits them at four optimisation levels.

It also throws. The ARM32 engine rewrites .ARM.exidx, and until this existed nothing anywhere ran an exception through a body the engine had moved. The unwind table was checked structurally and never exercised: a table that is well formed and wrong unwinds into the wrong frame, and no structural check can tell the difference. Half the programs here throw through the functions being moved and catch outside them, so a table that describes the wrong thing shows up as a wrong answer or a terminate.

Needs an ARM32 cross-compiler and qemu-arm; without them it skips rather than passing quietly, the same way sweep_aarch64.py does.
"""

from __future__ import annotations

import argparse
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sweep_aarch64 import SHAPES, run           # noqa: E402

SYSROOT = "/usr/arm-linux-gnueabihf"


def program(seed: int, throws: bool) -> str:
    """One C++ program: the shared shapes, plus exceptions in half of them."""
    r = random.Random(seed)
    funcs, calls = [], []
    for i in range(r.randint(4, 9)):
        make = r.choice(SHAPES)[1]
        body, call = make(i, r)
        funcs.append(body)
        calls.append(call)

    src = "#include <cstdio>\n#include <stdexcept>\n"
    src += "\n".join(funcs) + "\n"
    if throws:
        # The throw is inside the function being moved and the catch is outside it, so unwinding has to cross a body whose index entry the engine rewrote. Depth is three frames, because a table that is wrong only about the outermost one still works at depth one.
        src += ("int deep(int x){ if((x%7)==0) throw std::runtime_error(\"deep\");\n"
                " if((x%7)==3) throw static_cast<long>(x);\n return x*3+1; }\n")
        src += ("int mid(int x){ return deep(x)+deep(x+1); }\n"
                "int outer(int x){ return mid(x)*2; }\n")
        src += ("int guarded(int x){ try { return outer(x); }\n"
                " catch (const std::runtime_error&) { return -1; }\n"
                " catch (long v) { return -(int)(v & 0xff) - 2; } }\n")

    src += "int main(void){long t=0;\n for(int v=-40;v<=40;++v){\n"
    for i, c in enumerate(calls):
        src += f'  printf("%d %d %d\\n", v, {i}, {c}); t += {c};\n'
    if throws:
        src += '  printf("g %d\\n", guarded(v)); t += guarded(v);\n'
    src += ' }\n printf("total %ld\\n", t);\n return (int)(t & 7);}\n'
    return src


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path)
    ap.add_argument("--count", type=int, default=40)
    ap.add_argument("--compiler", default="arm-linux-gnueabihf-g++")
    ap.add_argument("--qemu", default="qemu-arm")
    ap.add_argument("--sysroot", default=SYSROOT)
    ap.add_argument("--verifier-python", default=sys.executable,
                    help="an interpreter with pyelftools and capstone, for verify_arm32.py")
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--keep", type=Path, default=None)
    args = ap.parse_args()
    args.tool = args.tool.resolve()

    cc, qemu = shutil.which(args.compiler), shutil.which(args.qemu)
    if not cc or not qemu:
        missing = ", ".join(n for n, p in ((args.compiler, cc), (args.qemu, qemu)) if not p)
        print(f"skipped: {missing} not installed")
        return 0

    # Both engines, because they fail differently. The junk engine moves a body and leaves it otherwise alone, so what breaks is a reference that still names where the body used to be. The flattener rewrites the interior: the blocks come out in a shuffled order joined by a dispatcher, and what breaks is a transition, or a register the body wanted for itself.
    engines = (("2", "_junk", "Relocated", Path(__file__).with_name("verify_arm32.py")),
               ("1", "_cff", "Flattened", Path(__file__).with_name("verify_arm32_cff.py")))
    tally = {suffix: [0, 0, 0] for _, suffix, _, _ in engines}   # built, bodies, failing
    skipped = thrown = 0
    refused: dict[str, str] = {}
    bad: list[str] = []

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for s in range(args.count):
            d = root / f"p{s:03d}"
            d.mkdir()
            # Thumb and ARM alternate, because which instruction set a body is in is not written anywhere the engine can read except the low bit of a symbol, and a sweep in one set only would never exercise the other. Whether a program throws is on a different period from the instruction set and the optimisation level, so the three vary independently: they were all on s % 2 or s % 4 before, which made every throwing program -marm and every other one -mthumb, and left half the combinations unbuilt.
            iset = "-mthumb" if (s % 2) == 0 else "-marm"
            throws = (s // 2) % 2 == 1
            opt = ["-O2", "-O1", "-Os", "-O3"][(s // 4) % 4]
            (d / "a.cpp").write_text(program(s, throws))
            # A program that does not throw is built without exception support, and that is the only way the flattener sees anything here. g++ gives all but the simplest function an .ARM.extab entry naming a personality routine of the image's own, and beside that routine sits a scope table whose try and catch ranges are offsets from the start of the function. Moving a body whole keeps those offsets true, which is why the junk engine may take it; the flattener puts the blocks back in a different order, which does not.
            flags = [opt, iset] + ([] if throws else ["-fno-exceptions"])
            prog = d / "a"
            if subprocess.run([cc, *flags, "-o", str(prog), str(d / "a.cpp")],
                              capture_output=True).returncode != 0:
                skipped += 1
                continue
            want = run([qemu, "-L", args.sysroot, str(prog)], args.timeout)
            if want is None or want.returncode < 0:
                skipped += 1
                continue

            counted = False
            for menu, suffix, verb, verifier in engines:
                proc = subprocess.run([str(args.tool)], input=f"{menu}\n{prog}\n",
                                      capture_output=True, text=True, timeout=900,
                                      cwd=str(args.tool.parent))
                out = prog.with_name("a" + suffix)
                if not out.is_file():
                    # Nothing eligible is an answer, not a failure -- but it is an answer worth keeping, because an engine that never runs here makes its half of this sweep decoration. One breakdown is held so the summary can say why.
                    refused[suffix] = next(
                        (l.strip() for l in (proc.stdout + proc.stderr).splitlines()
                         if "left alone" in l), refused.get(suffix, ""))
                    continue
                tally[suffix][0] += 1
                if throws and not counted:
                    thrown += 1
                    counted = True
                m = re.search(verb + r" (\d+) of", proc.stdout + proc.stderr)
                if m:
                    tally[suffix][1] += int(m.group(1))
                out.chmod(0o755)

                why = None
                got = run([qemu, "-L", args.sysroot, str(out)], args.timeout)
                if got is None:
                    why = (f"never finished, where the original took well under "
                           f"{args.timeout}s")
                elif got.returncode != want.returncode or got.stdout != want.stdout:
                    first = next((i for i, (x, y) in enumerate(
                        zip(want.stdout.splitlines(), got.stdout.splitlines()))
                        if x != y), None)
                    why = (f"exit {want.returncode} -> {got.returncode}" +
                           (f", first difference on line {first + 1}" if first is not None
                            else ", output is the same length and matches"))
                else:
                    # No -I: it implies -s, which drops the user site directory where a CI runner's pip puts capstone and pyelftools.
                    check = subprocess.run([args.verifier_python, str(verifier),
                                            str(prog), str(out)],
                                           capture_output=True, text=True)
                    if check.returncode != 0:
                        head = (check.stdout + check.stderr).strip().splitlines()
                        why = ("runs the same but does not verify: " +
                               (head[0] if head else "?"))
                if why:
                    tally[suffix][2] += 1
                    bad.append(f"p{s:03d}{suffix} ({opt} {iset.lstrip('-')}"
                               f"{', throws' if throws else ''}): {why}")
                    if args.keep:
                        args.keep.mkdir(parents=True, exist_ok=True)
                        shutil.copytree(d, args.keep / f"p{s:03d}", dirs_exist_ok=True)

    failing = sum(t[2] for t in tally.values())
    for _, suffix, _, _ in engines:
        built, bodies, fail = tally[suffix]
        print(f"  {suffix.lstrip('_'):<4}  {built:4d} program(s), {bodies:6d} "
              f"body/bodies, {fail} failing")
    print(f"  {thrown} obfuscated program(s) throw through a body an engine rewrote")
    for b in bad[:20]:
        print(f"    X {b}")
    if skipped:
        print(f"  {skipped} program(s) this toolchain would not build or run")
    if not any(t[0] for t in tally.values()):
        print("\nnothing was obfuscated at all - this proves nothing")
        return 1
    # An engine that took nothing here has not been tested here, and the summary says so rather than passing quietly. It is not made fatal: these are small programs, and an engine legitimately finding nothing eligible in them is a fact about the programs. What would be fatal is an engine that produced something and got it wrong, which is counted above.
    for _, suffix, _, _ in engines:
        if tally[suffix][1]:
            continue
        name = suffix.lstrip("_")
        print(f"  {name} took nothing in any of these programs, so this sweep says "
              f"nothing about it")
        if refused.get(suffix):
            print(f"    the last one it looked at: {refused[suffix][:300]}")
    if not tally["_junk"][1]:
        print("\nthe junk engine touched nothing at all - that proves nothing")
        return 1
    if not thrown:
        print("\nno program that throws was obfuscated - the unwind table is untested")
        return 1
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())

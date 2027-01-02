#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Many shapes of real 32-bit ARM program must survive both engines, one at a time and one after the other.

What this adds over selftest_arm32_synthetic.py and selftest_arm32_run.py, which build their images out of hand-encoded Thumb: those images are written by hand, so they contain the shapes I thought to write. A compiler emits shapes nobody chose -- literal pools in the middle of functions, constants completed by adding the pc, tail calls, switch tables, IT blocks -- and it emits them at four optimisation levels.

It also throws. The ARM32 engine rewrites .ARM.exidx, and until this existed nothing anywhere ran an exception through a body the engine had moved. The unwind table was checked structurally and never exercised: a table that is well formed and wrong unwinds into the wrong frame, and no structural check can tell the difference. Half the programs here throw through the functions being moved and catch outside them, so a table that describes the wrong thing shows up as a wrong answer or a terminate.

Two compilers, because they index differently. g++ describes a function in .ARM.exidx only when something could unwind through it, so of a program of arithmetic it describes nearly nothing and there is nearly nothing for either engine to take. clang with -funwind-tables describes everything, which is what the NDK does and what an Android library looks like. Where there is no clang the sweep says so and goes on with g++ alone.

Needs an ARM32 cross-compiler and qemu-arm; without them it skips rather than passing quietly, the same way sweep_aarch64.py does.
"""

from __future__ import annotations

import argparse
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sweep_aarch64 import SHAPES, interpreter, run           # noqa: E402

SYSROOT = "/usr/arm-linux-gnueabihf"


def program(seed: int, throws: bool) -> str:
    """One C++ program: the shared shapes, plus exceptions in half of them."""
    r = random.Random(seed)
    funcs, calls = [], []
    for i in range(r.randint(4, 9)):
        make = r.choice(SHAPES)[1]
        body, call = make(i, r)
        # Kept out of line. At -O2 a function called twice from one loop is inlined into main, and both engines then see one enormous body instead of eight: the flattener was refusing a single function per program, and the junk engine averaged one and a half.
        funcs.append("__attribute__((noinline)) " + body)
        calls.append(call)
    body, call = interpreter(len(calls), r)
    funcs.append("__attribute__((noinline)) " + body)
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


def headers(cc: str) -> list[str]:
    """Where a cross g++ looks for headers, its own built-in ones aside, as arguments for a clang that has never heard of it."""
    said = subprocess.run([cc, "-E", "-v", "-x", "c++", "/dev/null"], capture_output=True, text=True).stderr
    found = re.search(r"search starts here:\n(?: .*\n)*#include <\.\.\.> search starts here:\n((?: .*\n)+)End of search", said)
    dirs = [os.path.realpath(line.strip()) for line in found.group(1).splitlines()] if found else []
    return [a for d in dirs if "/lib/gcc" not in d for a in ("-isystem", d)]


def compilers(cc: str, clang: str | None, d: Path):
    """{name: a function that builds a.cpp with some options} for what there is."""
    made = {"g++": lambda flags, src, out: [[cc, *flags, "-o", str(out), str(src)]]}
    if clang:
        common = [clang, "--target=armv7a-linux-gnueabihf", "-mfpu=vfpv3-d16", "-mfloat-abi=hard", "-nostdinc", "-isystem", subprocess.run([clang, "-print-resource-dir"], capture_output=True, text=True).stdout.strip() + "/include", *headers(cc), "-funwind-tables", "-fPIC", "-w"]
        with_clang = lambda flags, src, out: [[*common, *flags, "-x", "c++", "-c", "-o", f"{out}.o", str(src)], [cc, "-o", str(out), f"{out}.o"]]
        (d / "try.cpp").write_text("#include <cstdio>\n#include <stdexcept>\nint main() { try { throw std::runtime_error(\"\"); } catch (...) { puts(\"\"); } }\n")
        if all(subprocess.run(c, capture_output=True).returncode == 0 for c in with_clang(["-O1"], d / "try.cpp", d / "try")):
            made["clang"] = with_clang
    return made


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path)
    ap.add_argument("--count", type=int, default=40)
    ap.add_argument("--first", type=int, default=0, help="the program to begin with, for going further than the last run did")
    ap.add_argument("--compiler", default="arm-linux-gnueabihf-g++")
    ap.add_argument("--clang", default="clang")
    ap.add_argument("--qemu", default="qemu-arm")
    ap.add_argument("--sysroot", default=SYSROOT)
    ap.add_argument("--verifier-python", default=sys.executable, help="an interpreter with pyelftools and capstone, for the two readers")
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--jobs", type=int, default=1, help="how many programs to have in hand at a time")
    ap.add_argument("--keep", type=Path, default=None)
    args = ap.parse_args()
    args.tool = args.tool.resolve()

    cc, qemu = shutil.which(args.compiler), shutil.which(args.qemu)
    if not cc or not qemu:
        missing = ", ".join(n for n, p in ((args.compiler, cc), (args.qemu, qemu)) if not p)
        print(f"skipped: {missing} not installed")
        return 0

    # The last is the second done to what the first left, so that is what it is read against: one seed gives one flattened program, whichever option asked for it.
    here = Path(__file__).resolve().parent
    engines = (("--cff", "_cff", r"Flattened (\d+) of", "verify_arm32_cff.py", "a"),
               ("--junk", "_junk", r"Relocated (\d+) of", "verify_arm32.py", "a"),
               ("--obfuscate", "_obf", r"Relocated (\d+) of", "verify_arm32.py", "a_cff"))
    tally: dict[tuple[str, str], list[int]] = {}            # (compiler, engine) -> programs, bodies, failing
    skipped = thrown = 0
    bad: list[str] = []

    def one(s: int, name: str, build, d: Path) -> tuple[bool, list[tuple[str, int, str]]]:
        """One program: whether it was there to begin with, and for each engine that had something to say how many bodies it took and what is wrong."""
        d.mkdir()
        # Thumb and ARM alternate, because which instruction set a body is in is not written anywhere the engine can read except the low bit of a symbol, and a sweep in one set only would never exercise the other. Every program throws: one built by g++ that does not has nothing in its index, so there is nothing for either engine to take.
        iset = "-mthumb" if (s % 2) == 0 else "-marm"
        opt = ["-O2", "-O1", "-Os", "-O3"][(s // 2) % 4]
        (d / "a.cpp").write_text(program(s, True))
        prog = d / "a"
        if any(subprocess.run(c, capture_output=True).returncode for c in build([opt, iset], d / "a.cpp", prog)):
            return False, []
        want = run([qemu, "-L", args.sysroot, str(prog)], args.timeout)
        if want is None or want.returncode < 0:
            return False, []

        said = []
        for option, suffix, verb, verifier, before in engines:
            proc = subprocess.run([str(args.tool), option, str(prog)], input="", capture_output=True, text=True, timeout=900, cwd=str(args.tool.parent))
            out = prog.with_name("a" + suffix)
            if not out.is_file():
                # Nothing eligible is an answer, and one the summary counts. Anything else that leaves no output is not.
                if proc.returncode < 0:
                    said.append((suffix, -1, f"the tool died of signal {-proc.returncode}"))
                continue
            took = re.search(verb, proc.stdout + proc.stderr)
            out.chmod(0o755)

            why = ""
            got = run([qemu, "-L", args.sysroot, str(out)], args.timeout)
            if got is None:
                why = f"never finished, where the original took well under {args.timeout}s"
            elif got.returncode != want.returncode or got.stdout != want.stdout:
                first = next((i for i, (x, y) in enumerate(zip(want.stdout.splitlines(), got.stdout.splitlines())) if x != y), None)
                why = f"exit {want.returncode} -> {got.returncode}" + (f", first difference on line {first + 1}" if first is not None else ", nothing it printed is different")
            elif not (d / before).is_file():
                why = "flattened nothing by itself, and something here"
            else:
                # No -I: it implies -s, which drops the user site directory where a CI runner's pip puts capstone and pyelftools.
                check = subprocess.run([args.verifier_python, str(here / verifier), str(d / before), str(out)], capture_output=True, text=True)
                if check.returncode != 0:
                    why = "runs the same but does not verify: " + " / ".join((check.stdout + check.stderr).strip().splitlines()[:3])
            said.append((suffix, int(took.group(1)) if took else 0, why and f"({opt} {iset.lstrip('-')}): {why}"))
            if why and args.keep:
                shutil.copytree(d, args.keep / d.name, dirs_exist_ok=True)
        shutil.rmtree(d)
        return True, said

    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(args.jobs) as pool:
        root = Path(tmp)
        built_by = compilers(cc, shutil.which(args.clang), root)
        # Every third program is built by g++ too. It is clang's that the engines find something in.
        work = [(s, name, build, root / f"p{s:03d}-{name}") for s in range(args.first, args.first + args.count) for name, build in built_by.items() if name != "g++" or "clang" not in built_by or s % 3 == 0]
        for (s, name, _build, _d), (there, said) in zip(work, pool.map(lambda w: one(*w), work)):
            skipped += not there
            thrown += any(bodies >= 0 for _suffix, bodies, _why in said)
            for suffix, bodies, why in said:
                row = tally.setdefault((name, suffix), [0, 0, 0])
                row[0] += bodies >= 0
                row[1] += max(bodies, 0)
                row[2] += bool(why)
                if why:
                    bad.append(f"p{s:03d} {name} {suffix[1:]} {why}")

    print("  built by   engine  programs   bodies  failing")
    for (name, suffix), (programs, bodies, fail) in tally.items():
        print(f"  {name:<9}  {suffix.lstrip('_'):<6}  {programs:8d}  {bodies:7d}  {fail:7d}")
    print(f"  {thrown} of these programs throw through bodies an engine rewrote")
    for b in bad[:20]:
        print(f"    X {b}")
    if skipped:
        print(f"  {skipped} program(s) this toolchain would not build or run")
    if "clang" not in built_by:
        print("  no clang here that builds for 32-bit ARM, so nothing was tried on a program whose every function is described")
    # An engine that took nothing here has not been tested here. With g++ alone that is what happens to the flattener.
    for _, suffix, *_ in engines:
        if not sum(row[1] for (_n, x), row in tally.items() if x == suffix) and ("clang" in built_by or suffix == "_junk"):
            print(f"\n{suffix[1:]} took nothing in any of these programs - that proves nothing")
            return 1
    return 1 if bad or not thrown else 0


if __name__ == "__main__":
    sys.exit(main())

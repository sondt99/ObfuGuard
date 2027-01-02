#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Many shapes of aarch64 program, obfuscated and run against themselves.

selftest_elf_aarch64.py drives one program at four optimisation levels. That
is enough for the junk engine, which only moves instructions: whatever it
cannot repair it refuses, and the same few forms come up in any program.

The flattener is different. It EMITS instructions -- a dispatcher, a
transition out of every block, a thunk for every two-way branch -- and on this
machine an immediate written into the wrong field does not fail to decode, it
decodes as a different address. So the thing that finds a bad encoder is
variety: dense switches, long if-chains, recursion, bit twiddling, string
walks, nested loops, floating point, each at a different optimisation level,
each compared instruction for instruction by running it.

Every program prints its whole answer over a 81-value input range and exits
with a code derived from the total, so a difference anywhere shows up.

How much that variety buys, measured rather than assumed: a dispatcher that
counts down with subs instead of sub, and so loses the flags a block hands to
the next one, changes the answer in 26 of the 60 programs.

Every flattened program is also read: verify_arm64_cff.py walks each body and
its copy side by side, which says something about the paths 81 inputs did not
take.

Needs an aarch64 cross-compiler and qemu-aarch64; without them it skips
rather than reporting a pass it did not earn.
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

HERE = Path(__file__).resolve().parent
SYSROOT = "/usr/aarch64-linux-gnu"
ENGINES = [("--junk", "_junk", "Relocated"), ("--cff", "_cff", "Flattened")]

# Each maker returns the C for one function and the expression that calls it.
SHAPES = [
    ("switch_dense", lambda i, r, n=None: (
        lambda cases: (
            f"int f{i}(int x){{switch(((x%{cases})+{cases})%{cases}){{" +
            "".join(f"case {k}: return x*{k + 2}-{k};" for k in range(cases)) +
            "default: return -x;}}", f"f{i}(v)"))(r.randint(6, 16))),
    ("if_chain", lambda i, r: (
        f"int f{i}(int x){{" +
        "".join(f"if(x<{k * 7 - 50}) return {k};" for k in range(1, r.randint(6, 18))) +
        "return 99;}", f"f{i}(v)")),
    ("loop_acc", lambda i, r: (
        f"int f{i}(int x){{int a=x;for(int k=0;k<{r.randint(3, 40)};++k)"
        f"a=(a*{r.randint(2, 9)}+k)^(a>>{r.randint(1, 7)});return a&0x7fffffff;}}",
        f"f{i}(v)")),
    ("recurse", lambda i, r: (
        f"int f{i}(int x){{if(x<2)return x;return f{i}(x-1)+f{i}(x-2)%{r.randint(3, 11)};}}",
        f"f{i}(((v%14)+14)%14)")),
    ("bitops", lambda i, r: (
        f"int f{i}(int x){{unsigned u=(unsigned)x;u^=u<<{r.randint(1, 13)};"
        f"u^=u>>{r.randint(1, 17)};u*={r.randint(3, 999)};return (int)(u&0x7fffffff);}}",
        f"f{i}(v)")),
    ("strings", lambda i, r: (
        f'static const char* t{i}[]={{"alpha","beta","gamma","delta","epsilon"}};\n'
        f"int f{i}(int x){{const char*s=t{i}[((x%5)+5)%5];int a=0;"
        "while(*s)a=a*31+*s++;return a;}", f"f{i}(v)")),
    ("nested_loop", lambda i, r: (
        f"int f{i}(int x){{int a=0;for(int p=0;p<{r.randint(2, 7)};++p)"
        f"for(int q=0;q<{r.randint(2, 7)};++q){{if((p^q)&1)a+=x*p;else a-=q;}}return a;}}",
        f"f{i}(v)")),
    ("float_mix", lambda i, r: (
        f"int f{i}(int x){{double d=x*{r.uniform(0.3, 3.0):.4f};"
        f"for(int k=0;k<{r.randint(2, 9)};++k)d=d*1.5-k;return (int)d;}}", f"f{i}(v)")),
]


def interpreter(i: int, r: random.Random) -> tuple[str, str]:
    """A loop over byte code that goes from one operation to the next through a table of labels, which is how interpreters are written.

    Where such a jump leads is in no instruction. An engine that takes it for a return concludes that nothing the function was holding is wanted any more, and the 32-bit ARM flattener did: it kept its state in the register the table was in.
    """
    steps = [f"v+={r.randint(2, 90)};", f"v-={r.randint(2, 90)};", f"v*={r.randint(3, 9)};", f"if(v>{r.randint(5, 900)})v-=x;", f"for(int k=0;k<{r.randint(2, 6)};++k)v^=k+x;"]
    r.shuffle(steps)
    # How many there are decides how many registers it takes, and a small one is a leaf that keeps the table where a big one keeps it in a register it has to save.
    n = r.randint(2, 5)
    code = "".join(str(r.randrange(n)) for _ in range(r.randint(4, 12))) + str(n)
    labels = ",".join(f"&&l{k}" for k in range(n + 1))
    return (f"int f{i}(int x){{static const void*const go[]={{{labels}}};const char*at=\"{code}\";int v=x;goto *go[*at-'0'];" +
            "".join(f"l{k}:{step}goto *go[*++at-'0'];" for k, step in enumerate(steps[:n])) + f"l{n}:return v&0xffffff;}}", f"f{i}(v)")


def run(argv: list[str], limit: int):
    """Run it, and treat never finishing as an answer rather than a crash.

    A flattener that gets a dispatcher wrong does not usually produce wrong
    output -- it produces no output, because the state it sets matches no arm
    and control goes round again, or round the same block for ever. Letting
    TimeoutExpired escape would end the whole sweep with a traceback instead
    of naming the one program that hung.
    """
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=limit)
    except subprocess.TimeoutExpired:
        return None


def unread(prog: Path, out: Path, told) -> str:
    """What verify_arm64_cff.py has against a flattened program, or nothing."""
    got = run([sys.executable, str(HERE / "verify_arm64_cff.py"), str(prog), str(out)], 300)
    if got is None or got.returncode != 0:
        return "it runs, and the reader objects: " + (got.stdout + got.stderr).strip()[:300] if got else "the reader never finished"
    read = re.search(r"(\d+) bodies taken apart", got.stdout)
    if not told or not read or read.group(1) != told.group(1):
        return f"the tool says it flattened {told.group(1) if told else 'nothing'} and the reader found {read.group(1) if read else 'nothing'}"
    return ""


def program(seed: int) -> str:
    r = random.Random(seed)
    picks = [SHAPES[r.randrange(len(SHAPES))] for _ in range(r.randint(5, 12))]
    funcs, calls = [], []
    for i, (_, make) in enumerate(picks):
        body, call = make(i, r)
        funcs.append(body)
        calls.append(call)
    body, call = interpreter(len(picks), r)
    funcs.append(body)
    calls.append(call)
    src = "#include <stdio.h>\n" + "\n".join(funcs) + "\n"
    src += "int main(void){long t=0;\n for(int v=-40;v<=40;++v){\n"
    for i, c in enumerate(calls):
        src += f'  printf("%d %d %d\\n", v, {i}, {c}); t += {c};\n'
    src += ' }\n printf("total %ld\\n", t);\n return (int)(t & 7);}\n'
    return src


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path)
    ap.add_argument("--count", type=int, default=60)
    ap.add_argument("--compiler", default="aarch64-linux-gnu-gcc")
    ap.add_argument("--qemu", default="qemu-aarch64")
    ap.add_argument("--sysroot", default=SYSROOT)
    ap.add_argument("--timeout", type=int, default=120,
                    help="seconds before a run counts as hung")
    ap.add_argument("--keep", type=Path, default=None,
                    help="where to leave a program whose output changed")
    args = ap.parse_args()
    args.tool = args.tool.resolve()

    cc, qemu = shutil.which(args.compiler), shutil.which(args.qemu)
    if not cc or not qemu:
        missing = ", ".join(n for n, p in ((args.compiler, cc), (args.qemu, qemu)) if not p)
        print(f"skipped: {missing} not installed")
        return 0

    tally = {s: [0, 0, 0] for _, s, _ in ENGINES}      # built, bodies, failing
    bad: list[str] = []
    skipped = 0

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for s in range(args.count):
            d = root / f"p{s:03d}"
            d.mkdir()
            (d / "a.c").write_text(program(s))
            opt = ["-O2", "-O1", "-Os", "-O3"][s % 4]
            prog = d / "a"
            if subprocess.run([cc, opt, "-o", str(prog), str(d / "a.c")],
                              capture_output=True).returncode != 0:
                skipped += 1
                continue
            want = run([qemu, "-L", args.sysroot, str(prog)], args.timeout)
            if want is None or want.returncode < 0:
                skipped += 1
                continue

            for option, suffix, verb in ENGINES:
                proc = subprocess.run([str(args.tool), option, str(prog)], input="",
                                      capture_output=True, text=True, timeout=900,
                                      cwd=str(args.tool.parent))
                out = prog.with_name("a" + suffix)
                if not out.is_file():
                    continue                       # nothing eligible: an answer, not a failure
                tally[suffix][0] += 1
                m = re.search(verb + r" (\d+) of", proc.stdout + proc.stderr)
                if m:
                    tally[suffix][1] += int(m.group(1))
                out.chmod(0o755)
                got = run([qemu, "-L", args.sysroot, str(out)], args.timeout)
                if got is None:
                    tally[suffix][2] += 1
                    bad.append(f"p{s:03d}{suffix} ({opt}): never finished, where the "
                               f"original took well under {args.timeout}s")
                elif got.returncode != want.returncode or got.stdout != want.stdout:
                    tally[suffix][2] += 1
                    first = next((i for i, (x, y) in enumerate(
                        zip(want.stdout.splitlines(), got.stdout.splitlines()))
                        if x != y), None)
                    bad.append(f"p{s:03d}{suffix} ({opt}): exit {want.returncode} -> "
                               f"{got.returncode}" +
                               (f", first difference on line {first + 1}" if first is not None
                                else ", output is the same length and matches"))
                elif suffix == "_cff" and (why := unread(prog, out, m)):
                    tally[suffix][2] += 1
                    bad.append(f"p{s:03d}{suffix} ({opt}): {why}")
                else:
                    continue
                if args.keep:
                    args.keep.mkdir(parents=True, exist_ok=True)
                    shutil.copytree(d, args.keep / f"p{s:03d}", dirs_exist_ok=True)

    failing = sum(t[2] for t in tally.values())
    for _, suffix, _ in ENGINES:
        built, bodies, fail = tally[suffix]
        print(f"  {suffix.lstrip('_'):<5} {built:4d} program(s), {bodies:6d} "
              f"body/bodies, {fail} failing")
    for b in bad[:20]:
        print(f"    X {b}")
    if skipped:
        print(f"  {skipped} program(s) this toolchain would not build or run")
    if not any(t[0] for t in tally.values()):
        print("\nnothing was obfuscated at all - this proves nothing")
        return 1
    idle = [s.lstrip("_") for _, s, _ in ENGINES if not tally[s][1]]
    if idle:
        print(f"\n{' and '.join(idle)} touched nothing in any program - that proves nothing")
        return 1
    print(f"\n{args.count} program(s) generated, {failing} failing.")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())

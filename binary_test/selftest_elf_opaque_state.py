"""The defence has to beat the attack, and the attack has to still find the edges.

`attack_elf_cff.py` recovers every edge of a plainly flattened body by reading two immediates. `OBFUGUARD_OPAQUE_STATE=1` makes each edge work its state out from a predicate no cheap analysis decides, so the same reader is left holding two candidates and cannot say which. This builds one library, flattens it both ways, and checks three things that have to hold together:

  the two builds behave identically, and identically to the unflattened library,
  the attack recovers everything from the plain build,
  and the attack still finds the same state writes in the defended build but resolves none of them.

That last pairing is the point. A defence scores nothing for going unrecognised: if the writes stopped being found the reader would report nothing recovered while having simply failed to look, so the count of sites found is checked to be the same before the resolution rate is believed.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

SOURCE = """
#include <stdint.h>

__attribute__((noinline)) static int32_t mix(int32_t v) {
    int32_t t = v;
    for (int i = 0; i < 6; i++) {
        if ((t & 1) == 0) t = t * 3 + 0x1234;
        else if ((t & 2) == 0) t ^= 0x5a5a;
        else t -= i * 9000;
    }
    return t;
}

__attribute__((noinline)) static int32_t braid(int32_t v) {
    int32_t a = v, b = ~v;
    for (int i = 0; i < 5; i++) {
        switch ((a + i) & 3) {
        case 0: a += b; break;
        case 1: b ^= a; break;
        case 2: a -= 0xbeef; break;
        default: b += 0x777; break;
        }
        if (a > b) a >>= 1; else b <<= 1;
    }
    return a ^ b;
}

extern "C" int32_t drive(int32_t v) { return mix(v) + braid(v); }
extern "C" int32_t drive2(int32_t v) { return braid(mix(v)) - mix(braid(v)); }
"""

DRIVER = """
#include <stdio.h>
#include <dlfcn.h>
int main(int argc, char** argv) {
    void* h = dlopen(argv[1], RTLD_NOW);
    if (!h) { printf("dlopen: %s\\n", dlerror()); return 1; }
    int (*a)(int) = (int (*)(int))dlsym(h, "drive");
    int (*b)(int) = (int (*)(int))dlsym(h, "drive2");
    if (!a || !b) { printf("symbols missing\\n"); return 1; }
    for (int i = -3; i < 7; i++) printf("%d/%d ", a(i), b(i));
    printf("\\n");
    return 0;
}
"""


# What the defended form opens with, byte for byte: mov eax, esp / imul eax, eax / add eax, esp / and eax, 1 / neg eax. Its presence is what says the switch was honoured, so that a tool which ignored it fails here and not later as an unexplained number.
OPAQUE_HEAD = bytes((0x89, 0xE0, 0x0F, 0xAF, 0xC0, 0x01, 0xE0, 0x83, 0xE0, 0x01, 0xF7, 0xD8))


def flatten(tool: Path, target: Path, opaque: bool) -> tuple[Path | None, str]:
    env = dict(os.environ)
    env["OBFUGUARD_OPAQUE_STATE"] = "1" if opaque else "0"
    proc = subprocess.run([str(tool)], input=f"1\n{target}\n", capture_output=True, text=True,
                          timeout=600, cwd=str(tool.parent), env=env)
    out = target.with_name(target.name.replace(".so", "") + "_cff.so")
    return (out if out.is_file() else None), proc.stdout + proc.stderr


def attacked(original: Path, flattened: Path) -> tuple[int, int, int] | None:
    """How many state writes the reader found, resolved, and was left guessing at."""
    r = subprocess.run([sys.executable, str(HERE / "attack_elf_cff.py"), str(original),
                        str(flattened)], capture_output=True, text=True, timeout=900)
    if r.returncode != 0:
        print(f"  the reader exited {r.returncode}: {r.stderr.strip().splitlines()[-1:]}")
        return None
    m = re.search(r"(\d+) state writes found, (\d+) of them resolved to a named block: "
                  r"[\d.]+% of the control flow recovered by reading, (\d+) left holding",
                  r.stdout)
    if m is None:
        print(f"  the reader said nothing this understands: {r.stdout.strip().splitlines()[-1:]}")
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path)
    ap.add_argument("--compiler", default="g++")
    args = ap.parse_args()

    args.tool = args.tool.resolve()
    if not args.tool.is_file():
        print(f"no tool at {args.tool}", file=sys.stderr)
        return 2
    if shutil.which(args.compiler) is None:
        print(f"{args.compiler} is not installed - nothing to build against")
        return 0
    try:
        import capstone, elftools                                       # noqa: F401
    except ImportError:
        print("capstone and pyelftools are not installed - the reader cannot run here")
        return 0

    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        src, drv_src = work / "lib.cpp", work / "drv.c"
        src.write_text(SOURCE)
        drv_src.write_text(DRIVER)
        plain_in, opaque_in = work / "plain.so", work / "opaque.so"
        if subprocess.run([args.compiler, "-std=c++20", "-O2", "-fPIC", "-shared",
                           "-fno-omit-frame-pointer", "-o", str(plain_in), str(src)],
                          capture_output=True).returncode != 0:
            print(f"  {args.compiler} would not build the library")
            return 0
        shutil.copy2(plain_in, opaque_in)
        drv = work / "drv"
        if subprocess.run(["gcc", "-O1", "-o", str(drv), str(drv_src), "-ldl"],
                          capture_output=True).returncode != 0:
            print("  the driver would not build")
            return 0

        def behaviour(lib: Path) -> str:
            r = subprocess.run([str(drv), str(lib)], capture_output=True, text=True, timeout=120)
            return f"{r.returncode}:{r.stdout.strip()}"

        want = behaviour(plain_in)
        if "/" not in want:
            print(f"  FAIL  the unflattened library does not run: {want}")
            return 1

        plain_out, plain_said = flatten(args.tool, plain_in, opaque=False)
        opaque_out, opaque_said = flatten(args.tool, opaque_in, opaque=True)
        if plain_out is None or opaque_out is None:
            print("  ok    nothing was eligible in this library on this compiler")
            return 0

        failed = 0
        # Before any number is believed, check the switch was honoured at all. Without this a tool that ignored it reports a defended build that reads exactly like an undefended one, which is a true measurement of the wrong thing.
        if OPAQUE_HEAD not in opaque_out.read_bytes():
            print("  switch   FAIL  OBFUGUARD_OPAQUE_STATE=1 left no computed state in the "
                  f"output, so the flag did not reach the tool\n           it said: "
                  f"{' '.join(opaque_said.split())[:160]}")
            failed += 1
        elif OPAQUE_HEAD in plain_out.read_bytes():
            print("  switch   FAIL  the undefended build carries the computed state anyway")
            failed += 1
        else:
            print("  switch   ok    one build computes its state and the other names it")
        for label, lib in (("plain", plain_out), ("opaque", opaque_out)):
            got = behaviour(lib)
            if got != want:
                print(f"  {label:<8} FAIL  behaviour changed\n           want {want}\n"
                      f"           got  {got}")
                failed += 1
            else:
                print(f"  {label:<8} ok    behaves as the unflattened library does")

        a, b = attacked(plain_in, plain_out), attacked(opaque_in, opaque_out)
        if a is None or b is None:
            print("  FAIL  the reader could not be run against one of the builds")
            return 1
        (pf, pr, _), (of, _, og) = a, b

        if pf == 0:
            print("  FAIL  the reader found no state writes in the plain build, so it is "
                  "measuring nothing")
            failed += 1
        elif pr != pf:
            print(f"  attack   FAIL  the plain build should be read whole: {pr} of {pf} resolved")
            failed += 1
        else:
            print(f"  attack   ok    the plain build gives up all {pf} of its edges to a reader")

        if of != pf:
            print(f"  defence  FAIL  the reader found {of} state writes under the defence and "
                  f"{pf} without it, so the two are not being compared on the same edges")
            failed += 1
        elif og != of:
            print(f"  defence  FAIL  {og} of {of} edges left ambiguous; every one should be")
            failed += 1
        else:
            print(f"  defence  ok    the same {of} edges are found and none can be resolved")

        print(f"\n{failed} failing")
        return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""An image that has been through the tool can go through it again.

Two passes, in all four orders, on x86-64 and aarch64, and a third of the junk engine behind them. Each turns a PT_NOTE into the segment that maps what it wrote, for as long as there is one, and a program has no other room for a segment. So half the programs are given a single PT_NOTE, and from the second pass on the segment that is there has to grow. Three things are asked of what comes out, because three things were wrong with it and only one could be seen from outside.

  * No two sections share a name. Both passes called theirs .0junk, as the sections were named then, so everything that looks a section up by name read one of the two at random -- this project's own verifier among them, which then reported a mapped address as not mapped.
  * verify_elf.py accepts it, read against the image before the second pass and against the one before the first. And it still refuses the same image once one branch is made to leave it, because a check that was taught to accept something can as easily have been taught to accept anything.
  * It prints what the original prints, and part of what it prints is how many frames the unwinder finds from the bottom of a chain of calls. The second pass rebuilt the search table out of .eh_frame, where the bodies the first pass moved are not described, so they were gone from it. Such an image runs correctly until something is thrown through one of them, and then it ends.

The program is C and walks its own stack, so no C++ library for the other machine is needed.

    python3 selftest_elf_chained.py --tool /path/to/ObfuGuard
"""
from __future__ import annotations

import argparse
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PT_LOAD, PT_NOTE, PT_GNU_EH_FRAME = 1, 4, 0x6474E550

SOURCE = r"""
#include <stdio.h>
#include <unwind.h>

/* The engine gives its new code the program header of a note, so a second pass needs a second note. gcc for aarch64 writes one. Notes that are aligned differently cannot share a header. */
__asm__(".pushsection .note.og, \"a\", %note\n\t.balign 8\n\t.long 4, 16, 1\n\t.asciz \"OGT\"\n\t.zero 16\n\t.popsection");

#define APART __attribute__((noinline, noclone))

static _Unwind_Reason_Code step(struct _Unwind_Context* c, void* n) { (void)c; ++*(int*)n; return _URC_NO_REASON; }
APART int frames(void) { int n = 0; _Unwind_Backtrace(step, &n); return n; }

/* Each does something with what the next one returns, so none of these calls is a jump. */
APART int bottom(int x) { return frames() * 100 + x; }
APART int third(int x) { int r = bottom(x + 1); return r ^ (x & 1); }
APART int second(int x) { int r = third(x * 2); return r + (x > 3 ? 7 : 1); }
APART int first(int x) { int r = second(x - 1); return r - x; }
APART int down(int n) { return n ? down(n - 1) + 1 : first(n); }

/* Leaves with several ways out, which is what the flatteners take. */
APART int bucket(int v) {
    if (v < -100) return 3;  if (v < -20) return v * 5;  if (v < 0) return v ^ 0x55;
    if (v == 0) return 11;   if (v < 10) return v + 1000;  if (v < 50) return v * 3 - 1;
    return v & 0x7f;
}
APART unsigned mix(unsigned c, int n) {
    for (int k = 0; k < n; ++k) { if (c & 1) c = (c >> 1) ^ 0xedb88320u; else c >>= 1; if (c == 77) return 5; }
    return c;
}

int main(void) {
    for (int i = 0; i < 6; ++i) printf("frames %d = %d\n", i, first(i));
    for (int i = 0; i < 12; ++i) printf("down %d = %d\n", i, down(i));
    for (int v = -130; v < 130; v += 3) printf("bucket %d = %d\n", v, bucket(v));
    for (int n = 0; n < 40; ++n) printf("mix %d = %u\n", n, mix(0x12345678u + (unsigned)n, n));
    return 7;
}
"""

MODES = {"junk": "--junk", "cff": "--cff"}
# These have to come out. A flattener that runs second may find nothing left, because a body with a jump over its first bytes has no prologue to keep.
MUST_WRITE = {("junk", "junk"), ("cff", "junk")}
ORDERS = [("junk", "junk"), ("junk", "cff"), ("cff", "junk"), ("cff", "cff")]


class Target:
    def __init__(self, name: str, compiler: str, runner: list[str], wild: bytes):
        self.name, self.compiler, self.runner = name, compiler, runner
        self.wild = wild                       # a jump that leaves any image this small


def targets() -> list[Target]:
    root = Path("/usr/aarch64-linux-gnu")
    return [Target("x86-64", "gcc", [], b"\xe9\x00\x00\x00\x70"),
            Target("aarch64", "aarch64-linux-gnu-gcc", ["qemu-aarch64"] + (["-L", str(root)] if root.is_dir() else []),
                   struct.pack("<I", 0x14000000 | 0x1FFFFFF))]


def headers(data: bytes):
    phoff, shoff = struct.unpack_from("<QQ", data, 32)
    phnum = struct.unpack_from("<H", data, 56)[0]
    shnum, names = struct.unpack_from("<HH", data, 60)
    segments = [struct.unpack_from("<IIQQQQQQ", data, phoff + 56 * i) for i in range(phnum)]
    sections = [struct.unpack_from("<IIQQQQ", data, shoff + 64 * i) for i in range(shnum)]
    table = sections[names][4]
    return segments, [(data[table + s[0]:data.index(b"\0", table + s[0])].decode(), s) for s in sections]


def notes(path: Path) -> int:
    return sum(1 for s in headers(path.read_bytes())[0] if s[0] == PT_NOTE)


def keep_one_note(path: Path) -> None:
    """Blank every PT_NOTE but the first. A toolchain that writes only one is not hard to find, and one that writes four is what this runs on."""
    data = bytearray(path.read_bytes())
    phoff = struct.unpack_from("<Q", data, 32)[0]
    for i in [i for i, s in enumerate(headers(data)[0]) if s[0] == PT_NOTE][1:]:
        struct.pack_into("<I", data, phoff + 56 * i, 0)
    path.write_bytes(data)


def mapped(path: Path) -> int:
    return sum(1 for s in headers(path.read_bytes())[0] if s[0] == PT_LOAD)


def duplicate_names(path: Path) -> list[str]:
    names = [n for n, _s in headers(path.read_bytes())[1] if n]
    return sorted({n for n in names if names.count(n) > 1})


def with_a_wild_branch(path: Path, wild: bytes) -> Path:
    """A copy whose last-added body begins with a jump to nowhere."""
    data = bytearray(path.read_bytes())
    segments, _ = headers(data)
    va, off = next((s[3], s[2]) for s in segments if s[0] == PT_GNU_EH_FRAME)
    count = struct.unpack_from("<I", data, off + 8)[0]
    newest = max(va + struct.unpack_from("<i", data, off + 12 + 8 * i)[0] for i in range(count))
    at = next(s[2] + newest - s[3] for s in segments if s[0] == PT_LOAD and s[3] <= newest < s[3] + s[5])
    data[at:at + len(wild)] = wild
    out = path.with_name(path.name + ".wild")
    out.write_bytes(data)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path)
    ap.add_argument("--verifier-python", default=sys.executable)
    ap.add_argument("--opt", nargs="*", default=["-O1", "-O2"])
    args = ap.parse_args()
    tool = args.tool.resolve()

    def verify(before: Path, after: Path):
        r = subprocess.run([args.verifier_python, str(HERE / "verify_elf.py"), str(before), str(after)], capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    bad, written, grown, ran = [], 0, 0, []
    for t in targets():
        lacking = [x for x in [t.compiler] + t.runner[:1] if not shutil.which(x)]
        if lacking:
            print(f"  {t.name}: {lacking[0]} is not installed, so this half did not run")
            continue
        ran.append(t.name)
        for opt in args.opt:
            with tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                (d / "p.c").write_text(SOURCE)
                built = subprocess.run([t.compiler, opt, "-o", str(d / "p"), str(d / "p.c")], capture_output=True, text=True)
                if built.returncode:
                    print(f"  {t.name} {opt}: the program does not build\n{built.stderr}")
                    return 1
                original = d / "p"
                if not notes(original):
                    print(f"  {t.name} {opt}: the program has no note, and the first pass needs one")
                    return 1

                if opt != args.opt[0]:
                    keep_one_note(original)

                def run(p: Path):
                    r = subprocess.run(t.runner + [str(p)], capture_output=True, text=True, timeout=60)
                    return r.returncode, r.stdout

                want = run(original)
                if want[0] != 7:
                    print(f"  {t.name} {opt}: the program does not work before the first pass, status {want[0]}")
                    return 1
                for order in ORDERS:
                    label = f"{t.name} {opt} {' then '.join(order)}"
                    here = [original]
                    for mode in order:
                        r = subprocess.run([str(tool), MODES[mode], str(here[-1])], input="", capture_output=True, text=True)
                        out = here[-1].with_name(here[-1].name + "_" + mode)
                        if not out.is_file():
                            break
                        out.chmod(0o755)
                        here.append(out)
                    if len(here) < 3:
                        said = (r.stdout + r.stderr)
                        if order in MUST_WRITE or "No function could be flattened" not in said:
                            bad.append(f"{label}: pass {len(here)} wrote nothing: {said.strip().splitlines()[-1][:200]}")
                        else:
                            print(f"  {label:<34} nothing left for the second pass, and it says so")
                        continue
                    written += 1
                    last = here[-1]
                    before = len(bad)
                    twice = duplicate_names(last)
                    if twice:
                        bad.append(f"{label}: two sections are called {', '.join(twice)}")
                    got = run(last)
                    if got != want:
                        lines = [f"{a!r} is now {b!r}" for a, b in zip(want[1].splitlines(), got[1].splitlines()) if a != b]
                        bad.append(f"{label}: status {got[0]}, and {len(lines)} line(s) differ{': ' + lines[0] if lines else ''}")
                    for start in here[:-1]:
                        rc, said = verify(start, last)
                        if rc:
                            bad.append(f"{label}: verify_elf.py against {start.name} says\n      " + "\n      ".join(
                                l.strip() for l in said.splitlines() if l.strip().startswith("X"))[:700])
                    rc, said = verify(here[-2], with_a_wild_branch(last, t.wild))
                    if rc == 0 or "is not mapped" not in said:
                        bad.append(f"{label}: verify_elf.py accepts a branch that leaves the image")
                    r = subprocess.run([str(tool), "--junk", str(last)], input="", capture_output=True, text=True)
                    third = last.with_name(last.name + "_junk")
                    if not third.is_file():
                        bad.append(f"{label}: a third pass wrote nothing: {(r.stdout + r.stderr).strip().splitlines()[-1][:200]}")
                    else:
                        third.chmod(0o755)
                        if run(third) != want:
                            bad.append(f"{label}: after a third pass it answers differently")
                        rc, said = verify(last, third)
                        if rc:
                            bad.append(f"{label}: verify_elf.py against the second pass says {said.strip().splitlines()[-1][:300]}")
                        if not notes(last) and mapped(third) != mapped(last):
                            bad.append(f"{label}: with no note left the third pass found a header somewhere")
                        grown += not notes(last)
                    if len(bad) == before:
                        print(f"  {label:<34} ok")

    if not ran:
        print("skipped: no compiler for either machine")
        return 0
    if written and not grown:
        bad.append("no segment ever had to grow, so nothing here says that it can")
    if bad:
        print(f"\n{len(bad)} FAILED:")
        for b in bad:
            print(f"  {b}")
        return 1
    print(f"{written} image(s) that went through twice, and {grown} whose last segment grew for a third pass: every name its own, every frame still found, on {' and '.join(ran)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

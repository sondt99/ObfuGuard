#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""This tree's decoding of __unwind_info against llvm-objdump's, over the same bytes.

Every other check on the reader compares it with itself or with the machine code it claims to describe. This compares it with a second decoder that was written by other people from the same format document, which is the only check that can catch a misreading shared by the reader and everything built on it.

It is a gate rather than a probe because the shape of llvm-objdump's output is now known rather than guessed. A run that parses nothing fails: there is no reading of "zero entries agreed" that is good news.

What that output calls a function offset appears in three different places -- the top level index, the LSDA descriptors, and the entries of each second level page -- and only the last is a function's encoding. The three are told apart by what follows the offset on the line, which is a second level page offset, an LSDA offset, or an encoding.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import survey_macho as S                                    # noqa: E402

# "    [2]: function offset=0x000006bc, encoding[2]=0x54000003", and the same without the index when a page stores its encodings in full rather than by reference.
ENTRY = re.compile(r"function offset=0x([0-9a-fA-F]+),\s*encoding(?:\[\d+\])?=0x([0-9a-fA-F]+)")


def objdump_entries(tool: str, image: str) -> list[tuple[int, int]]:
    out = subprocess.run([*tool.split(), "--macho", "--unwind-info", image],
                         capture_output=True, text=True, timeout=300)
    if out.returncode:
        raise RuntimeError(out.stderr.strip()[:300])
    return sorted((int(a, 16), int(b, 16)) for a, b in ENTRY.findall(out.stdout))


def ours(image: str) -> list[tuple[int, int]]:
    data = pathlib.Path(image).read_bytes()
    secs, text_vmaddr = S.sections(data)
    hit = secs.get(("__TEXT", "__unwind_info"))
    if not hit:
        return []
    # llvm-objdump prints the offset from __TEXT; this reader works in addresses.
    return sorted((addr - text_vmaddr, enc) for addr, enc in
                  S.unwind_entries(data, hit[2], text_vmaddr))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("images", nargs="*")
    ap.add_argument("--objdump", default="xcrun llvm-objdump",
                    help="the second decoder, as a command")
    ap.add_argument("--least", type=int, default=1,
                    help="fail unless at least this many entries were compared")
    args = ap.parse_args()

    if not args.images:
        print("skipped: no Mach-O images were given to decode twice")
        return 0

    first = args.objdump.split()[0]
    if not shutil.which(first):
        print(f"skipped: no {first} to decode the table a second time")
        return 0

    compared = 0
    bad: list[str] = []
    for image in args.images:
        name = pathlib.Path(image).name
        try:
            theirs = objdump_entries(args.objdump, image)
        except Exception as why:
            bad.append(f"{name}: llvm-objdump would not read it: {why}")
            continue
        mine = ours(image)
        if mine != theirs:
            only_mine = [e for e in mine if e not in theirs][:4]
            only_theirs = [e for e in theirs if e not in mine][:4]
            bad.append(f"{name}: {len(mine)} entries here against {len(theirs)} there; "
                       f"only here {only_mine}, only there {only_theirs}")
        else:
            compared += len(mine)

    if bad:
        for line in bad[:10]:
            print(f"  {line}")
        return 1
    if compared < args.least:
        print(f"  {compared} entries compared over {len(args.images)} image(s), "
              f"which is fewer than the {args.least} this was told to expect")
        return 1
    print(f"{compared} compact unwind entries over {len(args.images)} image(s): every address and "
          f"every encoding identical to what llvm-objdump makes of the same bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())

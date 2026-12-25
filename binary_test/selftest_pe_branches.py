#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""A branch the PE flattener cannot encode costs the function it is in, and not the run.

A flattened body goes to a section of its own, megabytes from where it was. A branch that leaves it for an address that did not move has that much further to go, and the short form reaches 127 bytes. Most have a long form. `loop` and `jrcxz` do not.

Each image here holds functions that end in one such branch, among others that are nothing special. A function whose branch has a long form has to be flattened, one whose branch has not has to be left where it was with a reason in the report, and in either case the rest of the file has to come through. Every function is then called, before and after, and has to give the same answers.

Usage:
    python3 selftest_pe_branches.py /path/to/ObfuGuard
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from crafted_pe import (ALLOC_SMALL, CFF, JUNK, Function, build, can_run, code,  # noqa: E402
                        judge, obfuscate, tool_path, unwind_info, work)

XOR = b"\x31\xC0"                                  # xor eax, eax
CONDITIONS = ("jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
              "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg")
NO_LONG_FORM = "it holds a loop or jrcxz to an address outside it, and those have no long form"


def leaves(name: str, branch, target: str) -> Function:
    """Compares its argument with 9 and goes into the middle of `target`, or does not."""
    return Function(name, [XOR, b"\x83\xF9\x09", branch + (f"{target}.inside",),
                           b"\xB8\x4D\x00\x00\x00\xC3"])          # mov eax, 77 ; ret


def cases():
    """(name, functions, those the flattener has to leave alone, what the report has to say)."""
    ordinary = [work(f"f{n}", k=n) for n in range(1, 8)]

    # What /OPT:ICF tail folding and cold fragments look like: a two-byte jump into the next function, which has to stay because of it. The jump's own function has not.
    yield ("a short jump to an address that stays",
           [Function("odd", [XOR, ("jmp", "t.inside"), b"\x90" * 4]), work("t"), *ordinary],
           {"t"}, "")

    yield ("the short form of all sixteen conditions",
           [f for i, cc in enumerate(CONDITIONS)
            for f in (leaves(f"odd_{cc}", (cc,), f"t{i}"), work(f"t{i}", k=i))] + ordinary,
           {f"t{i}" for i in range(16)}, "")

    # The prefix makes no difference to where it goes, and has no place in the long form.
    yield ("a short branch with a hint in front of it",
           [Function("odd", [XOR, b"\x83\xF9\x09\x2E", ("je", "t.inside"),
                             b"\xB8\x4D\x00\x00\x00\xC3"]), work("t"), *ordinary],
           {"t"}, "")

    for op in ("loop", "loope", "loopne", "jrcxz"):
        yield (f"a {op} to an address that stays",
               [leaves("odd", (op,), "t"), work("t"), *ordinary], {"odd", "t"}, NO_LONG_FORM)

    # `near` jumps to the top of `odd`, and side by side in the new section their copies are in reach of each other. Then `odd` turns out to have to stay.
    yield ("a short jump to a function that is put back",
           [Function("near", [XOR, ("jmp", "odd"), b"\x90" * 4]), leaves("odd", ("loop",), "t"),
            work("t"), *ordinary], {"odd", "t"}, NO_LONG_FORM)

    # Inside its own function it reaches: the flattener puts what it goes to right after it.
    yield ("a loop and a jrcxz that stay in their function", [
        Function("odd", [XOR, b"\x83\xE1\x07", ("jrcxz", "odd.out"),     # and ecx, 7
                         "odd.again:", b"\x8D\x44\x48\x03",               # lea eax, [rax+rcx*2+3]
                         ("loop", "odd.again"),
                         "odd.out:", b"\x83\xC0\x05\xC3"]), *ordinary], set(), "")

    # Two readings of the same bytes: `mov eax, 0x90c3c031`, and `xor eax, eax ; ret` from its second byte on.
    yield ("a jump into the middle of its own instruction",
           [Function("odd", [("jmp.near", "odd.hidden"), b"\xB8", "odd.hidden:",
                             b"\x31\xC0\xC3\x90\xC3"]), *ordinary],
           {"odd"}, "it branches into the middle of one of its own instructions")

    # Neither of these two is ever reached. They only have to be in the way.
    yield ("a transaction's way out", [
        Function("odd", [XOR, ("jne", "odd.never"), b"\xC3", "odd.never:",
                         ("rip", b"\xC7\xF8", "odd.never"), b"\xC3"]), *ordinary],   # xbegin
           {"odd"}, "it holds a relative operand in a form that cannot be relocated")
    yield ("an operand counted from the low half of rip", [
        Function("odd", [XOR, ("jne", "odd.never"), b"\xC3", "odd.never:",
                         ("rip", b"\x67\x8B\x05", "f1"), b"\xC3"]), *ordinary],      # mov eax, [eip+x]
           {"odd"}, "it holds a relative operand in a form that cannot be relocated")

    # Two bytes in and eighty out, two thousand times over. The section is as big as it is by an estimate, and this is the shape that estimate is wrong for.
    yield ("a body that outgrows the new section", [
        Function("odd", [b"\x48\x83\xEC\x28", XOR, *[b"\x70\x00"] * 2000,             # jo to the next
                         b"\x83\xC0\x05\x48\x83\xC4\x28\xC3"],
                 unwind=unwind_info(4, [code(4, ALLOC_SMALL, 4)])), *ordinary],
           {"odd"}, "its flattened body does not fit in what is left of the new section")


def main() -> int:
    tool = tool_path(sys.argv)
    failures = []
    if not can_run():
        print("  this machine does not run x86-64 code, so nothing is called, only read")
    with tempfile.TemporaryDirectory() as td:
        for i, (name, functions, staying, says) in enumerate(cases()):
            image = build(Path(td) / f"case{i}.exe", functions)
            everyone = set(image.sizes)
            problems = [f"flattener: {p}" for p in judge(
                obfuscate(tool, image.path, CFF), image, everyone - staying, says)]
            # The junk engine has no long forms to give, and leaves more of these where they are. What it writes has to work all the same.
            run = obfuscate(tool, image.path, JUNK)
            problems += [f"junk engine: {p}" for p in judge(run, image, None)]
            print(f"  {'FAIL' if problems else 'ok  '} {name}")
            failures += [f"{name}: {p}" for p in problems]

    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  {f}")
        return 1
    print("no branch cost more than the function it was in")
    return 0


if __name__ == "__main__":
    sys.exit(main())

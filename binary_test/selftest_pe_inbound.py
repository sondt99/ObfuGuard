#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""A body the PE engines overwrite must be one that nothing else goes into, wherever that something is.

Both engines leave a jump at the top of a function they moved and filler in the rest of it. A jump into the rest from somewhere else in the program then runs filler. A linker makes such jumps whenever it folds two functions that end alike, so the gate looks for them first, and all it can say is that it found none. Every place it does not look is a function it lets through and should not.

Each image here holds a `victim`, seven ordinary functions, and one more that goes into the middle of the victim from a place the gate used to miss. The victim has to stay where it is, in both engines, with a reason in the report. The rest have to be moved. Every function is then called, before and after, and has to give the same answers.

Usage:
    python3 selftest_pe_inbound.py /path/to/ObfuGuard
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from crafted_pe import (CFF, JUNK, LEAF, Function, build, can_run, judge, obfuscate,  # noqa: E402
                        tool_path, work)

XOR = b"\x31\xC0"                       # xor eax, eax, which is also the victim's first instruction
RET = b"\xC3"
BAD = b"\x06\x06\x06"                   # not an instruction in 64-bit code, from any of the three
INTO = [XOR, ("jmp.near", "victim.inside")]

BRANCHED = "skipped: branched into at a non-entry address"
OPERAND = "skipped: read, or pointed at, at a non-entry address"
POSSIBLE = "skipped: possibly branched into by code that could not be read"
UNREADABLE = "skipped: part of the body is not instructions"
UNREAD = "could not be read to the end"
INDIRECT = "indirect jmp"
OUTSIDE = "skipped: not wholly inside a section that holds code"


def ordinary(first: int = 1) -> list:
    return [work(f"f{n}", k=n) for n in range(first, 8)]


def cases():
    """(name, functions, {how to build it}, {files beside it}, those that have to stay, what the report has to say)."""
    yield ("a branch from a function that is going to be moved itself",
           [Function("src", INTO), work("victim"), *ordinary()], {}, {}, {"victim"}, [BRANCHED])

    # Two bytes, and all it does is jump. Too small to be moved, so nobody read it.
    yield ("a branch from a function too small to move",
           [Function("src", [("jmp", "victim.inside")], alignment=2), work("victim", alignment=2),
            *ordinary()], {}, {}, {"src", "victim"}, [BRANCHED])

    # The exception table lists functions that have a frame. A leaf need not be in it, and this one is not.
    yield ("a branch from a function the exception table does not list",
           [Function("src", INTO, unwind=None), work("victim"), *ordinary()], {}, {},
           {"src", "victim"}, [BRANCHED])

    # Neither engine moves what is outside .text, so the function with the branch stays as well.
    yield ("a branch from another section",
           [work("victim"), *ordinary()], {"elsewhere": [Function("src", INTO)]}, {},
           {"src", "victim"}, [BRANCHED])

    # A constant in the middle of the code, and the branch behind it. The function that holds them stays because nobody can say what the rest of it is.
    yield ("a branch behind bytes that are not instructions",
           [Function("src", [XOR, b"\x85\xC9", ("jne", "src.on"), RET, BAD, "src.on:", *INTO]),
            work("victim"), *ordinary()], {}, {}, {"src", "victim"}, [POSSIBLE, UNREADABLE, UNREAD])

    # Two bytes of data that read as the start of a ten-byte `mov rax`, which takes the branch for its operand. What cannot be read comes after that.
    yield ("a branch that reads as part of the data in front of it",
           [Function("src", [XOR, b"\x85\xC9", ("jne", "src.on"), RET, b"\x48\xB8", "src.on:", *INTO,
                             b"\x90", BAD]), work("victim"), *ordinary()],
           {}, {}, {"src", "victim"}, [POSSIBLE, UNREADABLE, UNREAD])

    # The same constant in no function at all.
    yield ("a branch behind bytes that are not instructions, between two functions",
           [Function("src", [b"\x85\xC9", ("jne.near", "src.on"), XOR, RET, "src.end:", BAD, "src.on:", *INTO],
                     entries=[("src", "src.end", LEAF)]), work("victim"), *ordinary()], {}, {},
           {"victim"}, [POSSIBLE, UNREAD])

    # A jump table lies behind the constant, and what it goes through is not a branch anyone can follow. The table names the old addresses.
    yield ("a jump through a register behind bytes that are not instructions",
           [Function("src", [XOR, b"\x85\xC9", ("jne", "src.on"), RET, BAD, "src.on:",
                             ("rip", b"\x48\x8D\x15", "src.there"), b"\xFF\xE2",     # lea rdx, [there] ; jmp rdx
                             "src.there:", b"\x83\xC0\x09", RET]), work("victim"), *ordinary()],
           {}, {}, {"src"}, [UNREADABLE])

    yield ("the address of the middle of a function",
           [Function("src", [XOR, ("rip", b"\x48\x8D\x15", "victim.inside"), b"\xFF\xE2"]),
            work("victim"), *ordinary()], {}, {}, {"src", "victim"}, [OPERAND, INDIRECT])

    # Its own middle is as good as anyone else's. The copy would read the old body, which is filler by then.
    yield ("a function that reads a constant kept in its own body",
           [Function("src", [("rip", b"\x8B\x05", "src.k"), b"\x01\xC8", RET, "src.k:",
                             b"\x55\x90\x90\x90"]), work("victim"), *ordinary()],
           {}, {}, {"src"}, [OPERAND])

    # What a list takes out of the running is not moved. It is still there, and still jumps.
    yield ("a branch from a function on the blacklist",
           [Function("src", INTO), work("victim"), *ordinary()], {},
           {"blacklist_default.txt": "sub_{src:X}\n"}, {"src", "victim"}, [BRANCHED])

    # The exception table says it goes on into the next section, a few thousand bytes after this one has run out.
    yield ("a function that runs off the end of its section",
           [work("victim"), *ordinary(), work("long", entries=[("long", "small.end", LEAF)])],
           {"elsewhere": [Function("small", [XOR, RET, "small.end:"], unwind=None)]}, {},
           {"long", "small"}, [OUTSIDE])


def main() -> int:
    tool = tool_path(sys.argv)
    failures = []
    if not can_run():
        print("  this machine does not run x86-64 code, so nothing is called, only read")
    with tempfile.TemporaryDirectory() as td:
        for i, (name, functions, how, beside, staying, says) in enumerate(cases()):
            image = build(Path(td) / f"case{i}.exe", functions, **how)
            files = {file: text.format(**{n: image.labels[n] for n in image.sizes})
                     for file, text in beside.items()}
            problems = []
            for engine, mode in (("flattener", CFF), ("junk engine", JUNK)):
                run = obfuscate(tool, image.path, mode, beside=files)
                problems += [f"{engine}: {p}" for p in judge(run, image, set(image.sizes) - staying)]
                problems += [f"{engine}: the report never says {t!r}" for t in says
                             if run.produced and t not in run.log]
            print(f"  {'FAIL' if problems else 'ok  '} {name}")
            failures += [f"{name}: {p}" for p in problems]

    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  {f}")
        return 1
    print("nothing was overwritten that something else goes into")
    return 0


if __name__ == "__main__":
    sys.exit(main())

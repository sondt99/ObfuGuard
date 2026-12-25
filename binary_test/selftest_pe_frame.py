#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Flattening a function that has a stack frame, over the frames no compiler was asked to write.

The PE flattener takes such a function by making its frame sixteen bytes bigger and keeping the dispatcher's state in the new part. That is right only if everything that says how big the frame is changes together: the `sub rsp` at the top, every `add rsp` on the way out, each operand that reaches above the frame, and the unwind codes that describe all of it to Windows.

Each image here holds one frame that is unusual in a named way among seven functions that are not. The unusual one has to be either flattened correctly or left alone with a reason in the report. The other seven have to be flattened, because a tool that refuses the whole file is not being careful. Every function is then called, before and after, and has to give the same answers.

Usage:
    python3 selftest_pe_frame.py /path/to/ObfuGuard
"""
from __future__ import annotations

import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from crafted_pe import (ALLOC_SMALL, CFF, EPILOG, JUNK, PUSH_NONVOL, RBX,  # noqa: E402
                        SAVE_NONVOL, SAVE_NONVOL_FAR, Function, build, can_run, code, judge, obfuscate,
                        tool_path, unwind_info, work)

SUB8 = b"\x48\x83\xEC\x28"                   # sub rsp, 0x28, four bytes
ADD8 = b"\x48\x83\xC4\x28"                   # add rsp, 0x28

# The refusal has to be quick as well as right. The hang this began with was forever.
PROMPT = 5.0


def framed(name: str, unwind: bytes, before=(SUB8,), after=(ADD8,), k: int = 5) -> Function:
    """`work` with a frame around it."""
    return Function(name, [
        *before,
        b"\x31\xC0\x85\xC9", ("jle", f"{name}.1"),     # xor eax, eax ; test ecx, ecx
        b"\x83\xC0\x03",                               # add eax, 3
        f"{name}.1:",
        b"\x83\xF9\x09", ("jg", f"{name}.2"),          # cmp ecx, 9
        b"\x6B\xC0\x05",                               # imul eax, eax, 5
        f"{name}.2:",
        b"\x05" + struct.pack("<I", k),                # add eax, k
        *after,
        b"\xC3",
    ], unwind=unwind)


FRAME = [code(4, ALLOC_SMALL, 4)]            # the 0x28 bytes SUB8 takes


def cases():
    """(name, the unusual function, is it flattened, what the report has to say)."""

    # 254 one-slot codes and then a two-slot one in the last slot. A cursor kept in eight bits steps from 254 to 256, which is 0, and starts again.
    yield ("a count that wraps the cursor", work("odd", unwind=unwind_info(
        4, [code(0, PUSH_NONVOL, RBX)] * 254 + [code(0, SAVE_NONVOL, RBX)], count=255)),
        False, "unwind codes that cannot be read to their end")

    yield ("a code that runs past the count", framed("odd", unwind_info(
        4, FRAME + [code(0, SAVE_NONVOL, RBX)], count=2)),
        False, "unwind codes that cannot be read to their end")

    # Three slots, of which the count admits two.
    yield ("a far save cut short by the count", framed("odd", unwind_info(
        4, FRAME + [code(0, SAVE_NONVOL_FAR, RBX, b"\0\0\0\0")], count=3)),
        False, "unwind codes that cannot be read to their end")

    # Read as one slot, this leaves the rest of the list looking perfectly ordinary.
    yield ("an operation nobody has defined", framed("odd", unwind_info(
        4, FRAME + [code(0, 11, 0)])),
        False, "unwind codes that cannot be read to their end")

    # Version 2: the epilogue is five bytes long and ends where the function does. In a flattened copy it does not, and the unwinder believes the code rather than looking.
    yield ("epilogues given by position", framed("odd", unwind_info(
        4, [code(5, EPILOG, 1), code(0, EPILOG, 0)] + FRAME, version=2)),
        False, "epilogues described by their distance from the end")

    yield ("an ordinary frame", framed("odd", unwind_info(4, FRAME)), True, "")


def main() -> int:
    tool = tool_path(sys.argv)
    failures = []
    if not can_run():
        print("  this machine does not run x86-64 code, so nothing is called, only read")
    with tempfile.TemporaryDirectory() as td:
        for i, (name, odd, taken, says) in enumerate(cases()):
            others = [work(f"f{n}", k=n) for n in range(1, 8)]
            image = build(Path(td) / f"case{i}.exe", [odd, *others])
            everyone = set(image.sizes)
            problems = []
            run = obfuscate(tool, image.path, CFF, timeout=20)
            problems += [f"flattener: {p}" for p in judge(
                run, image, everyone if taken else everyone - {"odd"}, says)]
            if run.code is not None and run.seconds > PROMPT:
                problems.append(f"flattener: took {run.seconds:.1f}s over eight small functions")
            # The junk engine copies a body as it is, so none of this is its concern and it takes all eight.
            problems += [f"junk engine: {p}" for p in judge(
                obfuscate(tool, image.path, JUNK, timeout=20), image, everyone)]
            print(f"  {'FAIL' if problems else 'ok  '} {name}"
                  f"{'' if taken else '  (left alone, the other seven taken)'}")
            failures += [f"{name}: {p}" for p in problems]

    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  {f}")
        return 1
    print("every frame was either flattened and still works, or was left alone with a reason")
    return 0


if __name__ == "__main__":
    sys.exit(main())

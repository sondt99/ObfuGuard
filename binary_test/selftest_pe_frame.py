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

from crafted_pe import (ALLOC_SMALL, CFF, EPILOG, JUNK, PUSH_NONVOL, RBX, RDI, RSI,  # noqa: E402
                        SAVE_NONVOL, SAVE_NONVOL_FAR, SAVE_XMM128, Function, build, can_run,
                        code, judge, obfuscate, tool_path, unwind_info, work)

SUB8 = b"\x48\x83\xEC\x28"                   # sub rsp, 0x28, four bytes
ADD8 = b"\x48\x83\xC4\x28"                   # add rsp, 0x28

# The refusal has to be quick as well as right. The hang this began with was forever.
PROMPT = 5.0


def framed(name: str, unwind: bytes, before=(SUB8,), after=(ADD8,), k: int = 5) -> Function:
    """`work` with `before` ahead of it and `after` in front of the return."""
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

    # What MSVC does with a register it needs and no push for it: into the caller's home space, before the frame exists. Its unwind code counts from rsp after the frame does, so it grows with the frame, and the operand that reads it back grows too. rsi has the same thing in the far form of the code.
    yield ("registers saved in the home space", framed("odd", unwind_info(15, [
        code(15, SAVE_NONVOL_FAR, RSI, struct.pack("<I", 0x38)),
        code(15, SAVE_NONVOL, RBX, struct.pack("<H", 0x30 // 8)),
        code(15, ALLOC_SMALL, 3), code(11, PUSH_NONVOL, RDI)]),
        before=(b"\x48\x89\x5C\x24\x08",             # mov  [rsp+8], rbx
                b"\x48\x89\x74\x24\x10",             # mov  [rsp+0x10], rsi
                b"\x57\x48\x83\xEC\x20",             # push rdi ; sub rsp, 0x20
                b"\xBB\x11\x00\x00\x00\x31\xF6"),    # mov  ebx, 0x11 ; xor esi, esi
        after=(b"\x48\x8B\x74\x24\x38",              # mov  rsi, [rsp+0x38]
               b"\x48\x8B\x5C\x24\x30",              # mov  rbx, [rsp+0x30]
               b"\x48\x83\xC4\x20\x5F")), True, "")   # add  rsp, 0x20 ; pop rdi

    # Saved inside the frame, at a fixed distance from rsp that does not change.
    yield ("registers saved inside the frame", framed("odd", unwind_info(14, [
        code(14, SAVE_XMM128, 6, struct.pack("<H", 0x10 // 16)),
        code(9, SAVE_NONVOL, RBX, struct.pack("<H", 0x20 // 8))] + FRAME),
        before=(SUB8, b"\x48\x89\x5C\x24\x20",       # mov  [rsp+0x20], rbx
                b"\x0F\x29\x74\x24\x10",             # movaps [rsp+0x10], xmm6
                b"\xBB\x11\x00\x00\x00"),           # mov  ebx, 0x11
        after=(b"\x0F\x28\x74\x24\x10",              # movaps xmm6, [rsp+0x10]
               b"\x48\x8B\x5C\x24\x20", ADD8)), True, "")

    # The unwind code says how big the frame is and not how it was made, so the long form of either instruction goes with the same record. Widening one of the pair and not the other sends the function back to an address sixteen bytes away.
    yield ("a long sub rsp and a short add rsp", framed(
        "odd", unwind_info(7, [code(7, ALLOC_SMALL, 4)]), before=(b"\x48\x81\xEC\x28\x00\x00\x00",)),
        False, "with a one-byte immediate")
    yield ("a short sub rsp and a long add rsp", framed(
        "odd", unwind_info(4, FRAME), after=(b"\x48\x81\xC4\x28\x00\x00\x00",)),
        False, "with a one-byte immediate")

    # Its argument, put in the home space before the frame is there and read back three ways: past the frame with one byte of displacement, past it with four, and once more when the frame is gone and rsp is back where it was. The first two grow by sixteen and the last does not.
    yield ("the home space read from both sides of the frame", framed(
        "odd", unwind_info(8, [code(8, ALLOC_SMALL, 0)]),
        before=(b"\x89\x4C\x24\x08\x48\x83\xEC\x08",       # mov  [rsp+8], ecx ; sub rsp, 8
                b"\x48\xC7\x04\x24\x00\x00\x00\x00"),      # mov  qword [rsp], 0
        after=(b"\x03\x44\x24\x10",                       # add  eax, [rsp+0x10]
               b"\x03\x84\x24\x10\x00\x00\x00",           # add  eax, [rsp+0x10], the long way
               b"\x48\x83\xC4\x08",                       # add  rsp, 8
               b"\x03\x44\x24\x08")), True, "")           # add  eax, [rsp+8]

    # With the frame given back, or not yet taken, the dispatcher's place in it belongs to the caller, so it has to stay out of whatever branches there are.
    yield ("a branch after the frame is gone", framed("odd", unwind_info(4, FRAME), after=(
        ADD8, b"\x85\xC9", ("jle", "odd.out"), b"\x83\xC0\x07", "odd.out:")), True, "")
    yield ("a branch to after the frame is gone", Function("odd", [
        SUB8, b"\x31\xC0\x85\xC9", ("jle", "odd.none"), b"\x83\xC0\x03", ADD8, "odd.out:", b"\xC3",
        "odd.none:", b"\x83\xC0\x07", ("jmp", "odd.last"), "odd.last:", ADD8, ("jmp", "odd.out")],
        unwind=unwind_info(4, FRAME)), True, "")

    # What MSVC makes of `if (!p) return 0;`: the test comes before the first push, inside what the unwind data calls the prologue. In the copy that branch is longer, and the push and the allocation are both over four bytes later.
    early = unwind_info(11, [code(11, ALLOC_SMALL, 3), code(7, PUSH_NONVOL, RBX)])
    guard = b"\x31\xC0\x85\xC9"                               # xor eax, eax ; test ecx, ecx
    enter = b"\x53\x48\x83\xEC\x20"                           # push rbx ; sub rsp, 0x20
    leave = b"\x48\x83\xC4\x20\x5B"                           # add rsp, 0x20 ; pop rbx
    inner = [b"\x8D\x59\x03\x83\xF9\x09", ("jg", "odd.big"),  # lea ebx, [rcx+3] ; cmp ecx, 9
             b"\x6B\xDB\x05", "odd.big:", b"\x8B\xC3"]         # imul ebx, ebx, 5 ; mov eax, ebx
    yield ("a way out in front of the frame", Function("odd", [
        guard, ("jle", "odd.out"), b"\x90", enter, *inner, leave, "odd.out:", b"\xC3"],
        unwind=unwind_info(12, [code(12, ALLOC_SMALL, 3), code(8, PUSH_NONVOL, RBX)])), True, "")

    # So little in it that in the copy the short branch would still reach. It gets the long form all the same, because the unwind codes were told it would.
    yield ("a way out in front of the frame, close by", Function("odd", [
        guard, ("jle", "odd.out"), enter, b"\x8D\x59\x03\x8B\xC3", leave, "odd.out:", b"\xC3"],
        unwind=early), True, "")

    # The same, with a way out of its own that has a choice to make. Nothing on it may touch the caller's frame.
    yield ("a way out in front of the frame, with a branch on it", Function("odd", [
        guard, ("jle", "odd.out"), enter, *inner, leave, b"\xC3",
        "odd.out:", b"\xF6\xC1\x02", ("je", "odd.zero"), b"\x83\xC0\x07", "odd.zero:", b"\x83\xC0\x01\xC3"],
        unwind=early), True, "")

    # Reached with the frame and without it, so there is no one answer to where its operands are.
    yield ("an instruction on both sides of the frame", Function("odd", [
        guard, ("jo", "odd.shared"), enter, *inner, "odd.shared:", b"\x83\xC0\x01", leave, b"\xC3"],
        unwind=early), False, "an instruction that runs with the frame there and with it gone")

    # A push in the body moves rsp, and with it the dispatcher's place and every operand, eight bytes down onto the function's own variables.
    yield ("a push in the body", framed("odd", unwind_info(4, FRAME),
           before=(SUB8, b"\x48\x89\x4C\x24\x20\x51"),        # mov  [rsp+0x20], rcx ; push rcx
           after=(b"\x5A\x03\x44\x24\x20", ADD8)),             # pop  rdx ; add eax, [rsp+0x20]
           False, "rsp moves inside the body")

    # AVX-512 stores a one-byte displacement divided by the size of what it reads, so sixteen more is one more. It is on a path that is never taken, because this machine may not have the instruction.
    yield ("a displacement stored divided", framed("odd", unwind_info(4, FRAME), after=(
        b"\x39\xC0", ("je", "odd.out"),                      # cmp  eax, eax
        b"\x62\xF1\x7C\x08\x10\x4C\x24\x04",                # vmovups xmm1, [rsp+0x40]
        "odd.out:", ADD8)),
        False, "a displacement stored divided by the operand size")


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

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Bodies written for what can go wrong when a 32-bit ARM function is taken apart or moved, and proof that the two readers would notice if it did.

The dispatcher of the flattener compares, so it destroys the condition flags, and it needs a register nobody is using. Both are things a compiler is free to keep alive from one block to the next, and a function that does is right again only when the block that wants them is written out behind each of its predecessors, or the state travels somewhere else. Everything a body reaches through the pc has to be found again from another place. Each shape below has one of these in it, written once and assembled for both instruction sets, and the program that calls them has to print what it printed.

The junk engine gets the same program, and moves most of what the flattener takes apart and a few of the helpers. Both get it a second time with so much room between its code and what they add that the jump left at the top has to be the long one, which goes through r12.

verify_arm32_cff.py and verify_arm32.py say every such body is right by reading it. The second half damages the output one way at a time, the way a wrong engine would, and the reader has to object to each of them. Where the damage can show when the program runs, it has to show, or it would prove nothing.

usage: selftest_arm32_shapes.py --tool /path/to/ObfuGuard [--compiler arm-linux-gnueabihf-g++] [--sysroot /usr/arm-linux-gnueabihf]
"""
from __future__ import annotations

import argparse
import contextlib
import io
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import verify_arm32_cff as reader  # noqa: E402 -- it exits with "skipped" when capstone or pyelftools is not there

# name -> (what a body of this kind is there for when it is taken apart, or nothing when it cannot be, its arguments, its text). {} in an argument is the loop counter of main, and @ in a text the letter of the instruction set.
SHAPES = {
    "flags": ("compares once and branches twice", "{}", """
    cmp r0, #5
    blt 1f
    beq 2f
    mov r0, #300
    b 3f
1:  mov r0, #100
    b 3f
2:  mov r0, #200
3:  bx lr"""),
    "scratch": ("keeps r12 and r3 from one block to another", "{}, {} & 1", """
    add r12, r0, #7
    add r3, r0, #9
    cmp r0, #0
    beq 1f
    add r0, r0, #1
1:  cmp r1, #0
    beq 2f
    add r0, r0, #2
2:  add r0, r0, r12
    mov r2, r3
    add r0, r0, r2, lsl #1
    bx lr"""),
    "within": ("hands r3 and the flags to code that was cut out of it", "{}, {} & 1", """
    .save {r4, lr}
    push {r4, lr}
    ifzero r0, 1f
    add r3, r0, #7
    cmp r0, #5
    bl @hp_both
1:  ifzero r1, 2f
    add r0, r0, r1, lsl #3
2:  pop {r4, pc}"""),
    "hands": ("has r3 read by what it calls, and r12 and r2 by itself afterwards", "{}, {} & 1", """
    .save {r4, lr}
    push {r4, lr}
    add r12, r0, #2
    add r3, r0, #3
    add r2, r0, #1
    cmp r1, #0
    beq 1f
    add r0, r0, #9
1:  add r0, r0, r12
    bl @hp_third
    add r0, r0, r2, lsl #3
    add r0, r0, r12, lsl #1
    cmp r1, #0
    beq 2f
    add r0, r0, #1
2:  pop {r4, pc}"""),
    "choose": ("runs instructions under a condition, a load and a return among them", "{}, {} & 3", """
    cmp r0, #9
    ite gt
    subgt r0, r0, #3
    addle r0, r0, #4
    cmp r1, #1
    blo 1f
    itt ne
    ldrne r2, 4f
    addne r0, r0, r2
    it hi
    bxhi lr
    add r0, r0, #50
    b 2f
1:  add r0, r0, #600
2:  bx lr
    .balign 4
4:  .word 0x10203"""),
    "literal": ("reads constants that stand between its blocks, one of them twice as wide, and one address made from the pc", "{}", """
    cmp r0, #0
    beq 2f
    ldr r2, 1f
    eor r0, r0, r2
    adr r3, 1f
    ldr r3, [r3, #4]
    add r0, r0, r3
    ldrd r2, r3, 1f
    add r0, r0, r2, lsl #4
    eor r0, r0, r3, lsr #9
    b 2f
    .balign 4
1:  .word 0x1234, 0x7fffffff
2:  tst r0, #2
    beq 3f
    ldr r3, 1b
    eor r0, r0, r3
3:  bx lr"""),
    "apart": ("reaches data by the distance from the pc", "{}, {} & 1", """
    cmp r1, #0
    ldr r2, 1f
2:  add r2, pc
    beq 3f
    ldr r2, [r2, #4]
    b 4f
    .balign 4
1:  .word @words - (2b + AHEAD)
3:  ldr r2, [r2]
4:  add r0, r0, r2
    bx lr"""),
    "based": ("counts from the address of a constant of its own, as glibc's _start does", "{}, {} & 1", """
    cmp r1, #0
    beq 3f
    ldr r2, 1f
    adr r3, 1f
    add r2, r2, r3
    ldr r2, [r2, #4]
    b 4f
    .balign 4
1:  .word @words - 1b
3:  mov r2, #3
4:  add r0, r0, r2
    bx lr"""),
    "table": ("is a switch", "{} % 7", """
    cmp r0, #3
    switch @case, 9f
@case0: mov r0, #10
    b 8f
@case1: mov r0, #20
    b 8f
@case2: mov r0, #30
    b 8f
@case3: mov r0, #40
8:  cmp r0, #25
    blt 9f
    add r0, r0, #1
9:  bx lr"""),
    "aside": ("", "{} % 5", """
    add kept, r0, #7
    cmp r0, #3
    bhi 9f
    aside @way
@way0: add r0, r0, #10
    b 8f
@way1: add r0, r0, #20
    b 8f
@way2: add r0, r0, #30
    b 8f
@way3: add r0, r0, #40
8:  add r0, r0, kept
9:  bx lr"""),
    "split": ("has a part somewhere else that comes back into the middle", "{}, {} & 3", """
    add r3, r0, #11
    cmp r1, #0
    beq 1f
    cmp r1, #2
    bhs @cold
    add r0, r0, #2
1:  add r0, r0, #4
@back:
    add r0, r0, r3
    cmp r1, #0
    beq 2f
    add r0, r0, #8
2:  bx lr"""),
    "tail": ("leaves for another function, once always and once only sometimes", "{}, {} & 1", """
    cmp r1, #0
    beq 1f
    tst r0, #2
    bne @flags
    add r0, r0, #1
    b @scratch
1:  add r0, r0, #30
    b @flags"""),
    "never": ("ends in a call that does not come back", "{} % 5", """
    .save {r4, lr}
    push {r4, lr}
    cmp r0, #7
    bhi 2f
    beq 1f
    add r0, r0, #70
1:  add r0, r0, #5
    pop {r4, pc}
2:  bl abort"""),
    "frame": ("puts its frame up in one block and takes it down in two", "{}, {} & 1", """
    .save {r4, r5, r6, lr}
    cmp r0, #0
    beq 3f
    push {r4, r5, r6, lr}
    mov r4, r1
    mov r5, r0
    cmp r1, #0
    beq 1f
    bl @scratch
    add r0, r0, r5
    ifzero r4, 1f
    add r0, r0, #6
    pop {r4, r5, r6, pc}
1:  add r0, r0, #60
    pop {r4, r5, r6, lr}
3:  bx lr"""),
    "loop": ("goes round", "{}", """
    mov r1, #0
1:  subs r0, r0, #1
    blt 2f
    tst r0, #1
    beq 1b
    add r1, r1, r0, lsl #2
    b 1b
2:  mov r0, r1
    bx lr"""),
    "labels": ("jumps to one of its own labels through a register, and uses there what it had before", "{}, {} & 1", """
    plus r2, r0, #7
    cmp r1, #0
    beq 1f
    add r0, r0, #50
1:  ldr r3, 9f
2:  add r3, pc
    ldr r3, [r3, r1, lsl #2]
    bx r3
    .balign 4
9:  .word @places - (2b + AHEAD)
@place0:
    add r0, r0, #30
@place1:
    plus r0, r0, r2
    bx lr"""),
    "place": ("", "{}, {} & 1", """
    add r12, r0, #7
    ldr r3, 9f
2:  add r3, pc
    ldr r3, [r3, r1, lsl #2]
    cmp r1, #0
    beq 1f
    add r0, r0, #50
1:  bx r3
    .balign 4
9:  .word @others - (2b + AHEAD)
@other0:
    add r0, r0, #30
@other1:
    add r0, r0, r12
    bx lr"""),
    "pieces": ("", "{}, {} & 1", """
    add r12, r0, #7
    ldr r3, 9f
2:  add r3, pc
    ldr r3, [r3, r1, lsl #2]
    bx r3
    .balign 4
9:  .word @parts - (2b + AHEAD)
@part1:
    add r0, r0, r12
    eor r0, r0, r12, lsl #5
    add r0, r0, r0, lsr #3
    bic r0, r0, #0xff0000
    bx lr
@part0:
    ldr r3, 9f
2:  add r3, pc
    ldr r3, [r3, #4]
    cmp r0, #4
    bgt 1f
    add r0, r0, #100
    b 3f
1:  add r0, r0, #50
3:  bx r3
    .balign 4
9:  .word @parts - (2b + AHEAD)"""),
    "full": ("", "{}, {} & 1", """
    add r2, r0, #1
    add r3, r0, #2
    add r12, r0, #3
    cmp r1, #0
    beq 1f
    add r0, r0, #1
1:  cmp r0, #0
    beq 2f
    add r0, r0, #2
2:  add r0, r0, r1
    add r0, r0, r2
    add r0, r0, r3
    add r0, r0, r12
    bx lr"""),
    "carries": ("", "{}", """
    orr r0, r0, #0x40000000
    mov r3, #4
    adds r2, r3, #0
1:  adcs r0, r0, r0
    sub r3, r3, #1
    teq r3, #0
    bne 1b
    adc r0, r0, #0
    bx lr"""),
}

SETS = {
    "t_": """    .thumb
    .equ AHEAD, 4
    .equ SET, 1
    .macro plus d, a, b
    add.w \\d, \\a, \\b
    .endm
    .macro ifzero r, to
    cbz \\r, \\to
    .endm
    @ Where it goes is measured from itself and where its table is from r2, so a copy of it goes wrong by itself: nothing here is in r12.
    kept .req r3
    .macro aside case
    adr.w r2, 7f
    tbb [r2, r0]
7:  .byte (\\case\\()0 - 7b) / 2, (\\case\\()1 - 7b) / 2, (\\case\\()2 - 7b) / 2, (\\case\\()3 - 7b) / 2
    .endm
    .macro switch case, other
    bhi \\other
    tbb [pc, r0]
9000: .byte (\\case\\()0 - 9000b) / 2, (\\case\\()1 - 9000b) / 2, (\\case\\()2 - 9000b) / 2, (\\case\\()3 - 9000b) / 2
    .endm
""",
    "a_": """    .arm
    .equ AHEAD, 8
    .equ SET, 0
    .macro plus d, a, b
    add \\d, \\a, \\b
    .endm
    .macro ifzero r, to
    cmp \\r, #0
    beq \\to
    .endm
    kept .req r12
    .macro aside case
    adr r2, 7f
    add pc, r2, r0, lsl #2
7:  b \\case\\()0
    b \\case\\()1
    b \\case\\()2
    b \\case\\()3
    .endm
    .macro switch case, other
    addls pc, pc, r0, lsl #2
    b \\other
    b \\case\\()0
    b \\case\\()1
    b \\case\\()2
    b \\case\\()3
    .endm
""",
}

# What the shapes call and are entered from. None of it can be flattened: too short, or one block.
HELPERS = {
    "cold": "add r3, r3, #100\n    b @back",
    "hp_both": "add r3, r3, #1\n    ite lt\n    movlt r12, #1\n    movge r12, #0\n    add r0, r3, r12, lsl #5\n    bx lr",
    "hp_third": "add r0, r0, r3, lsl #2\n    bx lr",
}


def program(letter: str) -> str:
    text = "    .syntax unified\n    .arch armv7-a\n    .text\n" + SETS[letter]
    for name, body in [(n, s[2]) for n, s in SHAPES.items()] + [(n, "\n    " + b) for n, b in HELPERS.items()]:
        # A function that keeps nothing has no frame to describe, and says it cannot be unwound.
        rules = "" if ".save" in body else "    .cantunwind\n"
        text += f"    .globl {letter}{name}\n    .type {letter}{name}, %function\n    .balign 16\n{letter}{name}:\n    .fnstart\n{rules}{body.lstrip(chr(10)).replace('@', letter)}\n    .fnend\n    .size {letter}{name}, .-{letter}{name}\n"
    tables = "".join(f"{letter}{table}s: .word {letter}{table}0 + SET, {letter}{table}1 + SET\n" for table in ("place", "other", "part"))
    return text + f"    .section .rodata\n    .balign 4\n{letter}words: .word 700, 9000\n    .section .data.rel.ro, \"aw\", %progbits\n    .balign 4\n{tables}    .section .note.GNU-stack, \"\", %progbits\n"


def caller(room: int = 0) -> str:
    """The program that calls them all. What an engine adds goes behind everything that is there, so `room` megabytes of nothing put it that much further away."""
    names = [(letter + name, args.replace("{}", "n")) for letter in SETS for name, (_why, args, _b) in SHAPES.items()]
    return "#include <stdio.h>\n" + f"char room[{room} << 20 | 1];\n" + "".join(f"int {name}();\n" for name, _ in names) + "int main(void) {\n    for (int n = 0; n < 24; ++n) {\n" + \
        "".join(f'        printf("{name} %d %d\\n", n, {name}({args}));\n' for name, args in names) + "    }\n    return 0;\n}\n"


class Made:
    """One program, flattened and read."""

    def __init__(self, before: Path, after: Path):
        self.bodies: dict[int, reader.Body] = {}
        self.said, self.done, self.wrong = io.StringIO(), 0, 0
        with contextlib.redirect_stdout(self.said):
            self.done, _n, self.wrong = reader.check(before, after, keep=self.bodies)
        table = reader.Image(before).elf.get_section_by_name(".symtab")
        self.at = {s.name: s["st_value"] & ~1 for s in table.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"}

    def __getitem__(self, name: str) -> reader.Body:
        return self.bodies[self.at[name]]


def forge(image: reader.Image, out: Path, changes: dict[int, bytes]) -> None:
    """A copy of an image with some of its bytes replaced, by address."""
    data = bytearray(image.data)
    for at, raw in changes.items():
        va, _size, off = image.loads[reader.bisect.bisect_right(image.starts, at) - 1]
        data[off + at - va:off + at - va + len(raw)] = raw
    out.write_bytes(data)
    out.chmod(0o755)


def aim(i, to: int, thumb: bool) -> bytes:
    """A branch or a call of four bytes, made to go somewhere else."""
    raw = bytes(i.bytes)
    if not thumb:
        return struct.pack("<I", struct.unpack("<I", raw)[0] & 0xFF000000 | (to - i.address - 8) >> 2 & 0xFFFFFF)
    one, two = struct.unpack("<HH", raw)
    off = to - i.address - 4
    sign = int(off < 0)
    if two & 0x1000:
        high, low = (off >> 23 & 1) ^ sign ^ 1, (off >> 22 & 1) ^ sign ^ 1
        return struct.pack("<HH", one & 0xF800 | sign << 10 | off >> 12 & 0x3FF, two & 0xD000 | high << 13 | low << 11 | off >> 1 & 0x7FF)
    return struct.pack("<HH", one & 0xFBC0 | sign << 10 | off >> 12 & 0x3F, two & 0xD000 | (off >> 18 & 1) << 13 | (off >> 19 & 1) << 11 | off >> 1 & 0x7FF)


def nothing(i, thumb: bool) -> bytes:
    """As many bytes that do nothing."""
    return bytes.fromhex("00f020e3" if not thumb else "00bf" if i.size == 2 else "aff30080")


def flip(raw: bytes, bits: int) -> bytes:
    return (int.from_bytes(raw, "little") ^ bits).to_bytes(len(raw), "little")


def forgeries(made: Made, p: str):
    """(what was done, {address: bytes}, whether the program can show it, {address: bytes} to do to the original as well) for each way a wrong flattener would be wrong."""
    thumb = p == "t_"

    def kept(b, *names):
        """The instructions of a copy that the original had, by what they are called."""
        return [i for c in sorted(b.pairs) for i in b.new.unit(c, thumb) if i.mnemonic.removesuffix(".w") in names]

    def states(b):
        """Every place a copy writes a state and goes to the dispatcher with it."""
        found = [u for at in range(b.copy.lo, b.copy.hi, 2 if thumb else 4) if (u := b.new.unit(at, thumb)) and b.state(u)]
        last = [u for u in found if b.to_dispatcher(reader.after(u))]
        return last, [u for u in found if u in last or any(reader.after(u) == v[0].address for v in last)]

    def arms(b):
        return [(b.new.unit(at, thumb)[0], b.new.unit(at + 4, thumb)[0]) for at in range(b.copy.dispatcher, b.copy.dispatcher + 8 * len(b.copy.blocks), 8)]

    b = made[p + "loop"]
    (one, left), (_two, right) = arms(b)[:2]
    yield "two arms that lead to each other's block", {left.address: aim(left, reader.target(right), thumb), right.address: aim(right, reader.target(left), thumb)}, True, {}
    yield "an arm that waits for a number nobody writes", {i.address: flip(bytes(i.bytes), 1 << 16 if thumb else 1) for i, _to in arms(b)[:1]}, True, {}

    b = made[p + "hands"]
    plain = [u for u in states(b)[0] if reader.always(u[-1])]
    last = plain[-1]
    other = next(u for u in plain if b.state(u) != b.state(last) and len(u[0].bytes) == len(last[0].bytes))
    yield "a block that writes another block's state", {last[0].address: bytes(other[0].bytes)}, True, {}

    fork = next(u for u in states(b)[0] if not reader.always(u[-1]))
    yield "a branch on the opposite condition", {fork[0].address: flip(bytes(fork[0].bytes), 0x10 if thumb else 0x10000000)}, True, {}

    b = made[p + "literal"]
    i, at = next((i, at) for i in kept(b, "ldr") if (at := (reader.literal(i, thumb) or [0])[0]) and b.new.word(at) != b.new.word(at + 4))
    yield "a constant copied wrong", {at: flip(b.new.read(at, 4), 4)}, True, {}
    further = 1 if i.size == 2 else 4 << 16 if thumb else 4
    yield "a constant read from the word beside it", {i.address: struct.pack("<H" if i.size == 2 else "<I", int.from_bytes(bytes(i.bytes), "little") + further)}, True, {}

    b = made[p + "apart"]
    i = next(i for i in kept(b, "add") if reader.arm.ARM_REG_PC in [o.reg for o in i.operands if o.type == reader.arm.ARM_OP_REG])
    register, at, gone = reader.NUMBER[i.operands[0].reg], i.address + i.size, {}
    while reader.takes_off(j := b.new.unit(at, thumb)[0], register):
        gone[at], at = nothing(j, thumb), at + j.size
    yield "an address left as far away as the copy is", gone, True, {}

    b = made[p + "within"]
    i = next(i for i in kept(b, "bl"))
    yield "a call to one instruction further on", {i.address: aim(i, reader.target(i) + 4, thumb)}, True, {}
    i = next(i for i in kept(b, "add"))
    yield "an instruction gone", {i.address: nothing(i, thumb)}, True, {}

    # r12 is in use from the first block of this one to its last.
    b = made[p + "scratch"]
    ours = {i.address: (i, 0 if thumb else 16) for i, _to in arms(b)} | {u[-1].address: (u[-1], 24 if thumb else 12) for u in states(b)[1]}
    yield "a state kept in a register the body is using", {at: struct.pack("<I", int.from_bytes(bytes(i.bytes), "little") & ~(15 << low) | 12 << low) for at, (i, low) in ours.items()}, True, {}

    # The same function with one comparison gone from both, so that the branch behind it goes by the flags of the block before. That is no longer a function this engine may take apart this way.
    c = next(c for c in sorted(b.pairs) if (i := b.new.unit(c, thumb)[0]).mnemonic == "cmp" and i.operands[0].reg == reader.arm.ARM_REG_R1)
    raw = nothing(b.new.unit(c, thumb)[0], thumb)
    yield "flags handed through the dispatcher", {c: raw, b.pairs[c]: raw}, True, {b.pairs[c]: raw}

    # The register a label goes on using, when where the jump before it leads is written in a table. Changed in both again: r2 becomes r12, which is the one the state is in.
    b = made[p + "labels"]
    first = next(c for c in sorted(b.pairs) if b.pairs[c] == b.lo)
    there, wide = b.lo, {}
    while len(wide) < 2:
        i = b.old.unit(there, thumb)
        if i and i[0].mnemonic.removesuffix(".w") == "add" and reader.arm.ARM_REG_R2 in [o.reg for o in i[0].operands if o.type == reader.arm.ARM_OP_REG]:
            bit = 24 if thumb and not wide else 16 if thumb else 12 if not wide else 0
            wide[there] = struct.pack("<I", int.from_bytes(bytes(i[0].bytes), "little") & ~(15 << bit) | 12 << bit)
        there = reader.after(i) if i else there + 2
    yield "a register lost on the way to a label in a table", {first: wide[b.lo], **wide}, True, wide

    b = made[p + "split"]
    back = reader.target(b.old.unit(made.at[p + "cold"] + 4, thumb)[0])
    landing = b.new.unit(back, thumb)[0]
    elsewhere = next(to for to in b.copy.blocks.values() if to != reader.target(landing))
    yield "a way back into the copy that leads to another block", {landing.address: aim(landing, elsewhere, thumb)}, True, {}
    spare = next(u[0] for a in sorted(set(b.pairs.values())) if a > b.lo + 14 and (u := b.old.unit(a, thumb)) and b.old.read(a, u[0].size) == b.new.read(a, u[0].size))
    yield "an old instruction overwritten for no reason", {spare.address: nothing(spare, thumb)}, False, {}

    # What an exception thrown through the copy would find out about its frame.
    b = made[p + "frame"]
    yield "a frame described as holding nothing", {rules_of(b.new, b.copy.lo) + 4: struct.pack("<I", 0x80B0B0B0)}, False, {}


def rules_of(image: reader.Image, start: int) -> int:
    """Where the index entry is that describes what begins at an address."""
    return next(g for g in image.elf.iter_segments() if g["p_type"] == "PT_ARM_EXIDX")["p_vaddr"] + 8 * [a for a, _ in image.index()].index(start)


def moved_forgeries(old: reader.Image, new: reader.Image, at: dict[str, int], p: str):
    """The same for a wrong junk engine: (what was done, {address: bytes}, whether the program can show it, what to change in the original as well)."""
    thumb = p == "t_"
    to = {n: e[0] for n, a in at.items() if n.startswith(p) and old.read(a, 2) != new.read(a, 2) and (e := reader.entrance(new, a, thumb))}

    def find(name: str, mnemonic: str):
        """The first instruction of that name in a copy."""
        pc = to[p + name]
        while (u := new.unit(pc, thumb))[0].mnemonic.removesuffix(".w") != mnemonic:
            pc = reader.after(u)
        return u[0]

    i = find("hands", "add")
    yield "an instruction of a copy gone", {i.address: nothing(i, thumb)}, True, {}
    pc = bytes.fromhex("0f30a0e1" if not thumb else "7b46" if i.size == 2 else "7b4600bf")
    yield "a body moved that takes the pc as a number", {i.address: pc}, False, {i.address - to[p + "hands"] + at[p + "hands"]: pc}
    i = find("within", "bl")
    yield "a call in a copy that lands one instruction further on", {i.address: aim(i, reader.target(i) + 4, thumb)}, True, {}
    i = new.unit(at[p + "scratch"], thumb)[0]
    yield "a jump into a copy past its first instruction", {i.address: aim(i, to[p + "scratch"] + 4, thumb)}, True, {}
    i = find("apart", "ldr")
    slot = reader.literal(i, thumb)[0]
    yield "a distance left as it was", {slot: old.read(slot - to[p + "apart"] + at[p + "apart"], 4)}, True, {}
    yield "a copy described as holding nothing", {rules_of(new, to[p + "frame"]) + 4: struct.pack("<I", 0x80B0B0B0)}, False, {}
    one = rules_of(new, max(to.values()))
    yield "an index out of order", {one - 8: struct.pack("<I", (max(to.values()) - one + 8) & 0x7FFFFFFF), one: struct.pack("<I", (reader.Image.prel31(one - 8, new.word(one - 8)) - one) & 0x7FFFFFFF)}, False, {}
    spare = next(a for a in range(at[p + "table"] + 14, at[p + "table"] + 40, 4) if old.read(a, 4) == new.read(a, 4))
    yield "an old instruction overwritten for no reason", {spare: flip(old.read(spare, 4), 0x10001)}, False, {}


def run(argv: list[str], patience: int = 60) -> str:
    try:
        got = subprocess.run(argv, capture_output=True, text=True, timeout=patience)
    except subprocess.TimeoutExpired:
        return "it did not finish"
    return got.stdout if got.returncode == 0 else f"exit {got.returncode}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path, help="the built ObfuGuard")
    ap.add_argument("--compiler", default="arm-linux-gnueabihf-g++")
    ap.add_argument("--qemu", default="qemu-arm")
    ap.add_argument("--sysroot", default="/usr/arm-linux-gnueabihf")
    args = ap.parse_args()
    tool = args.tool.resolve()
    missing = [n for n in (args.compiler, args.qemu) if not shutil.which(n)]
    if missing:
        print(f"skipped: {', '.join(missing)} not installed")
        return 0

    bad: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        for letter in SETS:
            (d / f"{letter}.S").write_text(program(letter))
        prog, far = d / "shapes", d / "far"
        for out, room in ((prog, 0), (far, 40)):
            (d / "main.c").write_text(caller(room))
            built = subprocess.run([args.compiler, "-O1", "-w", "-o", str(out), "-x", "c", "-std=gnu11", str(d / "main.c"), "-x", "assembler", *(str(d / f"{letter}.S") for letter in SETS)], capture_output=True, text=True)
            if built.returncode:
                print(f"the shapes did not build: {built.stderr.strip()[:900]}")
                return 1
        launch = [args.qemu, "-L", args.sysroot]
        want = run([*launch, str(prog)])
        if want.count("\n") != 24 * len(SHAPES) * len(SETS):
            print(f"the untouched program said {want[-200:]!r}")
            return 1

        def obfuscated(option: str, name: str, count: str, prog: Path = prog) -> tuple[Path, int] | None:
            """What one engine makes of it and how many bodies that took, when the result prints what it should."""
            done = subprocess.run([str(tool), option, str(prog)], input="", capture_output=True, text=True, timeout=300, cwd=str(tool.parent))
            out, told = d / name, re.search(count, done.stdout)
            if not out.is_file() or not told:
                bad.append(f"{option}: the tool wrote nothing: {(done.stdout + done.stderr).strip()[-300:]}")
                return None
            out.chmod(0o755)
            got, expected = run([*launch, str(out)]), want
            if prog == far:
                # This one has something in r12 across a call. The calling convention lets a linker put a jump through r12 in front of any function that is far away, so no compiler does that, and an engine may do what the linker may.
                got, expected = ("".join(line for line in text.splitlines(True) if "_hands " not in line) for text in (got, want))
            if got != expected:
                bad.append(f"{option}: {prog.name} answers differently")
            return out, int(told.group(1))

        def damaged(what: str, change: dict[int, bytes], shows: bool, image: reader.Image, noticed, first: dict[int, bytes]) -> None:
            """One kind of damage, which the reader has to notice, and the program too when it can. It is done in a twentieth of a second, so one that goes round for ever has shown that well before five."""
            broken, before = d / "broken", d / "changed" if first else prog
            forge(image, broken, change)
            if first:
                forge(original, before, first)
            if not noticed(before, broken):
                bad.append(f"the reader did not notice {what}")
            if shows and run([*launch, str(broken)], 5) == (want if before == prog else run([*launch, str(before)], 5)):
                bad.append(f"{what} changes nothing this program prints, so it proves nothing")

        def moved_wrong(before: Path, after: Path) -> str:
            got = subprocess.run([sys.executable, str(HERE / "verify_arm32.py"), str(before), str(after)], capture_output=True, text=True)
            return (got.stdout + got.stderr).strip() if got.returncode else ""

        original, forged = reader.Image(prog), 0
        flat, made = obfuscated("--cff", "shapes_cff", r"Flattened (\d+) of"), None
        if flat:
            made = Made(prog, flat[0])
            if made.wrong:
                bad.append("the reader disagrees with a program that runs:\n" + made.said.getvalue())
            if flat[1] != made.done:
                bad.append(f"the tool says {flat[1]} were flattened and the reader found {made.done}")
            for letter in SETS:
                for name, (why, _args, _body) in SHAPES.items():
                    taken = made.at[letter + name] in made.bodies
                    if why and not taken:
                        bad.append(f"{letter}{name} was left alone, so nothing here {why}")
                    elif not why and taken:
                        bad.append(f"{letter}{name} was flattened, and it cannot be")
        if made and not bad:
            image = reader.Image(flat[0])
            for what, change, shows, first in (f for letter in SETS for f in forgeries(made, letter)):
                damaged(what, change, shows, image, lambda b, a: Made(b, a).wrong, first)
                forged += 1
        moved = obfuscated("--junk", "shapes_junk", r"Relocated (\d+) of")
        if moved and (said := moved_wrong(prog, moved[0])):
            bad.append("the reader disagrees with a program that runs:\n" + said)
        if moved and made and not bad:
            image = reader.Image(moved[0])
            for what, change, shows, first in (f for letter in SETS for f in moved_forgeries(original, image, made.at, letter)):
                damaged(what, change, shows, image, moved_wrong, first)
                forged += 1

        # From further away. Less of it is taken, the jump being longer.
        flat_far, moved_far = obfuscated("--cff", "far_cff", r"Flattened (\d+) of", far), obfuscated("--junk", "far_junk", r"Relocated (\d+) of", far)
        if flat_far and Made(far, flat_far[0]).wrong or moved_far and moved_wrong(far, moved_far[0]):
            bad.append("the reader disagrees with a program whose jumps are the long ones")
        if flat_far and moved_far and min(flat_far[1], moved_far[1]) < 12:
            bad.append(f"only {flat_far[1]} flattened and {moved_far[1]} moved where the jumps are the long ones")

    for line in bad:
        print(f"  X {line}")
    if bad:
        return 1
    print(f"{made.done} bodies taken apart, {len(SETS) * sum(bool(w) for w, _a, _b in SHAPES.values())} of them written by hand for what can go wrong, and {moved[1]} moved; both programs print what the original does, the readers agree with them, and noticed all of {forged} kinds of damage; with the long jump it is {flat_far[1]} and {moved_far[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

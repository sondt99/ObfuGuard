#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""The shapes that decide whether an aarch64 body may be taken apart, run and read, and then broken on purpose.

The flattener keeps the number of the next block in a register no block reads before writing it, and its dispatcher never touches the flags. Almost every way that can go wrong needs a body a compiler only writes now and then: a comparison used by two branches, x16 carried from one block to the next, a piece of code cut out of two functions that goes on using what its caller had in hand, a switch whose cases are entered where they always were. So they are written by hand here, and each has to be taken: an engine that refuses them all would pass anything.

Then the output is damaged in the ways a wrong engine would damage it. verify_arm64_cff.py has to notice every one, and wherever the damage is to what the program does, the program has to stop printing the right answer -- a forgery that changes nothing would say nothing about the reader that missed it.

Needs an aarch64 cross-compiler and qemu-aarch64; without them it says so and skips.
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

import verify_arm64_cff as reader  # noqa: E402 -- it exits with "skipped" when capstone or pyelftools is not there

# name -> (what a body of this kind is there for, its arguments, its text). {} in an argument is the loop counter of main.
SHAPES = {
    "og_flags": ("compares once and branches twice", "{}", """
    cmp x0, #5
    b.lt 1f
    b.eq 2f
    mov x0, #300
    b 3f
1:  mov x0, #100
    b 3f
2:  mov x0, #200
3:  ret"""),
    "og_scratch": ("keeps x16 and x17 from one block to another", "{}, {} & 1", """
    add x16, x0, #7
    add x17, x0, #9
    cbz x0, 1f
    add x0, x0, #1
1:  cbz x1, 2f
    add x0, x0, #2
2:  add x0, x0, x16
    add x0, x0, x17, lsl #1
    ret"""),
    "og_within": ("hands x16 and the flags to code that was cut out of it", "{}, {} & 1", """
    str x30, [sp, #-16]!
    .cfi_def_cfa_offset 16
    .cfi_offset 30, -16
    cbz x0, 1f
    add x16, x0, #7
    cmp x0, #5
    bl hp_both
1:  cbz x1, 2f
    add x17, x1, #1
    add x0, x0, x17
2:  ldr x30, [sp], #16
    .cfi_restore 30
    .cfi_def_cfa_offset 0
    ret"""),
    "og_hands": ("has x15 read by what it calls and x14 by itself afterwards", "{}, {} & 1", """
    str x30, [sp, #-16]!
    .cfi_def_cfa_offset 16
    .cfi_offset 30, -16
    add x14, x0, #4
    add x15, x0, #3
    add x16, x0, #2
    add x17, x0, #1
    cbz x1, 1f
    add x0, x0, #9
1:  add x0, x0, x16
    add x0, x0, x17, lsl #1
    bl hp_fifteen
    add x0, x0, x14, lsl #3
    cbz x1, 2f
    add x0, x0, #1
2:  ldr x30, [sp], #16
    .cfi_restore 30
    .cfi_def_cfa_offset 0
    ret"""),
    "og_tests": ("branches on x16", "{}, {} & 1", """
    cbz x1, 1f
    add x0, x0, #1
1:  and x16, x0, #2
    cbz x16, 2f
    add x0, x0, #40
2:  cbz x1, 3f
    add x0, x0, #3
3:  ret"""),
    "og_literal": ("reads constants that stand between its blocks, and one address made from the pc", "{}", """
    cbz x0, 2f
    ldr x1, 1f
    adr x2, 1f
    ldr w2, [x2, #4]
    add x0, x0, x1
    add x0, x0, x2, lsl #3
    b 2f
    .balign 8
1:  .word 0x1234, 0xffffffff
2:  tbz x0, #1, 3f
    ldr w3, 1b
    eor x0, x0, x3
3:  ret"""),
    "og_table": ("is a switch whose table counts from the table", "{} % 7", """
    cmp w0, #3
    b.hi 9f
    adrp x1, og_cases
    add x1, x1, :lo12:og_cases
    ldrsw x2, [x1, w0, uxtw #2]
    add x1, x1, x2
    br x1
.Lc0: mov w0, #10
    b 8f
.Lc1: mov w0, #20
    b 8f
.Lc2: mov w0, #30
    b 8f
.Lc3: mov w0, #40
8:  cmp w0, #25
    b.lt 9f
    add w0, w0, #1
9:  ret"""),
    "og_split": ("has a part somewhere else that comes back into the middle", "{}, {} & 3", """
    add x9, x0, #11
    cbz x1, 1f
    tbnz x1, #1, og_split.cold
    add x0, x0, #2
1:  add x0, x0, #4
    .globl og_split.back
og_split.back:
    add x0, x0, x9
    cbz x1, 2f
    add x0, x0, #8
2:  ret"""),
    "og_tail": ("leaves for another function, once always and once only sometimes", "{}, {} & 1", """
    cbz x1, 1f
    tbnz x0, #1, og_flags
    add x0, x0, #1
    b og_tests
1:  add x0, x0, #30
    b og_flags"""),
    "og_never": ("ends in a call that does not come back", "{} % 5", """
    cmp x0, #7
    b.hi 2f
    b.eq 1f
    add x0, x0, #70
1:  add x0, x0, #5
    ret
2:  bl abort"""),
    "og_frame": ("puts its frame up in one block and takes it down in two", "{}, {} & 1", """
    cbz x0, 3f
    stp x29, x30, [sp, #-32]!
    .cfi_def_cfa_offset 32
    .cfi_offset 29, -32
    .cfi_offset 30, -24
    mov x29, sp
    str x1, [sp, #16]
    cbz x1, 1f
    bl og_tests
    ldr x1, [sp, #16]
    cbz x1, 1f
    add x0, x0, #6
    ldp x29, x30, [sp], #32
    .cfi_remember_state
    .cfi_restore 29
    .cfi_restore 30
    .cfi_def_cfa_offset 0
    ret
1:  .cfi_restore_state
    add x0, x0, #60
    ldp x29, x30, [sp], #32
    .cfi_restore 29
    .cfi_restore 30
    .cfi_def_cfa_offset 0
3:  ret"""),
    "og_loop": ("goes round", "{}", """
    mov x1, #0
1:  subs x0, x0, #1
    b.lt 2f
    tbz x0, #0, 1b
    add x1, x1, x0, lsl #2
    b 1b
2:  mov x0, x1
    ret"""),
    "og_full": ("", "{}, {} & 1", """
    add x10, x0, #1
    add x11, x0, #2
    add x12, x0, #3
    add x13, x0, #4
    add x14, x0, #5
    add x15, x0, #6
    add x16, x0, #7
    add x17, x0, #8
    cbz x1, 1f
    add x0, x0, #1
1:  cbz x0, 2f
    add x0, x0, #2
2:  add x0, x0, x10
    add x0, x0, x11
    add x0, x0, x12
    add x0, x0, x13
    add x0, x0, x14
    add x0, x0, x15
    add x0, x0, x16
    add x0, x0, x17
    ret"""),
}

# What the shapes call and are entered from. None of it can be flattened: too short, or one block.
HELPERS = """
    .globl og_split.cold
    .type og_split.cold, %function
og_split.cold:
    .cfi_startproc
    add x9, x9, #100
    b og_split.back
    .cfi_endproc
    .size og_split.cold, .-og_split.cold
    .type hp_both, %function
hp_both:
    .cfi_startproc
    cset x9, lt
    add x0, x16, x9, lsl #5
    ret
    .cfi_endproc
    .size hp_both, .-hp_both
    .type hp_fifteen, %function
hp_fifteen:
    .cfi_startproc
    add x0, x0, x15, lsl #2
    ret
    .cfi_endproc
    .size hp_fifteen, .-hp_fifteen
    .section .rodata
    .align 2
og_cases:
    .word .Lc0 - og_cases, .Lc1 - og_cases, .Lc2 - og_cases, .Lc3 - og_cases
"""


def program() -> tuple[str, str]:
    text = "    .arch armv8-a\n    .text\n"
    for name, (_why, _args, body) in SHAPES.items():
        text += f"    .globl {name}\n    .type {name}, %function\n    .balign 16\n{name}:\n    .cfi_startproc{body}\n    .cfi_endproc\n    .size {name}, .-{name}\n"
    calls = "".join(f'        printf("{name} %ld %ld\\n", n, {name}({args.replace("{}", "n")}));\n' for name, (_why, args, _b) in SHAPES.items())
    return text + HELPERS, "#include <stdio.h>\n" + "".join(f"long {name}(long, ...);\n" for name in SHAPES).replace("(long, ...)", "()") + \
        "int main(void) {\n    for (long n = 0; n < 24; ++n) {\n" + calls + "    }\n    return 0;\n}\n"


class Made:
    """One program, flattened and read."""

    def __init__(self, before: Path, after: Path):
        self.before, self.after = before, after
        self.bodies: dict[int, reader.Body] = {}
        self.said, self.done, self.wrong = io.StringIO(), 0, 0
        with contextlib.redirect_stdout(self.said):
            self.done, _n, self.wrong = reader.check(before, after, keep=self.bodies)
        table = reader.Image(before).elf.get_section_by_name(".symtab")
        self.names = {s["st_value"]: s.name for s in table.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}

    def __getitem__(self, name: str) -> reader.Body:
        return next(b for lo, b in self.bodies.items() if self.names.get(lo) == name)


def forge(image: reader.Image, out: Path, changes: dict[int, int]) -> None:
    """A copy of an image with some of its words replaced, by address."""
    data = bytearray(image.data)
    for at, word in changes.items():
        va, _size, off, _flags = image.loads[reader.bisect.bisect_right(image.starts, at) - 1]
        struct.pack_into("<I", data, off + at - va, word)
    out.write_bytes(data)
    out.chmod(0o755)


def aim(word: int, at: int, to: int) -> int:
    """A branch at an address, made to go somewhere else."""
    if word >> 26 in (0b000101, 0b100101):
        return word & ~0x03FFFFFF | (to - at) // 4 & 0x03FFFFFF
    return word & ~0x00FFFFE0 | ((to - at) // 4 & 0x7FFFF) << 5


def forgeries(made: Made):
    """(what was done, {address: word}, whether the program can show it) for each way a wrong engine would be wrong."""
    def at(name, kind):
        """The instructions of a body's copy, and of which kind: what the original had, or what was added."""
        b = made[name]
        return b, [(n, b.after.insn(n)) for n in sorted(b.pairs if kind == "kept" else b.added)]

    def arms(name):
        b = made[name]
        start, (found, stop) = next((a, d) for a, d in sorted(b.dispatchers.items()) if d)
        return b, start, found, stop

    b, start, _found, stop = arms("og_flags")
    yield "a dispatcher that counts down with subs", {pc: reader.word(b.after.insn(pc)) | 0x20000000 for pc in range(start, stop - 4, 8)}, True

    b, start, _found, _stop = arms("og_loop")
    one, two = b.after.insn(start + 4), b.after.insn(start + 12)
    yield "two arms that lead to each other's block", {i.address: aim(reader.word(i), i.address, j.operands[1].imm) for i, j in ((one, two), (two, one))}, True

    b, added = at("og_tests", "added")
    states = [i for _n, i in added if i.mnemonic == "mov"]
    other = next(j for j in states if j.operands[1].imm != states[-1].operands[1].imm)
    yield "a block that writes another block's state", {states[-1].address: reader.word(other)}, True

    b, kept = at("og_flags", "kept")
    i = next(i for _n, i in kept if i.mnemonic == "b.lt" or i.mnemonic == "b.ge")
    yield "a branch on the opposite condition", {i.address: reader.word(i) ^ 1}, True

    b, kept = at("og_literal", "kept")
    low = next(b.after.insn(n + 4) for n, i in kept if i.mnemonic == "adrp")
    yield "an address one word too high", {low.address: reader.word(low) + (4 << 10)}, True
    i = next(i for _n, i in kept if i.mnemonic == "ldr" and reader.relative_to(i) is not None)
    yield "a constant read from the word beside it", {i.address: aim(reader.word(i), i.address, reader.relative_to(i) + 4)}, True

    b, kept = at("og_within", "kept")
    i = next(i for _n, i in kept if i.mnemonic == "bl")
    yield "a call to one instruction further on", {i.address: aim(reader.word(i), i.address, i.operands[0].imm + 4)}, True
    i = next(i for _n, i in kept if i.mnemonic == "add")
    yield "an instruction gone", {i.address: 0xD503201F}, True

    b, start, _found, stop = arms("og_scratch")
    ours = [pc for pc in range(start, stop - 4, 4)] + [n for n in b.added if b.after.insn(n).mnemonic == "mov"]
    swap = lambda w, pair: w & ~0x1F | 16 if not pair else w & ~0x3FF | 16 << 5 | 16
    yield "a state kept in a register the body is using", {pc: swap(reader.word(b.after.insn(pc)), b.after.insn(pc).mnemonic in ("sub", "add")) for pc in ours}, True

    b = made["og_split"]
    cold = next(lo for lo, name in made.names.items() if name == "og_split.cold")
    landing = b.after.insn(b.before.insn(cold + 4).operands[0].imm)
    elsewhere = next(to for d in b.dispatchers.values() if d for to in d[0].values() if to != landing.operands[0].imm)
    yield "a way back into the copy that leads to another block", {landing.address: aim(reader.word(landing), landing.address, elsewhere)}, True
    untouched = next(pc for pc in range(b.lo + 4, b.hi, 4) if b.before.read(pc, 4) == b.after.read(pc, 4))
    yield "an old instruction overwritten for no reason", {untouched: 0xD503201F}, False

    # The same rules with one number in them changed: where the frame is while og_frame has one.
    b = made["og_frame"]
    fde = b.after.rules()[b.entry][1]
    told = {(i.opcode, *i.args) for i in fde.instructions if i.opcode in (0x0C, 0x0E) and i.args[-1] == 32}
    was = bytes(min(told))
    yield "a frame described as sixteen bytes smaller", {"rules": (fde, was, was[:-1] + bytes((16,)))}, False


def forge_rules(image: reader.Image, out: Path, change) -> None:
    fde, was, now = change
    lo = next(k for k, (_n, e) in image.rules().items() if e is fde)
    hdr = next(g for g in image.elf.iter_segments() if g["p_type"] == "PT_GNU_EH_FRAME")["p_vaddr"]
    count = struct.unpack("<I", image.read(hdr + 8, 4))[0]
    table = struct.unpack(f"<{2 * count}i", image.read(hdr + 12, 8 * count))
    at = next(hdr + table[2 * k + 1] for k in range(count) if hdr + table[2 * k] == lo)
    length = struct.unpack("<I", image.read(at, 4))[0] + 4
    va, _size, off, _flags = image.loads[reader.bisect.bisect_right(image.starts, at) - 1]
    data = bytearray(image.data)
    where = data.index(was, off + at - va + 16, off + at - va + length)
    data[where:where + len(now)] = now
    out.write_bytes(data)
    out.chmod(0o755)


def run(argv: list[str], patience: int = 60) -> str:
    try:
        got = subprocess.run(argv, capture_output=True, text=True, timeout=patience)
    except subprocess.TimeoutExpired:
        return "it did not finish"
    return got.stdout if got.returncode == 0 else f"exit {got.returncode}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path, help="the built ObfuGuard")
    ap.add_argument("--compiler", default="aarch64-linux-gnu-gcc")
    ap.add_argument("--qemu", default="qemu-aarch64")
    ap.add_argument("--sysroot", default="/usr/aarch64-linux-gnu")
    args = ap.parse_args()
    tool = args.tool.resolve()
    missing = [n for n in (args.compiler, args.qemu) if not shutil.which(n)]
    if missing:
        print(f"skipped: {', '.join(missing)} not installed")
        return 0

    bad: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        asm, c = program()
        (d / "shapes.S").write_text(asm)
        (d / "main.c").write_text(c)
        prog = d / "shapes"
        built = subprocess.run([args.compiler, "-O1", "-w", "-std=gnu11", "-o", str(prog), str(d / "main.c"), str(d / "shapes.S")], capture_output=True, text=True)
        if built.returncode:
            print(f"the shapes did not build: {built.stderr.strip()[:600]}")
            return 1
        launch = [args.qemu, "-L", args.sysroot]
        want = run([*launch, str(prog)])
        if want.count("\n") != 24 * len(SHAPES):
            print(f"the untouched program said {want[-200:]!r}")
            return 1
        done = subprocess.run([str(tool), "--cff", str(prog)], input="", capture_output=True, text=True, timeout=300, cwd=str(tool.parent))
        out = d / "shapes_cff"
        if not out.is_file():
            print(f"the tool wrote nothing: {(done.stdout + done.stderr).strip()[-300:]}")
            return 1
        out.chmod(0o755)
        if run([*launch, str(out)]) != want:
            bad.append("the flattened program answers differently")
        made = Made(prog, out)
        if made.wrong:
            bad.append("the reader disagrees with a program that runs:\n" + made.said.getvalue())
        told = re.search(r"Flattened (\d+) of", done.stdout)
        if not told or int(told.group(1)) != made.done:
            bad.append(f"the tool says {told.group(1) if told else 'nothing'} were flattened and the reader found {made.done}")
        taken = {made.names.get(lo) for lo in made.bodies}
        for name, (why, _args, _body) in SHAPES.items():
            if why and name not in taken:
                bad.append(f"{name} was left alone, so nothing here {why}")
            elif not why and name in taken:
                bad.append(f"{name} was flattened, and it has no register to lend")

        # The program is done in a twentieth of a second. One that goes round for ever once it is damaged has shown that well before five.
        forged = 0
        if not bad:
            image = made["og_flags"].after
            for what, change, shows in forgeries(made):
                broken = d / "broken"
                if "rules" in change:
                    forge_rules(image, broken, change["rules"])
                else:
                    forge(image, broken, change)
                forged += 1
                if not Made(prog, broken).wrong:
                    bad.append(f"the reader did not notice {what}")
                if shows and run([*launch, str(broken)], 5) == want:
                    bad.append(f"{what} changes nothing this program prints, so it proves nothing")

    for line in bad:
        print(f"  X {line}")
    if bad:
        return 1
    print(f"{len(taken)} bodies taken apart, among them {sum(bool(w) for w, _a, _b in SHAPES.values())} written by hand for what can go wrong; the program prints what it did, the reader agrees with it, and it noticed all of {forged} kinds of damage")
    return 0


if __name__ == "__main__":
    sys.exit(main())

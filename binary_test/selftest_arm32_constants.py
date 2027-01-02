#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""Every way a 32-bit ARM body reaches a constant, an address or another function through the pc, moved and flattened and run.

A constant pool sits inside the function, so the bytes of a constant are read by the disassembler along with the code, and what the engine may do with them depends on how the body gets at them. A vldr of a double and an ldrd take eight bytes where an ldr takes four, and the second four of a constant may look exactly like a call; written again for the new address, it is a different constant. A two-byte adr names an address and capstone says nowhere that it read the pc. An add of the pc completes the constant in the register it reads, which is not always the one it writes.

Each shape is a function in an image of its own, called by a _start that prints what it returned. The answer is worked out here, so the image is checked before the tool sees it, and then the tool has to give a program that prints the same and that the verifiers accept, having moved the bodies it can put right and left alone the ones it cannot.

Usage:
    python3 selftest_arm32_constants.py /path/to/ObfuGuard [--only NAME]
"""
from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

# run_gates.py starts every gate with -I, which leaves the script's own directory off the path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from selftest_arm32_synthetic import TEXT_OFF, arm_bl, thumb, thumb_bl, write_image

MASK = 0xFFFFFFFF
LEAD = 0x55667788               # the word right in front of the body
POOL = (0x13572468, 0x2468ACE0, 0x0FEDCBA9)
TAIL = 0x22222222               # what the function after the body begins with
ANSWER = 0x51                   # what the pool answers when it is called
PLAIN = 0x33334444              # a constant that decodes, and as nothing that branches


def words(*values: int) -> bytes:
    return b"".join(struct.pack("<I", v & MASK) for v in values)


def bl_word(at: int, target: int) -> int:
    """Four bytes of a constant that say `bl target` to anything that reads them as Thumb code."""
    return int.from_bytes(thumb_bl(at, target), "little")


# Each of these is given the address it will sit at, a, and that of the pool past it, p, whose words start four bytes in. It answers with its bytes and what it returns.
def double(a, p, high):
    return (thumb(0xED9F, 0x7B02,           # vldr d7, [pc, #8]
                  0xEC51, 0x0B17,           # vmov r0, r1, d7
                  0x4048, 0x4770)           # eors r0, r1 / bx lr
            + words(PLAIN, high)), PLAIN ^ high


def double_like_a_call(a, p):
    return double(a, p, bl_word(a + 16, p))


def double_plain(a, p):
    return double(a, p, 0x44443333)


def pair(a, p, high):
    return (thumb(0xE9DF, 0x0101,           # ldrd r0, r1, [pc, #4]
                  0x4048, 0x4770)           # eors r0, r1 / bx lr
            + words(PLAIN, high)), PLAIN ^ high


def pair_like_a_call(a, p):
    return pair(a, p, bl_word(a + 12, p))


def pair_plain(a, p):
    return pair(a, p, 0x44443333)


def arm_pair_like_a_call(a, p):
    high = int.from_bytes(arm_bl(a + 16, p & ~3), "little")
    return words(0xE1CF00D4,                # ldrd r0, r1, [pc, #4]
                 0xE0200001,                # eor  r0, r0, r1
                 0xE12FFF1E,                # bx   lr
                 PLAIN, high), PLAIN ^ high


def double_past_the_end(a, p):
    """The body stops in the middle of it, and the next function has the rest."""
    return (thumb(0xED9F, 0x7B02, 0xEC51, 0x0B17, 0x4048, 0x4770) + words(PLAIN)), PLAIN ^ TAIL


def adr_outside(a, p):
    return thumb(0xA000 | ((p + 4 - (a + 4)) // 4),   # adr r0, the pool
                 0x6800, 0x4770,                      # ldr r0, [r0] / bx lr
                 0xBF00, 0xBF00, 0xBF00), POOL[0]


def adr_inside(a, p):
    return thumb(0xA001,                    # adr r0, #4
                 0x6800, 0x4770, 0xBF00) + words(PLAIN), PLAIN


def adr_and_a_pair_in_one_pool(a, p):
    """The bytes the adr names and then the constant of a pair, which is the order a compiler puts them in. Nothing says where the first end, and the second has to be corrected all the same."""
    return (thumb(0xA003,                   # adr r0, #12
                  0x6801,                   # ldr r1, [r0]
                  0x4B03, 0x447B,           # ldr r3, [pc, #12] / add r3, pc
                  0x6818, 0x4048,           # ldr r0, [r3] / eors r0, r1
                  0x4770, 0xBF00)           # bx  lr
            + words(PLAIN, p + 4 - (a + 10))), POOL[0] ^ PLAIN


def adr_of_what_looks_like_a_call(a, p):
    high = bl_word(a + 12, p)
    return (thumb(0xA001, 0xC803,           # adr r0, #4 / ldm r0!, {r0, r1}
                  0x4048, 0x4770)           # eors r0, r1 / bx lr
            + words(PLAIN, high)), PLAIN ^ high


def code_right_after_a_constant(a, p):
    """The constant ends in what is the first half of a longer instruction, so read straight through it takes the first half of the call after it, and the call is never seen."""
    return (thumb(0xB510, 0xE001)           # push {r4, lr} / b over
            + words(0xEA4F3333)             # and as code, adds r3, #51 and half of a lsl.w
            + thumb_bl(a + 8, p)            # over: bl the pool
            + thumb(0xBD10, 0xBF00)), ANSWER   # pop {r4, pc}


def add_reads_another_register(a, p):
    """The constant for the address is in r2. The one in r3, which the add writes, is of no use to anybody."""
    return words(0xE59F300C,                # ldr r3, [pc, #12]
                 0xE59F200C,                # ldr r2, [pc, #12]
                 0xE08F3002,                # add r3, pc, r2
                 0xE5930000,                # ldr r0, [r3]
                 0xE12FFF1E,                # bx  lr
                 PLAIN, p + 4 - (a + 16)), POOL[0]


def add_of_a_number(a, p):
    """The add makes its address out of the pc and twelve bits of its own. What r3 held has nothing to do with it."""
    return (thumb(0x4B02,                               # ldr  r3, [pc, #8]
                  0xF20F, 0x0300 | (p + 4 - (a + 4)),   # addw r3, pc, #to the pool
                  0x6818, 0x4770, 0xBF00)               # ldr  r0, [r3] / bx lr
            + words(PLAIN)), POOL[0]


def add_of_a_shifted_register(a, p):
    return words(0xE59F3008,                # ldr r3, [pc, #8]
                 0xE08F3103,                # add r3, pc, r3, lsl #2
                 0xE5930000,                # ldr r0, [r3]
                 0xE12FFF1E,                # bx  lr
                 (p + 4 - (a + 12)) // 4), POOL[0]


def constant_of_a_pair_read_as_a_byte(a, p):
    value = (p + 4 - (a + 6)) & MASK
    return (thumb(0x4B03, 0x447B,           # ldr r3, [pc, #12] / add r3, pc
                  0xF89F, 0x1008,           # ldrb.w r1, [pc, #8]
                  0x6818, 0x4048,           # ldr r0, [r3] / eors r0, r1
                  0x4770, 0xBF00)           # bx  lr
            + words(value)), POOL[0] ^ (value & 0xFF)


def one_constant_two_pairs(a, p):
    """The same word loaded twice, and two addresses made of it."""
    value = p + 4 - (a + 16)
    return words(0xE59F2018,                # ldr r2, [pc, #24]
                 0xE59F3014,                # ldr r3, [pc, #20]
                 0xE08F2002,                # add r2, pc, r2
                 0xE08F3003,                # add r3, pc, r3
                 0xE5922000,                # ldr r2, [r2]
                 0xE5933000,                # ldr r3, [r3]
                 0xE0220003,                # eor r0, r2, r3
                 0xE12FFF1E,                # bx  lr
                 value), POOL[0] ^ POOL[1]


def one_constant_in_and_out(a, p):
    """The same again, with a constant that makes one address the body's own last word and the other the first word past it. It is a constant that decodes, or the body would be refused for not being code."""
    return one_constant_two_pairs(a, p)[0][:-4] + words(16), 16 ^ TAIL


def one_load_two_adds(a, p):
    value = p + 4 - (a + 12)
    return words(0xE59F3014,                # ldr r3, [pc, #20]
                 0xE08F1003,                # add r1, pc, r3
                 0xE08F2003,                # add r2, pc, r3
                 0xE5911000,                # ldr r1, [r1]
                 0xE5922000,                # ldr r2, [r2]
                 0xE0210002,                # eor r0, r1, r2
                 0xE12FFF1E,                # bx  lr
                 value), POOL[0] ^ POOL[1]


def one_load_in_and_out(a, p):
    return one_load_two_adds(a, p)[0][:-4] + words(16), 16 ^ TAIL


def wide_load_on_a_word(a, p):
    """Shaped for the flattener. The load is four bytes at a multiple of four, as an ARM one is, and the word after the one it reads is there to be read by mistake."""
    return (thumb(*[0xBF00] * 12,
                  0xF8DF, 0x000C,           # ldr.w r0, [pc, #12]
                  0x2301, 0x2B00, 0xD006,   # movs r3, #1 / cmp r3, #0 / beq L2
                  0x2101, 0xE005, 0xBF00)   # movs r1, #1 / b L3
            + words(PLAIN, 0x44443333)
            + thumb(0x2102, 0x4048, 0x4770)), PLAIN ^ 1   # L2: movs r1, #2 / L3: eors r0, r1 / bx lr


def adr_of_its_own_pool(a, p):
    """The same body, reaching the same constant through a two-byte adr. Cut into blocks and shuffled it has to go on reading the constant where it always was."""
    code, answer = wide_load_on_a_word(a, p)
    return code[:24] + thumb(0xA003, 0x6800) + code[28:], answer    # adr r0, #12 / ldr r0, [r0]


def load_under_a_condition(a, p):
    """Shaped for the flattener, in ARM. The load is not executed, and has to go on not being."""
    return words(0xE92D4010,                # push {r4, lr}
                 0xE3A00005, 0xE3A03001,    # mov r0, #5 / mov r3, #1
                 0xE3530000,                # cmp r3, #0
                 0x059F0008,                # ldreq r0, [pc, #8]
                 0x0A000002,                # beq L2
                 0xE3A01001, 0xEA000001,    # mov r1, #1 / b L3
                 0xE1A01001,                # the constant, and as code, mov r1, r1
                 0xE3A01002,                # L2: mov r1, #2
                 0xE0200001,                # L3: eor r0, r0, r1
                 0xE1A00000, 0xE8BD8010), 5 ^ 1    # nop / pop {r4, pc}


def return_under_a_condition(a, p):
    """Shaped for the flattener, in ARM. The first return is not taken and what follows it runs."""
    return words(0xE92D4010,                # push {r4, lr}
                 0xE3A00007, 0xE3A03001,    # mov r0, #7 / mov r3, #1
                 0xE3530000,                # cmp r3, #0
                 0x0A000002,                # beq L2
                 0xE3A01001,                # mov r1, #1
                 0xE3530000,                # cmp r3, #0
                 0x08BD8010,                # popeq {r4, pc}
                 0xE3A01002,                # L2: mov r1, #2
                 0xEAFFFFFF,                # b   L3
                 0xE0200001,                # L3: eor r0, r0, r1
                 0xE1A00000, 0xE8BD8010), 7 ^ 2    # nop / pop {r4, pc}


def one_comparison_two_branches(a, p):
    """Shaped for the flattener. `cmp / beq / bgt` is how a compiler writes the first step of a switch, and the second branch reads flags the first block set."""
    return thumb(*[0xBF00] * 14, 0x2305, 0x2B02,   # movs r3, #5 / cmp r3, #2
                 0xD002,                           # beq A
                 0xDC03,                           # bgt B
                 0x2001, 0xE003,                   # movs r0, #1 / b end
                 0x2002, 0xE001,                   # A: movs r0, #2 / b end
                 0x2003, 0xBF00,                   # B: movs r0, #3 / nop
                 0x4770, 0xBF00), 3                # end: bx lr


def calls_and_comes_back(a, p):
    """Shaped for the flattener. A call is measured from where it is made, and what follows it has to be what followed it."""
    return (thumb(0xB570, 0x2405, *[0xBF00] * 13)     # push {r4, r5, r6, lr} / movs r4, #5
            + thumb_bl(a + 30, p)           # bl the pool
            + thumb(0x2851, 0xD101,         # cmp r0, #0x51 / bne L2
                    0x3401, 0xE000,         # adds r4, #1 / b L3
                    0x2400,                 # L2: movs r4, #0
                    0x4060, 0xBD70)), ANSWER ^ 6    # L3: eors r0, r4 / pop {r4, r5, r6, pc}


def calls_the_other_instruction_set(a, p):
    """The same in ARM, where the pool is reached by a blx and the distance is written in two places."""
    away = p - (a + 20 + 8)
    blx = 0xFA000000 | (away >> 2 & 0xFFFFFF) | (away >> 1 & 1) << 24
    return words(0xE92D4070,                # push {r4, r5, r6, lr}
                 0xE3A04005,                # mov  r4, #5
                 0xE1A00000, 0xE1A00000, 0xE1A00000,
                 blx,                       # blx  the pool
                 0xE3500051,                # cmp  r0, #0x51
                 0x1A000002,                # bne  L2
                 0xE0244000,                # eor  r4, r4, r0
                 0xE1A00004,                # mov  r0, r4
                 0xE8BD8070,                # pop  {r4, r5, r6, pc}
                 0xE3A00000,                # L2: mov r0, #0
                 0xE8BD8070), ANSWER ^ 5    # pop  {r4, r5, r6, pc}


def leaves_by_a_branch(a, p):
    """Shaped for the flattener. The last thing it does is go to another function, which returns for it."""
    at = a + 46
    return thumb(*[0xBF00] * 16, 0x2305, 0x2B02,   # movs r3, #5 / cmp r3, #2
                 0xD001,                           # beq A
                 0x2001, 0xE001,                   # movs r0, #1 / b end
                 0x2002, 0xBF00,                   # A: movs r0, #2 / nop
                 0xE000 | ((p - (at + 4)) >> 1 & 0x7FF)), ANSWER   # end: b the pool


def calls_itself_at(a, entry):
    """Enters itself a second time past its push, and that time it comes back without a pop."""
    skip = (entry - a) // 2 - 1
    return (thumb(0xB570, *[0xBF00] * skip,           # push {r4, r5, r6, lr}
                  0x2801, 0xD012 - skip,              # entry: cmp r0, #1 / beq leaf
                  0x2405, *[0xBF00] * (13 - skip),    # movs r4, #5
                  0x2001)                             # movs r0, #1
            + thumb_bl(a + 36, entry)                 # bl entry
            + thumb(0x4060, 0xBD70,                   # eors r0, r4 / pop {r4, r5, r6, pc}
                    0x2007, 0x4770)), 7 ^ 5           # leaf: movs r0, #7 / bx lr


def calls_itself_under_the_jump(a, p):
    """Shaped for the flattener. What it calls is two bytes in, so that is where a function begins, and the two bytes in front of it are left to run into it."""
    return calls_itself_at(a, a + 2)


def calls_itself_past_the_jump(a, p):
    """What it calls is still there, and still does what it did."""
    return calls_itself_at(a, a + 4)


THUMB, ARM = False, True
# The function, its instruction set, whether the junk engine moves it and whether the flattener takes it.
CASES = (
    (double_like_a_call, THUMB, False, False),
    (double_plain, THUMB, True, False),
    (pair_like_a_call, THUMB, False, False),
    (pair_plain, THUMB, True, False),
    (arm_pair_like_a_call, ARM, False, False),
    (double_past_the_end, THUMB, False, False),
    (adr_outside, THUMB, False, False),
    (adr_inside, THUMB, True, False),
    (adr_and_a_pair_in_one_pool, THUMB, True, False),
    (adr_of_what_looks_like_a_call, THUMB, False, False),
    (code_right_after_a_constant, THUMB, False, False),
    (add_reads_another_register, ARM, True, False),
    (add_of_a_number, THUMB, False, False),
    (add_of_a_shifted_register, ARM, False, False),
    (constant_of_a_pair_read_as_a_byte, THUMB, False, False),
    (one_constant_two_pairs, ARM, True, False),
    (one_constant_in_and_out, ARM, False, False),
    (one_load_two_adds, ARM, True, False),
    (one_load_in_and_out, ARM, False, False),
    (wide_load_on_a_word, THUMB, True, True),
    (adr_of_its_own_pool, THUMB, True, True),
    (load_under_a_condition, ARM, True, True),
    (return_under_a_condition, ARM, True, True),
    (one_comparison_two_branches, THUMB, True, True),
    (calls_and_comes_back, THUMB, True, True),
    (calls_the_other_instruction_set, ARM, True, True),
    (leaves_by_a_branch, THUMB, False, True),
    (calls_itself_under_the_jump, THUMB, True, True),
    (calls_itself_past_the_jump, THUMB, True, True),
)


def start(at: int, body: int, is_arm: bool) -> bytes:
    call = thumb_bl(at, body)
    if is_arm:                              # blx, the same distance with one bit of it fewer
        low, high = struct.unpack("<HH", call)
        call = struct.pack("<HH", low, high & ~0x1000)
    return call + thumb(0xB401, 0x4669,     # push {r0} / mov r1, sp
                        0x2001, 0x2204,     # movs r0, #1 / movs r2, #4
                        0x2704, 0xDF00,     # movs r7, #4 / svc #0
                        0x2000, 0x2701, 0xDF00, 0xBF00)


def build(path: Path, shape, is_arm: bool) -> tuple[int, int]:
    """Write the image. A function the tool cannot move, which is what a `bx r3` anywhere in it makes one, goes on each side of the body, so that what the body reads out of its neighbours stays where it is."""
    lead = thumb(0x4718, 0xBF00) + words(LEAD)
    a = TEXT_OFF + len(lead)
    size = len(shape(a, a)[0]) + 3 & ~3
    tail = words(TAIL) + thumb(0x4718, 0xBF00)
    pool = thumb(0x2000 | ANSWER, 0x4770) + words(*POOL) + thumb(0x4718, 0xBF00)
    p = a + size + len(tail)
    body, answer = shape(a, p)
    text, addrs, sizes = b"", {}, {}
    for name, blob in (("lead", lead), ("body", body.ljust(size, b"\0")), ("tail", tail),
                       ("pool", pool), ("_start", start(p + len(pool), a, is_arm))):
        addrs[name] = TEXT_OFF + len(text)
        sizes[name] = len(blob)
        text += blob
    write_image(path, text, addrs, sizes, ("body",) if is_arm else (), addrs["_start"] | 1)
    path.chmod(0o755)
    return a, answer & MASK


def run(qemu: str, exe: Path) -> str:
    try:
        got = subprocess.run([qemu, str(exe)], capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        return "nothing for 30 s"
    if got.returncode != 0:
        return f"exit status {got.returncode}"
    if len(got.stdout) != 4:
        return f"{len(got.stdout)} byte(s) of output"
    return f"{int.from_bytes(got.stdout, 'little'):#010x}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tool", type=Path)
    ap.add_argument("--only")
    args = ap.parse_args()
    tool = args.tool.resolve()
    qemu = shutil.which("qemu-arm") or shutil.which("qemu-arm-static")
    if not tool.is_file():
        print(f"{tool} is not there", file=sys.stderr)
        return 2
    if not qemu:
        print("qemu-arm is not installed, and without it nothing here can be run", file=sys.stderr)
        return 2

    here, bad, runs, moved = Path(__file__).resolve().parent, [], 0, {1: 0, 2: 0}
    engines = {1: ("flattened", "cff", "verify_arm32_cff.py"),
               2: ("moved", "junk", "verify_arm32.py")}
    flags = {1: "--cff", 2: "--junk"}
    with tempfile.TemporaryDirectory() as tmp:
        for shape, is_arm, by_junk, by_cff in CASES:
            name = shape.__name__
            if args.only and args.only != name:
                continue
            src = Path(tmp) / name
            a, answer = build(src, shape, is_arm)
            want = f"{answer:#010x}"
            before = run(qemu, src)
            if before != want:
                print(f"{name}: the image is wrong before the tool has seen it, {before} where {want} was meant", file=sys.stderr)
                return 1
            for mode, taken in ((1, by_cff), (2, by_junk)):
                verb, suffix, verifier = engines[mode]
                runs += 1
                log = subprocess.run([str(tool), flags[mode], str(src)], input="", text=True,
                                     capture_output=True, timeout=120,
                                     env=dict(os.environ, OBFUGUARD_SEED="7"))
                out = src.with_name(f"{name}_{suffix}")
                if not out.is_file():
                    if log.returncode < 0:
                        bad.append(f"{name}: the tool died of signal {-log.returncode}")
                    elif taken:
                        bad.append(f"{name}: should have been {verb}, and nothing was written")
                    continue
                size = len(shape(a, a)[0])
                was = src.read_bytes()[a:a + size] != out.read_bytes()[a:a + size]
                moved[mode] += was
                if was != taken:
                    bad.append(f"{name}: was {'' if was else 'not '}{verb}, and should "
                               f"{'' if taken else 'not '}have been")
                out.chmod(0o755)
                after = run(qemu, out)
                if after != want:
                    bad.append(f"{name}: returns {after} when {verb}, and returned {want}")
                check = subprocess.run([sys.executable, str(here / verifier), str(src), str(out)],
                                       text=True, capture_output=True, timeout=120)
                if check.returncode != 0:
                    said = (check.stderr.strip() or check.stdout.strip()).splitlines()
                    bad.append(f"{name}: {verifier} says of the {verb} image: "
                               + "; ".join(line.strip() for line in said[1:3] or said))
    if bad:
        for line in bad:
            print(line, file=sys.stderr)
        print(f"{len(bad)} thing(s) wrong in {runs} runs", file=sys.stderr)
        return 1
    print(f"{runs // 2} ways of reaching something through the pc, {runs} runs: {moved[2]} bodies "
          f"moved and {moved[1]} flattened, the rest refused, every one of them returning what it "
          "returned before")
    return 0


if __name__ == "__main__":
    sys.exit(main())

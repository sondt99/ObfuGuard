#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""A 32-bit ARM self-test that needs no cross-compiler and no network.

The ARM32 engine was built against libraries downloaded from Maven Central, which is the right way to find out what the world ships and the wrong way to guard a build: CI has no network for it, and this machine has no arm-linux-gnueabihf-gcc to produce a sample locally. So this builds the sample itself, the way stress_synthetic_pe.py builds PE files, out of hand-encoded instructions whose bytes are written out below.

The image has four Thumb functions chosen so the engine has to reach a different verdict on each:

  f_movable   eight bytes of arithmetic ending in BX LR, nothing that names an address. Must move.
  f_literal   a PC-relative load of a word in its own literal pool. Must move, untouched: the distance from the load to the pool does not change when both travel together.
  f_indirect  BX R3. Must be refused, because where it goes is not knowable here.
  f_outside   a branch to another function. Must be refused unless the engine can prove the new address still reaches, and at these distances it can -- so this one is allowed to move and is not asserted either way.

Exit 0 if the engine's verdicts match, the output passes verify_arm32.py, and the refusals are the ones named.
"""
from __future__ import annotations

import pathlib
import struct
import subprocess
import sys
import tempfile

EM_ARM = 40
PT_LOAD, PT_NOTE, PT_ARM_EXIDX = 1, 4, 0x70000001
SHT_PROGBITS, SHT_STRTAB, SHT_NOTE, SHT_DYNSYM = 1, 3, 7, 11
STT_FUNC, STB_GLOBAL = 2, 1
SHF_ALLOC, SHF_EXECINSTR = 0x2, 0x4
EXIDX_CANTUNWIND = 1


def thumb(*halfwords: int) -> bytes:
    return b"".join(struct.pack("<H", h) for h in halfwords)


def arm(*words: int) -> bytes:
    return b"".join(struct.pack("<I", w) for w in words)


def thumb_bl(at: int, target: int) -> bytes:
    """BL T1, encoded here rather than assembled, so the test needs no assembler.

    PC is the instruction's address plus four. The two J bits are stored inverted against S, which is the part of this encoding that is easy to get wrong and the reason the test disassembles its own output before trusting it.
    """
    off = target - (at + 4)
    if off % 2 or not -(1 << 24) <= off < (1 << 24):
        raise ValueError("BL out of range in the generated image")
    off &= 0x1FFFFFF
    s_bit = (off >> 24) & 1
    i1, i2 = (off >> 23) & 1, (off >> 22) & 1
    j1, j2 = (~i1 ^ s_bit) & 1, (~i2 ^ s_bit) & 1
    hw1 = 0xF000 | (s_bit << 10) | ((off >> 12) & 0x3FF)
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | ((off >> 1) & 0x7FF)
    return struct.pack("<HH", hw1, hw2)


def arm_bl(at: int, target: int) -> bytes:
    """BL A1. PC is the address plus eight, and the offset is in words."""
    off = target - (at + 8)
    if off % 4 or not -(1 << 25) <= off < (1 << 25):
        raise ValueError("BL out of range in the generated image")
    return struct.pack("<I", 0xEB000000 | ((off >> 2) & 0xFFFFFF))


# Hand-encoded Thumb, each sequence a whole function ending in a return. 0x2001 movs r0, #1      0x2102 movs r1, #2      0x1840 adds r0, r0, r1 0x4770 bx lr            0xbf00 nop              0x4718 bx r3 0x4801 ldr r0, [pc, #4] 0xe000 b .+4
# Bodies with no outgoing branch are fixed byte sequences. The two that call
# out are filled in once the layout is known, because a BL encodes a distance.
#   0xe3a00001 mov r0, #1    0xe2800001 add r0, r0, #1    0xe12fff1e bx lr
#   0xe1a00000 nop (mov r0, r0)
# Each is at least twelve bytes, which is what the trampoline now needs: a shorter one is refused for its size and tests nothing it was written to test.
BODIES: dict[str, bytes | None] = {
    "f_movable":   thumb(0x2001, 0x2102, 0x1840, 0x1840, 0x1840, 0x4770),
    "f_literal":   thumb(0x4801, 0x4770, 0xBF00, 0xBF00) + struct.pack("<I", 0xDEADBEEF),
    "f_indirect":  thumb(0x2001, 0x4718, 0xBF00, 0xBF00, 0xBF00, 0x4770),
    "f_callout":   None,
    "f_arm_plain": arm(0xE3A00001, 0xE2800001, 0xE12FFF1E),
    "f_arm_call":  None,
}
# Thumb unless named here. The ARM half of the engine is not exercised by any
# shipping library in the corpus -- Android is Thumb throughout -- so the only
# place its trampoline and its decode are tested is right here.
ARM_BODIES = ("f_arm_plain", "f_arm_call")
MUST_MOVE = ("f_movable", "f_literal", "f_callout", "f_arm_plain", "f_arm_call")
MUST_REFUSE = ("f_indirect",)
# The two that branch out of themselves. Their BL has to come back pointing at
# the same function after the move, which is the check the engine shipped
# without and busybox segfaulted on.
# Same instruction set at both ends: a Thumb BL to an ARM function would
# have to be a BLX, and interworking is not what these two are testing.
CALLS = {"f_callout": "f_movable", "f_arm_call": "f_arm_plain"}


def prel31(target: int, at: int) -> int:
    off = (target - at) & 0xFFFFFFFF
    if off >= 0x40000000 and off < 0xC0000000:
        raise ValueError("prel31 out of range in the generated image")
    return off & 0x7FFFFFFF


def build(path: pathlib.Path) -> dict[str, int]:
    """Write a loadable ELF32 ARM shared object. Addresses equal file offsets, which a linker would not do and nothing here requires."""
    text_off = TEXT_OFF
    # Two passes: the first fixes every address, the second fills in the calls,
    # because a BL cannot be encoded before both ends are known. Placeholders
    # are the same length as the real thing, so nothing shifts between passes.
    sizes = {n: (len(b) if b is not None else 12) for n, b in BODIES.items()}
    addrs, at = {}, text_off
    for name in BODIES:
        at = (at + 3) & ~3
        addrs[name] = at
        at += sizes[name]

    text = bytearray()
    for name, body in BODIES.items():
        while text_off + len(text) < addrs[name]:
            text += b"\0"
        if body is None:
            here = addrs[name]
            if name in ARM_BODIES:
                body = (arm(0xE3A00001) + arm_bl(here + 4, addrs[CALLS[name]])
                        + arm(0xE12FFF1E))
            else:
                body = (thumb(0x2001) + thumb_bl(here + 2, addrs[CALLS[name]])
                        + thumb(0x4770, 0xBF00, 0xBF00))
        if len(body) != sizes[name]:
            raise SystemExit(f"{name} changed size between passes")
        text += body
    write_image(path, bytes(text), addrs, sizes, ARM_BODIES)
    return addrs


EHDR_SIZE, PHDR_SIZE, SHDR_SIZE, PHDRS = 52, 32, 40, 3
NOTE = struct.pack("<III", 4, 0, 1) + b"ARM\0" + struct.pack("<I", 0)
NOTE_OFF = EHDR_SIZE + PHDRS * PHDR_SIZE
TEXT_OFF = (NOTE_OFF + len(NOTE) + 3) & ~3


def write_image(path: pathlib.Path, text: bytes, addrs: dict[str, int], sizes: dict[str, int],
                arm_bodies, entry: int = 0) -> None:
    """Wrap a .text that starts at TEXT_OFF in everything the tool reads to know what is in it: an index entry and a sized symbol for each function, in the order they lie."""
    ehdr_size, phdr_size, shdr_size, nphdr = EHDR_SIZE, PHDR_SIZE, SHDR_SIZE, PHDRS
    note, note_off, text_off = NOTE, NOTE_OFF, TEXT_OFF
    text += b"\0" * (-len(text) % 4)
    cursor = text_off + len(text)

    exidx_off = cursor
    entries = bytearray()
    for i, name in enumerate(addrs):
        at = exidx_off + i * 8
        entries += struct.pack("<II", prel31(addrs[name], at), EXIDX_CANTUNWIND)
    cursor = exidx_off + len(entries)

    # A .dynsym, because that is where a stripped shipping library says which instruction set a function is in: the low bit of an exported FUNC symbol's value is set for Thumb. Without one the engine has to decide by decoding the body both ways, and an eight-byte Thumb sequence very often decodes cleanly as two ARM instructions as well -- which is a refusal, not a guess, and would leave this test with nothing to check.
    dynstr, str_off = bytearray(b"\0"), {}
    for name in addrs:
        str_off[name] = len(dynstr)
        dynstr += name.encode() + b"\0"
    dynstr_off = cursor
    cursor += len(dynstr)
    cursor = (cursor + 3) & ~3

    dynsym_off = cursor
    syms = bytearray(struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0))
    for name in addrs:
        value = addrs[name] if name in arm_bodies else (addrs[name] | 1)
        syms += struct.pack("<IIIBBH", str_off[name], value, sizes[name],
                            (STB_GLOBAL << 4) | STT_FUNC, 0, 1)
    cursor = dynsym_off + len(syms)

    names = ["", ".text", ".ARM.exidx", ".note.arm", ".dynsym", ".dynstr", ".shstrtab"]
    shstr, name_off = bytearray(), {}
    for n in names:
        name_off[n] = len(shstr)
        shstr += n.encode() + b"\0"
    shstr_off = cursor
    cursor += len(shstr)
    cursor = (cursor + 3) & ~3
    shoff = cursor

    def shdr(name, typ, flags, addr, off, size, align, entsize=0, link=0, info=0):
        return struct.pack("<10I", name_off[name], typ, flags, addr, off, size,
                           link, info, align, entsize)

    sections = b"".join((
        shdr("", 0, 0, 0, 0, 0, 0),
        shdr(".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_off, text_off, len(text), 4),
        shdr(".ARM.exidx", SHT_PROGBITS, SHF_ALLOC, exidx_off, exidx_off, len(entries), 4, 8),
        shdr(".note.arm", SHT_NOTE, SHF_ALLOC, note_off, note_off, len(note), 4),
        shdr(".dynsym", SHT_DYNSYM, SHF_ALLOC, dynsym_off, dynsym_off, len(syms),
             4, 16, link=5, info=1),
        shdr(".dynstr", SHT_STRTAB, SHF_ALLOC, dynstr_off, dynstr_off, len(dynstr), 1),
        shdr(".shstrtab", SHT_STRTAB, 0, 0, shstr_off, len(shstr), 1),
    ))

    load_end = dynsym_off + len(syms)
    phdrs = b"".join((
        # ELF32 puts p_flags second to last, not second: the one field whose move between the two widths produces a header that parses and is wrong.
        struct.pack("<8I", PT_LOAD, 0, 0, 0, load_end, load_end, 5, 0x1000),
        struct.pack("<8I", PT_NOTE, note_off, note_off, note_off, len(note), len(note), 4, 4),
        struct.pack("<8I", PT_ARM_EXIDX, exidx_off, exidx_off, exidx_off,
                    len(entries), len(entries), 4, 4),
    ))

    ehdr = (b"\x7fELF" + bytes((1, 1, 1, 0)) + b"\0" * 8
            + struct.pack("<HHIIIIIHHHHHH", 3, EM_ARM, 1, entry, ehdr_size, shoff,
                          0x5000200, ehdr_size, phdr_size, nphdr, shdr_size,
                          len(names), names.index(".shstrtab")))

    out = bytearray(ehdr + phdrs)
    def put(off, blob):
        if len(out) < off:
            out.extend(b"\0" * (off - len(out)))
        out[off:off + len(blob)] = blob
    put(note_off, note); put(text_off, bytes(text))
    put(exidx_off, bytes(entries)); put(dynstr_off, bytes(dynstr))
    put(dynsym_off, bytes(syms)); put(shstr_off, bytes(shstr)); put(shoff, sections)
    path.write_bytes(bytes(out))


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: selftest_arm32_synthetic.py <ObfuGuard binary>", file=sys.stderr)
        return 2
    tool = pathlib.Path(sys.argv[1]).resolve()
    if not tool.is_file():
        print(f"{tool} is not there", file=sys.stderr)
        return 2
    verifier = pathlib.Path(__file__).resolve().parent / "verify_arm32.py"

    with tempfile.TemporaryDirectory() as tmp:
        src = pathlib.Path(tmp) / "synthetic.so"
        addrs = build(src)
        proc = subprocess.run([str(tool), "--junk", str(src)], input="", text=True,
                              capture_output=True, timeout=300)
        log = proc.stdout + proc.stderr
        out = src.with_name("synthetic_junk.so")

        if not out.is_file() or out.stat().st_size == 0:
            print("the engine wrote nothing for a well-formed ARM32 image:", file=sys.stderr)
            print(log.strip()[-900:], file=sys.stderr)
            return 1

        # Not -I here, though the sibling harness uses it. -I implies -s, which
        # drops the per-user site directory, and that is exactly where a CI
        # runner's `pip install capstone` lands on a system Python that marks
        # itself externally managed. The harness needs the isolation because it
        # reads libraries downloaded from the internet; this test reads a file
        # it wrote itself a few lines earlier.
        res = subprocess.run([sys.executable, str(verifier), str(src), str(out)],
                             text=True, capture_output=True, timeout=300)
        if res.returncode != 0:
            print("the output did not verify:", file=sys.stderr)
            print((res.stdout + res.stderr).strip()[-900:], file=sys.stderr)
            return 1

        # Which bodies moved, read off the image rather than off the log, and
        # in the trampoline each one deserves: a Thumb body gets the Thumb
        # trampoline, an ARM body the ARM one, and a body that got the other
        # kind would be entered in the wrong instruction set.
        data = out.read_bytes()
        # Two forms and two instruction sets. The long one is eight recognisable bytes followed by a distance; the short one is a single relative branch, which is what a body gets whenever the appended region is within reach -- here, always. Four bytes would not tell the long forms apart, since both begin with a load, so eight are compared.
        thumb_tr = bytes((0xDF, 0xF8, 0x04, 0xC0, 0xFC, 0x44, 0x60, 0x47))
        arm_tr = struct.pack("<II", 0xE59FC000, 0xE08FF00C)

        def is_thumb_branch(b):
            h1, h2 = struct.unpack("<HH", b)
            return (h1 & 0xF800) == 0xF000 and (h2 & 0xD000) == 0x9000

        def is_arm_branch(b):
            return (struct.unpack("<I", b)[0] & 0xFF000000) == 0xEA000000

        moved = set()
        for name, va in addrs.items():
            arm = name in ARM_BODIES
            head8, head4 = data[va:va + 8], data[va:va + 4]
            mine = (head8 == (arm_tr if arm else thumb_tr) or
                    (is_arm_branch(head4) if arm else is_thumb_branch(head4)))
            theirs = (head8 == (thumb_tr if arm else arm_tr) or
                      (is_thumb_branch(head4) if arm else is_arm_branch(head4)))
            if mine:
                moved.add(name)
            elif theirs:
                print(f"{name} was given the trampoline of the other instruction "
                      "set, so it is entered in the wrong one", file=sys.stderr)
                return 1

        bad = [f"{n} should have moved and did not" for n in MUST_MOVE if n not in moved]
        bad += [f"{n} moved, and the engine cannot know where its branch goes"
                for n in MUST_REFUSE if n in moved]
        if bad:
            for line in bad:
                print(line, file=sys.stderr)
            print(log.strip()[-500:], file=sys.stderr)
            return 1

        print(f"synthetic ARM32 image: {len(moved)} of {len(BODIES)} bodies moved "
              f"({', '.join(sorted(moved))}), output verified, "
              f"{', '.join(MUST_REFUSE)} refused as required")
    return 0


if __name__ == "__main__":
    sys.exit(main())

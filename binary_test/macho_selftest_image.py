#!/usr/bin/env python3
"""An arm64 Mach-O built from nothing, for the engines' gates to work on.

The real images live outside the repository and two of the three CI hosts cannot run them, so
a gate that needs one is a gate that stops running. This builds an image instead: a header,
the two segments the writer insists on, a __text section, and LC_FUNCTION_STARTS naming every
body in it.

The bodies are chosen for what they make the engines do rather than for what they compute.
Some must move and some must be refused, some have the constant `sub sp` frame the flattener
needs and several basic blocks to flatten, and the list says for each what is expected of it,
so a gate can check the decision and not only the count.
"""

from __future__ import annotations

import struct

MH_EXECUTE = 2
TEXT_VMADDR = 0x100000000
TEXT_OFF = 0x4000
TEXT_SIZE = 0x8000

MH_MAGIC_64 = b"\xcf\xfa\xed\xfe"
CPU_TYPE_ARM64 = 0x0100000C
LC_SEGMENT_64 = 0x19
LC_FUNCTION_STARTS = 0x26

RET = 0xD65F03C0
NOP = 0xD503201F
UDF = 0x00000000
BR_X0 = 0xD61F0000


def b(delta):
    return 0x14000000 | ((delta // 4) & 0x03FFFFFF)


def bl(delta):
    return 0x94000000 | ((delta // 4) & 0x03FFFFFF)


def cbz(rt, delta):
    return 0xB4000000 | (((delta // 4) & 0x7FFFF) << 5) | rt


def cbnz(rt, delta):
    return 0xB5000000 | (((delta // 4) & 0x7FFFF) << 5) | rt


def bcond(cond, delta):
    return 0x54000000 | (((delta // 4) & 0x7FFFF) << 5) | cond


def adrp(rd, pages):
    raw = pages & 0x1FFFFF
    return 0x90000000 | ((raw >> 2) << 5) | ((raw & 3) << 29) | rd


def sub_sp(n):
    return 0xD10003FF | ((n & 0xFFF) << 10)


def add_sp(n):
    return 0x910003FF | ((n & 0xFFF) << 10)


def str_x_sp(rt, off):
    return 0xF90003E0 | ((off // 8) << 10) | rt


def ldr_x_sp(rt, off):
    return 0xF94003E0 | ((off // 8) << 10) | rt


def ldr_x(rt, rn, off):
    return 0xF9400000 | ((off // 8) << 10) | (rn << 5) | rt


def pair_sp(load, rt, rt2, off):
    return (0xA9400000 if load else 0xA9000000) | ((off // 8) & 0x7F) << 15 | rt2 << 10 | 31 << 5 | rt


def unscaled_x29(load, rt, off):
    return (0xF8400000 if load else 0xF8000000) | (off & 0x1FF) << 12 | 29 << 5 | rt


def add_imm(rd, rn, n):
    return 0x91000000 | ((n & 0xFFF) << 10) | (rn << 5) | rd


def cmp_imm(rn, n):
    return 0xF100001F | ((n & 0xFFF) << 10) | (rn << 5)


CSET_X0_EQ = 0x9A9F17E0

# Each body: (name, words, moves under the junk engine, flattens under the flattener)
SHAPES = [
    ("leaf", [add_imm(0, 1, 3), RET], True, False),
    ("forward branch", [add_imm(0, 0, 1), cbz(0, 12), add_imm(0, 0, 1), add_imm(0, 0, 1), RET],
     True, True),
    ("backward branch", [add_imm(0, 0, 1), cbz(0, 8), b(-8), RET], True, True),
    ("two blocks", [add_imm(0, 0, 1), cbz(0, 8), add_imm(0, 0, 1)], True, False),
    ("a call out", [sub_sp(16), bl(0x3000), add_sp(16), RET], True, False),
    ("adrp and a load", [adrp(0, 4), ldr_x_sp(1, 8), RET], True, False),
    ("indirect branch", [add_imm(0, 1, 1), BR_X0, RET], False, False),
    ("udf where data sits", [add_imm(0, 1, 1), UDF, RET], False, False),
    # A framed body with six blocks: the flattener's shape.
    ("framed, six blocks", [
        sub_sp(32),                 # 0
        str_x_sp(0, 8),             # 1
        cbz(0, 12),                 # 2  -> 5
        add_imm(0, 0, 1),           # 3
        b(8),                       # 4  -> 6, the compare; landing on 7 would take its flags from nowhere
        add_imm(0, 0, 2),           # 5   (target of the cbz)
        cmp_imm(0, 5),              # 6
        bcond(0xB, 8),              # 7  b.lt -> +8
        add_imm(1, 1, 7),           # 8
        ldr_x_sp(0, 8),             # 9
        add_sp(32),                 # 10
        RET,                        # 11
    ], True, True),
    # The same idea again, so the flattener has more than one and the gate can shuffle them.
    ("framed, five blocks", [
        sub_sp(48),
        str_x_sp(2, 16),
        cbnz(2, 12),
        add_imm(2, 2, 4),
        add_imm(2, 2, 4),
        cmp_imm(2, 9),
        bcond(0x0, 8),              # b.eq
        add_imm(3, 3, 1),
        ldr_x_sp(2, 16),
        add_sp(48),
        RET,
    ], True, True),
    # What one block leaves for the next: the flags, which the dispatcher does not touch, and x16, which makes it use another register.
    ("framed, flags live across blocks", [sub_sp(32), cmp_imm(0, 5), bcond(0xB, 12), bcond(0x0, 8), add_imm(0, 0, 1),
                                          add_imm(0, 0, 2), add_sp(32), RET], True, True),
    ("framed, x16 live across blocks", [sub_sp(32), add_imm(16, 0, 1), cbz(0, 8), add_imm(0, 0, 1), cbz(1, 8),
                                        add_imm(0, 0, 2), add_imm(0, 16, 0), add_sp(32), RET], True, True),
    ("every register it could use live across blocks", [add_imm(k, 0, k) for k in range(10, 18)] + [cbz(0, 8), add_imm(0, 0, 1)] + [add_imm(k - 9, k, 0) for k in range(10, 18)] + [RET], True, False),
    # Everything a frame can be used for, which a flattener that touched the frame would have to get right and this one has to leave alone.
    ("framed, arguments in and out on the stack", [sub_sp(32), ldr_x_sp(8, 32), str_x_sp(8, 0), cbz(0, 8), bl(0x3000), cbz(1, 8), add_imm(0, 0, 1),
                                                   add_sp(32), RET], True, True),
    ("framed, x29 set and not saved at the top", [sub_sp(32), add_imm(29, 31, 16), cbz(0, 8), ldr_x(8, 29, 16), cbz(1, 8), add_imm(0, 0, 1),
                                                    add_sp(32), RET], True, True),
    ("framed, leaves without popping", [sub_sp(32), cbz(0, 8), add_imm(0, 0, 1), cbz(1, 8), add_imm(0, 0, 1), RET], True, True),
    ("no frame at all", [cbz(0, 8), add_imm(0, 0, 1), cbz(1, 8), add_imm(0, 0, 2), RET], True, True),
    ("x16 used and done with inside a block", [cbz(0, 8), add_imm(0, 0, 1), cbz(1, 16), add_imm(16, 0, 1), add_imm(0, 16, 2), add_imm(1, 16, 0), RET], True, True),
    ("a last branch that tests x16", [cbz(0, 8), add_imm(0, 0, 1), add_imm(16, 0, 1), cbz(16, 8), add_imm(0, 0, 2), RET], True, True),
    # What clang writes for Darwin: saved registers at the top of the frame with x29 pointing at the last of them, locals below found from sp and from x29, and a stack argument above found from x29.
    ("frame pointer, locals on both sides", [
        sub_sp(64), pair_sp(False, 20, 19, 32), pair_sp(False, 29, 30, 48), add_imm(29, 31, 48), str_x_sp(0, 8), unscaled_x29(False, 1, -32),
        cbz(0, 8), add_imm(0, 0, 1), unscaled_x29(True, 8, -32), 0xD1000000 | 40 << 10 | 29 << 5 | 9, ldr_x(10, 29, 16), cbz(1, 8), add_imm(0, 0, 1),
        pair_sp(True, 29, 30, 48), pair_sp(True, 20, 19, 32), add_sp(64), RET], True, True),
    ("framed, catches what is thrown under it", [sub_sp(32), cbz(0, 8), bl(0x3000), cbz(1, 8), add_imm(0, 0, 1), add_sp(32), RET], True, True),
    ("framed, described by an FDE", [sub_sp(32), cbz(0, 8), bl(0x3000), cbz(1, 8), add_imm(0, 0, 1), add_sp(32), RET], True, True),
    # These three stay last and together: two call the third by distance, and the padding after the text belongs to whatever is last.
    ("hands its flags over inside one block", [sub_sp(32), cbz(1, 12), cmp_imm(0, 5), bl(52), cbz(1, 8), add_imm(0, 0, 1), add_sp(32), RET], True, True),
    ("hands over flags from the block before", [sub_sp(32), cmp_imm(0, 5), cbz(1, 8), bl(20), cbz(1, 8), add_imm(0, 0, 1), add_sp(32), RET], True, True),
    ("outlined, reads its caller's flags", [NOP, CSET_X0_EQ, RET], True, False),
]


# What the linker would say about each, where it is not a constant frame with nothing saved in it.
ENCODINGS = {"frame pointer, locals on both sides": 0x04000001, "framed, catches what is thrown under it": 0x54000000, "framed, described by an FDE": 0x03000010,
             "udf where data sits": 0}


def encoding_of(name: str, words) -> int:
    frame = (words[0] >> 10) & 0xFFF if words[0] & 0xFFC003FF == 0xD10003FF else 0
    return ENCODINGS.get(name, 0x02000000 | frame // 16 << 12)


def unwind_info(starts_at, end: int) -> bytes:
    """One page that describes every body, folded the way the linker folds: a neighbour that says the same gets no entry."""
    entries, areas = [], []
    for (name, words, _m, _f), addr in zip(SHAPES, starts_at):
        encoding = encoding_of(name, words)
        if encoding & 0x40000000:
            areas.append((addr - TEXT_VMADDR, 0x7000))
        if not entries or entries[-1][1] != encoding or encoding & 0x40000000:
            entries.append((addr - TEXT_VMADDR, encoding))
    lsda = 28 + 4 + 24
    page = lsda + 8 * len(areas)
    out = struct.pack("<7I", 1, 28, 0, 28, 1, 32, 2) + struct.pack("<I", 0x7800)
    out += struct.pack("<6I", entries[0][0], page, lsda, end - TEXT_VMADDR, 0, page)
    for pair in areas:
        out += struct.pack("<2I", *pair)
    out += struct.pack("<I2H", 2, 8, len(entries))
    for pair in entries:
        out += struct.pack("<2I", *pair)
    return out


def build() -> bytes:
    text, starts_at = bytearray(), []
    for _name, words, _m, _f in SHAPES:
        starts_at.append(TEXT_VMADDR + TEXT_OFF + len(text))
        text += struct.pack(f"<{len(words)}I", *words)
    while len(text) % 16:
        text += struct.pack("<I", NOP)

    table = unwind_info(starts_at, TEXT_VMADDR + TEXT_OFF + len(text))
    table_off = TEXT_OFF + len(text)

    starts, prev = bytearray(), 0
    for addr in starts_at:
        delta = addr - TEXT_VMADDR - prev
        prev = addr - TEXT_VMADDR
        while True:
            byte = delta & 0x7F
            delta >>= 7
            starts.append(byte | (0x80 if delta else 0))
            if not delta:
                break
    starts += b"\0" * (-len(starts) % 8)

    cmds = bytearray()
    cmds += struct.pack("<2I16s4Q4i", LC_SEGMENT_64, 72 + 160, b"__TEXT".ljust(16, b"\0"),
                        TEXT_VMADDR, TEXT_SIZE, 0, TEXT_SIZE, 5, 5, 2, 0)
    cmds += struct.pack("<16s16s2Q8I", b"__text".ljust(16, b"\0"), b"__TEXT".ljust(16, b"\0"),
                        TEXT_VMADDR + TEXT_OFF, len(text), TEXT_OFF, 4, 0, 0,
                        0x80000400, 0, 0, 0)
    cmds += struct.pack("<16s16s2Q8I", b"__unwind_info".ljust(16, b"\0"), b"__TEXT".ljust(16, b"\0"),
                        TEXT_VMADDR + table_off, len(table), table_off, 2, 0, 0, 0, 0, 0, 0)
    cmds += struct.pack("<2I16s4Q4i", LC_SEGMENT_64, 72, b"__LINKEDIT".ljust(16, b"\0"),
                        TEXT_VMADDR + TEXT_SIZE, 0x1000, TEXT_SIZE, len(starts), 1, 3, 0, 0)
    cmds += struct.pack("<4I", LC_FUNCTION_STARTS, 16, TEXT_SIZE, len(starts))

    out = bytearray(MH_MAGIC_64)
    out += struct.pack("<iiI", CPU_TYPE_ARM64, 0, MH_EXECUTE)
    out += struct.pack("<3I", 3, len(cmds), 0)
    out += b"\0" * 4
    assert len(out) == 32
    out += cmds
    out += b"\0" * (TEXT_OFF - len(out))
    out += text + table
    out += b"\0" * (TEXT_SIZE - len(out))
    out += starts
    return bytes(out)


def bodies_expected(move_unwinding: bool = True):
    """[(address, name, moves, flattens)] for the image build() returns. Without --move-unwinding, what cannot be described afterwards stays where it is."""
    out, at = [], TEXT_VMADDR + TEXT_OFF
    for name, words, moves, flattens in SHAPES:
        stays = not move_unwinding and name in ("framed, catches what is thrown under it", "framed, described by an FDE")
        out.append((at, name, moves and not stays, flattens and not stays))
        at += 4 * len(words)
    return out


if __name__ == "__main__":
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    data = build()
    for addr, name, moves, flattens in bodies_expected():
        print(f"{addr:#x}  {name}   move={moves} flatten={flattens}")
        n = next((len(w) for nm, w, _m, _f in SHAPES if nm == name))
        blob = data[addr - TEXT_VMADDR:][:4 * n]   # __TEXT maps from file offset zero
        for i in md.disasm(blob, addr):
            print(f"      {i.address:#x}  {i.mnemonic:<7}{i.op_str}")

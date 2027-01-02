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


def add_imm(rd, rn, n):
    return 0x91000000 | ((n & 0xFFF) << 10) | (rn << 5) | rd


def cmp_imm(rn, n):
    return 0xF100001F | ((n & 0xFFF) << 10) | (rn << 5)


CSET_X0_EQ = 0x9A9F17E0

# Each body: (name, words, moves under the junk engine, flattens under the flattener)
SHAPES = [
    ("leaf", [add_imm(0, 1, 3), RET], True, False),
    ("forward branch", [add_imm(0, 0, 1), cbz(0, 12), add_imm(0, 0, 1), add_imm(0, 0, 1), RET],
     True, False),
    ("backward branch", [add_imm(0, 0, 1), cbz(0, 8), b(-8), RET], True, False),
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
    # Both have the flattener's shape and neither may be flattened: the dispatcher would overwrite what one block left for the next.
    ("framed, flags live across blocks", [sub_sp(32), cmp_imm(0, 5), bcond(0xB, 12), bcond(0x0, 8), add_imm(0, 0, 1),
                                          add_imm(0, 0, 2), add_sp(32), RET], True, False),
    ("framed, x16 live across blocks", [sub_sp(32), add_imm(16, 0, 1), cbz(0, 8), add_imm(0, 0, 1), cbz(1, 8),
                                        add_imm(0, 0, 2), add_imm(0, 16, 0), add_sp(32), RET], True, False),
    # What a larger frame would move. The first argument it passes on the stack is at [sp] and has to stay there; its own ninth argument is at the far side of the frame and has to be found sixteen bytes further on.
    ("framed, arguments in and out on the stack", [sub_sp(32), ldr_x_sp(8, 32), str_x_sp(8, 0), cbz(0, 8), bl(0x3000), cbz(1, 8), add_imm(0, 0, 1),
                                                   add_sp(32), RET], True, True),
    ("framed, a stack argument found through x29", [sub_sp(32), add_imm(29, 31, 16), cbz(0, 8), ldr_x(8, 29, 16), cbz(1, 8), add_imm(0, 0, 1),
                                                    add_sp(32), RET], True, False),
    ("framed, leaves without popping", [sub_sp(32), cbz(0, 8), add_imm(0, 0, 1), cbz(1, 8), add_imm(0, 0, 1), RET], True, False),
    ("framed, calls code that takes its flags", [sub_sp(32), cmp_imm(0, 5), cbz(1, 8), bl(20), cbz(1, 8), add_imm(0, 0, 1), add_sp(32), RET], True, False),
    ("outlined, reads its caller's flags", [NOP, CSET_X0_EQ, RET], True, False),
]


def build() -> bytes:
    text, starts_at = bytearray(), []
    for _name, words, _m, _f in SHAPES:
        starts_at.append(TEXT_VMADDR + TEXT_OFF + len(text))
        text += struct.pack(f"<{len(words)}I", *words)
    while len(text) % 16:
        text += struct.pack("<I", NOP)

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
    cmds += struct.pack("<2I16s4Q4i", LC_SEGMENT_64, 72 + 80, b"__TEXT".ljust(16, b"\0"),
                        TEXT_VMADDR, TEXT_SIZE, 0, TEXT_SIZE, 5, 5, 1, 0)
    cmds += struct.pack("<16s16s2Q8I", b"__text".ljust(16, b"\0"), b"__TEXT".ljust(16, b"\0"),
                        TEXT_VMADDR + TEXT_OFF, len(text), TEXT_OFF, 4, 0, 0,
                        0x80000400, 0, 0, 0)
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
    out += text
    out += b"\0" * (TEXT_SIZE - len(out))
    out += starts
    return bytes(out)


def bodies_expected():
    """[(address, name, moves, flattens)] for the image build() returns."""
    out, at = [], TEXT_VMADDR + TEXT_OFF
    for name, words, moves, flattens in SHAPES:
        out.append((at, name, moves, flattens))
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

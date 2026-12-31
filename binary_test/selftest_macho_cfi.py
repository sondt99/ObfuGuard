#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""The translation from a Mach-O compact encoding to DWARF CFI, against tables written out by hand and read back by something that did not write them.

survey_macho.py measured that 77.8% of the functions across 288 real arm64 images carry a compact unwind encoding rather than an FDE, so a Mach-O engine stands or falls on turning one into the other. There are two separate ways that can be wrong. The rules can be wrong -- a register described as being somewhere it is not -- and survey_macho.py --check answers that by disassembling real prologues and comparing, which needs a corpus of Mach-O images that CI has no reason to carry. Or the rules can be right and the bytes emitted for them can say something else: an off-by-one in a ULEB, the wrong data alignment factor, or the short DW_CFA_offset opcode used for a register number too large for its six bits. Each of those produces a well-formed stream that means the wrong thing.

This answers both without a corpus. The expected tables below are literals, taken from the convention as it was measured on real bodies and named here with the body each came from, so nothing in this file asks the code under test what the answer should be. The emitted stream is then handed to pyelftools, which shares no code with the emitter, and what it decodes is compared against those literals.

Verified by mutation. Each of these makes it fail: changing the data alignment factor, emitting the short DW_CFA_offset form for a register above 63, giving a frameless body the displacements of a frame-pointer one, numbering the saved pairs by which pair they are rather than by how many come before them, and setting the CFA to the frame pointer rather than sixteen past it.
"""
from __future__ import annotations

import io
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import survey_macho as M                                    # noqa: E402

try:
    from elftools.dwarf.callframe import CallFrameInfo
    from elftools.dwarf.structs import DWARFStructs
except ImportError:
    print("skipped: this needs pyelftools to read back what the emitter wrote")
    sys.exit(0)

# This file's own, deliberately not imported from the module under test: a wrong factor there would otherwise cancel itself out when the same wrong factor is written into the CIE that decodes it.
DATA_ALIGNMENT = -8
# Likewise. x0..x30 are 0..30, sp is 31, and the vector registers start at 64.
REG = {f"x{n}": n for n in range(31)} | {"sp": 31} | {f"d{n}": 64 + n for n in range(32)}

FRAME_RECORD = {"x29": -16, "x30": -8}

# (encoding, CFA register, CFA offset, {register: displacement from the CFA}), every displacement written out.
CASES = [
    # Nothing but the frame record.
    (0x04000000, "x29", 16, dict(FRAME_RECORD)),
    # One pair. The first pair present takes the first slot whichever pair it is, so these three differ only in the register names.
    (0x04000001, "x29", 16, FRAME_RECORD | {"x19": -24, "x20": -32}),
    (0x04000002, "x29", 16, FRAME_RECORD | {"x21": -24, "x22": -32}),
    (0x04000004, "x29", 16, FRAME_RECORD | {"x23": -24, "x24": -32}),
    # Two adjacent pairs.
    (0x04000003, "x29", 16, FRAME_RECORD | {"x19": -24, "x20": -32, "x21": -40, "x22": -48}),
    # A gap of three pairs in the middle, which must not leave a hole where the missing pairs would have been.
    (0x04000011, "x29", 16, FRAME_RECORD | {"x19": -24, "x20": -32, "x27": -40, "x28": -48}),
    # Floating point on its own, at both ends of that range. d8 is DWARF register 72, which the short opcode cannot carry.
    (0x04000100, "x29", 16, FRAME_RECORD | {"d8": -24, "d9": -32}),
    (0x04000800, "x29", 16, FRAME_RECORD | {"d14": -24, "d15": -32}),
    # Three pairs: libgit2's body at 0x83af0 in libavif, whose prologue stores x24 lowest and x19 highest.
    (0x04000007, "x29", 16, FRAME_RECORD | {"x19": -24, "x20": -32, "x21": -40,
                                            "x22": -48, "x23": -56, "x24": -64}),
    # All nine.
    (0x04000F1F, "x29", 16, FRAME_RECORD | {
        "x19": -24, "x20": -32, "x21": -40, "x22": -48, "x23": -56, "x24": -64,
        "x25": -72, "x26": -80, "x27": -88, "x28": -96,
        "d8": -104, "d9": -112, "d10": -120, "d11": -128,
        "d12": -136, "d13": -144, "d14": -152, "d15": -160}),

    # Frameless. No frame record, so the first pair sits eight below the CFA rather than twenty-four, and the CFA is the stack pointer plus the size the encoding carries.
    (0x02000000, "sp", 0, {}),
    (0x02001000, "sp", 16, {}),
    # libgit2 at 0x1cb48: sixteen bytes, one pair, `stp x20, x19, [sp, #-0x10]!`.
    (0x02001001, "sp", 16, {"x19": -8, "x20": -16}),
    # libgit2 at 0xc8378: thirty-two bytes, two pairs, `stp x22, x21, [sp, #-0x20]!` then `stp x20, x19, [sp, #0x10]`.
    (0x02002003, "sp", 32, {"x19": -8, "x20": -16, "x21": -24, "x22": -32}),
    # libgit2 at 0x19a48: eighty bytes, five pairs.
    (0x0200501F, "sp", 80, {"x19": -8, "x20": -16, "x21": -24, "x22": -32, "x23": -40,
                            "x24": -48, "x25": -56, "x26": -64, "x27": -72, "x28": -80}),
    # The largest size the twelve-bit field can hold, which is where a ULEB stops fitting in one byte.
    (0x02FFF000, "sp", 0xFFF * 16, {}),
]

# These carry no description at all, and must emit nothing rather than a stream with no rules in it.
NO_DESCRIPTION = (0x03000040, 0x03000000, 0x00000000)


def sleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40):
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def eh_frame(program: bytes, addr: int = 0x1000, size: int = 0x100) -> bytes:
    """One CIE and one FDE carrying `program`, in the .eh_frame shape rather than the .debug_frame one.

    The augmentation is "zR" with an encoding byte of zero, which is DW_EH_PE_absptr: the FDE's two addresses are then plain eight-byte words, and nothing here has to agree with a section address that does not exist.
    """
    cie = b"\x01" + b"zR\0" + uleb(4) + sleb(DATA_ALIGNMENT) + uleb(REG["x30"]) + uleb(1) + b"\x00"
    cie += b"\0" * (-(len(cie) + 8) % 8)
    cie = struct.pack("<II", len(cie) + 4, 0) + cie
    fde = struct.pack("<QQ", addr, size) + uleb(0) + program
    fde += b"\0" * (-(len(fde) + 8) % 8)
    # The second word of an FDE is how far back the CIE starts from that word itself, not from the file.
    fde = struct.pack("<II", len(fde) + 4, len(cie) + 4) + fde
    return cie + fde + b"\0\0\0\0"


def read_back(program: bytes):
    """(CFA register, CFA offset, {register number: displacement}, {register number: rule type})."""
    blob = eh_frame(program)
    cfi = CallFrameInfo(io.BytesIO(blob), len(blob), 0,
                        DWARFStructs(little_endian=True, dwarf_format=32, address_size=8),
                        for_eh_frame=True)
    fde = [e for e in cfi.get_entries() if type(e).__name__ == "FDE"][0]
    row = fde.get_decoded().table[-1]
    saved = {k: r.arg for k, r in row.items() if isinstance(k, int) and r.type == "OFFSET"}
    kinds = {k: r.type for k, r in row.items() if isinstance(k, int)}
    return row["cfa"].reg, row["cfa"].offset, saved, kinds


def main() -> int:
    bad: list[str] = []
    for enc, cfa_reg, cfa_off, want in CASES:
        program = M.cfi_program(enc)
        if not program:
            bad.append(f"0x{enc:08x}: nothing was emitted for a mode that has a description")
            continue
        reg, off, saved, kinds = read_back(program)
        if reg != REG[cfa_reg] or off != cfa_off:
            bad.append(f"0x{enc:08x}: CFA came back as r{reg}+{off}, should be {cfa_reg}+{cfa_off}")
        for name, displacement in want.items():
            if saved.get(REG[name]) != displacement:
                bad.append(f"0x{enc:08x}: {name} came back at {saved.get(REG[name])}, should be {displacement}")
        extra = set(saved) - {REG[n] for n in want}
        if extra:
            bad.append(f"0x{enc:08x}: it saved registers nothing asked for: {sorted(extra)}")
        # A frameless body saves nothing, so the return address is still where the caller left it. Said outright, because the default for a register nothing mentions is that its value is lost.
        if enc & M.MODE_MASK == M.MODE_FRAMELESS and kinds.get(REG["x30"]) != "SAME_VALUE":
            bad.append(f"0x{enc:08x}: x30 came back as {kinds.get(REG['x30'])}, should be SAME_VALUE")

    for enc in NO_DESCRIPTION:
        if M.cfi_program(enc):
            bad.append(f"0x{enc:08x}: a mode that carries no description emitted a stream anyway")

    if bad:
        for line in bad[:24]:
            print(f"  {line}")
        print(f"{len(bad)} disagreement(s) over {len(CASES) + len(NO_DESCRIPTION)} encodings")
        return 1
    print(f"{len(CASES)} compact encodings emitted as DWARF CFI and read back by pyelftools, against tables "
          f"written out here: every CFA and every saved register where it should be")
    return 0


if __name__ == "__main__":
    sys.exit(main())

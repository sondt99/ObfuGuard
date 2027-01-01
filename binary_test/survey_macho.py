#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""What a Mach-O engine would face, counted before one is written.

Every engine in this tree finds the bodies it may move through the FDEs of a DWARF unwind table. On ELF that table describes everything. On Mach-O it describes almost nothing, and the reason is structural rather than accidental: Apple's linker writes __TEXT,__unwind_info, a compact table with roughly thirty-two bits a function, and emits an FDE in __TEXT,__eh_frame only for the bodies that compact table cannot describe. Measured over 288 real arm64 images holding 495,087 functions, __eh_frame carries 7,043 FDEs, which is 1.4% of them. That figure was 1.4% over the first twenty-seven images too, and it did not move when the corpus grew twentyfold. Ported by swapping the writer alone, the tool would report that it could flatten nothing on most images it was given.

So this reads __unwind_info the way the system's unwinder does, decodes each compact encoding, and counts what could be translated into the CFI the engines already know how to write. It writes nothing and builds nothing. The point is to put the decision to write a Mach-O engine on numbers.

Two things here are claims about machine code, and a claim is worth what checks it:

  * Every entry whose mode is DWARF names an FDE in __eh_frame. So the count of those entries and the count of FDEs are two numbers read from two unrelated structures, and they must agree. Over the corpus they do, 7,043 against 7,043, in every file.

  * An entry in FRAME mode says which callee-saved pairs the body keeps and, by the convention the unwinder implements, where. That is checkable against the body itself: disassemble the prologue, find what it actually stores and at what displacement, and compare. --check does that, and over the corpus it found no body whose real prologue contradicted its encoding, across 206,402 comparisons. That figure was 185,196 until recently, and the difference is not more images: capstone calls x29 fp and x30 lr, this compared by name, and a name in neither list is quietly in neither comparison. So the frame record itself -- the two registers the whole mode is named for -- went unchecked, and 22,805 bodies that store nothing but those two were filed as storing nothing visible.

  * A FRAMELESS entry says the same, by a different convention, for the 23.5% of functions that keep no frame pointer. That convention was read off four real bodies and contradicts the description of it that is easiest to find, which made it the least supported claim in this file for a long while: --check skipped FRAMELESS entirely and nobody had noticed. It no longer does. Over the corpus, 1,839 bodies agree with where their encoding says their registers are and none disagree, and 2,050 agree with the size of stack it claims they reserve. Finding where a frameless prologue begins is the awkward part, because a compiler will put an early exit in front of one, so nothing counts until the stack pointer first moves and a body whose prologue is not in view says so rather than reporting a frame of nothing.

Usage:
    survey_macho.py --self-test                 # no image, no corpus
    survey_macho.py lib.dylib [more.dylib ...]  # the counts
    survey_macho.py --check lib.dylib           # also disassemble prologues and compare
"""
from __future__ import annotations

import argparse
import bisect
import struct
import sys
from collections import Counter

MH_MAGIC_64 = b"\xcf\xfa\xed\xfe"
# A fat image starts with one of these instead and holds a slice per architecture. Nothing here reads one: it is named and skipped rather than read as though the header were a Mach-O header.
FAT_MAGIC = (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")
# Every magic above is shared by every 64-bit architecture Apple ships, so the magic alone does not say what the encodings in __unwind_info mean. x86_64 uses the same four mode bits for entirely different modes -- its 0x02000000 is RBP_FRAME where arm64's is FRAMELESS -- so an x86_64 image read as arm64 does not fail, it answers. Measured before this check existed, a real x86_64 extension module came back as 76 functions and nothing translatable, which reads exactly like an honest no.
CPU_TYPE_ARM64 = 0x0100000C
LC_SEGMENT_64, LC_SYMTAB, LC_FUNCTION_STARTS = 0x19, 0x02, 0x26

# compact_unwind_encoding.h. The mode occupies four bits; the rest of the word means something different in each mode.
MODE_MASK, MODE_FRAMELESS, MODE_DWARF, MODE_FRAME = 0x0F000000, 0x02000000, 0x03000000, 0x04000000
FRAMELESS_STACK_SIZE_MASK, DWARF_SECTION_OFFSET = 0x00FFF000, 0x00FFFFFF
SECOND_LEVEL_REGULAR, SECOND_LEVEL_COMPRESSED = 2, 3

# The order matters twice over: it is the order the flag bits are tested in, and the order the slots run in below the frame record.
PAIRS = (("x19", "x20"), ("x21", "x22"), ("x23", "x24"), ("x25", "x26"), ("x27", "x28"),
         ("d8", "d9"), ("d10", "d11"), ("d12", "d13"), ("d14", "d15"))
PAIR_BITS = (0x001, 0x002, 0x004, 0x008, 0x010, 0x100, 0x200, 0x400, 0x800)


def describe(enc: int):
    """(mode name, what the rest of the word means in that mode)."""
    mode = enc & MODE_MASK
    if mode == MODE_FRAME:
        return "FRAME", [p for bit, p in zip(PAIR_BITS, PAIRS) if enc & bit]
    if mode == MODE_FRAMELESS:
        return "FRAMELESS", ((enc & FRAMELESS_STACK_SIZE_MASK) >> 12) * 16
    if mode == MODE_DWARF:
        return "DWARF", enc & DWARF_SECTION_OFFSET
    if mode == 0:
        return "NONE", None
    return f"mode 0x{mode:x}", None


def cfi_frame(enc: int) -> dict[str, int]:
    """Where a FRAME-mode body keeps each saved register, as a displacement from the CFA.

    The CFA is the frame pointer plus sixteen, because the frame record it points at holds the caller's x29 and the return address and nothing else. Everything else sits below that record, one pair after another in the order of PAIRS, and only the pairs whose bit is set take a slot -- which is why the displacement depends on how many pairs before it are present rather than on which pair it is.
    """
    out = {"x29": -16, "x30": -8}
    taken = 0
    for bit, (first, second) in zip(PAIR_BITS, PAIRS):
        if enc & bit:
            out[first] = -24 - 16 * taken
            out[second] = -32 - 16 * taken
            taken += 1
    return out


def cfi_frameless(enc: int) -> dict[str, int]:
    """The same, for a FRAMELESS body. There is no frame record, so the CFA is the stack pointer plus the size the encoding carries, and the saved pairs start sixteen bytes higher than they do under a frame pointer -- which is exactly the record that is not there.

    Read off real bodies rather than off a description of them. libgit2 at 0xc8378 keeps two pairs in thirty-two bytes with `stp x22, x21, [sp, #-0x20]!` then `stp x20, x19, [sp, #0x10]`, which puts x19 eight below the CFA and x22 thirty-two below it.
    """
    out: dict[str, int] = {}
    taken = 0
    for bit, (first, second) in zip(PAIR_BITS, PAIRS):
        if enc & bit:
            out[first] = -8 - 16 * taken
            out[second] = -16 - 16 * taken
            taken += 1
    return out


# DWARF register numbers for aarch64: x0..x30 are 0..30, sp is 31, and the vector registers start at 64, so d8 is 72. Checked against pyelftools' own table rather than remembered.
DWARF_REG = {f"x{n}": n for n in range(31)} | {"sp": 31} | {f"d{n}": 64 + n for n in range(32)}
DW_CFA_offset_extended, DW_CFA_def_cfa, DW_CFA_same_value = 0x05, 0x0C, 0x08
# Every displacement here is a whole number of eight-byte slots, so a data alignment factor of -8 lets each one be a single ULEB rather than a signed one.
DATA_ALIGNMENT = -8


def uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def cfi_program(enc: int) -> bytes:
    """A DWARF CFI instruction stream for one compact encoding, or b"" when the mode carries no description to translate.

    One rule for the whole body and no DW_CFA_advance_loc, because that is what the source says: a compact encoding is a single description of a function, valid once the prologue has run. Translating it into something that claims to be valid at every instruction would be inventing precision the input never had.
    """
    mode = enc & MODE_MASK
    if mode == MODE_FRAME:
        where = cfi_frame(enc)
        out = bytearray([DW_CFA_def_cfa]) + uleb(DWARF_REG["x29"]) + uleb(16)
    elif mode == MODE_FRAMELESS:
        where = cfi_frameless(enc)
        out = bytearray([DW_CFA_def_cfa]) + uleb(DWARF_REG["sp"]) + uleb(describe(enc)[1])
        # Nothing saved the return address, so it is still where the caller left it.
        out += bytes([DW_CFA_same_value]) + uleb(DWARF_REG["x30"])
    else:
        return b""
    for name, displacement in sorted(where.items(), key=lambda kv: DWARF_REG[kv[0]]):
        reg = DWARF_REG[name]
        factored = displacement // DATA_ALIGNMENT
        if reg < 64:
            out += bytes([0x80 | reg]) + uleb(factored)
        else:
            out += bytes([DW_CFA_offset_extended]) + uleb(reg) + uleb(factored)
    return bytes(out)


def sections(data: bytes):
    """{(segment, section): (vmaddr, size, file offset)}, and __TEXT's vmaddr."""
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off, out, text_vmaddr = 32, {}, None
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<2I", data, off)
        if cmd == LC_SEGMENT_64:
            seg = data[off + 8:off + 24].rstrip(b"\0").decode(errors="replace")
            if seg == "__TEXT":
                text_vmaddr = struct.unpack_from("<Q", data, off + 24)[0]
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            at = off + 72
            for _s in range(nsects):
                name = data[at:at + 16].rstrip(b"\0").decode(errors="replace")
                addr, bytes_ = struct.unpack_from("<2Q", data, at + 32)
                out[(seg, name)] = (addr, bytes_, struct.unpack_from("<I", data, at + 48)[0])
                at += 80
        off += size
    return out, text_vmaddr


def function_starts(data: bytes, text_vmaddr: int) -> list[int]:
    """Every function start, from LC_FUNCTION_STARTS: ULEB128 deltas measured from __TEXT's vmaddr rather than from the image base, which are the same number only when the image is based at its first segment."""
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off, out = 32, []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<2I", data, off)
        if cmd == LC_FUNCTION_STARTS:
            at, count = struct.unpack_from("<2I", data, off + 8)
            p, here = at, text_vmaddr
            while p < at + count:
                value, shift = 0, 0
                while True:
                    byte = data[p]
                    p += 1
                    value |= (byte & 0x7F) << shift
                    shift += 7
                    if not byte & 0x80:
                        break
                if value == 0:
                    break
                here += value
                out.append(here)
        off += size
    return out


def unwind_entries(data: bytes, base: int, text_vmaddr: int) -> list[tuple[int, int]]:
    """[(function address, compact encoding)] read out of a __unwind_info section at `base`.

    Taken apart rather than searched, because the question here is what the whole table holds. The system unwinder binary-searches the same two levels for one address.
    """
    version, ce_off, ce_count, _p_off, _p_count, idx_off, idx_count = struct.unpack_from("<7I", data, base)
    if version != 1:
        raise ValueError(f"__unwind_info version {version}, not 1")
    common = list(struct.unpack_from(f"<{ce_count}I", data, base + ce_off)) if ce_count else []
    index = [struct.unpack_from("<3I", data, base + idx_off + 12 * i) for i in range(idx_count)]
    out: list[tuple[int, int]] = []
    # The last index entry is a sentinel: it carries the address one past the last described body and no page.
    for first_function, page_off, _lsda in index[:-1]:
        if not page_off:
            continue
        page = base + page_off
        kind = struct.unpack_from("<I", data, page)[0]
        if kind == SECOND_LEVEL_REGULAR:
            entry_off, entry_count = struct.unpack_from("<2H", data, page + 4)
            for i in range(entry_count):
                func, enc = struct.unpack_from("<2I", data, page + entry_off + 8 * i)
                out.append((text_vmaddr + func, enc))
        elif kind == SECOND_LEVEL_COMPRESSED:
            entry_off, entry_count, enc_off, enc_count = struct.unpack_from("<4H", data, page + 4)
            local = list(struct.unpack_from(f"<{enc_count}I", data, page + enc_off)) if enc_count else []
            for i in range(entry_count):
                word = struct.unpack_from("<I", data, page + entry_off + 4 * i)[0]
                # Low twenty-four bits are the offset from this page's own first function; the top eight choose an encoding, from the common table first and this page's own table after it.
                which = (word >> 24) & 0xFF
                enc = common[which] if which < ce_count else local[which - ce_count]
                out.append((text_vmaddr + first_function + (word & 0x00FFFFFF), enc))
        else:
            raise ValueError(f"second level page kind {kind}")
    return out


def fde_count(data: bytes, secs) -> int:
    """How many FDEs __eh_frame holds. An entry whose second word is zero is a CIE and describes no body."""
    hit = secs.get(("__TEXT", "__eh_frame"))
    if not hit:
        return 0
    _addr, size, off = hit
    count, p, end = 0, off, off + size
    while p + 8 <= end:
        length = struct.unpack_from("<I", data, p)[0]
        if length in (0, 0xFFFFFFFF):
            break
        if struct.unpack_from("<I", data, p + 4)[0] != 0:
            count += 1
        p += 4 + length
    return count


# capstone calls x29 fp and x30 lr, and a comparison keyed by name silently drops whatever it has no name in common for. That is how the frame record went unchecked here through 185,196 agreements: every one of them was about the callee-saved pairs, and x29 and x30 were quietly not in the conversation.
CAPSTONE_NAMES = {"fp": "x29", "lr": "x30"}


def measure_prologue(data: bytes, text_addr: int, text_off: int, func: int, window: int = 28,
                     frameless: bool = False):
    """{register: displacement from the CFA} read out of the body itself, and for a frameless body the stack it claims, or None when there is no frame here this can measure.

    A FRAME body announces where its prologue ends: the frame pointer is set up, and the CFA is fixed from that point. A FRAMELESS body announces neither end. Its CFA is the stack pointer as the function was entered, which is zero in the running total below.

    Where it begins is not the first instruction either, and assuming so is what made this disagree with forty-four encodings before it agreed with any: compilers put an early exit ahead of the prologue, so a body can open with a `cbz` and only then reserve its stack. So nothing counts until the stack pointer first moves, branches included, and once it has moved the next branch ends the prologue -- past that, a store to a callee-saved register is the body spilling it again rather than the prologue saving it, which is why only the first store to each register counts. A body whose stack pointer never moves inside the window has a prologue this cannot see, and says so instead of reporting a frame of nothing.

    Imported lazily so that --self-test needs nothing installed.
    """
    import capstone
    from capstone.arm64 import ARM64_OP_REG, ARM64_OP_MEM, ARM64_REG_SP, ARM64_REG_X29
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    at = text_off + (func - text_addr)
    sp, saves, cfa, started = 0, {}, None, False
    for ins in md.disasm(data[at:at + 4 * window], func, window):
        ops = ins.operands
        if frameless and started and (ins.group(capstone.CS_GRP_JUMP)
                                     or ins.group(capstone.CS_GRP_CALL)
                                     or ins.group(capstone.CS_GRP_RET)):
            break
        if ins.mnemonic == "sub" and len(ops) == 3 and ops[0].reg == ARM64_REG_SP and ops[1].reg == ARM64_REG_SP:
            started = True
            # A frame over four kilobytes is written as an immediate shifted left by twelve, and reading the immediate alone makes a 16 KB frame look like a 4-byte one.
            sp -= ops[2].imm << (ops[2].shift.value if ops[2].shift.type else 0)
        elif ins.mnemonic in ("stp", "str") and ops[-1].type == ARM64_OP_MEM and ops[-1].mem.base == ARM64_REG_SP:
            disp = ops[-1].mem.disp
            if ins.writeback:      # pre-index: the displacement moves sp and is not part of the address
                sp += disp
                disp = 0
                started = True
            elif frameless and not started:
                continue           # a store through a stack pointer that has not moved yet is not this prologue
            for k, op in enumerate(ops[:-1]):
                if op.type == ARM64_OP_REG:
                    name = ins.reg_name(op.reg)
                    saves.setdefault(CAPSTONE_NAMES.get(name, name), sp + disp + 8 * k)
        elif ins.mnemonic == "add" and len(ops) == 3 and ops[0].reg == ARM64_REG_X29 and ops[1].reg == ARM64_REG_SP:
            cfa = sp + ops[2].imm + 16
            break
        elif ins.mnemonic == "mov" and len(ops) == 2 and ops[0].reg == ARM64_REG_X29 and ops[1].reg == ARM64_REG_SP:
            cfa = sp + 16
            break
    if frameless:
        # The CFA is the stack pointer on entry, which is where this total starts, so the saves are already displacements from it. -sp is what the prologue actually reserved, against what the encoding claims, and None means no prologue was in view to measure.
        return saves, (-sp if started else None)
    if cfa is None:
        return None
    return {reg: where - cfa for reg, where in saves.items()}


# An LC_SEGMENT_64 is 72 bytes and the one section_64 inside it another 80. A new segment past __LINKEDIT is the only place to put flattened code that moves nothing else: the segments of every image measured here are contiguous in memory, so growing one shifts the address of everything after it, and the slack left inside __TEXT is four to fifteen kilobytes against a flattened body that roughly doubles.
SEGMENT_COMMAND_BYTES = 72 + 80


def header_room(data: bytes) -> int:
    """How many bytes the load commands could grow by before they reached the first section's content.

    This is the number behind install_name_tool's "no room for new load commands". It is decided when the image is linked -- ld reserves the padding, and -headerpad_max_install_names asks for more -- so an image that has none cannot be given any afterwards, and a tool that needs a load command can only say so.
    """
    ncmds, sizeofcmds = struct.unpack_from("<2I", data, 16)
    off, first = 32, None
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<2I", data, off)
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            at = off + 72
            for _s in range(nsects):
                where = struct.unpack_from("<I", data, at + 48)[0]
                # Zero means the section has no content in the file, which is what a zero-fill section looks like.
                if where and (first is None or where < first):
                    first = where
                at += 80
        off += size
    return (first - (32 + sizeofcmds)) if first is not None else 0


def survey(path: str, check: bool) -> Counter:
    data = open(path, "rb").read()
    tally = Counter()
    if data[:4] in FAT_MAGIC:
        tally["a fat image, whose slices are not read here"] += 1
        return tally
    if data[:4] != MH_MAGIC_64:
        tally["not a 64-bit little-endian Mach-O"] += 1
        return tally
    cputype = struct.unpack_from("<i", data, 4)[0]
    if cputype != CPU_TYPE_ARM64:
        tally[f"not arm64 (cputype {cputype:#x})"] += 1
        return tally
    secs, text_vmaddr = sections(data)
    starts = function_starts(data, text_vmaddr)
    tally["functions"] += len(starts)
    room = header_room(data) >= SEGMENT_COMMAND_BYTES
    if room:
        tally["in an image with room for a segment"] += len(starts)
    hit = secs.get(("__TEXT", "__unwind_info"))
    if not hit:
        tally["no __unwind_info at all"] += len(starts)
        return tally
    entries = unwind_entries(data, hit[2], text_vmaddr)
    tally["entries"] += len(entries)
    tally["dwarf mode entries"] += sum(1 for _a, e in entries if e & MODE_MASK == MODE_DWARF)
    tally["fdes"] += fde_count(data, secs)

    # What each function would get, found the way the unwinder finds it: the last entry at or below the address.
    entries.sort()
    addrs = [a for a, _e in entries]
    for func in starts:
        i = bisect.bisect_right(addrs, func) - 1
        kind = describe(entries[i][1])[0] if i >= 0 else "before the first entry"
        tally[kind] += 1
        if room and kind in ("FRAME", "FRAMELESS"):
            tally["translatable and the image has room"] += 1

    if check and ("__TEXT", "__text") in secs:
        text_addr, text_size, text_off = secs[("__TEXT", "__text")]
        for addr, enc in entries:
            mode = enc & MODE_MASK
            if mode not in (MODE_FRAME, MODE_FRAMELESS):
                continue
            if not text_addr <= addr < text_addr + text_size:
                continue
            if mode == MODE_FRAME:
                want, got = cfi_frame(enc), measure_prologue(data, text_addr, text_off, addr)
                if got is None:
                    tally["check: no frame pointer set up here"] += 1
                    continue
                agree, differ, silent = ("check: FRAME displacements agree",
                                         "check: FRAME DISPLACEMENTS DISAGREE",
                                         "check: FRAME prologue stores nothing visible")
            else:
                # The slot convention for a frameless body was read off four real ones and contradicts the description of it that is easiest to find, so it is worth rather more than the usual amount of checking against bodies a different compiler wrote.
                want = cfi_frameless(enc)
                got, reserved = measure_prologue(data, text_addr, text_off, addr, frameless=True)
                claimed = describe(enc)[1]
                if reserved is None:
                    tally["check: frameless prologue not in view"] += 1
                elif want or claimed:
                    key = ("check: frameless stack size agrees" if reserved == claimed
                           else "check: FRAMELESS STACK SIZE DISAGREES")
                    tally[key] += 1
                agree, differ, silent = ("check: frameless displacements agree",
                                         "check: FRAMELESS DISPLACEMENTS DISAGREE",
                                         "check: frameless prologue stores nothing visible")
            both = [r for r in want if r in got]
            if not both:
                tally[silent] += 1
            elif all(want[r] == got[r] for r in both):
                tally[agree] += 1
            else:
                tally[differ] += 1
    return tally


# A __unwind_info section built by hand, so the reader above can be checked without an image. One index entry and its sentinel, one compressed page, two bodies: the first takes a common encoding, the second one of the page's own, which is the case that goes wrong when the two tables are run together.
SELF_TEST_COMMON = (0x04000003, 0x02000000)
SELF_TEST_LOCAL = (0x03000040,)
SELF_TEST_WANT = [(0x1010, 0x04000003), (0x1040, 0x03000040)]


def build_self_test() -> bytes:
    header = struct.pack("<7I", 1, 28, 2, 36, 0, 36, 2)
    common = struct.pack("<2I", *SELF_TEST_COMMON)
    index = struct.pack("<3I", 0x1000, 60, 0) + struct.pack("<3I", 0x2000, 0, 0)
    page = struct.pack("<I2H2H", SECOND_LEVEL_COMPRESSED, 16, 2, 24, 1) + b"\0" * 4
    page += struct.pack("<2I", (0 << 24) | 0x10, (2 << 24) | 0x40)
    page += struct.pack("<I", *SELF_TEST_LOCAL)
    blob = header + common + index + page
    assert len(header) == 28 and len(header + common) == 36, "the offsets in the header must match the layout"
    return blob


def self_test() -> int:
    bad = 0
    got = unwind_entries(build_self_test(), 0, 0)
    if got != SELF_TEST_WANT:
        print(f"the hand-built table decoded as {[(hex(a), hex(e)) for a, e in got]}")
        print(f"                       expected {[(hex(a), hex(e)) for a, e in SELF_TEST_WANT]}")
        bad += 1

    for enc, want in ((0x04000003, "FRAME"), (0x02000000, "FRAMELESS"),
                      (0x03000040, "DWARF"), (0x00000000, "NONE")):
        if describe(enc)[0] != want:
            print(f"0x{enc:08x} read as {describe(enc)[0]}, expected {want}")
            bad += 1
    if describe(0x02002000)[1] != 0x2 * 16:
        print(f"a frameless stack size read as {describe(0x02002000)[1]}, expected {0x2 * 16}")
        bad += 1

    # The one in the corpus that pins the slot convention: libavif at 0x83af0 keeps three pairs and its prologue stores x24 lowest and x19 highest, so x19 lands twenty-four below the CFA and each later pair sixteen below the one before it.
    want = {"x29": -16, "x30": -8, "x19": -24, "x20": -32, "x21": -40, "x22": -48, "x23": -56, "x24": -64}
    if cfi_frame(0x04000007) != want:
        print(f"three pairs translated as {cfi_frame(0x04000007)}")
        print(f"                 expected {want}")
        bad += 1
    # A gap in the middle must not shift the pairs after it to where the missing one would have been.
    if cfi_frame(0x04000004) != {"x29": -16, "x30": -8, "x23": -24, "x24": -32}:
        print(f"one pair on its own translated as {cfi_frame(0x04000004)}")
        bad += 1

    print("every check passed" if not bad else f"{bad} check(s) failed")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("images", nargs="*", help="Mach-O arm64 images to count")
    ap.add_argument("--self-test", action="store_true", help="check the reader and the translation, reading no image")
    ap.add_argument("--check", action="store_true",
                    help="also disassemble each FRAME body's prologue and compare it with its encoding")
    # A survey that reads nothing prints zeroes and succeeds, which on a developer machine is a true answer and on CI is the build having failed two steps earlier without anybody noticing.
    ap.add_argument("--least", type=int, default=0, metavar="N",
                    help="fail unless at least N functions were counted and every image could be read")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.images:
        ap.error("give an image, or --self-test")

    total = Counter()
    for path in args.images:
        try:
            total.update(survey(path, args.check))
        except Exception as why:            # a corpus is other people's files, and one of them being odd is not a crash here
            print(f"  {path}: {why}")
            total["unreadable"] += 1
    functions = total["functions"] or 1
    print(f"  {'functions':34} {total['functions']}")
    for key in sorted(k for k in total if k.startswith("not ") or k.startswith("a fat ")):
        print(f"  {key:34} {total[key]:6}")
    for key in ("FRAME", "FRAMELESS", "DWARF", "NONE", "no __unwind_info at all", "before the first entry"):
        if total[key]:
            print(f"  {key:34} {total[key]:6}  {100.0 * total[key] / functions:5.1f}%")
    translatable = total["FRAME"] + total["FRAMELESS"]
    print(f"\n  {'translatable into DWARF CFI':34} {translatable:6}  {100.0 * translatable / functions:5.1f}%")
    print(f"  {'an .eh_frame reader would find':34} {total['DWARF']:6}  {100.0 * total['DWARF'] / functions:5.1f}%")
    # The engine needs both: a description it can translate, and somewhere to put what it writes.
    for key in ("in an image with room for a segment", "translatable and the image has room"):
        print(f"  {key:34} {total[key]:6}  {100.0 * total[key] / functions:5.1f}%")
    if total["dwarf mode entries"] != total["fdes"]:
        print(f"\n  {total['dwarf mode entries']} entries say DWARF but __eh_frame holds {total['fdes']} FDEs; "
              "the two must agree, so one of them is being read wrongly")
        return 1
    print(f"  {'dwarf entries == fdes, both':34} {total['fdes']}")
    for key in sorted(k for k in total if k.startswith("check: ")):
        print(f"  {key:34} {total[key]}")
    wrong = total["unreadable"] + total["not a 64-bit little-endian Mach-O"] \
        + total["a fat image, whose slices are not read here"] \
        + sum(v for k, v in total.items() if k.startswith("not arm64"))
    if args.least and (total["functions"] < args.least or wrong):
        print(f"\n  --least {args.least}: {total['functions']} function(s) counted in "
              f"{len(args.images)} image(s), {wrong} of which this reader could not read")
        return 1
    # A run where nothing could be read prints a tally of zeroes, and a tally of zeroes has no disagreements in it, so without this it leaves quietly with a success. That is the same fault an x86_64 image found here once -- answering confidently about nothing -- wearing different clothes, and a mistyped path is a likelier way to meet it than a wrong architecture.
    if args.images and wrong == len(args.images):
        print(f"\n  none of the {len(args.images)} image(s) named could be read, so nothing "
              f"above was measured")
        return 1
    # Every key a check raises on is spelled in capitals, and this counts all of them rather than naming one. Naming one is how the rename above came within a commit of leaving this reading a key that no longer exists, which a Counter answers with a silent zero.
    return 1 if sum(v for k, v in total.items() if "DISAGREE" in k) else 0


if __name__ == "__main__":
    sys.exit(main())

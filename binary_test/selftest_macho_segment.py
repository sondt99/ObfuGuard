#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""macho_segment.py, against an image built here byte by byte so the answers are known rather than observed.

Running the writer over a corpus says the result reads back the same, which is worth knowing and is what proved the first version wrong. It cannot say where a field ended up, because the only reader to hand is the one in this tree, and a reader and a writer that share an assumption agree with each other whatever the assumption is.

So this builds a Mach-O here, with every offset chosen rather than discovered, and checks the result against arithmetic written out below. The image is small and artificial, and that is the point: nothing about it was taken from a real file, so nothing about it can quietly encode a habit of one linker.

Verified by mutation, thirteen faults and each one caught: inserting the load command rather than writing it into the header padding, leaving __LINKEDIT's file offset where it was, leaving its address where it was, skipping the symbol table's string offset, shifting a zero field that means a table is absent rather than only the fields that point into __LINKEDIT, placing the new segment where it overlaps __TEXT in memory, growing the chained-fixups starts array over the structure that follows it, deleting the check that says growing it is unnecessary, filing LC_DYLIB_CODE_SIGN_DRS or LC_NOTE back under the commands that carry no offset, accepting an encrypted image instead of refusing it, restoring a value to that table that is not a load command at all, and knowing LC_DYLD_INFO_ONLY while not knowing LC_DYLD_INFO.

Two things here are checked and cannot be caught that way. Saying which, and why, is more use than a count that sounds stronger than it is.

The chained-fixups starts array is indexed by segment, so inserting a segment looks like it should insert an entry at that index. It should not: the array is followed by the structures it points at, so growing it overwrites the first of them, and leaving it alone is correct because the only entry at or above the insertion point belongs to __LINKEDIT and is zero. The writer checks that rather than assuming it, and the check is caught by mutation; the reasoning behind it is what cannot be.

LC_NOTE's offset is eight bytes where every other command here uses four. Reading four of them, adding a page and writing four back gives the same eight bytes on a little-endian machine unless the addition carries out of the low half, which needs a file offset within a page of four gigabytes. The wide read is right because the field is wide, and no image can tell the difference.
"""
from __future__ import annotations

import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import macho_segment as M                                   # noqa: E402

LC_SEGMENT_64, LC_SYMTAB, LC_FUNCTION_STARTS = 0x19, 0x02, 0x26
LC_DYLD_CHAINED_FIXUPS, LC_DYLD_INFO_ONLY = 0x80000034, 0x80000022
LC_NOTE, LC_DYLIB_CODE_SIGN_DRS, LC_ENCRYPTION_INFO_64 = 0x31, 0x2B, 0x2C
NOTE_FILE, DRS_FILE = 0x30, 0x140
CHAINED_FILE, CHAINED_SIZE = 0x1A0, 0x60
MH_DYLIB = 6
TEXT_VM, TEXT_SIZE = 0x100000000, 0x8000
TEXT_CONTENT = 0x4000                   # where __text's bytes start, and so how much header padding there is
DATA_FILE, DATA_SIZE = 0x8000, 0x4000
LINKEDIT_FILE, LINKEDIT_SIZE = 0xC000, 0x200
NSYMS = 3


def segment(name: bytes, vmaddr: int, vmsize: int, fileoff: int, filesize: int,
            prot: int, sections: bytes = b"", nsects: int = 0) -> bytes:
    return struct.pack("<2I16s4Q4i", LC_SEGMENT_64, 72 + len(sections), name.ljust(16, b"\0"),
                       vmaddr, vmsize, fileoff, filesize, prot, prot, nsects, 0) + sections


def build(content: int = TEXT_CONTENT) -> bytes:
    """A Mach-O whose every offset is written here, so what the writer should do to it is arithmetic.

    `content` is where __text's bytes begin, and so how much padding the load commands have to grow into: the four commands below occupy 264 bytes after a 32-byte header, so a content offset near 296 is the twenty-two images in the corpus that cannot be given another load command however much anyone would like to. Within a segment an address is its file offset plus the segment's base, so the section's address follows from it rather than being chosen separately.
    """
    sect = struct.pack("<16s16s2Q8I", b"__text".ljust(16, b"\0"), b"__TEXT".ljust(16, b"\0"),
                       TEXT_VM + content, 0x100, content, 4, 0, 0, 0x80000400, 0, 0, 0)
    cmds = [
        segment(b"__TEXT", TEXT_VM, TEXT_SIZE, 0, TEXT_SIZE, 5, sect, 1),
        # A data segment, so the one entry in the chained-fixups array that is not zero belongs to a segment that could plausibly hold fixups. With only __TEXT and __LINKEDIT the only entry above the insertion point would be __LINKEDIT's, and a library whose __LINKEDIT holds fixups does not exist.
        segment(b"__DATA", TEXT_VM + TEXT_SIZE, DATA_SIZE, DATA_FILE, DATA_SIZE, 3),
        segment(b"__LINKEDIT", TEXT_VM + TEXT_SIZE + DATA_SIZE, 0x4000, LINKEDIT_FILE, LINKEDIT_SIZE, 1),
        struct.pack("<6I", LC_SYMTAB, 24, LINKEDIT_FILE, NSYMS, LINKEDIT_FILE + 0x100, 0x40),
        struct.pack("<4I", LC_FUNCTION_STARTS, 16, LINKEDIT_FILE + 0x180, 0x20),
        struct.pack("<4I", LC_DYLD_CHAINED_FIXUPS, 16, LINKEDIT_FILE + CHAINED_FILE, CHAINED_SIZE),
        # Five offsets, and the fourth of them zero. A zero here does not mean the start of the file, it means the table is not there, and a writer that adds the shift to every field rather than to the ones that point past __LINKEDIT turns that absence into a pointer at the new segment. 285 of the 287 arm64 images measured carry this command, and a zero among those fields is ordinary.
        struct.pack("<12I", LC_DYLD_INFO_ONLY, 48,
                    LINKEDIT_FILE + 0x40, 0x10, LINKEDIT_FILE + 0x60, 0x10,
                    0, 0, LINKEDIT_FILE + 0x80, 0x10, LINKEDIT_FILE + 0xA0, 0x10),
        # A 64-bit offset, where every other command here uses 32. A writer that shifts it with the same arithmetic as the rest reads the low half of the offset, adds a page to it, and writes it back over a field that was never only four bytes wide.
        struct.pack("<2I16s2Q", LC_NOTE, 40, b"obfuguard".ljust(16, b"\0"),
                    LINKEDIT_FILE + NOTE_FILE, 0x10),
        # One of the commands that spent this project's life so far classified as carrying no offset while carrying one.
        struct.pack("<4I", LC_DYLIB_CODE_SIGN_DRS, 16, LINKEDIT_FILE + DRS_FILE, 0x40),
    ]
    body = b"".join(cmds)
    header = struct.pack("<4I4i", 0xFEEDFACF, M.CPU_TYPE_ARM64, 0, MH_DYLIB,
                         len(cmds), len(body), 0x100085, 0)
    image = bytearray(header + body)
    if content < len(image):
        raise AssertionError(f"__text cannot start at {content}, the commands end at {len(image)}")
    image += bytes(TEXT_SIZE - len(image))
    image += bytes(DATA_SIZE)
    image += bytes(LINKEDIT_SIZE)
    # A chained-fixups payload with one entry per segment and room after it. dyld indexes that array by segment, so an inserted segment is an inserted entry, not an appended one: two of the 287 arm64 images measured carry one of these, and in both the array has padding before the imports table, which is where the new entry goes.
    at = LINKEDIT_FILE + CHAINED_FILE
    struct.pack_into("<7I", image, at, 0, 32, 64, 64, 0, 1, 0)
    struct.pack_into("<4I", image, at + 32, 3, 0, 16, 0)
    # The structure that second entry points at, immediately after the array rather than beyond any padding, which is where libquadmath keeps its first one. A writer that grows the array by four bytes overwrites this, and that is the fault this fixture exists to catch.
    struct.pack_into("<IHHQ", image, at + 32 + 16, 24, 0x4000, 2, DATA_FILE)
    return bytes(image)


def with_command_on(base: bytes, extra: bytes) -> bytes:
    """`base` with one more load command spliced into its header padding."""
    image = bytearray(base)
    ncmds, sizeofcmds = struct.unpack_from("<2I", image, 16)
    at = 32 + sizeofcmds
    image[at:at + len(extra)] = extra
    struct.pack_into("<2I", image, 16, ncmds + 1, sizeofcmds + len(extra))
    return bytes(image)


def with_command(extra: bytes) -> bytes:
    """The fixture with one more load command spliced into its header padding, to test a refusal."""
    image = bytearray(build())
    ncmds, sizeofcmds = struct.unpack_from("<2I", image, 16)
    at = 32 + sizeofcmds
    image[at:at + len(extra)] = extra
    struct.pack_into("<2I", image, 16, ncmds + 1, sizeofcmds + len(extra))
    return bytes(image)


def read_commands(data: bytes):
    return [(cmd, size, off) for cmd, size, off in M.commands(data)]


def field(data: bytes, want_cmd: int, at: int) -> int:
    for cmd, size, off in M.commands(data):
        if cmd == want_cmd:
            return struct.unpack_from("<I", data, off + at)[0]
    raise AssertionError(f"no load command {want_cmd:#x}")


def segments(data: bytes):
    out = []
    for cmd, size, off in M.commands(data):
        if cmd == LC_SEGMENT_64:
            out.append((data[off + 8:off + 24].rstrip(b"\0"),
                        *struct.unpack_from("<4Q", data, off + 24)))
    return out


def main() -> int:
    bad: list[str] = []
    before = build()
    payload = b"\x1f\x20\x03\xd5" * 64          # 256 bytes, which rounds up to one page
    commands_end = 32 + struct.unpack_from("<I", before, 20)[0]
    after = M.add_segment(before, payload)
    grow = M.PAGE

    # The file grows by exactly one page, and by nothing else: the load command went into padding.
    if len(after) != len(before) + grow:
        bad.append(f"file went from {len(before)} to {len(after)}, should have grown by {grow}")

    names = [s[0] for s in segments(after)]
    if names != [b"__TEXT", b"__DATA", b"__OBFU", b"__LINKEDIT"]:
        bad.append(f"segments came out as {names}")

    by = {s[0]: s[1:] for s in segments(after)}
    # __TEXT must not have moved at all, in the file or in memory.
    if by.get(b"__TEXT") != (TEXT_VM, TEXT_SIZE, 0, TEXT_SIZE):
        bad.append(f"__TEXT became {by.get(b'__TEXT')}")
    # The new segment takes the page above __TEXT, and the file bytes __LINKEDIT used to start at.
    want_obfu = (TEXT_VM + TEXT_SIZE + DATA_SIZE, grow, LINKEDIT_FILE, grow)
    if by.get(b"__OBFU") != want_obfu:
        bad.append(f"__OBFU became {by.get(b'__OBFU')}, should be {want_obfu}")
    # __LINKEDIT moves by exactly that page, in the file and in memory.
    if by.get(b"__LINKEDIT") != (TEXT_VM + TEXT_SIZE + DATA_SIZE + grow, 0x4000,
                                 LINKEDIT_FILE + grow, LINKEDIT_SIZE):
        bad.append(f"__LINKEDIT became {by.get(b'__LINKEDIT')}")

    # Everything that named a place inside __LINKEDIT moves with it. Every one of these is a separate field, and a writer that bumps the first and forgets the second leaves a symbol table whose names come from the wrong bytes.
    for cmd, at, was, what in ((LC_SYMTAB, 8, LINKEDIT_FILE, "symoff"),
                               (LC_SYMTAB, 16, LINKEDIT_FILE + 0x100, "stroff"),
                               (LC_FUNCTION_STARTS, 8, LINKEDIT_FILE + 0x180, "function starts")):
        got = field(after, cmd, at)
        if got != was + grow:
            bad.append(f"{what} came out {got:#x}, should be {was + grow:#x}")

    # The section inside __TEXT describes bytes that did not move, so nothing about it may change.
    for cmd, size, off in M.commands(after):
        if cmd == LC_SEGMENT_64 and after[off + 8:off + 24].rstrip(b"\0") == b"__TEXT":
            addr, sz, where = struct.unpack_from("<2QI", after, off + 72 + 32)
            if (addr, sz, where) != (TEXT_VM + 0x4000, 0x100, 0x4000):
                bad.append(f"__text became addr {addr:#x} size {sz:#x} at {where:#x}")

    # The payload is where the segment says it is.
    start = by.get(b"__OBFU", (0, 0, 0, 0))[2]
    if after[start:start + len(payload)] != payload:
        bad.append("the payload is not at the file offset the new segment names")

    # No two segments may overlap, in the file or in memory. This is the check that catches a page size got wrong.
    for space, a, b in (("memory", 0, 1), ("the file", 2, 3)):
        spans = sorted((s[1 + a], s[1 + a] + s[1 + b]) for s in segments(after))
        for (_lo, hi), (lo2, _hi2) in zip(spans, spans[1:]):
            if hi > lo2:
                bad.append(f"two segments overlap in {space}: {hi:#x} runs into {lo2:#x}")

    # A field that was zero means the table is absent and must still be zero.
    for at, was, what in ((8, LINKEDIT_FILE + 0x40, "rebase"), (16, LINKEDIT_FILE + 0x60, "bind"),
                          (24, 0, "weak bind, which is absent"),
                          (32, LINKEDIT_FILE + 0x80, "lazy bind"), (40, LINKEDIT_FILE + 0xA0, "export")):
        got = field(after, LC_DYLD_INFO_ONLY, at)
        want = was + grow if was else 0
        if got != want:
            bad.append(f"dyld info {what} came out {got:#x}, should be {want:#x}")

    # The array dyld indexes by segment is followed by the structures it points at, not by padding, so growing it overwrites the first of them. It has to come through byte for byte.
    at = field(after, LC_DYLD_CHAINED_FIXUPS, 8)
    count = struct.unpack_from("<I", after, at + 32)[0]
    entries = struct.unpack_from(f"<{count}I", after, at + 36)
    if count != 3 or entries != (0, 16, 0):
        bad.append(f"chained fixups says {count} segment(s) {entries}, should still be 3 and (0, 16, 0)")
    was = before[LINKEDIT_FILE + CHAINED_FILE:LINKEDIT_FILE + CHAINED_FILE + CHAINED_SIZE]
    if bytes(after[at:at + CHAINED_SIZE]) != was:
        bad.append("the chained-fixups payload was modified, and none of it should have been")
    if at != LINKEDIT_FILE + CHAINED_FILE + grow:
        bad.append(f"the chained-fixups payload is at {at:#x}, should have moved with __LINKEDIT")

    # An image whose chained-fixups array describes fixups in a segment at or above where the new one goes cannot have that array left alone, and nothing here knows how to grow it without overwriting the structures it points at. That is a refusal, not a silent write.
    displaced = bytearray(build())
    at = LINKEDIT_FILE + CHAINED_FILE
    struct.pack_into("<4I", displaced, at + 32, 3, 0, 16, 28)
    try:
        M.add_segment(bytes(displaced), payload)
        bad.append("an image whose array describes fixups above the insertion point was written anyway")
    except M.Refused:
        pass

    # The 64-bit offset, shifted by its own arithmetic and read back as eight bytes. What this catches is LC_NOTE going unshifted, which is how it sat in this tree until the table was checked against loader.h. What it cannot catch is the width: on a little-endian machine, reading the low half, adding a page and writing four bytes back gives the same eight bytes as doing it properly, unless the addition carries out of the low half -- which needs an offset within a page of four gigabytes, and no Mach-O has one. The wide read is here because the field is eight bytes wide, not because any image can tell.
    for cmd, size, off in M.commands(after):
        if cmd == LC_NOTE:
            note = struct.unpack_from("<Q", after, off + 24)[0]
            if note != LINKEDIT_FILE + NOTE_FILE + grow:
                bad.append(f"LC_NOTE points at {note:#x}, should be "
                           f"{LINKEDIT_FILE + NOTE_FILE + grow:#x}")
            break
    else:
        bad.append("the image lost its LC_NOTE")
    drs = field(after, LC_DYLIB_CODE_SIGN_DRS, 8)
    if drs != LINKEDIT_FILE + DRS_FILE + grow:
        bad.append(f"LC_DYLIB_CODE_SIGN_DRS points at {drs:#x}, should be "
                   f"{LINKEDIT_FILE + DRS_FILE + grow:#x}")

    # The same image with LC_DYLD_INFO in place of LC_DYLD_INFO_ONLY. They are one structure under two numbers, the second meaning dyld must understand it, and a table that lists only the second shifts nothing in an image built by a linker that emits the first.
    plain = bytearray(before)
    for cmd, size, off in M.commands(before):
        if cmd == LC_DYLD_INFO_ONLY:
            struct.pack_into("<I", plain, off, M.LC_DYLD_INFO)
            break
    moved = M.add_segment(bytes(plain), payload)
    got = want = None
    for cmd, size, off in M.commands(moved):
        if cmd == M.LC_DYLD_INFO:
            raw = struct.unpack_from("<10I", moved, off + 8)
            got = (raw[0], raw[2], raw[4], raw[6], raw[8])
            want = (LINKEDIT_FILE + 0x40 + grow, LINKEDIT_FILE + 0x60 + grow, 0,
                    LINKEDIT_FILE + 0x80 + grow, LINKEDIT_FILE + 0xA0 + grow)
            break
    else:
        bad.append("the image lost its LC_DYLD_INFO")
    if got is not None and got != want:
        bad.append(f"LC_DYLD_INFO shifted to {got}, should be {want}")

    # An image that says its text is encrypted is one to refuse, not one to shift offsets in, and a reader cannot see the text anyway. The 64-bit form, because the 32-bit one is twenty bytes long and a load command in a 64-bit image has to be a multiple of eight: built with the wrong one, this passed by being refused as a malformed command, and went on passing after the refusal it was meant to check had been deleted.
    try:
        M.add_segment(with_command(struct.pack("<6I", LC_ENCRYPTION_INFO_64, 24,
                                               0x4000, 0x4000, 1, 0)), payload)
        bad.append("an image whose text is encrypted was written anyway")
    except M.Refused:
        pass

    # A load command this does not recognise. 0x18 used to sit in the table of commands carrying no offsets, where it meant nothing: the real command is 0x80000018, and the bare value is not a command at all, so listing it only ever disarmed the refusal for a value no linker emits.
    try:
        M.add_segment(with_command(struct.pack("<2I8x", 0x18, 16)), payload)
        bad.append("an unrecognised load command was written past anyway")
    except M.Refused:
        pass

    # An image with no padding cannot be given a load command, and must be told so rather than written wrongly.
    try:
        M.add_segment(build(content=commands_end + 8), payload)
        bad.append("an image with no header padding was written anyway")
    except M.Refused:
        pass

    # Reclaiming header room. Two of the three real arm64 images measured -- fd and ripgrep for
    # macOS -- carry 104 and 64 bytes of padding against the 152 a segment command needs, and a
    # hundred and twenty bytes of load commands nothing reads. The fixture is built the same way:
    # too little padding to take a command, plus reclaimable commands worth more than the
    # shortfall. Without --reclaim it must still be refused; with it, it must be written, and the
    # commands given up must be exactly the ones named and no others.
    # The fixture already carries LC_FUNCTION_STARTS, so four more make five reclaimable
    # commands worth 88 bytes. 136 bytes of padding less the 72 those four occupy leaves 64,
    # which is ripgrep's real shortfall, and 64 + 88 is 152 exactly.
    tight = build(content=commands_end + 136)
    for cmd, size in ((0x1B, 24), (0x2A, 16), (0x29, 16), (0x1D, 16)):
        tight = with_command_on(tight, struct.pack("<2I", cmd, size) + bytes(size - 8))
    try:
        M.add_segment(tight, payload)
        bad.append("an image with no header padding was written without reclaiming anything")
    except M.Refused:
        pass
    # What the writer would give up on *this* image, which is a dylib. A main executable keeps
    # its LC_UUID because dyld will not start one without it, so asking the policy rather than
    # the set is the difference between testing the writer and testing a constant.
    policy = M.reclaimable_for(tight)
    stripped, gone = M.drop_commands(tight, policy)
    if sorted(gone) != sorted(policy.values()):
        bad.append(f"reclaim gave up {gone}, not the {len(policy)} commands it names")
    before_n, before_size = struct.unpack_from("<2I", tight, 16)
    after_n, after_size = struct.unpack_from("<2I", stripped, 16)
    if (before_n - after_n, before_size - after_size) != (5, 88):
        bad.append(f"reclaim removed {before_n - after_n} command(s) worth "
                   f"{before_size - after_size} bytes, not 5 worth 88")
    if len(stripped) != len(tight):
        bad.append("reclaim changed the length of the image, so section content moved")
    for cmd in policy:
        if any(c == cmd for c, _s, _o in M.commands(stripped)):
            bad.append(f"{cmd:#x} survived the reclaim")
    try:
        out = M.add_segment(tight, payload, reclaim=True)
        if struct.unpack_from("<I", out, 16)[0] != after_n + 1:
            bad.append("the reclaimed image does not carry exactly one more command than stripped")
    except M.Refused as why:
        bad.append(f"reclaiming did not make room: {why}")

    if bad:
        for line in bad[:20]:
            print(f"  {line}")
        print(f"{len(bad)} thing(s) wrong")
        return 1
    print(f"a Mach-O built here took a {grow}-byte segment: __TEXT unmoved, __LINKEDIT and every "
          f"offset into it moved by exactly that, eight-byte offsets included, no segment "
          f"overlapping another, the chained-fixups payload untouched, and four images refused -- "
          f"no header padding, fixups above the insertion point, encrypted text, a command this "
          f"does not know. An image too tight for a segment command took one after giving up the "
          f"five load commands nothing reads, 88 bytes, without changing its length")
    return 0


if __name__ == "__main__":
    sys.exit(main())

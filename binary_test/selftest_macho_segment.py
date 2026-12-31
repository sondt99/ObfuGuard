#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""macho_segment.py, against an image built here byte by byte so the answers are known rather than observed.

Running the writer over a corpus says the result reads back the same, which is worth knowing and is what proved the first version wrong. It cannot say where a field ended up, because the only reader to hand is the one in this tree, and a reader and a writer that share an assumption agree with each other whatever the assumption is.

So this builds a Mach-O here, with every offset chosen rather than discovered, and checks the result against arithmetic written out below. The image is small and artificial, and that is the point: nothing about it was taken from a real file, so nothing about it can quietly encode a habit of one linker.

Verified by mutation. Each of these makes it fail: inserting the load command rather than writing it into the header padding, leaving __LINKEDIT's file offset where it was, leaving its address where it was, skipping the symbol table's string offset, shifting a zero field that means a table is absent rather than only the fields that point into __LINKEDIT, placing the new segment where it overlaps __TEXT in memory, and leaving the chained-fixups seg_count alone.

One thing here is checked but cannot be caught that way, and saying so is more use than a claim that sounds stronger. The chained-fixups starts array is indexed by segment, so inserting a segment should insert an entry at that index rather than append one -- but the segment goes in immediately below __LINKEDIT, and __LINKEDIT never holds fixups, so the entry being displaced is always zero and the two operations give the same array. Insert is what the format means; append happens to agree with it on every image anyone will meet.
"""
from __future__ import annotations

import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import macho_segment as M                                   # noqa: E402

LC_SEGMENT_64, LC_SYMTAB, LC_FUNCTION_STARTS = 0x19, 0x02, 0x26
LC_DYLD_CHAINED_FIXUPS, LC_DYLD_INFO_ONLY = 0x80000034, 0x80000022
CHAINED_FILE, CHAINED_SIZE = 0x1A0, 0x60
MH_DYLIB = 6
TEXT_VM, TEXT_SIZE = 0x100000000, 0x8000
TEXT_CONTENT = 0x4000                   # where __text's bytes start, and so how much header padding there is
LINKEDIT_FILE, LINKEDIT_SIZE = 0x8000, 0x200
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
        segment(b"__LINKEDIT", TEXT_VM + TEXT_SIZE, 0x4000, LINKEDIT_FILE, LINKEDIT_SIZE, 1),
        struct.pack("<6I", LC_SYMTAB, 24, LINKEDIT_FILE, NSYMS, LINKEDIT_FILE + 0x100, 0x40),
        struct.pack("<4I", LC_FUNCTION_STARTS, 16, LINKEDIT_FILE + 0x180, 0x20),
        struct.pack("<4I", LC_DYLD_CHAINED_FIXUPS, 16, LINKEDIT_FILE + CHAINED_FILE, CHAINED_SIZE),
        # Five offsets, and the fourth of them zero. A zero here does not mean the start of the file, it means the table is not there, and a writer that adds the shift to every field rather than to the ones that point past __LINKEDIT turns that absence into a pointer at the new segment. 285 of the 287 arm64 images measured carry this command, and a zero among those fields is ordinary.
        struct.pack("<12I", LC_DYLD_INFO_ONLY, 48,
                    LINKEDIT_FILE + 0x40, 0x10, LINKEDIT_FILE + 0x60, 0x10,
                    0, 0, LINKEDIT_FILE + 0x80, 0x10, LINKEDIT_FILE + 0xA0, 0x10),
    ]
    body = b"".join(cmds)
    header = struct.pack("<4I4i", 0xFEEDFACF, M.CPU_TYPE_ARM64, 0, MH_DYLIB,
                         len(cmds), len(body), 0x100085, 0)
    image = bytearray(header + body)
    if content < len(image):
        raise AssertionError(f"__text cannot start at {content}, the commands end at {len(image)}")
    image += bytes(TEXT_SIZE - len(image))
    image += bytes(LINKEDIT_SIZE)
    # A chained-fixups payload with one entry per segment and room after it. dyld indexes that array by segment, so an inserted segment is an inserted entry, not an appended one: two of the 287 arm64 images measured carry one of these, and in both the array has padding before the imports table, which is where the new entry goes.
    at = LINKEDIT_FILE + CHAINED_FILE
    struct.pack_into("<7I", image, at, 0, 32, 64, 64, 0, 1, 0)
    struct.pack_into("<3I", image, at + 32, 2, 0, 0)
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
    after = M.add_segment(before, payload)
    grow = M.PAGE

    # The file grows by exactly one page, and by nothing else: the load command went into padding.
    if len(after) != len(before) + grow:
        bad.append(f"file went from {len(before)} to {len(after)}, should have grown by {grow}")

    names = [s[0] for s in segments(after)]
    if names != [b"__TEXT", b"__OBFU", b"__LINKEDIT"]:
        bad.append(f"segments came out as {names}")

    by = {s[0]: s[1:] for s in segments(after)}
    # __TEXT must not have moved at all, in the file or in memory.
    if by.get(b"__TEXT") != (TEXT_VM, TEXT_SIZE, 0, TEXT_SIZE):
        bad.append(f"__TEXT became {by.get(b'__TEXT')}")
    # The new segment takes the page above __TEXT, and the file bytes __LINKEDIT used to start at.
    if by.get(b"__OBFU") != (TEXT_VM + TEXT_SIZE, grow, LINKEDIT_FILE, grow):
        bad.append(f"__OBFU became {by.get(b'__OBFU')}, should be "
                   f"{(TEXT_VM + TEXT_SIZE, grow, LINKEDIT_FILE, grow)}")
    # __LINKEDIT moves by exactly that page, in the file and in memory.
    if by.get(b"__LINKEDIT") != (TEXT_VM + TEXT_SIZE + grow, 0x4000, LINKEDIT_FILE + grow, LINKEDIT_SIZE):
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

    # dyld reads seg_info_offset[i] for segment i, so inserting a segment before __LINKEDIT must insert an entry rather than append one, or __LINKEDIT is handed the entry meant for the segment below it.
    at = field(after, LC_DYLD_CHAINED_FIXUPS, 8)
    count = struct.unpack_from("<I", after, at + 32)[0]
    entries = struct.unpack_from(f"<{count}I", after, at + 36)
    if count != 3 or entries != (0, 0, 0):
        bad.append(f"chained fixups says {count} segment(s) {entries}, should be 3 and (0, 0, 0)")
    if at != LINKEDIT_FILE + CHAINED_FILE + grow:
        bad.append(f"the chained-fixups payload is at {at:#x}, should have moved with __LINKEDIT")

    # An image with no padding cannot be given a load command, and must be told so rather than written wrongly.
    try:
        M.add_segment(build(content=32 + 328 + 8), payload)
        bad.append("an image with no header padding was written anyway")
    except M.Refused:
        pass

    if bad:
        for line in bad[:20]:
            print(f"  {line}")
        print(f"{len(bad)} thing(s) wrong")
        return 1
    print(f"a Mach-O built here took a {grow}-byte segment: __TEXT unmoved, __LINKEDIT and every "
          f"offset into it moved by exactly that, no segment overlapping another, and an image "
          f"without header padding refused")
    return 0


if __name__ == "__main__":
    sys.exit(main())

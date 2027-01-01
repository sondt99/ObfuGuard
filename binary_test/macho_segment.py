#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Give a Mach-O image somewhere to put flattened code, and say what that costs.

survey_macho.py answers whether a body can be described. This answers the other half: whether there is anywhere to put the result. Measured over 288 arm64 images, the slack inside __TEXT is four to fifteen kilobytes against a flattened body that roughly doubles, and no image has a gap between segments -- they are contiguous in memory, so growing one shifts the address of everything after it and breaks every adrp from code to data.

That leaves one place. A new segment immediately before __LINKEDIT: nothing addressed by code sits above it, and __LINKEDIT's own address is read by dyld rather than by instructions. The obvious alternative, appending past __LINKEDIT, does not work, and the reason is worth writing down because it is not visible from the segment table: a code signature has to end at the end of the file. All 287 signed images measured here do exactly that, so anything appended past __LINKEDIT would sit after the signature.

So __LINKEDIT moves, and everything that points into it by file offset moves with it. That is what most of this file is: the table of which load commands carry such an offset, and the arithmetic for shifting them. The payoff is that no address a body could reference changes, which is what makes the result verifiable rather than hopeful.

Nothing here writes a signature. Any byte changed invalidates the one that is there, and re-signing needs a tool that is not on every machine, so that is left to the caller and to the macOS job.
"""
from __future__ import annotations

import argparse
import struct
import sys

MH_MAGIC_64 = b"\xcf\xfa\xed\xfe"
CPU_TYPE_ARM64 = 0x0100000C
LC_SEGMENT_64, LC_SYMTAB, LC_DYSYMTAB, LC_CODE_SIGNATURE = 0x19, 0x02, 0x0B, 0x1D
LC_DYLD_CHAINED_FIXUPS, LC_DYLD_INFO_ONLY = 0x80000034, 0x80000022
LC_DYLD_INFO, LC_NOTE = 0x22, 0x31

# Every load command that names a position in __LINKEDIT by file offset, and where in the command those offsets sit. A command missing from this table and carrying one would be left pointing at whatever moved into its place, so the writer refuses a command it does not recognise rather than hoping it holds none. Every entry below was read out of loader.h rather than remembered, after six commands turned out to be sitting in NO_OFFSETS with offsets they were never going to have shifted.
LINKEDIT_DATA = (LC_CODE_SIGNATURE, 0x1E, 0x26, 0x29, 0x2B, 0x2E, 0x80000033,
                 LC_DYLD_CHAINED_FIXUPS, 0x36)
OFFSET_FIELDS = {
    LC_SYMTAB: (8, 16),
    LC_DYSYMTAB: (32, 40, 48, 56, 64, 72),
    # LC_DYLD_INFO is the same structure as LC_DYLD_INFO_ONLY without the bit that says dyld must understand it, and listing only the second is the kind of omission that loads fine until it meets a linker that emits the first.
    LC_DYLD_INFO_ONLY: (8, 16, 24, 32, 40),
    LC_DYLD_INFO: (8, 16, 24, 32, 40),
    **{cmd: (8,) for cmd in LINKEDIT_DATA},
}
# LC_NOTE names its payload with a 64-bit offset where every command above uses 32, so it gets its own arithmetic rather than widening theirs.
WIDE_OFFSET_FIELDS = {LC_NOTE: (24,)}
# These carry no file offset at all, so they need nothing doing to them. LC_MAIN is here on a technicality worth stating: its entryoff is counted from the start of __TEXT, and __TEXT is the one segment this never moves.
NO_OFFSETS = {
    0x0C, 0x0D, 0x1B, 0x20, 0x24, 0x25, 0x27, 0x2A, 0x2D, 0x2F, 0x30, 0x32,
    0x80000018, 0x8000001C, 0x8000001F, 0x80000023, 0x80000028, LC_SEGMENT_64,
}
# Refused on purpose rather than by omission. LC_ENCRYPTION_INFO and its 64-bit form say the text is encrypted, which makes writing to the image wrong before any offset arithmetic comes into it; LC_SYMSEG, LC_TWOLEVEL_HINTS and LC_FILESET_ENTRY all name a file position this does not shift. They are listed so that a reader can tell a deliberate refusal from an unknown command, and so that nobody quietly adds one to NO_OFFSETS.
REFUSED_ON_PURPOSE = {0x03: "LC_SYMSEG", 0x16: "LC_TWOLEVEL_HINTS", 0x21: "LC_ENCRYPTION_INFO",
                      0x2C: "LC_ENCRYPTION_INFO_64", 0x80000035: "LC_FILESET_ENTRY"}
PAGE = 0x4000                           # arm64 macOS maps in sixteen-kilobyte pages
SEGMENT_COMMAND_BYTES = 72 + 80
VM_PROT_READ, VM_PROT_EXECUTE = 0x01, 0x04


class Refused(Exception):
    """What this image is, and why nothing was written for it."""


def commands(data: bytes):
    """(command, size, offset of the command in the file) for each load command, in order."""
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<2I", data, off)
        if size < 8 or size % 8 or off + size > len(data):
            raise Refused(f"a load command at {off} claims {size} bytes")
        yield cmd, size, off
        off += size


def add_segment(data: bytes, payload: bytes, name: bytes = b"__OBFU") -> bytes:
    """The image with `payload` in a new executable segment placed just below __LINKEDIT."""
    if data[:4] != MH_MAGIC_64:
        raise Refused("not a 64-bit little-endian Mach-O")
    if struct.unpack_from("<i", data, 4)[0] != CPU_TYPE_ARM64:
        raise Refused("not arm64")
    if len(name) > 16:
        raise Refused(f"segment name {name!r} does not fit sixteen bytes")

    ncmds, sizeofcmds = struct.unpack_from("<2I", data, 16)
    linkedit = highest = first_content = None
    for cmd, size, off in commands(data):
        if cmd == LC_SEGMENT_64:
            seg = data[off + 8:off + 24].rstrip(b"\0")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<4Q", data, off + 24)
            if seg == b"__LINKEDIT":
                linkedit = (off, vmaddr, vmsize, fileoff, filesize)
            else:
                end = vmaddr + vmsize
                if highest is None or end > highest:
                    highest = end
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            at = off + 72
            for _s in range(nsects):
                where = struct.unpack_from("<I", data, at + 48)[0]
                if where and (first_content is None or where < first_content):
                    first_content = where
                at += 80
        elif cmd in REFUSED_ON_PURPOSE:
            raise Refused(f"{REFUSED_ON_PURPOSE[cmd]} ({cmd:#x}) names a file position this does "
                          f"not know how to move, or says the image should not be written to")
        elif cmd not in OFFSET_FIELDS and cmd not in WIDE_OFFSET_FIELDS and cmd not in NO_OFFSETS:
            raise Refused(f"load command {cmd:#x} is not one this knows how to move")
    if linkedit is None:
        raise Refused("no __LINKEDIT segment")

    room = (first_content or 32 + sizeofcmds) - (32 + sizeofcmds)
    if room < SEGMENT_COMMAND_BYTES:
        raise Refused(f"{room} bytes of header padding, and a segment command needs "
                      f"{SEGMENT_COMMAND_BYTES}; that is settled when the image is linked")

    le_off, le_vmaddr, le_vmsize, le_fileoff, le_filesize = linkedit
    if le_fileoff + le_filesize != len(data):
        raise Refused("__LINKEDIT does not reach the end of the file")

    grow = (len(payload) + PAGE - 1) // PAGE * PAGE
    new_vmaddr = (highest + PAGE - 1) // PAGE * PAGE
    out = bytearray(data[:le_fileoff]) + bytearray(grow) + bytearray(data[le_fileoff:])
    out[le_fileoff:le_fileoff + len(payload)] = payload

    # Everything that named a place in __LINKEDIT named it from the start of the file, and __LINKEDIT just moved.
    for cmd, size, off in commands(data):
        for field in OFFSET_FIELDS.get(cmd, ()):
            value = struct.unpack_from("<I", out, off + field)[0]
            if value >= le_fileoff:
                struct.pack_into("<I", out, off + field, value + grow)
        for field in WIDE_OFFSET_FIELDS.get(cmd, ()):
            value = struct.unpack_from("<Q", out, off + field)[0]
            if value >= le_fileoff:
                struct.pack_into("<Q", out, off + field, value + grow)
    struct.pack_into("<2Q", out, le_off + 24, le_vmaddr + grow, le_vmsize)
    struct.pack_into("<2Q", out, le_off + 40, le_fileoff + grow, le_filesize)

    # A segment's index is its position among the load commands, and the new one goes before __LINKEDIT, so __LINKEDIT's index moves up by one and anything indexed by segment has to follow.
    seg_index = sum(1 for cmd, _s, off in commands(data)
                    if cmd == LC_SEGMENT_64 and off < le_off)
    command = struct.pack("<2I16s4Q4i", LC_SEGMENT_64, SEGMENT_COMMAND_BYTES,
                          name.ljust(16, b"\0"), new_vmaddr, grow, le_fileoff, grow,
                          VM_PROT_READ | VM_PROT_EXECUTE, VM_PROT_READ | VM_PROT_EXECUTE, 1, 0)
    command += struct.pack("<16s16s2Q8I", b"__text".ljust(16, b"\0"), name.ljust(16, b"\0"),
                           new_vmaddr, len(payload), le_fileoff, 4, 0, 0,
                           0x80000400, 0, 0, 0)
    assert len(command) == SEGMENT_COMMAND_BYTES
    # The padding checked for above is what the command goes into. Inserting it instead would push every byte of section content after it along by a hundred and fifty-two, which is not a subtle failure -- the first thing read out of __TEXT afterwards is nonsense -- but it is an easy one to write, because inserting is what the payload above legitimately does.
    end_of_commands = 32 + sizeofcmds
    out[le_off + SEGMENT_COMMAND_BYTES:end_of_commands + SEGMENT_COMMAND_BYTES] = \
        out[le_off:end_of_commands]
    out[le_off:le_off + SEGMENT_COMMAND_BYTES] = command
    struct.pack_into("<2I", out, 16, ncmds + 1, sizeofcmds + SEGMENT_COMMAND_BYTES)

    check_chained(out, seg_index)
    return bytes(out)


def check_chained(out: bytearray, seg_index: int) -> None:
    """Refuse unless leaving the chained-fixups starts array exactly as it is remains correct.

    dyld indexes that array by segment, so inserting a segment at index k makes every entry from k onwards describe the wrong segment. The first instinct is to insert an entry to match, and it is wrong in a way that is invisible until dyld walks a chain: the array is followed immediately by the dyld_chained_starts_in_segment structures it points at, not by padding, so growing it by four bytes overwrites the first of them. libquadmath has its array at base+36 running to base+48 and its first structure at base+48 exactly. The symptom is an out of range bind ordinal and a segmentation fault, which says nothing about where it came from.

    Leaving the array alone is correct, and not by luck. The segment goes immediately below __LINKEDIT, so k is __LINKEDIT's index and the only entry from k onwards is __LINKEDIT's own. __LINKEDIT holds no fixups and that entry is zero, so after the shift it describes the new segment, which holds none either, and __LINKEDIT falls off the end of an array dyld only reads seg_count entries of. Both are true, and both are checked below rather than assumed.
    """
    for cmd, size, off in commands(bytes(out)):
        if cmd != LC_DYLD_CHAINED_FIXUPS:
            continue
        base = struct.unpack_from("<I", out, off + 8)[0]
        starts_off = struct.unpack_from("<I", out, base + 4)[0]
        count = struct.unpack_from("<I", out, base + starts_off)[0]
        entries = struct.unpack_from(f"<{count}I", out, base + starts_off + 4)
        if any(entries[seg_index:]):
            raise Refused(f"the chained-fixups array describes fixups in segment "
                          f"{seg_index + entries[seg_index:].index(next(e for e in entries[seg_index:] if e))}"
                          f" or above, which a segment inserted at {seg_index} would displace")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image")
    ap.add_argument("output")
    ap.add_argument("--bytes", type=int, default=4096, help="how much room to ask for")
    args = ap.parse_args()
    data = open(args.image, "rb").read()
    try:
        out = add_segment(data, b"\x1f\x20\x03\xd5" * (args.bytes // 4))
    except Refused as why:
        print(f"  refused: {why}")
        return 1
    open(args.output, "wb").write(out)
    print(f"  {len(data)} -> {len(out)} bytes, one segment added")
    return 0


if __name__ == "__main__":
    sys.exit(main())

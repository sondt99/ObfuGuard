#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Describe moved code to the unwinder, by giving a linked Mach-O a new __unwind_info without moving the section.

A body in a new segment is in no range of the linker's table, so an exception thrown through it finds no description and the process ends. The table cannot grow where it is: the median image has twelve bytes to spare after it. It does not have to. The section is a header of seven words, and everything else in it -- the encodings, the personalities, the index, the pages -- is found through thirty-two-bit offsets counted from the section's own start. Nothing says those have to stay inside the section. So a whole new table goes in the new segment, and the seven words at the old address are rewritten to point at it. No section moves, no load command is added, and dyld hands the unwinder the same address it always did.

What can be described this way is a body whose compact encoding says everything: a frame pointer or a constant stack size, and which registers were saved. That says nothing about where in the body the program counter is, so every piece of a scattered body has the encoding the whole one had. A body with a language-specific data area is another matter. Its table of landing pads is counted from the function's start, and the function no longer has one.
"""
from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass

from survey_macho import SECOND_LEVEL_REGULAR, sections, unwind_entries

HEADER = struct.Struct("<7I")
PAGE_ENTRIES = 511                      # what the linker puts in a page of 4096 bytes: eight of header and eight for each

MODE_MASK = 0x0F000000
MODE_FRAMELESS, MODE_DWARF, MODE_FRAME = 0x02000000, 0x03000000, 0x04000000
HAS_LSDA, PERSONALITY_MASK = 0x40000000, 0x30000000
SAVED_PAIRS = 0xF1F
FRAMELESS_SIZE = 0x00FFF000             # the stack size, in units of sixteen bytes


@dataclass(frozen=True)
class Table:
    """What a __unwind_info section says, with offsets counted from the image's base."""
    address: int                        # of the section, from the image's base
    file_offset: int
    entries: tuple                      # (start, encoding), sorted; each reaches to the next
    lsdas: tuple                        # (start, offset of its data), sorted
    personalities: tuple
    end: int                            # where the last range stops

    def encoding_at(self, offset: int) -> int:
        """What describes the code at an offset from the image's base: the last entry at or below it, because the linker folds neighbours with the same encoding into one."""
        i = bisect.bisect_right(self.entries, offset, key=lambda entry: entry[0]) - 1
        return self.entries[i][1] if i >= 0 and offset < self.end else 0


def read(data: bytes) -> Table | None:
    """The image's table, or None when it has none. Raises when there is one and it does not parse."""
    secs, vmaddr = sections(data)
    addr, size, off = secs.get(("__TEXT", "__unwind_info"), (0, 0, 0))
    if not size:
        return None
    _v, c_off, _cc, p_off, p_count, i_off, i_count = HEADER.unpack_from(data, off)
    if max(c_off, p_off, i_off) > size:
        # What extend() leaves behind. Its offsets count addresses, and past the section those are no longer the distances in the file.
        raise ValueError("the table is not in its own section, so the image has been through this already")
    index = [struct.unpack_from("<3I", data, off + i_off + 12 * i) for i in range(i_count)]
    if not index:
        return None
    first, last = index[0][2], index[-1][2]
    return Table(addr - vmaddr, off, tuple(sorted(unwind_entries(data, off, 0))),
                 tuple(struct.unpack_from("<2I", data, off + at) for at in range(first, last, 8)),
                 struct.unpack_from(f"<{p_count}I", data, off + p_off), index[-1][0])


def saved_bytes(encoding: int) -> int:
    """How much of the top of its frame a body keeps saved registers in, x29 and x30 included when it has a frame pointer."""
    return 16 * ((encoding & SAVED_PAIRS).bit_count() + (encoding & MODE_MASK == MODE_FRAME))


def grown(encoding: int, by: int) -> int | None:
    """The encoding of the same body with `by` more bytes of frame between its locals and its saved registers, or None when it cannot say so.

    With a frame pointer there is nothing to change: everything is found from x29. Without one the stack size is written down.
    """
    if encoding & MODE_MASK != MODE_FRAMELESS:
        return encoding
    size = (encoding & FRAMELESS_SIZE) + (by // 16 << 12)
    return encoding & ~FRAMELESS_SIZE | size if size <= FRAMELESS_SIZE else None


def objection(encoding: int) -> str | None:
    """Why a body with this encoding cannot be described once it has moved, or None."""
    if encoding & (HAS_LSDA | PERSONALITY_MASK):
        return "catches or has cleanups, and its landing pads are counted from where it was"
    if encoding & MODE_MASK == MODE_DWARF:
        return "unwinds through an FDE, which does not follow the body"
    return None


def extend(table: Table, moved, at: int) -> tuple[bytes, bytes]:
    """(the new table, the seven words that go where the old one starts).

    `moved` is (start, end, encoding) for each body in the new segment, and `at` where the new table will be, all from the image's base. The ranges the linker wrote stay: a moved body's old address holds a branch now, and describing a branch does no harm.
    """
    if at < table.address:
        raise ValueError("the new table has to come after the section that points to it")
    entries = list(table.entries)
    where = table.end
    for start, end, encoding in sorted(moved):
        if start < where:
            raise ValueError(f"a moved body at {start:#x} overlaps what is described up to {where:#x}")
        if start > where:
            entries.append((where, 0))                      # whatever lies between is not code anyone unwinds
        entries.append((start, encoding))
        where = end
    # Neighbours that say the same thing are one range, unless a data area needs its own start found exactly.
    kept: list[tuple[int, int]] = []
    for start, encoding in entries:
        if kept and kept[-1][1] == encoding and not encoding & HAS_LSDA:
            continue
        kept.append((start, encoding))

    pages = [kept[i:i + PAGE_ENTRIES] for i in range(0, len(kept), PAGE_ENTRIES)]
    delta = at - table.address
    personalities = struct.pack(f"<{len(table.personalities)}I", *table.personalities)
    index_at = len(personalities)
    lsda_at = index_at + 12 * (len(pages) + 1)
    page_at = lsda_at + 8 * len(table.lsdas)
    index, body = bytearray(), bytearray()
    for page in pages:
        before = sum(start < page[0][0] for start, _ in table.lsdas)
        index += struct.pack("<3I", page[0][0], delta + page_at + len(body), delta + lsda_at + 8 * before)
        body += struct.pack("<I2H", SECOND_LEVEL_REGULAR, 8, len(page))
        for start, encoding in page:
            body += struct.pack("<2I", start, encoding)
    index += struct.pack("<3I", where, 0, delta + lsda_at + 8 * len(table.lsdas))
    lsdas = b"".join(struct.pack("<2I", *pair) for pair in table.lsdas)
    blob = personalities + bytes(index) + lsdas + bytes(body)
    return blob, HEADER.pack(1, delta, 0, delta, len(table.personalities), delta + index_at, len(pages) + 1)

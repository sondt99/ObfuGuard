#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Check the unwind table macho_unwind.py writes, by looking addresses up in it the way libunwind does.

The writer and the reader in this tree agree about what a table is, so reading the new table back with that reader would only show that they agree. lookup() here is the other side: libunwind's own two binary searches, its comparisons at the edges, and the exact match it wants for a language-specific data area, written from UnwindCursor.hpp. Nothing in it knows the table was written by us or that its parts are not where the section is.
"""
from __future__ import annotations

import random
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import macho_unwind
from survey_macho import sections


def lookup(data: bytes, offset: int):
    """(encoding, start of the range, data area or None) for a program counter given from the image's base, or None when libunwind would find nothing."""
    secs, vmaddr = sections(data)
    addr, size, _off = secs.get(("__TEXT", "__unwind_info"), (0, 0, 0))
    if not size:
        return None
    section = addr - vmaddr

    def u32(at, count=1):
        got = struct.unpack_from(f"<{count}I", data, file_offset(data, at))
        return got if count > 1 else got[0]

    version, common_at, common_n, pers_at, pers_n, index_at, index_n = u32(section, 7)
    if version != 1:
        return None
    first = lambda i: u32(section + index_at + 12 * i, 3)
    low, high = 0, index_n
    last = high - 1
    while low < high:
        mid = (low + high) // 2
        if first(mid)[0] <= offset:
            if mid == last or first(mid + 1)[0] > offset:
                low = mid
                break
            low = mid + 1
        else:
            high = mid
    if low >= index_n or low == last:
        return None
    base, page_off, lsda_from = first(low)
    next_base, _next_page, lsda_to = first(low + 1)
    page = section + page_off
    kind = u32(page)
    entries_off, count = struct.unpack_from("<2H", data, file_offset(data, page + 4))
    regular = kind == 2
    entry = (lambda i: u32(page + entries_off + 8 * i, 2)) if regular else (lambda i: (base + (u32(page + entries_off + 4 * i) & 0xFFFFFF), u32(page + entries_off + 4 * i) >> 24))
    low, high = 0, count
    while low < high:
        mid = (low + high) // 2
        if entry(mid)[0] <= offset:
            if mid == count - 1 or entry(mid + 1)[0] > offset:
                low = mid
                break
            low = mid + 1
        else:
            high = mid
    start, encoding = entry(low)
    end = next_base if low == count - 1 else entry(low + 1)[0]
    if offset < start or offset > end:
        return None
    if not regular:
        if encoding < common_n:
            encoding = u32(section + common_at + 4 * encoding)
        else:
            own_off = struct.unpack_from("<H", data, file_offset(data, page + 8))[0]
            encoding = u32(page + own_off + 4 * (encoding - common_n))
    area = None
    if encoding & macho_unwind.HAS_LSDA:
        low, high = 0, (lsda_to - lsda_from) // 8
        while low < high:
            mid = (low + high) // 2
            func, where = u32(section + lsda_from + 8 * mid, 2)
            if func == start:
                area = where
                break
            if func < start:
                low = mid + 1
            else:
                high = mid
        if area is None:
            return None
    which = (encoding & macho_unwind.PERSONALITY_MASK) >> 28
    if which and (which > pers_n or u32(section + pers_at + 4 * (which - 1)) == 0):
        return None
    return encoding, start, area


_segments: dict[int, list] = {}


def file_offset(data: bytes, at: int) -> int:
    """Where an address, counted from the image's base, is in the file."""
    import macho_segment as seg
    key = id(data)
    if key not in _segments:
        _segments.clear()
        found = [struct.unpack_from("<4Q", data, off + 24) for cmd, _s, off in seg.commands(data) if cmd == seg.LC_SEGMENT_64]
        low = min(vm for vm, _sz, _fo, fs in found if fs)
        _segments[key] = [(vm - low, sz, fo) for vm, sz, fo, fs in found if fs]
    for vm, sz, fo in _segments[key]:
        if vm <= at < vm + sz:
            return fo + at - vm
    raise ValueError(f"{at:#x} is in no segment")


def expected(encoding: int, grew: int) -> int:
    """What a moved body should be described as: as it was, with its stack size grown, or not at all when it catches or relies on an FDE."""
    if macho_unwind.objection(encoding):
        return 0
    if encoding & 0x0F000000 == 0x02000000:
        return encoding + (grew // 16 << 12)
    return encoding


def complaints(before: bytes, after: bytes, moved) -> list[str]:
    """moved is [(original address, [addresses of its instructions now], bytes its frame grew by)], absolute."""
    table = macho_unwind.read(before)
    if table is None:
        return [] if sections(after)[0].get(("__TEXT", "__unwind_info"), (0, 0, 0))[1] == 0 else ["a table appeared where there was none"]
    vm, bad = sections(before)[1], []
    starts = [start for start, _ in table.entries]
    for start, stop in zip(starts, starts[1:] + [table.end]):
        for at in {start, (start + stop) // 2 & ~3, stop - 4}:
            was, now = lookup(before, at), lookup(after, at)
            same = was == now if was and was[0] & macho_unwind.HAS_LSDA else (was or (0,))[0] == (now or (0,))[0]
            if not same:
                bad.append(f"{at:#x} was described as {was} and is now described as {now}")
    for addr, places, grew in moved:
        want = expected((lookup(before, addr - vm) or (0,))[0], grew)
        for at in places:
            got = (lookup(after, at - vm) or (0,))[0]
            if got != want:
                bad.append(f"{addr:#x} moved to {at:#x} and is described there as {got:#x}, not {want:#x}")
                break
    return bad


def self_test() -> int:
    """A table with two pages, data areas and a personality, extended, looked up everywhere, and then broken."""
    import macho_selftest_image as image
    bad = 0
    data = image.build()
    vm = sections(data)[1]
    table = macho_unwind.read(data)
    rng = random.Random(1)
    entries = tuple((0x4000 + 16 * i, rng.choice([0, 0x04000001, 0x02001000, 0x04000003, 0x44000000 | 1 << 28, 0x03000010])) for i in range(1200))
    big = macho_unwind.Table(table.address, table.file_offset, entries, tuple((a, 0x900000 + a) for a, e in entries if e & macho_unwind.HAS_LSDA), (0x8000,), 0x4000 + 16 * 1200)
    top = 0x200000
    moved = [(top + 64 * i, top + 64 * i + 40 + 4 * (i % 7), rng.choice([0x04000001, 0x02002000, 0])) for i in range(900)]
    at = top + 0x40000
    blob, header = macho_unwind.extend(big, moved, at)

    def flat_image(raw: bytes) -> bytes:
        """One segment that maps the file straight, with the section's address pointing at the rewritten header."""
        out = bytearray(at + len(raw))
        cmd = struct.pack("<2I16s4Q4i", 0x19, 152, b"__TEXT".ljust(16, b"\0"), vm, len(out), 0, len(out), 5, 5, 1, 0)
        cmd += struct.pack("<16s16s2Q8I", b"__unwind_info".ljust(16, b"\0"), b"__TEXT".ljust(16, b"\0"), vm + big.address, 28, big.address, 2, 0, 0, 0, 0, 0, 0)
        out[:32 + len(cmd)] = struct.pack("<4s2i5I", b"\xcf\xfa\xed\xfe", 0x0100000C, 0, 2, 1, len(cmd), 0, 0) + cmd
        out[big.address:big.address + 28] = header
        out[at:] = raw
        return bytes(out)

    def wrong(raw: bytes) -> int:
        img, n = flat_image(raw), 0
        for start, enc in entries:
            got = lookup(img, start + 4)
            want_area = 0x900000 + start if enc & macho_unwind.HAS_LSDA else None
            n += (got or (0, 0, None))[0] != enc or (got is not None and got[2] != want_area)
        for start, end, enc in moved:
            n += any((lookup(img, a) or (0,))[0] != enc for a in (start, end - 4))
        return n

    if wrong(blob):
        print(f"{wrong(blob)} of {len(entries) + len(moved)} ranges are not found in the table as they were written")
        bad += 1
    # A table is only tested by being wrong: one entry moved by an instruction, and one data area lost.
    index_at = struct.unpack("<7I", header)[5] - (at - big.address)
    first_page = struct.unpack_from("<3I", blob, index_at)[1] - (at - big.address)
    hurt = bytearray(blob)
    struct.pack_into("<I", hurt, first_page + 8 + 8 * 100, struct.unpack_from("<I", hurt, first_page + 8 + 8 * 100)[0] + 8)
    if not wrong(bytes(hurt)):
        print("MISSED: a range that starts eight bytes late")
        bad += 1
    hurt = bytearray(blob)
    struct.pack_into("<I", hurt, index_at + 12 * 3 - 4, struct.unpack_from("<I", hurt, index_at + 8)[0])
    if not wrong(bytes(hurt)):
        print("MISSED: a page that has lost its data areas")
        bad += 1
    print("every check passed" if not bad else f"{bad} check(s) failed")
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:] != ["--self-test"]:
        raise SystemExit("usage: selftest_macho_unwind.py --self-test; the other Mach-O checkers call it on real images")
    raise SystemExit(self_test())

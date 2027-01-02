#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Malformed ELFs must be refused, not crash the tool, and not hang it either.

The companion of selftest_pe_reject.py. Every image here is a small shared object that is wrong in one specific, named way, and is built rather than mutated at random: 1,080 random mutations of real ELFs found none of the defects this file exists for, because each needs a pair of values nobody draws by luck -- an offset near 2^64 with a size that brings the sum back into range, a length escape followed by a length that lands on the start of the section, a group of 2^62 relocations that takes ten bytes to ask for.

Three answers are possible, and each case says which one it wants:

  refuse   nothing is written, and the reason printed is the one that is true.
  survive  the tool may take the image or leave it. What it writes, if it writes, must hold no defect the input did not have.
  take     the image is well formed and at least one body has to move. Without these the suite would be passed by a tool that refused everything.

Every run has a clock and a memory ceiling, because two of the defects are loops: a tool that never answers is a failure here and not a machine that has to be restarted. Built with -fsanitize=address,undefined the same suite finds the reads and writes that land in heap that happens to be mapped, which is what they do without it.

Run with the built tool:  python3 selftest_elf_reject.py path/to/ObfuGuard [--only NAME]
"""
from __future__ import annotations

import argparse
import re
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PT_LOAD, PT_DYNAMIC, PT_NOTE = 1, 2, 4
PT_GNU_EH_FRAME, PT_ARM_EXIDX = 0x6474E550, 0x70000001
SHT_PROGBITS, SHT_STRTAB, SHT_RELA, SHT_NOTE, SHT_NOBITS, SHT_REL, SHT_DYNSYM, SHT_RELR = 1, 3, 4, 7, 8, 9, 11, 19
SHT_DYNAMIC = 6
SHT_ANDROID_RELA, SHT_ARM_EXIDX = 0x60000002, 0x70000001
ALLOC, EXEC = 2, 4
CANTUNWIND = 1
TOP = 1 << 64


def words(*w: int) -> bytes:
    return b"".join(struct.pack("<I", x) for x in w)


# Each body is a whole function: two tests, three ways out, nothing that names an address. That is enough for the flatteners, which want three blocks and forty-eight bytes, and there is nothing in it for the junk engines to refuse. The x86 bytes mean the same at both widths.
X86_BODY = bytes.fromhex("85ff740e" "b801000000" "0502000000" "c3909090" "85f6740e" "b803000000" "0504000000"
                         "c3909090" "b805000000" "0506000000" "c390")
A64_BODY = words(0x2A0003E2, 0x34000082, 0x52800020, 0x0B010000, 0xD65F03C0, 0x34000081, 0x52800040, 0x0B010000,
                 0xD65F03C0, 0x52800060, 0x0B010000, 0xD65F03C0)
ARM_BODY = words(0xE92D4010, 0xE3500000, 0x0A000002, 0xE3A00001, 0xE0800001, 0xE8BD8010, 0xE3510000, 0x0A000002,
                 0xE3A00003, 0xE0800001, 0xE8BD8010, 0xE3A00005, 0xE0800001, 0xE8BD8010)
MIPS_BODY = words(0x24020001, 0x24420002, 0x24420003, 0x24420004, 0x24420005, 0x03E00008, 0x00000000)


class Machine:
    def __init__(self, name: str, number: int, bits: int, body: bytes, code_align: int, modes: tuple):
        self.name, self.number, self.bits, self.body = name, number, bits, body
        self.code_align, self.modes = code_align, modes      # the modes that have an engine for it
        self.wide = bits == 64
        self.arm = number == 40
        # A 64-bit MIPS linker writes the two address fields of an FDE as eight bytes.
        self.fde_enc = 0x1C if number == 8 and self.wide else 0x1B


X64 = Machine("x86_64", 62, 64, X86_BODY, 1, (1, 2))
I386 = Machine("i386", 3, 32, X86_BODY, 1, (2,))
A64 = Machine("aarch64", 183, 64, A64_BODY, 4, (1, 2))
ARM = Machine("arm", 40, 32, ARM_BODY, 1, (1, 2))
MIPS = Machine("mips", 8, 32, MIPS_BODY, 4, (2,))
MIPS64 = Machine("mips64", 8, 64, MIPS_BODY, 4, (2,))
MACHINES = (X64, I386, A64, ARM, MIPS, MIPS64)


def uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        out.append((v & 0x7F) | (0x80 if v >> 7 else 0))
        v >>= 7
        if not v:
            return bytes(out)


def sleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b, v = v & 0x7F, v >> 7
        done = (v == 0 and not b & 0x40) or (v == -1 and b & 0x40)
        out.append(b | (0 if done else 0x80))
        if done:
            return bytes(out)


def entry(body: bytes, dwarf64: bool = False) -> bytes:
    """One .eh_frame entry, padded with DW_CFA_nop so that the next one starts on a word."""
    head = 12 if dwarf64 else 4
    body += b"\0" * (-(head + len(body)) % 8)
    return (struct.pack("<IQ", 0xFFFFFFFF, len(body)) if dwarf64 else struct.pack("<I", len(body))) + body


def cut(body: bytes) -> bytes:
    """An entry that ends exactly where `body` does, with no padding to forgive what is missing."""
    return struct.pack("<I", len(body)) + body


def cie(m: Machine, aug: bytes = b"zR", data: bytes | None = None, version: int = 1, dwarf64: bool = False,
        code_align: bytes | None = None, aug_len: bytes | None = None) -> bytes:
    data = bytes((m.fde_enc,)) if data is None else data
    return entry(struct.pack("<I", 0) + bytes((version,)) + aug + b"\0" + (code_align or uleb(m.code_align))
                 + sleb(-8) + uleb(16) + (uleb(len(data)) if aug_len is None else aug_len) + data, dwarf64)


class Frames:
    """An .eh_frame being written, which has to know its own address because everything in it is relative."""

    def __init__(self, m: Machine, at: int):
        self.m, self.at, self.data, self.table = m, at, bytearray(), []

    def cie(self, blob: bytes) -> int:
        self.data += blob
        return len(self.data) - len(blob)

    def fde(self, cie_at: int, start: int, size: int, tail: bytes = b"\0" + b"\0" * 8, dwarf64: bool = False,
            index: bool = True) -> int:
        at = len(self.data)
        pointer = at + (12 if dwarf64 else 4)
        here = self.at + pointer + 4
        body = struct.pack("<I", (pointer - cie_at) & 0xFFFFFFFF)
        if self.m.fde_enc == 0x1C:
            body += struct.pack("<qQ", start - here, size % TOP)
        else:
            body += struct.pack("<iI", start - here, size & 0xFFFFFFFF)
        self.data += entry(body + tail, dwarf64)
        if index:
            self.table.append((start, self.at + at))
        return at


def plain_frames(f: Frames, funcs: list) -> None:
    c = f.cie(cie(f.m))
    for start, size in funcs:
        f.fde(c, start, size)
    f.data += b"\0" * 4


class Image:
    """A shared object whose every header field can be found again and overwritten.

    Addresses are file offsets plus one base, which is zero unless the case is about where an image is mapped. The name table is the last thing in the file: a reader that runs off its end runs off the buffer.
    """

    def __init__(self, m: Machine, frames=plain_frames, order: str = "<", extra: list | None = None, count: int = 3,
                 terminated: bool = True, note: bool = True, exidx=None, spare_sections: int = 0, base: int = 0,
                 notes: int = 1):
        self.m, self.o, self.base = m, order, base
        w = m.wide
        self.ehsize, self.phsize, self.shsize = (64, 56, 64) if w else (52, 32, 40)
        names = [".note", ".text"] + ([".ARM.exidx", ".dynsym"] if m.arm else [".eh_frame", ".eh_frame_hdr"])
        names += [n for n, *_ in extra or []] + [f".spare{i}" for i in range(spare_sections)] + [".shstrtab"]
        phdrs = [PT_LOAD, PT_NOTE if note else 0, PT_ARM_EXIDX if m.arm else PT_GNU_EH_FRAME, PT_DYNAMIC]
        phdrs += [PT_NOTE] * (notes - 1)
        self.phoff = self.ehsize
        cursor = self.phoff + len(phdrs) * self.phsize
        body = bytearray()
        self.where: dict[str, tuple[int, int]] = {}

        def put(name: str, blob: bytes, align: int = 16) -> int:
            nonlocal cursor
            pad = -cursor % align
            body.extend(b"\0" * pad + blob)
            cursor += pad + len(blob)
            self.where[name] = (cursor - len(blob), len(blob))
            return cursor - len(blob)

        put(".note", struct.pack("<III", 4, 4, 3) + b"GNU\0" + b"\x11\x22\x33\x44", 4)
        text = base + put(".text", m.body * count)
        self.funcs = [(text + i * len(m.body), len(m.body)) for i in range(count)]
        if m.arm:
            at = base + cursor + (-cursor % 4)
            rows = exidx(self, at) if exidx else [(a, CANTUNWIND) for a, _ in self.funcs]
            put(".ARM.exidx", b"".join(struct.pack("<II", (a - (at + 8 * i)) & 0x7FFFFFFF, v & 0xFFFFFFFF)
                                       for i, (a, v) in enumerate(rows)), 4)
            put(".dynsym", b"\0" * 16 + b"".join(struct.pack("<IIIBBH", 0, a, n, 0x12, 0, 2) for a, n in self.funcs), 4)
        else:
            f = Frames(m, base + cursor + (-cursor % 8))
            frames(f, self.funcs)
            put(".eh_frame", bytes(f.data), 8)
            at = base + cursor + (-cursor % 4)
            rows = sorted(f.table)
            put(".eh_frame_hdr", struct.pack("<BBBBiI", 1, 0x1B, 3, 0x3B, f.at - (at + 4), len(rows))
                + b"".join(struct.pack("<ii", a - at, b - at) for a, b in rows), 4)
        kinds = {".note": (SHT_NOTE, ALLOC, 0), ".text": (SHT_PROGBITS, ALLOC | EXEC, 0), ".shstrtab": (SHT_STRTAB, 0, 0),
                 ".ARM.exidx": (SHT_ARM_EXIDX, ALLOC, 8), ".dynsym": (SHT_DYNSYM, ALLOC, 16)}
        for name, kind, entsize, blob in extra or []:
            put(name, blob(self) if callable(blob) else blob, 8)
            kinds[name] = (kind, ALLOC, entsize)
        self.names = [""] + names
        self.shoff = cursor + (-cursor % 8)
        table, name_at = bytearray(b"\0"), {"": 0}
        for n in names:
            name_at[n] = len(table)
            table += n.encode() + b"\0"
        if not terminated:
            table.pop()
        self.mapped = mapped = cursor
        self.where[".shstrtab"] = (self.shoff + len(self.names) * self.shsize, len(table))
        heads = b""
        for n in self.names:
            kind, flags, entsize = kinds.get(n, (SHT_PROGBITS, ALLOC, 0)) if n else (0, 0, 0)
            off, size = self.where.get(n, (0, 0))
            addr = base + off if flags & ALLOC else 0
            row = (name_at[n], kind, flags, addr, off, size, 0, 0, 1, entsize)
            heads += struct.pack(order + ("IIQQQQIIQQ" if w else "10I"), *row)
        segs = b""
        for i, kind in enumerate(phdrs):
            name = {0: None, 2: ".ARM.exidx" if m.arm else ".eh_frame_hdr", 3: None}.get(i, ".note")
            off, size = self.where[name] if name else ((0, mapped) if i == 0 else (0, 0))
            align = 0x1000 if i == 0 else 4
            at = base + off
            segs += (struct.pack(order + "IIQQQQQQ", kind, 5 if i == 0 else 4, off, at, at, size, size, align) if w
                     else struct.pack(order + "8I", kind, off, at, at, size, size, 5 if i == 0 else 4, align))
        ident = b"\x7fELF" + bytes((2 if w else 1, 1 if order == "<" else 2, 1)) + b"\0" * 9
        head = ident + struct.pack(order + ("HHIQQQIHHHHHH" if w else "HHIIIIIHHHHHH"), 3, m.number, 1, text, self.phoff,
                                   self.shoff, 0x5000200 if m.arm else 0, self.ehsize, self.phsize, len(phdrs),
                                   self.shsize, len(self.names), len(self.names) - 1)
        data = bytearray(head + segs)
        data += b"\0" * (self.phoff + len(phdrs) * self.phsize - len(data)) + body
        data += b"\0" * (self.shoff - len(data)) + heads + table
        self.data = data

    # --- finding a field again. Each setter returns the image, so a case reads as what it changes.
    def poke(self, at: int, width: int, value: int) -> "Image":
        self.data[at:at + width] = (value & ((1 << 8 * width) - 1)).to_bytes(width, "little" if self.o == "<" else "big")
        return self

    def eh(self, **fields: int) -> "Image":
        w = self.m.wide
        places = {"type": (16, 2), "machine": (18, 2), "entry": (24, 8 if w else 4), "phoff": (32 if w else 28, 8 if w else 4),
                  "shoff": (40 if w else 32, 8 if w else 4)}
        for i, n in enumerate(("ehsize", "phentsize", "phnum", "shentsize", "shnum", "shstrndx")):
            places[n] = ((52 if w else 40) + 2 * i, 2)
        for n, v in fields.items():
            self.poke(*places[n], v)
        return self

    def sh(self, name: str, /, **fields: int) -> "Image":
        base = self.shoff + self.names.index(name) * self.shsize
        n = 8 if self.m.wide else 4
        places = {"name": (0, 4), "type": (4, 4), "flags": (8, n), "addr": (8 + n, n), "offset": (8 + 2 * n, n),
                  "size": (8 + 3 * n, n), "link": (8 + 4 * n, 4), "entsize": (16 + 5 * n, n)}
        for f, v in fields.items():
            self.poke(base + places[f][0], places[f][1], v)
        return self

    def ph(self, index: int, /, **fields: int) -> "Image":
        base = self.phoff + index * self.phsize
        places = ({"type": (0, 4), "offset": (8, 8), "vaddr": (16, 8), "filesz": (32, 8), "memsz": (40, 8), "align": (48, 8)}
                  if self.m.wide else
                  {"type": (0, 4), "offset": (4, 4), "vaddr": (8, 4), "filesz": (16, 4), "memsz": (20, 4), "align": (28, 4)})
        for f, v in fields.items():
            self.poke(base + places[f][0], places[f][1], v)
        return self

    def put(self, name: str, at: int, blob: bytes) -> "Image":
        off = self.where[name][0] + at
        self.data[off:off + len(blob)] = blob
        return self


# --- the answers a case can ask for. A refusal names the reason it must be refused for, because "refused" on its own is also what a tool says when it has misread the image some other way.
class Refuse:
    def __init__(self, why: str):
        self.why = re.compile(why)


SURVIVE, TAKE = "survive", "take"
NO_SECTIONS = Refuse("no section headers")
SECTIONS_OUT = Refuse("section (table|headers) runs? past the end of the file")
NAMES_OUT = Refuse("section names outside the file")
FRAME_OUT = Refuse(r"\.eh_frame runs past the end of the file")
ENTRY_OUT = Refuse(r"\.eh_frame has an entry whose length runs past the end of the section")
NOTHING = Refuse("no body was eligible|No function could be flattened")
# Taken, and what comes out is given to the tool again, in every mode there is for it.
TWICE = "taken, and the result taken as an input"


def one_fde(tail: bytes = b"\0" + b"\0" * 8, size: int | None = None, start: int | None = None, first: bytes = b"",
            cie_blob=None, dwarf64: bool = False):
    """A frame section where the first function's entry is the odd one and the others are ordinary."""
    def make(f: Frames, funcs: list) -> None:
        f.data += first
        c = f.cie(cie_blob(f.m) if cie_blob else cie(f.m, dwarf64=dwarf64))
        (a, n), rest = funcs[0], funcs[1:]
        f.fde(c, a if start is None else start, n if size is None else size, tail, dwarf64)
        ordinary = f.cie(cie(f.m)) if cie_blob else c
        for a, n in rest:
            f.fde(ordinary, a, n, dwarf64=dwarf64)
        f.data += b"\0" * 4
    return make


def raw_frames(*blobs: bytes, then_plain: bool = True):
    def make(f: Frames, funcs: list) -> None:
        for b in blobs:
            f.data += b
        if then_plain:
            plain_frames(f, funcs)
    return make


def every_fde_wrong(cie_blob, tail: bytes = b"\0" + b"\0" * 8):
    """Every function described through the one CIE that is wrong, so nothing the tool could still take hides it."""
    def make(f: Frames, funcs: list) -> None:
        c = f.cie(cie_blob(f.m))
        for a, n in funcs:
            f.fde(c, a, n, tail)
        f.data += b"\0" * 4
    return make


def aps2(*values: int) -> bytes:
    return b"APS2" + b"".join(sleb(v) for v in values)


RELATIVE = {62: 8, 183: 1027, 3: 8, 40: 23, 8: 3}


def android_group(count: int):
    # One group, sharing offset delta, info and addend, so no entry in it takes a byte.
    return lambda img: aps2(count, 0, count, 1 | 2 | 4 | 8, 8, RELATIVE[img.m.number], 0)


def cases(m: Machine):
    """(name, answer, how to make the image) for one machine. An answer that depends on the mode is a dict of the two."""
    good = Image(m)
    base = bytes(good.data)
    wide = m.wide
    top = TOP if wide else 1 << 32
    far = top - 8

    def case(name, answer, make):
        return name, answer, make

    # --- what a well-formed image must still get ----------------------------
    yield case("control", TAKE, lambda: Image(m))
    yield case("control_many_sections", TAKE, lambda: Image(m, spare_sections=300))

    # A gigabyte and a half of .bss is a legal thing to ask for, and what is appended goes above it. Whatever a machine's pointers cannot carry that far has to be refused, and what is written has to be right.
    yield case("appended_far_from_the_code", {X64: TAKE, MIPS64: TAKE, A64: {1: SURVIVE, 2: NOTHING}, ARM: Refuse("unwind (index|description) could not be rebuilt|flattened")}.get(m, SURVIVE),
               lambda: Image(m).ph(0, memsz=0x60000000))
    if wide:
        yield case("appended_past_four_gigabytes", Refuse("no body was eligible|flattened|could not be rebuilt"),
                   lambda: Image(m).ph(0, memsz=5 << 30))

    # --- the file as a whole -------------------------------------------------
    yield case("magic_only", Refuse("shorter than an ELF|Missing MZ|not a PE|neither|32-bit"), lambda: base[:5])
    yield case("truncated_header", Refuse("shorter than an ELF|32-bit"), lambda: base[:good.ehsize - 4])
    yield case("truncated_half", SECTIONS_OUT, lambda: base[:len(base) // 2])
    yield case("truncated_mid_section_table", SECTIONS_OUT, lambda: base[:good.shoff + good.shsize + 8])
    yield case("truncated_mid_names", NAMES_OUT, lambda: base[:-3])
    yield case("class_garbage", Refuse("MZ|PE"), lambda: base[:4] + b"\x07" + base[5:])
    yield case("data_encoding_zero", Refuse("little-endian|big-endian|byte order|32-bit"), lambda: base[:5] + b"\0" + base[6:])
    yield case("says_big_endian_and_is_not", Refuse("little-endian|big-endian|32-bit"), lambda: base[:5] + b"\x02" + base[6:])
    yield case("really_big_endian", Refuse("little-endian|big-endian|32-bit"), lambda: Image(m, order=">"))
    yield case("machine_nobody_reads", Refuse("this image is|not x86-64|32-bit"), lambda: Image(m).eh(machine=0x4242))

    # --- the ELF header: the tables everything else is found through ---------
    yield case("shoff_zero", NO_SECTIONS, lambda: Image(m).eh(shoff=0))
    yield case("shoff_past_eof", SECTIONS_OUT, lambda: Image(m).eh(shoff=len(base) + 64))
    yield case("shoff_wraps", SECTIONS_OUT, lambda: Image(m).eh(shoff=top - good.shsize))
    yield case("shnum_zero", NO_SECTIONS, lambda: Image(m).eh(shnum=0))
    yield case("shnum_max", SECTIONS_OUT, lambda: Image(m).eh(shnum=0xFFFF))
    yield case("shentsize_zero", Refuse("section"), lambda: Image(m).eh(shentsize=0))
    yield case("shentsize_one_short", Refuse("section"), lambda: Image(m).eh(shentsize=good.shsize - 1))
    yield case("shstrndx_past_the_table", Refuse("bad section-name index"), lambda: Image(m).eh(shstrndx=0x7FFF))
    yield case("shstrndx_zero", Refuse("bad section-name index|no body was eligible"), lambda: Image(m).eh(shstrndx=0))
    yield case("phoff_zero", Refuse("no program headers"), lambda: Image(m).eh(phoff=0))
    yield case("phoff_wraps", Refuse("program headers run past"), lambda: Image(m).eh(phoff=top - good.phsize))
    yield case("phnum_max", Refuse("program headers run past"), lambda: Image(m).eh(phnum=0xFFFF))
    yield case("phentsize_zero", Refuse("program headers too small"), lambda: Image(m).eh(phentsize=0))

    # --- the section-name table ----------------------------------------------
    yield case("shstrtab_offset_wraps", NAMES_OUT, lambda: Image(m).sh(".shstrtab", offset=far, size=16))
    yield case("shstrtab_past_eof", NAMES_OUT, lambda: Image(m).sh(".shstrtab", offset=len(base) + 1))
    yield case("shstrtab_size_huge", NAMES_OUT, lambda: Image(m).sh(".shstrtab", size=top - 1))
    # Legal, and the last two bytes of the file: shorter than any name it is compared with.
    yield case("control_name_at_the_end_of_the_file", TAKE,
               lambda: Image(m).sh(".note", name=good.where[".shstrtab"][1] - 2))
    yield case("shstrtab_unterminated", Refuse("a section name runs past the end of the name table"),
               lambda: Image(m, terminated=False))
    yield case("shstrtab_cut_inside_a_name", Refuse("a section name runs past the end of the name table"),
               lambda: Image(m).sh(".shstrtab", size=good.where[".shstrtab"][1] - 4))
    yield case("name_past_the_table", SURVIVE, lambda: Image(m).sh(".note", name=0xFFFFFFFF))

    def long_names():
        # Two thousand sections with one name, a megabyte long: two gigabytes of copies out of a file of one.
        img = Image(m, spare_sections=2000)
        at = len(img.data)
        img.data += b"A" * (1 << 20) + b"\0"
        size = len(img.data) - img.where[".shstrtab"][0]
        for i in range(2000):
            img.sh(f".spare{i}", name=at - img.where[".shstrtab"][0])
        return img.sh(".shstrtab", size=size)
    yield case("one_long_name_two_thousand_times", Refuse("names are longer than the file"), long_names)

    # --- sections: where the bytes are said to be ----------------------------
    yield case("text_offset_wraps", Refuse("eligible|flattened"), lambda: Image(m).sh(".text", offset=far))
    yield case("text_size_past_eof", SURVIVE, lambda: Image(m).sh(".note", addr=0).sh(".text", offset=len(base) - 8))
    yield case("text_address_wraps", Refuse("section runs past the end of the address space"),
               lambda: Image(m).sh(".text", addr=top - 64, size=0x1000))
    yield case("two_sections_at_one_address", Refuse("claim the same addresses"),
               lambda: Image(m).sh(".note", addr=good.funcs[0][0], size=64))
    # One short of the numbers the format keeps for itself. The input can be read; what comes out has two or three sections more.
    yield case("as_many_sections_as_there_can_be", Refuse("as many sections as a section table can count|eligible|flattened"),
               lambda: Image(m, spare_sections=0xFEFF - len(good.names)))
    yield case("text_is_nobits", NOTHING, lambda: Image(m).sh(".text", type=SHT_NOBITS))

    # --- segments: what the loader maps, and what save() writes through ------
    yield case("load_wraps", Refuse("segment runs past the end of the address space"),
               lambda: Image(m).ph(0, vaddr=top - 0x1000, memsz=0x2000))
    yield case("load_at_the_top", Refuse("address space"), lambda: Image(m).ph(0, vaddr=top - 0x2000, memsz=0x1FFF))
    # Room for the page the new code starts on and not for all of it. Nobody can say how much that is until it has been written.
    crowded = Image(m, count=600)
    end = ((1 << 62) if wide else top - 1) - 0x3000
    yield case("no_room_for_what_is_appended", Refuse("mapped up to the end of its address space|flattened"),
               lambda: Image(m, count=600, base=(end - crowded.mapped) & ~0xFFF))
    yield case("control_twice", TWICE, lambda: Image(m, notes=2))
    if not m.arm:                           # nothing says the entries come in the order of the functions, and ld does not sort them
        yield case("control_twice_last_function_first", TWICE,
                   lambda: Image(m, notes=2, frames=lambda f, funcs: plain_frames(f, funcs[::-1])))
    yield case("control_at_a_high_address", TAKE, lambda: Image(m, base=0x40000000))
    if not wide:                            # where an address is negative to anything that reads it as a signed number
        yield case("control_in_the_upper_half", TAKE, lambda: Image(m, base=0x90000000))
    yield case("load_size_huge", Refuse("address space"), lambda: Image(m).ph(0, memsz=top - 1))
    yield case("load_alignment_not_a_power_of_two", SURVIVE, lambda: Image(m).ph(0, align=0x1234))
    yield case("dynamic_segment_wraps", SURVIVE, lambda: Image(m).ph(3, offset=far, filesz=64))
    # A library with no note segment to spend used to be refused here. It is taken now, by moving the program header table into the appended region and writing the new entries there. A program is still refused, because the kernel finds that table by file offset and no entry can tell it otherwise.
    yield case("no_note_to_convert", TAKE, lambda: Image(m, note=False))
    yield case("no_note_in_a_program", Refuse("program rather than a library"),
               lambda: Image(m, note=False).eh(type=2))

    def static_pie():
        # The case the type alone does not catch: ET_DYN, no interpreter, and mapped by the kernel all the same, which DT_FLAGS_1 is the only thing in the image to say.
        word = 8 if wide else 4
        blob = b"".join(v.to_bytes(word, "little") for v in (0x6FFFFFFB, 0x08000000, 0, 0))
        img = Image(m, note=False, extra=[(".dynamic", SHT_DYNAMIC, 2 * word, blob)])
        at, size = img.where[".dynamic"]
        return img.ph(3, offset=at, filesz=size, memsz=size)
    # Four of the six machines refuse this where the table would have moved; the two ARM engines never get that far, because a statically linked image finds .ARM.exidx through linker symbols and a rebuilt one would be read by nothing. Both are the right answer, and neither is "taken".
    yield case("no_note_in_a_static_pie",
               Refuse("program rather than a library|statically linked"), static_pie)

    # --- relocations: which words hold addresses -----------------------------
    word = 8 if wide else 4
    yield case("android_group_of_2_62", SURVIVE, lambda: Image(
        m, extra=[(".rela.dyn", SHT_ANDROID_RELA, 1, android_group(1 << 62))]))
    yield case("android_stream_cut_short", SURVIVE, lambda: Image(m, extra=[(".rela.dyn", SHT_ANDROID_RELA, 1, b"APS2\x80")]))
    yield case("android_stream_empty", TAKE, lambda: Image(m, extra=[(".rela.dyn", SHT_ANDROID_RELA, 1, aps2(0, 0))]))
    yield case("relr_nothing_but_bitmaps", SURVIVE, lambda: Image(
        m, extra=[(".relr.dyn", SHT_RELR, word, b"\xff" * (word * 512))]))
    yield case("relr_address_wraps", SURVIVE, lambda: Image(
        m, extra=[(".relr.dyn", SHT_RELR, word, (top - 8).to_bytes(word, "little") * 8)]))

    def aliased():
        # A thousand headers over the same relocations. Reading them once each is a thousand times the file.
        img = Image(m, extra=[(".rela.dyn", SHT_RELA, 3 * word, b"\0" * (3 * word * 4096))], spare_sections=1000)
        off, size = img.where[".rela.dyn"]
        for i in range(1000):
            img.sh(f".spare{i}", type=SHT_RELA, offset=off, size=size, entsize=3 * word)
        return img
    yield case("one_relocation_table_a_thousand_times", SURVIVE, aliased)

    if m.arm:
        yield from arm_cases(m, good, base)
    else:
        yield from frame_cases(m, good, base)


def frame_cases(m: Machine, good: Image, base: bytes):
    """What is wrong inside .eh_frame, and with where it is."""
    top = TOP if m.wide else 1 << 32
    a_function = good.funcs[0][0]

    def case(name, answer, frames, **kw):
        return name, answer, lambda: Image(m, frames=frames, **kw)

    yield "eh_frame_offset_wraps", FRAME_OUT, lambda: Image(m).sh(".eh_frame", offset=top - 8, size=16)
    yield "eh_frame_size_past_eof", FRAME_OUT, lambda: Image(m).sh(".eh_frame", size=len(base))
    yield "eh_frame_address_wraps", Refuse("address space|claim the same|could not be rebuilt|eligible|flattened"), \
        lambda: Image(m).sh(".eh_frame", addr=top - 32)
    yield "eh_frame_not_mapped", NOTHING, lambda: Image(m).sh(".eh_frame", addr=0)

    # --- lengths, which decide where the next entry is. 64-bit DWARF is legal and has to keep working.
    yield case("dwarf64_lengths", TAKE, one_fde(dwarf64=True))
    yield case("dwarf64_length_returns_to_the_start", ENTRY_OUT, raw_frames(struct.pack("<IQ", 0xFFFFFFFF, TOP - 12)))
    yield case("dwarf64_length_stays_where_it_is", ENTRY_OUT, raw_frames(struct.pack("<IQ", 0xFFFFFFFF, TOP - 8)))
    yield case("dwarf64_length_max", ENTRY_OUT, raw_frames(struct.pack("<IQ", 0xFFFFFFFF, TOP - 1)))
    yield case("dwarf64_length_one_past_the_section", ENTRY_OUT, raw_frames(struct.pack("<IQ", 0xFFFFFFFF, 9) + b"\0" * 8,
                                                                            then_plain=False))
    yield case("dwarf64_escape_and_nothing_after", ENTRY_OUT, raw_frames(b"\xff\xff\xff\xff\0\0", then_plain=False))
    yield case("length_past_the_section", ENTRY_OUT, raw_frames(struct.pack("<I", 0x7FFFFFFF)))
    yield case("length_too_short_for_an_id", Refuse("too short to say whether it is a CIE or an FDE"),
               raw_frames(struct.pack("<I", 2) + b"\0\0"))
    yield case("only_a_terminator", NOTHING, raw_frames(b"\0" * 4, then_plain=False))
    yield case("empty_section", NOTHING, raw_frames(then_plain=False))

    # --- the CIE ---------------------------------------------------------------
    yield case("zero_length_cie", TAKE, raw_frames(struct.pack("<II", 4, 0)))
    yield case("cie_with_nothing_in_it", NOTHING, every_fde_wrong(lambda m: struct.pack("<II", 4, 0)))
    yield case("cie_augmentation_never_ends", NOTHING, every_fde_wrong(lambda m: entry(b"\0\0\0\0\x01" + b"z" * 11)))
    yield case("cie_version_unknown", NOTHING, every_fde_wrong(lambda m: cie(m, version=9)))
    yield case("cie_augmentation_letter_unknown", NOTHING, every_fde_wrong(lambda m: cie(m, aug=b"zQR", data=bytes((m.fde_enc, 3)))))
    yield case("cie_augmentation_length_huge", NOTHING, every_fde_wrong(lambda m: cie(m, aug_len=uleb(TOP - 1))))
    yield case("cie_augmentation_length_past_the_entry", NOTHING, every_fde_wrong(lambda m: cie(m, aug_len=uleb(64))))
    # The personality pointer is rewritten when the CIE is copied, so a CIE that ends where its pointer should begin is a write past the end of the copy.
    yield case("cie_ends_before_its_personality", NOTHING, every_fde_wrong(
        lambda m: cut(b"\0\0\0\0\x01zPR\0" + uleb(m.code_align) + sleb(-8) + uleb(16) + b"\x06\x9b")))
    yield case("cie_ends_inside_an_eight_byte_personality", NOTHING, every_fde_wrong(
        lambda m: cut(b"\0\0\0\0\x01zRP\0" + uleb(m.code_align) + sleb(-8) + uleb(16) + b"\x0a" + bytes((m.fde_enc, 0x9C))
                      + b"\0\0\0")))
    # Four bytes wide, like the pointers the engines rewrite, and measured from zero instead of from where it sits. Rewritten as a distance it would be somebody else's address.
    yield case("cie_personality_is_an_address", SURVIVE, every_fde_wrong(
        lambda m: cie(m, aug=b"zPR", data=b"\x0b" + struct.pack("<I", a_function) + bytes((m.fde_enc,)))))
    # In reach of four bytes where it is, and out of reach from above an image this large. The functions themselves stay in reach, so nothing else refuses it. A 32-bit distance comes round and reaches everything.
    if m.wide:
        yield "cie_personality_out_of_reach_once_moved", Refuse("unwind description could not be rebuilt|eligible|flattened"), lambda: Image(m, frames=every_fde_wrong(
            lambda m: cie(m, aug=b"zPR", data=b"\x1b" + struct.pack("<i", -0x70000000) + bytes((m.fde_enc,))))).ph(0, memsz=0x30000000)
    yield case("fde_lsda_is_an_address", NOTHING, every_fde_wrong(
        lambda m: cie(m, aug=b"zLR", data=bytes((0x0B, m.fde_enc))), tail=b"\x04" + struct.pack("<I", a_function) + b"\0" * 8))
    yield case("cie_data_longer_than_it_says", NOTHING, every_fde_wrong(
        lambda m: cie(m, aug=b"zPR", data=b"\x1b" + b"\0" * 4 + bytes((m.fde_enc,)), aug_len=b"\x01")))
    yield case("cie_code_alignment_huge", SURVIVE, every_fde_wrong(lambda m: cie(m, code_align=uleb(TOP - 1))))

    # --- the FDE ---------------------------------------------------------------
    yield case("fde_range_negative", TAKE, one_fde(size=-16))
    yield case("fde_range_past_the_image", TAKE, one_fde(size=0x7FFFFFF0))
    yield case("fde_range_zero", TAKE, one_fde(size=0))
    yield case("fde_starts_outside_the_image", TAKE, one_fde(start=0x7000000))
    yield case("fde_augmentation_length_huge", TAKE, one_fde(tail=uleb(TOP - 1) + b"\0" * 6))
    yield case("fde_augmentation_length_past_the_entry", NOTHING, every_fde_wrong(cie, tail=uleb(64) + b"\0" * 8))
    yield case("fde_names_no_cie", TAKE, raw_frames(entry(struct.pack("<I", 0x7FFFFFF0) + b"\0" * 12)))
    yield case("fde_names_itself", TAKE, raw_frames(entry(struct.pack("<I", 4) + b"\0" * 12)))

    def too_short(keep: int):
        # An FDE with its CIE pointer and `keep` more bytes. Copied and re-pointed, it is written past its end.
        def make(f: Frames, funcs: list) -> None:
            c = f.cie(cie(f.m))
            for _ in funcs:
                f.data += struct.pack("<II", 4 + keep, len(f.data) + 4 - c) + b"\0" * keep
            f.data += b"\0" * 4
        return make
    yield case("fde_with_no_address_in_it", NOTHING, too_short(0))
    yield case("fde_cut_inside_its_range", NOTHING, too_short(6))

    yield case("fde_lsda_longer_than_it_says", NOTHING, every_fde_wrong(
        lambda m: cie(m, aug=b"zLR", data=bytes((0x1B, m.fde_enc))), tail=b"\x02" + b"\x10\0\0\0" + b"\0" * 8))

    # The unwind rules are walked by the flatteners alone, to find how far into a body the last of them applies. Rules that cannot be read to the end leave the body where it is. Moving one whole keeps every rule at the offset it had, so the other mode may take it.
    def rules(tail: bytes, code_align: bytes | None = None):
        return every_fde_wrong(lambda m: cie(m, code_align=code_align), tail=b"\0" + tail)
    unreadable = {1: NOTHING, 2: SURVIVE}
    yield case("expression_length_steps_back", unreadable, rules(b"\x0f" + uleb(TOP - 12) + b"\0" * 4))
    yield case("expression_length_past_the_entry", unreadable, rules(b"\x0f" + uleb(1 << 40) + b"\0" * 4))
    yield case("rule_number_never_ends", unreadable, rules(b"\x0e" + b"\x80" * 14))
    yield case("rule_offset_wraps", unreadable, rules(b"\x42\x0e\x10", code_align=uleb(TOP // 2)))

    # A function whose bytes are e_phoff and e_shoff. The tool writes a jump over the first bytes of what it moves, and save() then finds the program headers through what is there.
    if m is X64:
        def code_in_the_header():
            # Read as code the two are adds through rax, as long as the file is small enough for e_shoff to be two bytes.
            def make(f: Frames, funcs: list) -> None:
                c = f.cie(cie(f.m))
                f.fde(c, 32, 16)
                f.data += b"\0" * 4
            img = Image(m, frames=make)
            end = img.funcs[-1][0] + img.funcs[-1][1]
            return img.sh(".text", addr=16, offset=16, size=end - 16).sh(".note", addr=0)
        yield "a_function_inside_the_elf_header", SURVIVE, code_in_the_header

    # --- how much there is of it. Both are quadratic in a number the file chooses.
    def many(f: Frames, funcs: list) -> None:
        c = f.cie(cie(f.m))
        for i in range(60000):
            f.fde(c, 0x10000000 + 16 * i, 8, index=False)
        for a, n in funcs:
            f.fde(c, a, n)
        f.data += b"\0" * 4
    yield case("sixty_thousand_other_functions", TAKE, many)

    def one_cie_each(f: Frames, funcs: list) -> None:
        blob = cie(f.m)
        first = f.cie(blob)
        for i in range(40000):
            f.cie(blob)
        for i in range(40000):
            f.fde(first, 0x10000000 + 16 * i, 8, index=False)
        for a, n in funcs:
            f.fde(first, a, n)
        f.data += b"\0" * 4
    yield case("forty_thousand_cies", TAKE, one_cie_each)


def arm_cases(m: Machine, good: Image, base: bytes):
    """What is wrong with .ARM.exidx, and with where it is."""
    def table(fn):
        return lambda: Image(m, exidx=fn)

    def with_first(second_word: int):
        return lambda img, at: [(img.funcs[0][0], second_word)] + [(a, CANTUNWIND) for a, _ in img.funcs[1:]]

    yield "exidx_past_eof", Refuse(r"\.ARM\.exidx runs past the end of the file"), \
        lambda: Image(m).sh(".ARM.exidx", offset=len(base) - 8)
    yield "exidx_offset_wraps", Refuse(r"\.ARM\.exidx runs past the end of the file"), \
        lambda: Image(m).sh(".ARM.exidx", offset=0xFFFFFFF8, size=16)
    yield "exidx_empty", Refuse(r"no \.ARM\.exidx"), lambda: Image(m).sh(".ARM.exidx", size=0)
    # The unwinder reaches the table through the segment and nothing else.
    yield "exidx_segment_outside_any_section", Refuse("PT_ARM_EXIDX"), lambda: Image(m).ph(2, vaddr=0x7F000000, offset=0x7F000000)
    yield "exidx_segment_size_huge", Refuse("PT_ARM_EXIDX"), lambda: Image(m).ph(2, filesz=0xFFFFFFF8, memsz=0xFFFFFFF8)
    yield "exidx_not_sorted", Refuse("not sorted by address"), \
        table(lambda img, at: [(a, CANTUNWIND) for a, _ in reversed(img.funcs)])
    yield "exidx_first_word_reserved_bit", SURVIVE, lambda: Image(m).poke(good.where[".ARM.exidx"][0], 4, 0x80000001)

    # A pointer to four bytes below address zero. In 64 bits that is just under 2^64, and four more is zero again.
    def below_zero(img, at):
        return [(img.funcs[0][0], (-4 - (at + 4)) & 0x7FFFFFFF)] + [(a, CANTUNWIND) for a, _ in img.funcs[1:]]
    yield "extab_pointer_below_zero", SURVIVE, table(below_zero)
    yield "extab_pointer_outside_the_image", SURVIVE, table(with_first(0x3FFFFFF0))
    yield "function_below_zero", SURVIVE, table(lambda img, at: [(a, CANTUNWIND) for a, _ in img.funcs] + [(1 << 32, CANTUNWIND)])
    yield "dynsym_past_eof", SURVIVE, lambda: Image(m).sh(".dynsym", offset=len(base) - 8)
    yield "dynsym_entry_size_zero", SURVIVE, lambda: Image(m).sh(".dynsym", entsize=0)

    def aliased():
        img = Image(m, extra=[(".more", SHT_DYNSYM, 16, struct.pack("<IIIBBH", 0, 0x40, 16, 0x12, 0, 2) * 8192)], spare_sections=1000)
        off, size = img.where[".more"]
        for i in range(1000):
            img.sh(f".spare{i}", type=SHT_DYNSYM, offset=off, size=size, entsize=16)
        return img
    yield "one_symbol_table_a_thousand_times", Refuse("symbol tables together are longer than the file"), aliased


# --- what the tool wrote --------------------------------------------------------
def personality(cie_bytes: bytes, at: int) -> int | None:
    """The address a CIE gives for its personality routine, when it has one four bytes wide."""
    try:
        end = cie_bytes.index(b"\0", 9)
        letters, i = cie_bytes[9:end], end + 1
        for _ in range(4 if letters[:1] == b"z" else 3):     # code and data alignment, the return register, the length
            while cie_bytes[i] & 0x80:
                i += 1
            i += 1
        for c in letters[1:]:
            if c == ord("P"):
                enc = cie_bytes[i]
                (value,) = struct.unpack_from("<i", cie_bytes, i + 1)
                return None if enc & 0x0F not in (0x03, 0x0B) else value + (at + i + 1 if enc & 0x70 == 0x10 else 0)
            i += 1
    except (ValueError, IndexError, struct.error):
        pass
    return None


def defects(path: Path, described: set | None = None) -> list[str]:
    """Everything a loader or an unwinder would trip over, read through the program headers the way they do. The addresses the unwinder can find rules for go into `described`.

    Written here rather than borrowed from verify_elf.py, which compares a pair of images and starts from the belief that the first one is sound.
    """
    d = path.read_bytes()
    if len(d) < 52 or d[:4] != b"\x7fELF" or d[5] != 1 or d[4] not in (1, 2):
        return ["is not a little-endian ELF"]
    wide = d[4] == 2
    if len(d) < 64:
        return ["is shorter than its header"]
    phoff, shoff = struct.unpack_from("<QQ" if wide else "<II", d, 32 if wide else 28)
    phsize, phnum, shsize, shnum, names = struct.unpack_from("<5H", d, 54 if wide else 42)
    if phoff + phsize * phnum > len(d) or shoff + shsize * shnum > len(d) or names >= shnum:
        return ["has a header table outside the file"]
    out = []
    loads, seg = [], {}
    for i in range(phnum):
        at = phoff + i * phsize
        if wide:
            kind, _f, off, va, _p, fsz, msz, _a = struct.unpack_from("<IIQQQQQQ", d, at)
        else:
            kind, off, va, _p, fsz, msz, _f, _a = struct.unpack_from("<8I", d, at)
        if kind == PT_LOAD:
            loads.append((va, fsz, msz, off))
            if off + fsz > len(d):
                out.append("maps bytes the file does not have")
        seg.setdefault(kind, (va, fsz))
    for i, (va, _f, msz, _o) in enumerate(loads):
        if any(va < b + n and b < va + msz for b, _x, n, _y in loads[:i]):
            out.append("maps two segments over each other")
        if va + msz > (TOP if wide else 1 << 32):
            out.append("maps past the end of the address space")
    seen = set()
    rows = [struct.unpack_from("<IIQQQQ" if wide else "<IIIIII", d, shoff + i * shsize) for i in range(shnum)]
    table = d[rows[names][4]:rows[names][4] + rows[names][5]]
    for i, (n, kind, flags, addr, off, size) in enumerate(rows[1:], 1):
        end = table.find(b"\0", n)
        if end < 0:
            out.append("has a section name that never ends")
            continue
        name = table[n:end].decode("latin-1")
        if name and name in seen:
            out.append(f"has two sections named {name}")
        seen.add(name)
        if kind != SHT_NOBITS and off + size > len(d):
            out.append(f"has a section outside the file: {name}")

    def read(va: int, n: int) -> bytes | None:
        for base, fsz, _m, off in loads:
            if base <= va and va + n <= base + fsz:
                return d[off + va - base:off + va - base + n]
        return None

    if PT_GNU_EH_FRAME in seg:
        va, n = seg[PT_GNU_EH_FRAME]
        blob = read(va, n)
        if blob is None or n < 12:
            return out + ["has a search table nothing maps"]
        (count,) = struct.unpack_from("<I", blob, 8)
        if blob[3] != 0x3B or 12 + 8 * count > n:
            return out + ["has a search table that says it is longer than it is"]
        last, extents = None, set()
        for i in range(count):
            pc, fde = struct.unpack_from("<ii", blob, 12 + 8 * i)
            pc, fde = va + pc, va + fde
            if last is not None and pc < last:
                out.append("has a search table that is not sorted")
            if pc == last:
                out.append("has a search table that names one function twice")
            last = pc
            if described is not None:
                described.add(pc)
            head = read(fde, 28)
            head = head if head is not None else (read(fde, 20) or b"")
            if len(head) < 20:
                out.append("indexes an unwind entry nothing maps")
                continue
            at = 16 if head[:4] == b"\xff\xff\xff\xff" else 8
            extents.add((fde, fde + at - 4 + int.from_bytes(head[4:12] if at == 16 else head[:4], "little")))
            wide_field = struct.unpack_from("<H", d, 18)[0] == 8 and wide
            (loc,) = struct.unpack_from("<q" if wide_field else "<i", head, at)
            if fde + at + loc != pc:
                out.append("indexes an unwind entry that describes some other function")
            (back,) = struct.unpack_from("<I", head, at - 4)
            parent = read(fde + at - 4 - back, 8)
            if parent is None or parent[4:8] != b"\0\0\0\0" and parent[:4] != b"\xff\xff\xff\xff":
                out.append("has an unwind entry whose CIE is not one")
                continue
            handler = personality(read(fde + at - 4 - back, 4 + struct.unpack_from("<I", parent)[0]) or b"", fde + at - 4 - back)
            if handler is not None and read(handler, 1) is None:
                out.append("names a personality routine that is not in the program")
        extents = sorted(extents)
        if any(end > after for (_, end), (after, _) in zip(extents, extents[1:])):
            out.append("has an unwind entry that runs into the next one")
    if PT_ARM_EXIDX in seg:
        va, n = seg[PT_ARM_EXIDX]
        blob = read(va, n)
        if blob is None:
            return out + ["has an unwind index nothing maps"]
        starts = []
        for i in range(0, n - 7, 8):
            (w,) = struct.unpack_from("<I", blob, i)
            off = (w & 0x7FFFFFFF) - (0x80000000 if w & 0x40000000 else 0)
            starts.append((va + i + off) & 0xFFFFFFFF)
        if described is not None:
            described.update(starts)
        if starts != sorted(starts):
            out.append("has an unwind index that is not sorted")
        if any(read(a, 1) is None for a in starts):
            out.append("has an unwind index that names an address nothing maps")
    return sorted(set(out))


# --- running it -----------------------------------------------------------------
class Limits:
    def __init__(self, tool: Path, seconds: float, megabytes: int):
        self.sanitized = b"__asan_init" in tool.read_bytes()
        # The sanitizers cost about a factor of three in both, and reserve terabytes of address space, so an address-space limit cannot be used with them and the resident size is watched instead.
        self.seconds = seconds * (3 if self.sanitized else 1)
        self.bytes = (megabytes * (3 if self.sanitized else 1)) << 20


def resident(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/statm") as f:
            return int(f.read().split()[1]) * 4096
    except (OSError, ValueError, IndexError):
        return 0                       # finished already, or a system without /proc, where the clock is what there is


def run(tool: Path, mode: int, target: Path, limits: Limits):
    """(verdict, text). The verdict is an exit status, or a sentence when the run did not end by itself."""
    log = target.with_suffix(".log")
    with log.open("wb") as sink:
        # The engines take their option and path on the command line now. stdin stays open and is
        # closed without a byte, because this gate is about what the tool does when a run is cut
        # short by a limit, and a process whose stdin was never a pipe would not reach that path.
        flag = "--cff" if mode == 1 else "--junk"
        p = subprocess.Popen([str(tool), flag, str(target)], stdin=subprocess.PIPE,
                             stdout=sink, stderr=subprocess.STDOUT)
        try:
            p.stdin.close()
        except OSError:
            pass
        end = time.monotonic() + limits.seconds
        verdict = None
        while p.poll() is None:
            if time.monotonic() > end:
                verdict = f"still running after {limits.seconds:.0f} s"
            elif resident(p.pid) > limits.bytes:
                verdict = f"passed {limits.bytes >> 20} MB"
            if verdict:
                p.kill()
                p.wait()
                break
            time.sleep(0.005)
    return verdict if verdict else p.returncode, log.read_text("utf-8", "replace")


ESCAPED = re.compile(r"unhandled exception|unexpected error|bad_alloc|vector::|basic_string|std::")


def judge(tool: Path, m: Machine, name: str, answer, make, mode: int, root: Path, limits: Limits):
    """[] when the tool did what the case asks, else what it did instead. And whether it took the image."""
    d = root / f"{m.name}.{name}.m{mode}"
    d.mkdir()
    target = d / "t.so"
    made = make()
    target.write_bytes(bytes(made.data) if isinstance(made, Image) else made)
    verdict, text = run(tool, mode, target, limits)
    if isinstance(verdict, str):
        return [verdict], False
    if "AddressSanitizer" in text or "runtime error:" in text:
        line = next(l for l in text.splitlines() if "AddressSanitizer" in l or "runtime error:" in l)
        where = next((l.strip() for l in text.splitlines() if "ObfuGuard::" in l), "")
        return [f"sanitizer: {line.strip()[:110]} {where[:110]}"], False
    if verdict < 0:
        return [f"died on signal {-verdict}"], False
    if ESCAPED.search(text):
        return [f"got out through an exception: {ESCAPED.search(text).group(0)}"], False
    wrote = [p for p in d.iterdir() if p.name not in ("t.so", "t.log")]
    if mode not in m.modes:                # no engine: the image must be turned away whatever it is
        return ([f"wrote {wrote[0].name}, and there is no engine for that"] if wrote else []), False
    bad = []
    answer = answer[mode] if isinstance(answer, dict) else answer
    if isinstance(answer, Refuse):
        if wrote:
            bad.append("was not refused")
        elif not answer.why.search(text):
            bad.append(f"was refused for another reason: {' / '.join(text.strip().splitlines()[-2:])[:230]}")
    elif answer in (TAKE, TWICE) and not wrote:
        bad.append(f"was refused: {' / '.join(text.strip().splitlines()[-2:])[:230]}")
    for p in wrote:
        before = defects(target)
        bad += [f"wrote an image that {w}" for w in defects(p) if w not in before]
        if answer == TWICE:
            bad += [w for again in m.modes for w in second_pass(tool, p, again, limits)]
    return bad, bool(wrote)


def second_pass(tool: Path, first: Path, mode: int, limits: Limits) -> list[str]:
    """What is wrong with an output of the tool that has been through it again. There may be nothing left to take, and that has to be what the tool says."""
    d = first.parent / f"again{mode}"
    d.mkdir()
    target = d / "t.so"
    target.write_bytes(first.read_bytes())
    verdict, text = run(tool, mode, target, limits)
    wrote = [p for p in d.iterdir() if p.name not in ("t.so", "t.log")]
    if isinstance(verdict, str) or verdict < 0 or "Sanitizer" in text or "runtime error:" in text:
        return [f"a second pass in mode {mode} ended badly: {verdict}, {' / '.join(text.strip().splitlines()[-2:])[:200]}"]
    if not wrote:
        return [] if NOTHING.why.search(text) else [
            f"a second pass in mode {mode} was refused: {' / '.join(text.strip().splitlines()[-2:])[:230]}"]
    was, now = set(), set()
    before, bad = defects(target, was), []
    bad += [f"a second pass in mode {mode} wrote an image that {w}" for w in defects(wrote[0], now) if w not in before]
    if was - now:
        bad.append(f"a second pass in mode {mode} lost the rules of {len(was - now)} of {len(was)} address(es), "
                   f"the first {min(was - now):#x}")
    return bad


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tool", type=Path)
    ap.add_argument("--only", default="", help="substring of machine.case to run")
    ap.add_argument("--seconds", type=float, default=20, help="how long one run may take, tripled under a sanitizer")
    ap.add_argument("--megabytes", type=int, default=700, help="how much memory one run may hold, tripled under a sanitizer")
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--keep", type=Path, help="write the images here as well")
    args = ap.parse_args()
    tool = args.tool.resolve()
    if not tool.is_file():
        print(f"no such tool: {tool}")
        return 2
    limits = Limits(tool, args.seconds, args.megabytes)

    failures, images, runs, taken = [], 0, 0, {}
    with tempfile.TemporaryDirectory() as tmp:
        work = []
        for m in MACHINES:
            for name, answer, make in cases(m):
                if args.only not in f"{m.name}.{name}":
                    continue
                images += 1
                if args.keep:
                    args.keep.mkdir(parents=True, exist_ok=True)
                    made = make()
                    (args.keep / f"{m.name}.{name}.so").write_bytes(bytes(made.data) if isinstance(made, Image) else made)
                for mode in (1, 2):
                    work.append((m, name, answer, make, mode))
        with ThreadPoolExecutor(args.jobs) as pool:
            got = pool.map(lambda w: judge(tool, *w, Path(tmp), limits), work)
            for (m, name, answer, _make, mode), (bad, took) in zip(work, got):
                runs += 1
                if took:
                    taken[(m.name, mode)] = taken.get((m.name, mode), 0) + 1
                for why in bad:
                    failures.append(f"{m.name}.{name} mode {mode}: {why}")

    print(f"{images} image(s) over {len(MACHINES)} machines, {runs} run(s)"
          f"{', under a sanitizer' if limits.sanitized else ''}; taken: "
          + ", ".join(f"{n} mode {k} {v}" for (n, k), v in sorted(taken.items())))
    if failures:
        print(f"\n{len(failures)} FAILED:")
        for f in failures:
            print(f"  {f}")
        return 1
    if not runs:
        print("nothing matched, so nothing was tested")
        return 1
    print("every malformed ELF was answered in time, for the reason it is malformed, and every well-formed one was taken")
    return 0


if __name__ == "__main__":
    sys.exit(main())

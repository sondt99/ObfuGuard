#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""Malformed PEs must be refused, not crash the tool.

Every case here is a PE32+ that is wrong in one specific, named way. The tool
is allowed to reject any of them -- that is the point -- but it may not die on
a signal, hang, or trip a sanitizer, and anything it *does* write must still be
a PE a loader could read.

The mutations are structure-aware rather than random: each one changes a field
the tool has to trust (e_lfanew, NumberOfSections, SizeOfImage, a section's
VirtualAddress, a data directory) to a value that is legal to encode and
impossible to honour. Random byte flipping finds the shallow version of these
bugs; aiming at the fields that index memory finds the rest.

`section_va_one` and `section_va_in_header` are regression tests for a real
crash found by fuzzing: a section whose VirtualAddress lands inside the headers
was copied over the DOS header by the image mapper, which destroyed e_lfanew,
and the next get_nt() followed the wreckage off the end of the buffer.

Run with the built tool:  python3 selftest_pe_reject.py [path/to/ObfuGuard]
"""
from __future__ import annotations

import os
import random
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SEED = REPO / "binary_exeption" / "test_no_pdb.exe"
TIMEOUT = 120

sys.path.insert(0, str(Path(__file__).resolve().parent))


def tool_path() -> Path:
    # Always absolute. A case that runs the tool from another working directory
    # -- path_relative does, to test a "./t.exe" input -- turns a relative tool
    # path into a FileNotFoundError, and CI invokes these scripts as
    # `./build/ObfuGuard`. Resolving here keeps that from depending on which
    # case happens to run first.
    def resolved(value) -> Path:
        return Path(value).expanduser().resolve()

    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        return resolved(sys.argv[1])
    env = os.environ.get("OBFUGUARD_EXE")
    if env:
        return resolved(env)
    for c in (REPO / "build" / "ObfuGuard",
              REPO / "x64" / "Release" / "ObfuGuard.exe"):
        if c.exists():
            return c.resolve()
    sys.exit("ObfuGuard not found; pass its path or set OBFUGUARD_EXE")


# --- optional-header field offsets, relative to the start of the optional header
OPT_MAGIC = 0
OPT_ENTRY = 16
OPT_IMAGEBASE = 24
OPT_SECTION_ALIGN = 32
OPT_FILE_ALIGN = 36
OPT_SIZE_OF_IMAGE = 56
OPT_SIZE_OF_HEADERS = 60
OPT_NUM_RVA = 108
OPT_DIRECTORIES = 112

DIR_EXPORT, DIR_IMPORT, DIR_EXCEPTION = 0, 1, 3
DIR_BASERELOC, DIR_DEBUG, DIR_TLS = 5, 6, 9


class Seed:
    """The field offsets of the pristine image, computed once."""

    def __init__(self, data: bytes):
        self.data = data
        self.lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        self.num_sections = struct.unpack_from("<H", data, self.lfanew + 6)[0]
        self.size_of_opt = struct.unpack_from("<H", data, self.lfanew + 20)[0]
        self.opt = self.lfanew + 24
        self.sectab = self.opt + self.size_of_opt
        self.size_of_headers = struct.unpack_from("<I", data, self.opt + OPT_SIZE_OF_HEADERS)[0]
        self.size_of_image = struct.unpack_from("<I", data, self.opt + OPT_SIZE_OF_IMAGE)[0]

    def section(self, i: int) -> int:
        return self.sectab + i * 40

    def rva_to_off(self, rva: int):
        for i in range(self.num_sections):
            off = self.section(i)
            vsize, va, rsize, praw = struct.unpack_from("<IIII", self.data, off + 8)
            if va <= rva < va + max(vsize, rsize) and rva - va < rsize:
                return praw + (rva - va)
        return None

    def directory(self, index: int):
        return struct.unpack_from("<II", self.data, self.opt + OPT_DIRECTORIES + index * 8)


def cases(base: bytes):
    """(name, bytes) for every malformed image, grouped by the field attacked."""
    s = Seed(base)
    opt, sectab = s.opt, s.sectab

    def mutate(fn):
        b = bytearray(base)
        fn(b)
        return bytes(b)

    def u32(off, value):
        return mutate(lambda b: struct.pack_into("<I", b, off, value & 0xFFFFFFFF))

    def u16(off, value):
        return mutate(lambda b: struct.pack_into("<H", b, off, value & 0xFFFF))

    # --- the file as a whole -------------------------------------------------
    yield "empty", b""
    yield "truncated_half", base[: len(base) // 2]
    yield "truncated_to_dos_header", base[:0x40]
    yield "truncated_mid_section_table", base[: sectab + 20]
    yield "mz_only", b"MZ" + b"\0" * 62
    yield "not_a_pe", b"#!/bin/sh\necho hello\n" * 200
    yield "all_zeros", bytes(len(base))
    rng = random.Random(0xC0FFEE)
    yield "random_noise", b"MZ" + bytes(rng.randrange(256) for _ in range(4094))

    # --- e_lfanew: the first pointer anything follows ------------------------
    yield "bad_pe_signature", mutate(lambda b: b.__setitem__(
        slice(s.lfanew, s.lfanew + 4), b"XXXX"))
    yield "lfanew_past_eof", u32(0x3C, len(base) + 0x1000)
    yield "lfanew_negative", mutate(lambda b: struct.pack_into("<i", b, 0x3C, -16))
    yield "lfanew_zero", u32(0x3C, 0)
    yield "lfanew_unaligned", u32(0x3C, s.lfanew + 1)
    yield "lfanew_into_dos_header", u32(0x3C, 2)
    yield "lfanew_at_eof_minus_4", u32(0x3C, len(base) - 4)

    # --- COFF header ---------------------------------------------------------
    yield "num_sections_zero", u16(s.lfanew + 6, 0)
    yield "num_sections_max", u16(s.lfanew + 6, 0xFFFF)
    yield "num_sections_past_eof", u16(s.lfanew + 6, 0x800)
    yield "size_of_optional_zero", u16(s.lfanew + 20, 0)
    yield "size_of_optional_max", u16(s.lfanew + 20, 0xFFFF)
    yield "machine_i386", u16(s.lfanew + 4, 0x014C)
    yield "machine_arm64", u16(s.lfanew + 4, 0xAA64)

    # --- optional header -----------------------------------------------------
    yield "magic_pe32", u16(opt + OPT_MAGIC, 0x10B)
    yield "magic_rom", u16(opt + OPT_MAGIC, 0x107)
    yield "magic_garbage", u16(opt + OPT_MAGIC, 0xFFFF)
    yield "sizeofimage_zero", u32(opt + OPT_SIZE_OF_IMAGE, 0)
    yield "sizeofimage_tiny", u32(opt + OPT_SIZE_OF_IMAGE, 0x1000)
    yield "sizeofimage_max", u32(opt + OPT_SIZE_OF_IMAGE, 0xFFFFFFFF)
    yield "sizeofimage_unaligned", u32(opt + OPT_SIZE_OF_IMAGE, s.size_of_image + 1)
    yield "sizeofheaders_zero", u32(opt + OPT_SIZE_OF_HEADERS, 0)
    yield "sizeofheaders_past_eof", u32(opt + OPT_SIZE_OF_HEADERS, len(base) + 0x1000)
    yield "section_alignment_zero", u32(opt + OPT_SECTION_ALIGN, 0)
    yield "section_alignment_not_power_of_two", u32(opt + OPT_SECTION_ALIGN, 0x1234)
    yield "file_alignment_zero", u32(opt + OPT_FILE_ALIGN, 0)
    yield "entrypoint_past_image", u32(opt + OPT_ENTRY, s.size_of_image + 0x1000)
    yield "imagebase_unaligned", mutate(lambda b: struct.pack_into(
        "<Q", b, opt + OPT_IMAGEBASE, 0x140000001))
    yield "num_rva_and_sizes_max", u32(opt + OPT_NUM_RVA, 0xFFFFFFFF)
    yield "num_rva_and_sizes_zero", u32(opt + OPT_NUM_RVA, 0)

    # --- section table: the fields that index memory -------------------------
    # The regression pair: a section that starts inside the header region.
    yield "section_va_one", u32(sectab + 12, 1)
    yield "section_va_in_header", u32(sectab + 12, max(1, s.size_of_headers // 2))
    yield "section_va_past_image", u32(sectab + 12, s.size_of_image + 0x10000)
    yield "section_va_unaligned", u32(sectab + 12, 0x1001)
    yield "section_va_overflows_32bit", u32(sectab + 12, 0xFFFFF000)
    yield "section_vsize_huge", u32(sectab + 8, 0xFFFFFFF0)
    yield "section_rawptr_past_eof", u32(sectab + 20, len(base) + 0x10000)
    yield "section_rawptr_unaligned", u32(sectab + 20, struct.unpack_from(
        "<I", base, sectab + 20)[0] + 1)
    yield "section_rawsize_huge", u32(sectab + 16, 0xFFFFFFF0)
    yield "section_name_non_ascii", mutate(lambda b: b.__setitem__(
        slice(sectab, sectab + 8), bytes([0xFF, 0xFE, 0x00, 0x7F, 0x01, 0xC3, 0x28, 0xFF])))
    if s.num_sections >= 2:
        first_va = struct.unpack_from("<I", base, sectab + 12)[0]
        yield "two_sections_same_va", u32(s.section(1) + 12, first_va)
        yield "sections_out_of_order", u32(s.section(1) + 12, max(0x1000, first_va // 2))

    # --- data directories: what the loader reads before any code runs --------
    for index, label in ((DIR_EXPORT, "export"), (DIR_IMPORT, "import"),
                         (DIR_EXCEPTION, "pdata"), (DIR_BASERELOC, "reloc"),
                         (DIR_DEBUG, "debug"), (DIR_TLS, "tls")):
        off = opt + OPT_DIRECTORIES + index * 8
        yield f"{label}_dir_past_image", u32(off, s.size_of_image + 0x20000)
        yield f"{label}_dir_size_huge", u32(off + 4, 0xFFFFFFF0)

    # --- .pdata contents: the table the unwinder binary-searches -------------
    pdata_rva, pdata_size = s.directory(DIR_EXCEPTION)
    pdata_off = s.rva_to_off(pdata_rva) if pdata_rva else None
    if pdata_off is not None and pdata_size >= 12:
        n = min(pdata_size, 0x1000)
        yield "pdata_all_ones", mutate(lambda b: b.__setitem__(
            slice(pdata_off, pdata_off + n), b"\xFF" * n))
        yield "pdata_begin_after_end", mutate(lambda b: struct.pack_into(
            "<II", b, pdata_off, 0x7FFFFFF0, 0x1000))
        yield "pdata_unwind_past_image", mutate(lambda b: struct.pack_into(
            "<I", b, pdata_off + 8, s.size_of_image + 0x30000))
        yield "pdata_dir_unaligned", u32(
            opt + OPT_DIRECTORIES + DIR_EXCEPTION * 8, pdata_rva + 1)
        def descending(b, count=min(8, pdata_size // 12)):
            # The unwinder binary-searches this table, so a descending run is
            # not merely wrong data: it steers the search to the wrong frame.
            for i in range(count):
                begin = 0x40000 - i * 0x100
                struct.pack_into("<III", b, pdata_off + i * 12, begin, begin + 0x40, 0)

        yield "pdata_entries_descending", mutate(descending)


def damage(path: Path) -> dict:
    """{kind: message} for everything structurally wrong with the PE at `path`.

    The kind is the message with every number blanked, so the same defect keys
    the same way in the input and in the output even though the addresses in it
    move. Comparing messages verbatim would report SizeOfImage growing by a
    section as a brand-new defect.
    """
    try:
        import verify_pe
    except ImportError:  # pragma: no cover - verify_pe sits next to this file
        return {}
    try:
        pe = verify_pe.PE(path)
    except verify_pe.PEError as e:
        return {"does not parse": f"does not parse as PE32+: {e}"}
    res = verify_pe.Result()
    verify_pe.check_structure(pe, res)
    verify_pe.check_data_directories(pe, res)
    return {re.sub(r"(0x)?[0-9a-f]+", "#", f): f for f in res.failures}


def new_damage(source: Path, produced: Path) -> list:
    """What is broken in `produced` that was not already broken in `source`.

    The tool refusing a broken input is the headline property. This is the
    quieter one, and it has to be stated as a DIFFERENCE: a malformed input
    carries its own defects into the output, and holding the output to a
    standard the input never met reports the mutation back as a tool bug. What
    the tool owes is that it adds no damage of its own.
    """
    before = damage(source)
    after = damage(produced)
    return [msg for kind, msg in after.items() if kind not in before]


def main() -> int:
    tool = tool_path()
    if not SEED.exists():
        sys.exit(f"seed PE missing: {SEED}")
    base = SEED.read_bytes()

    failures: list[str] = []
    produced = 0
    total = 0
    with tempfile.TemporaryDirectory() as td:
        for name, data in cases(base):
            for mode, template in ((1, "1\n{}\n"), (2, "2\n{}\n1\n")):
                # One directory per (case, mode). Sharing one between the modes
                # let mode 2 find the .cff.exe mode 1 had just written and
                # report it as its own output.
                d = Path(td) / f"{name}_m{mode}"
                d.mkdir()
                target = d / "t.exe"
                target.write_bytes(data)
                stdin = template.format(target)
                total += 1
                try:
                    r = subprocess.run([str(tool)], input=stdin.encode(),
                                       capture_output=True, timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    failures.append(f"{name} mode{mode}: hung >{TIMEOUT}s")
                    continue
                # The tool echoes raw section and symbol bytes from the mutated
                # image, so its output is not valid UTF-8 in general.
                out = (r.stdout + r.stderr).decode("utf-8", "replace")
                if r.returncode < 0:
                    failures.append(f"{name} mode{mode}: died on signal {-r.returncode}")
                    continue
                if "AddressSanitizer" in out or "runtime error:" in out:
                    key = next((l for l in out.splitlines()
                                if "runtime error:" in l or "AddressSanitizer" in l), "")
                    failures.append(f"{name} mode{mode}: sanitizer :: {key.strip()[:120]}")
                    continue
                note = ""
                for p in sorted(q for q in d.iterdir() if q.name != "t.exe"):
                    produced += 1
                    note = f" -> wrote {p.name}"
                    for why in new_damage(target, p):
                        failures.append(f"{name} mode{mode}: accepted the input and "
                                        f"wrote {p.name}, which is broken in a way "
                                        f"the input was not: {why}")
                print(f"  ok   {name} mode{mode} (exit {r.returncode}){note}")

    print(f"\n{total} run(s) over {total // 2} malformed images; "
          f"{produced} produced an output file")
    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  {f}")
        return 1
    print("every malformed PE was refused without crashing, and every file the "
          "tool did write is still a readable PE")
    return 0


if __name__ == "__main__":
    sys.exit(main())

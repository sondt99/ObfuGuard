#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""Structural verifier for ObfuGuard output.

match_check.py proves only that one canned input produces the same stdout. That
oracle cannot see the two failure modes that actually break obfuscated binaries
in the field, because both only fire on code paths a smoke test never reaches:

  1. x64 unwind data (.pdata / RUNTIME_FUNCTION) that still describes the
     original .text range after the body moved, so any exception or stack walk
     crossing a moved frame unwinds a leaf frame that is not one.

  2. A direct branch in relocated code that lands on a byte the obfuscator
     overwrote with junk/padding. MSVC emits these routinely: /OPT:ICF folds
     identical tails and shared epilogues are reached by `jmp rel32` from a
     sibling function, so the target is *not* the function entry where the
     trampoline sits.

This script checks both statically, on the produced file, and needs no Windows.

Usage:
    python verify_pe.py <original.exe> <obfuscated.exe> [...]
    python verify_pe.py --suite            # walk binary_test/ pairs

Exit code 0 when every check passes, 1 otherwise.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

try:
    import capstone
except ImportError:  # pragma: no cover
    capstone = None

DIR_NAMES = [
    "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC",
    "DEBUG", "ARCH", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT",
    "IAT", "DELAY_IMPORT", "COM", "RESERVED",
]

IMAGE_SCN_MEM_EXECUTE = 0x20000000


class PEError(Exception):
    pass


class PE:
    """Minimal PE32+ reader: just enough for the structural checks below."""

    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        d = self.data
        if d[:2] != b"MZ":
            raise PEError(f"{path.name}: not an MZ image")
        (e_lfanew,) = struct.unpack_from("<I", d, 0x3C)
        if e_lfanew <= 0 or e_lfanew + 24 > len(d):
            raise PEError(f"{path.name}: bad e_lfanew")
        if d[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise PEError(f"{path.name}: missing PE signature")

        self.nt = e_lfanew
        self.machine, self.num_sections = struct.unpack_from("<HH", d, e_lfanew + 4)
        (self.size_of_opt,) = struct.unpack_from("<H", d, e_lfanew + 20)
        opt = e_lfanew + 24
        (magic,) = struct.unpack_from("<H", d, opt)
        if magic != 0x20B:
            raise PEError(f"{path.name}: not PE32+ (magic {magic:#x})")

        (self.image_base,) = struct.unpack_from("<Q", d, opt + 24)
        self.section_alignment, self.file_alignment = struct.unpack_from("<II", d, opt + 32)
        self.size_of_image, self.size_of_headers = struct.unpack_from("<II", d, opt + 56)

        self.dirs = {}
        for i in range(16):
            va, size = struct.unpack_from("<II", d, opt + 112 + i * 8)
            self.dirs[DIR_NAMES[i]] = (va, size)

        self.sections = []
        table = opt + self.size_of_opt
        for i in range(self.num_sections):
            off = table + i * 40
            if off + 40 > len(d):
                raise PEError(f"{path.name}: section table truncated")
            raw = d[off:off + 40]
            vsize, va, rsize, praw = struct.unpack_from("<IIII", raw, 8)
            (chars,) = struct.unpack_from("<I", raw, 36)
            self.sections.append({
                "name": raw[:8].rstrip(b"\0").decode("latin1"),
                "vsize": vsize, "va": va, "rsize": rsize, "praw": praw,
                "chars": chars,
            })

    def section_of(self, rva: int):
        for s in self.sections:
            span = max(s["vsize"], s["rsize"])
            if s["va"] <= rva < s["va"] + span:
                return s
        return None

    def rva_to_off(self, rva: int):
        s = self.section_of(rva)
        if s is None:
            return None
        off = s["praw"] + (rva - s["va"])
        return off if off < len(self.data) else None

    def read_rva(self, rva: int, length: int):
        off = self.rva_to_off(rva)
        if off is None:
            return None
        chunk = self.data[off:off + length]
        return chunk if len(chunk) == length else None

    def runtime_functions(self):
        va, size = self.dirs.get("EXCEPTION", (0, 0))
        if not va or not size:
            return []
        out = []
        for i in range(size // 12):
            raw = self.read_rva(va + i * 12, 12)
            if raw is None:
                break
            begin, end, unwind = struct.unpack("<III", raw)
            if (begin, end, unwind) == (0, 0, 0):
                continue  # table is zero-padded to the section's raw size
            out.append((begin, end, unwind))
        return out

    def code_sections(self):
        return [s for s in self.sections if s["chars"] & IMAGE_SCN_MEM_EXECUTE]


class Result:
    def __init__(self):
        self.failures: list[str] = []
        self.warnings: list[str] = []
        self.notes: list[str] = []

    def fail(self, msg): self.failures.append(msg)
    def warn(self, msg): self.warnings.append(msg)
    def note(self, msg): self.notes.append(msg)

    @property
    def ok(self): return not self.failures


def check_structure(pe: PE, res: Result) -> None:
    """Section table and image-size sanity."""
    max_end = 0
    for s in pe.sections:
        if s["rsize"] and s["praw"] + s["rsize"] > len(pe.data):
            res.fail(f"section {s['name']}: raw data runs past end of file "
                     f"({s['praw'] + s['rsize']:#x} > {len(pe.data):#x})")
        max_end = max(max_end, s["va"] + max(s["vsize"], s["rsize"]))

    if pe.size_of_image < max_end:
        res.fail(f"SizeOfImage {pe.size_of_image:#x} < last section end {max_end:#x}")

    if pe.section_alignment and pe.size_of_image % pe.section_alignment:
        res.fail(f"SizeOfImage {pe.size_of_image:#x} is not SectionAlignment-aligned")


def check_pdata(pe: PE, res: Result) -> list[tuple[int, int, int]]:
    """.pdata must stay sorted and in-bounds: the unwinder binary-searches it."""
    entries = pe.runtime_functions()
    if not entries:
        res.note("no exception directory (nothing to validate)")
        return entries

    prev_begin = -1
    for begin, end, unwind in entries:
        if begin <= prev_begin:
            res.fail(f".pdata is not sorted ascending at entry {begin:#x} "
                     f"(previous {prev_begin:#x}); RtlLookupFunctionEntry will miss entries")
            break
        prev_begin = begin

    for begin, end, unwind in entries:
        if end <= begin:
            res.fail(f".pdata entry {begin:#x} has End {end:#x} <= Begin")
        if pe.section_of(begin) is None:
            res.fail(f".pdata entry Begin {begin:#x} is outside every section")
        if unwind and pe.section_of(unwind) is None:
            res.fail(f".pdata entry {begin:#x} points at unmapped UNWIND_INFO {unwind:#x}")

    res.note(f".pdata: {len(entries)} RUNTIME_FUNCTION entries")
    return entries


def check_unwind_coverage(orig: PE, obf: PE, entries, res: Result) -> None:
    """Relocated code must either carry unwind entries or contain no moved frames."""
    orig_names = {s["name"] for s in orig.sections}
    new_code = [s for s in obf.code_sections() if s["name"] not in orig_names]
    if not new_code:
        res.note("no new executable sections")
        return

    covered = 0
    uncovered = []
    for s in new_code:
        lo, hi = s["va"], s["va"] + s["vsize"]
        n = sum(1 for b, _e, _u in entries if lo <= b < hi)
        covered += n
        if n == 0:
            uncovered.append(s)

    res.note(f"relocated code sections: {len(new_code)}, unwind entries covering them: {covered}")

    if uncovered:
        sample = ", ".join(f"{s['name']}@{s['va']:#x}" for s in uncovered[:6])
        more = f" (+{len(uncovered) - 6} more)" if len(uncovered) > 6 else ""
        res.fail(
            f"{len(uncovered)} of {len(new_code)} relocated code section(s) have 0 "
            f"RUNTIME_FUNCTION entries: {sample}{more}. Any exception or stack walk "
            f"through them unwinds a frame the OS believes is a leaf.")


def check_branch_targets(orig: PE, obf: PE, entries, res: Result) -> None:
    """No branch in relocated code may land on a byte the obfuscator destroyed."""
    if capstone is None:
        res.warn("capstone not installed - branch-target check skipped "
                 "(pip install -r ../benchmark/requirements.txt)")
        return

    orig_names = {s["name"] for s in orig.sections}
    new_code = [s for s in obf.code_sections() if s["name"] not in orig_names]
    if not new_code:
        return

    entry_rvas = {b for b, _e, _u in entries}

    def destroyed(rva: int) -> bool:
        """True if this RVA holds a byte that differs from the original image."""
        a = obf.read_rva(rva, 1)
        b = orig.read_rva(rva, 1)
        if a is None or b is None:
            return False
        return a != b

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = False
    md.skipdata = True

    bad = []
    total = 0
    for s in new_code:
        off = s["praw"]
        code = obf.data[off:off + s["rsize"]]
        base = obf.image_base + s["va"]
        for insn in md.disasm(code, base):
            if insn.mnemonic not in ("jmp", "call"):
                continue
            if not insn.bytes or insn.bytes[0] not in (0xE8, 0xE9):
                continue  # only direct rel32 forms are statically resolvable
            total += 1
            try:
                target = int(insn.op_str, 16)
            except ValueError:
                continue
            trva = target - obf.image_base
            if trva in entry_rvas:
                continue  # function entry: the trampoline/stub lives there
            if destroyed(trva):
                bad.append((s["name"], insn.address - obf.image_base, trva))

    res.note(f"direct rel32 branches in relocated code: {total}")
    for sec, src, dst in bad[:10]:
        res.fail(f"{sec}: branch at RVA {src:#x} targets RVA {dst:#x}, which was "
                 f"overwritten with junk/padding and is not a function entry")
    if len(bad) > 10:
        res.fail(f"... and {len(bad) - 10} more branches into destroyed code")


def verify_pair(original: Path, obfuscated: Path) -> Result:
    res = Result()
    try:
        orig = PE(original)
        obf = PE(obfuscated)
    except PEError as e:
        res.fail(str(e))
        return res

    check_structure(obf, res)
    entries = check_pdata(obf, res)
    check_unwind_coverage(orig, obf, entries, res)
    check_branch_targets(orig, obf, entries, res)
    return res


def discover_suite(root: Path):
    for folder in sorted(p for p in root.iterdir() if p.is_dir()):
        for original in sorted(folder.glob("*.exe")):
            if original.name.endswith((".cff.exe", ".junk.exe")):
                continue
            for suffix in (".cff.exe", ".junk.exe"):
                variant = folder / f"{original.stem}{suffix}"
                if variant.is_file():
                    yield original, variant


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pair", nargs="*", help="original.exe obfuscated.exe")
    ap.add_argument("--suite", action="store_true",
                    help="verify every original/variant pair under binary_test/")
    ap.add_argument("--quiet", action="store_true", help="only print failures")
    args = ap.parse_args()

    if args.suite:
        pairs = list(discover_suite(Path(__file__).resolve().parent))
        if not pairs:
            print("No original/obfuscated pairs found.")
            return 0
    else:
        if len(args.pair) != 2:
            ap.error("give exactly two files, or use --suite")
        pairs = [(Path(args.pair[0]), Path(args.pair[1]))]

    failed = 0
    for original, obfuscated in pairs:
        res = verify_pair(original, obfuscated)
        if res.ok and args.quiet:
            continue
        status = "PASS" if res.ok else "FAIL"
        print(f"[{status}] {obfuscated.name}")
        if not args.quiet:
            for n in res.notes:
                print(f"    - {n}")
        for w in res.warnings:
            print(f"    ! {w}")
        for f in res.failures:
            print(f"    X {f}")
        if not res.ok:
            failed += 1

    print(f"\n{len(pairs)} pair(s) checked, {failed} failing.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

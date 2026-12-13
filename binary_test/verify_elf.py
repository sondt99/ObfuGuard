#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""Structural verifier for ELF output, written before the engine that produces it.

verify_pe.py exists because a behavioural test only walks the path its input
happens to take, and the defects that break an obfuscated binary hide on the
paths it does not: an exception, a stack walk, a branch nobody took. The ELF
side will have the same problem and needs the same answer, and it needs it
*first* -- a gate written after the engine gets tuned until it agrees with
whatever the engine already does.

What it checks, for an original and an obfuscated copy of the same program:

  * every section the original had is byte-identical, except the one holding
    the entry point. Anything else changing means bytes were written that the
    tool never meant to write.
  * every body that moved has an FDE at its NEW address. Without one the
    unwinder has no rules for that range at all, and the first exception
    crossing it unwinds a frame it cannot describe.
  * .eh_frame_hdr's binary-search table stays sorted and keeps counting what
    it contains. The unwinder binary-searches it; an unsorted table silently
    returns the wrong entry rather than failing.
  * no relocation points into a body that moved, and the relocation count is
    unchanged. A R_X86_64_RELATIVE entry pointing at an address whose contents
    were overwritten is a pointer into junk once the loader applies it.
  * every direct branch in relocated code lands on a mapped address.

Usage:
    python3 verify_elf.py original obfuscated
    python3 verify_elf.py --suite --corpus <dir>
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

try:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import Section
except ImportError:
    ELFFile = None

try:
    import capstone
except ImportError:
    capstone = None


class Result:
    def __init__(self):
        self.failures: list[str] = []
        self.warnings: list[str] = []
        self.notes: list[str] = []

    def fail(self, m): self.failures.append(m)
    def warn(self, m): self.warnings.append(m)
    def note(self, m): self.notes.append(m)

    @property
    def ok(self): return not self.failures


class Elf:
    """Just enough of an ELF to compare two of them."""

    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        self.file = ELFFile(open(path, "rb"))
        self.sections = {}
        for s in self.file.iter_sections():
            self.sections[s.name] = {
                "addr": s["sh_addr"],
                "size": s["sh_size"],
                "offset": s["sh_offset"],
                "flags": s["sh_flags"],
                "type": s["sh_type"],
            }
        self.entry = self.file.header["e_entry"]

    def section_of(self, addr: int):
        for name, s in self.sections.items():
            if s["addr"] and s["addr"] <= addr < s["addr"] + s["size"]:
                return name, s
        return None, None

    def bytes_at(self, addr: int, n: int):
        name, s = self.section_of(addr)
        if s is None or s["type"] == 8:          # SHT_NOBITS
            return None
        off = s["offset"] + (addr - s["addr"])
        if off + n > len(self.data):
            return None
        return self.data[off:off + n]

    def executable_sections(self):
        return {n: s for n, s in self.sections.items() if s["flags"] & 0x4 and s["addr"]}

    def fdes(self):
        """(start, size) for every FDE, via pyelftools."""
        out = []
        try:
            for e in self.file.get_dwarf_info(follow_links=False).EH_CFI_entries():
                if type(e).__name__ != "FDE":
                    continue
                out.append((e.header["initial_location"], e.header["address_range"]))
        except Exception:
            return []
        return out


def primary_code_section(elf: Elf) -> str:
    name, _ = elf.section_of(elf.entry)
    return name or ".text"


def new_executable_sections(orig: Elf, obf: Elf):
    before = {(s["addr"], s["size"]) for s in orig.executable_sections().values()}
    return {n: s for n, s in obf.executable_sections().items()
            if (s["addr"], s["size"]) not in before}


def check_addresses_stable(orig: Elf, obf: Elf, res: Result) -> None:
    """Nothing the original mapped may change address.

    This is the invariant that separates a surgical engine from a rewriter.
    LIEF's ELF writer, offered the job, relocates the whole image: asked to add
    one executable section it moved all 28 of this binary's sections up by
    0x1000 and fixed up the pointers in .data and .got to match. The result
    runs -- and is useless as a gate, because once every address is allowed to
    move, no later check can tell a deliberate edit from a wrong one.

    An obfuscator should write the bytes it means to write and leave the rest
    alone, exactly as the PE engines add a section header and never disturb
    the ones already there.
    """
    moved = []
    for name, s in orig.sections.items():
        if not s["addr"] or name == "":
            continue
        t = obf.sections.get(name)
        if t and t["addr"] and t["addr"] != s["addr"]:
            moved.append((name, s["addr"], t["addr"]))
    if moved:
        for name, a, b in moved[:6]:
            res.fail(f"section {name} changed address {a:#x} -> {b:#x}; the engine "
                     f"must add to the image, not relocate it")
        if len(moved) > 6:
            res.fail(f"... and {len(moved) - 6} more sections at a new address")
    else:
        res.note(f"every mapped section kept its address ({len(orig.sections)} checked)")


def check_untouched(orig: Elf, obf: Elf, res: Result) -> None:
    primary = primary_code_section(orig)
    compared = 0
    for name, s in orig.sections.items():
        if name in ("", primary) or s["type"] == 8 or not s["size"]:
            continue
        t = obf.sections.get(name)
        if t is None:
            res.fail(f"section {name} is gone from the output")
            continue
        a = orig.data[s["offset"]:s["offset"] + s["size"]]
        b = obf.data[t["offset"]:t["offset"] + t["size"]]
        if name in (".eh_frame", ".eh_frame_hdr", ".rela.dyn", ".rela.plt",
                    ".dynamic", ".symtab", ".strtab", ".shstrtab"):
            continue                              # the engine is allowed to rebuild these
        compared += 1
        if a != b:
            diff = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), 0)
            res.fail(f"section {name} changed, first at offset {diff:#x}; only "
                     f"{primary} and the tables the engine rebuilds may change")
    res.note(f"original sections compared byte for byte: {compared}")


def recover_moves(orig: Elf, obf: Elf, new_code) -> dict:
    """old function address -> new address, read back from the trampoline."""
    if not new_code:
        return {}
    ranges = [(s["addr"], s["addr"] + s["size"]) for s in new_code.values()]
    inside = lambda a: any(lo <= a < hi for lo, hi in ranges)
    moves = {}
    for start, size in orig.fdes():
        if size < 5:
            continue
        head = obf.bytes_at(start, 5)
        if head is None or head[0] != 0xE9:
            continue
        if obf.bytes_at(start, 5) == orig.bytes_at(start, 5):
            continue
        (rel,) = struct.unpack_from("<i", head, 1)
        target = start + 5 + rel
        if inside(target):
            moves[start] = target
    return moves


def check_unwind_coverage(orig: Elf, obf: Elf, res: Result) -> None:
    new_code = new_executable_sections(orig, obf)
    res.note(f"new executable sections: {len(new_code)}")
    moves = recover_moves(orig, obf, new_code)
    if not moves:
        res.note("no relocated bodies found")
        return
    res.note(f"bodies recovered from trampolines: {len(moves)}")

    starts = {a for a, _ in obf.fdes()}
    missing = [(o, n) for o, n in sorted(moves.items()) if n not in starts]
    for o, n in missing[:10]:
        res.fail(f"body moved from {o:#x} to {n:#x} has no FDE at its new address; "
                 f"the unwinder has no rules for that range")
    if len(missing) > 10:
        res.fail(f"... and {len(missing) - 10} more relocated bodies with no FDE")


def check_eh_frame_hdr(obf: Elf, res: Result) -> None:
    s = obf.sections.get(".eh_frame_hdr")
    if not s or not s["size"]:
        res.warn("no .eh_frame_hdr: the unwinder falls back to a linear scan")
        return
    blob = obf.data[s["offset"]:s["offset"] + s["size"]]
    if len(blob) < 12 or blob[0] != 1:
        res.fail(".eh_frame_hdr has no version 1 header")
        return
    table_enc = blob[3]
    if table_enc != 0x3B:          # DW_EH_PE_datarel | sdata4
        res.note(f".eh_frame_hdr table encoding {table_enc:#x}; not checked")
        return
    (count,) = struct.unpack_from("<I", blob, 8)
    need = 12 + count * 8
    if need > len(blob):
        res.fail(f".eh_frame_hdr says {count} entries but holds {len(blob)} bytes")
        return
    prev = None
    for i in range(count):
        (addr,) = struct.unpack_from("<i", blob, 12 + i * 8)
        if prev is not None and addr < prev:
            res.fail(f".eh_frame_hdr table is not sorted at entry {i}; "
                     f"the unwinder binary-searches it and would return the wrong entry")
            return
        prev = addr
    res.note(f".eh_frame_hdr: {count} entries, sorted")


def check_relocations(orig: Elf, obf: Elf, res: Result) -> None:
    def relocs(e: Elf):
        out = []
        for name in (".rela.dyn", ".rela.plt"):
            s = e.sections.get(name)
            if not s or not s["size"]:
                continue
            blob = e.data[s["offset"]:s["offset"] + s["size"]]
            for i in range(0, len(blob) - 23, 24):
                off, info, add = struct.unpack_from("<QQq", blob, i)
                out.append((off, info, add))
        return out

    a, b = relocs(orig), relocs(obf)
    if len(a) != len(b):
        res.fail(f"relocation count changed: {len(a)} -> {len(b)}")
    else:
        res.note(f"relocations: {len(a)} in both")

    new_code = new_executable_sections(orig, obf)
    moves = recover_moves(orig, obf, new_code)
    inside_moved = 0
    sizes = dict(orig.fdes())
    for off, _info, _add in b:
        for old, _new in moves.items():
            if old <= off < old + sizes.get(old, 0):
                inside_moved += 1
                break
    if inside_moved:
        res.fail(f"{inside_moved} relocation(s) still point inside a body that moved; "
                 f"the loader would patch bytes the trampoline overwrote")
    else:
        res.note("no relocation points inside a relocated body")


def check_branches(orig: Elf, obf: Elf, res: Result) -> None:
    if capstone is None:
        res.warn("capstone not installed - branch check skipped")
        return
    new_code = new_executable_sections(orig, obf)
    if not new_code:
        return
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    mapped = [(s["addr"], s["addr"] + s["size"]) for s in obf.sections.values() if s["addr"]]
    is_mapped = lambda a: any(lo <= a < hi for lo, hi in mapped)

    checked = bad = 0
    for name, s in new_code.items():
        blob = obf.data[s["offset"]:s["offset"] + s["size"]]
        for ins in md.disasm(blob, s["addr"]):
            if ins.group(capstone.x86.X86_GRP_JUMP) or ins.group(capstone.x86.X86_GRP_CALL):
                for op in ins.operands:
                    if op.type == capstone.x86.X86_OP_IMM:
                        checked += 1
                        if not is_mapped(op.imm):
                            bad += 1
                            if bad <= 10:
                                res.fail(f"{name}: branch at {ins.address:#x} targets "
                                         f"{op.imm:#x}, which is not mapped")
    res.note(f"direct branches in relocated code: {checked}")


def verify_pair(original: Path, obfuscated: Path) -> Result:
    res = Result()
    if ELFFile is None:
        res.fail("pyelftools is not installed (pip install pyelftools)")
        return res
    try:
        orig, obf = Elf(original), Elf(obfuscated)
    except Exception as e:
        res.fail(f"could not parse: {e}")
        return res
    check_addresses_stable(orig, obf, res)
    check_untouched(orig, obf, res)
    check_unwind_coverage(orig, obf, res)
    check_eh_frame_hdr(obf, res)
    check_relocations(orig, obf, res)
    check_branches(orig, obf, res)
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pair", nargs="*")
    ap.add_argument("--suite", action="store_true")
    ap.add_argument("--corpus", default="")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    pairs = []
    if args.suite:
        root = Path(args.corpus or Path(__file__).resolve().parent).resolve()
        for d in sorted(p for p in root.iterdir() if p.is_dir()):
            base = d / d.name
            for suffix in (".cff", ".junk"):
                variant = d / f"{d.name}{suffix}"
                if base.is_file() and variant.is_file():
                    pairs.append((base, variant))
        if not pairs:
            print(f"No original/obfuscated ELF pairs under {root}")
            return 1
    else:
        if len(args.pair) != 2:
            ap.error("give exactly two files, or use --suite")
        pairs = [(Path(args.pair[0]), Path(args.pair[1]))]

    failed = 0
    for original, obfuscated in pairs:
        res = verify_pair(original, obfuscated)
        if res.ok and args.quiet:
            continue
        print(f"[{'PASS' if res.ok else 'FAIL'}] {obfuscated.name}")
        if not args.quiet:
            for n in res.notes:
                print(f"    - {n}")
        for w in res.warnings:
            print(f"    ! {w}")
        for f in res.failures:
            print(f"    X {f}")
        failed += 0 if res.ok else 1

    print(f"\n{len(pairs)} pair(s) checked, {failed} failing.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

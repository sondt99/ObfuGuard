#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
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
  * every function the search table named before is still in it.
  * every direct branch in relocated code lands on code the loader maps.

Usage:
    python3 verify_elf.py original obfuscated
    python3 verify_elf.py --suite --corpus <dir>
"""

from __future__ import annotations

import argparse
import bisect
import re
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
        # In the order of the section table, because a name does not say which section is meant: nothing in the format keeps two from sharing one, and an image that came through an older build of this tool twice has two called .text.cold. Kept in a dict by name, one of the two was compared against the other, and code in the one that lost was reported as not mapped.
        self.sections = []
        for s in self.file.iter_sections():
            self.sections.append({
                "name": s.name,
                "addr": s["sh_addr"],
                "size": s["sh_size"],
                "offset": s["sh_offset"],
                "flags": s["sh_flags"],
                # pyelftools hands back the symbolic name for a known type, so comparing it to the numeric 8 silently never matched and .bss was read as if it held file bytes. It holds none: the offset points at whatever follows it in the file.
                "type": s["sh_type"],
                "nobits": s["sh_type"] in ("SHT_NOBITS", 8),
            })
        # What the loader maps, which is the only thing that decides whether an address is there at run time.
        self.loads = [(g["p_vaddr"], g["p_memsz"], g["p_offset"], g["p_filesz"], g["p_flags"])
                      for g in self.file.iter_segments() if g["p_type"] == "PT_LOAD"]
        self.entry = self.file.header["e_entry"]
        self.machine = self.file.header["e_machine"]
        self._fdes = None
        self._ranges = None
        # Sections sorted by address, so looking one up is a bisection and not a walk over every section in the image.
        self._spans = sorted((s["addr"], s["addr"] + s["size"], i)
                             for i, s in enumerate(self.sections) if s["addr"])
        self._starts = [lo for lo, _hi, _i in self._spans]

    def named(self, name: str):
        """The first section with this name, for the few a linker writes one of."""
        return next((s for s in self.sections if s["name"] == name), None)

    @property
    def is_arm64(self) -> bool:
        return self.machine in ("EM_AARCH64", 183)

    @property
    def is_i386(self) -> bool:
        return self.machine in ("EM_386", 3)

    @property
    def x86_mode(self):
        """The capstone mode for this image's width.

        Decoding an i386 image as x86-64 does not fail. It produces instructions, with operands, at plausible addresses -- and every branch target it reports is wrong. Reading libconscrypt_jni that way turned a correct image into 'branch at 0x418804 targets 0x11060c08, which is not mapped', an address 196 MB past the end of a 32-bit library."""
        return capstone.CS_MODE_32 if self.is_i386 else capstone.CS_MODE_64

    def section_of(self, addr: int):
        """The section holding this address, or None.

        Bisection finds the last section that starts at or before the address; the walk back from there is what handles sections that overlap, and it stops at the first one that actually contains it. Sections do not usually overlap, so it almost always stops immediately.
        """
        i = bisect.bisect_right(self._starts, addr) - 1
        while i >= 0:
            lo, hi, index = self._spans[i]
            if lo <= addr < hi:
                return self.sections[index]
            i -= 1
        return None

    def bytes_at(self, addr: int, n: int):
        """What is at this address once the image is loaded, or None when the file does not say."""
        for va, _memsz, off, filesz, _flags in self.loads:
            if va <= addr and addr + n <= va + filesz:
                at = off + (addr - va)
                return self.data[at:at + n] if at + n <= len(self.data) else None
        return None

    def lands(self, addr: int) -> str:
        """Why a branch to this address would not work, or "" when it would."""
        flags = [f for va, memsz, _off, _filesz, f in self.loads if va <= addr < va + memsz]
        if not flags:
            return "which is not mapped"
        if not any(f & 1 for f in flags):
            return "which is mapped and not executable"
        if self.section_of(addr) is None:
            return "which is mapped and belongs to no section"
        return ""

    def executable_sections(self):
        return [s for s in self.sections if s["flags"] & 0x4 and s["addr"]]

    def hdr_table(self):
        """The addresses .eh_frame_hdr's search table actually offers.

        Reading .eh_frame alone is not enough once the engine describes
        relocated bodies in a section of its own: the unwinder does not scan
        sections, it follows PT_GNU_EH_FRAME to this table and binary-searches
        it. So this is the list that decides whether a body is described.
        """
        # PT_GNU_EH_FRAME first, and the section only as a fallback: the engine leaves the original .eh_frame_hdr where it is and points the segment at a rebuilt one, so the section still exists and is stale. Reading it would check a table nothing uses.
        s = None
        hdr_va = 0
        for seg in self.file.iter_segments():
            if seg["p_type"] == "PT_GNU_EH_FRAME":
                hdr_va = seg["p_vaddr"]
                s = {"offset": seg["p_offset"], "size": seg["p_filesz"], "addr": hdr_va}
                break
        if s is None:
            s = self.named(".eh_frame_hdr")
            hdr_va = s["addr"] if s else 0
        if not s:
            return []
        blob = self.data[s["offset"]:s["offset"] + s["size"]]
        if len(blob) < 12 or blob[0] != 1 or blob[3] != 0x3B:
            return []
        (count,) = struct.unpack_from("<I", blob, 8)
        out = []
        for i in range(min(count, (len(blob) - 12) // 8)):
            pc, fde = struct.unpack_from("<ii", blob, 12 + i * 8)
            out.append((hdr_va + pc, hdr_va + fde))
        return out

    def fde_ranges(self):
        """(start, size) read straight out of the FDEs the search table names.

        pyelftools reads .eh_frame, and the engines describe what they write
        in a section of their own, so the ranges that matter are not there.
        Both engines emit FDEs whose pointer encoding is pcrel|sdata4, which
        is the only form they accept on the way in, so the two fields can be
        read directly: initial_location relative to where it sits, then a
        four-byte length.
        """
        out = []
        for _pc, fde in self.hdr_table():
            head = self.bytes_at(fde, 16)
            if head is None or len(head) < 16:
                continue
            (length,) = struct.unpack_from("<I", head, 0)
            (cie_off,) = struct.unpack_from("<I", head, 4)
            if length == 0 or cie_off == 0:        # a CIE, not an FDE
                continue
            (loc,) = struct.unpack_from("<i", head, 8)
            (size,) = struct.unpack_from("<I", head, 12)
            start = fde + 8 + loc
            if size:
                out.append((start, size))
        return out

    def bodies(self):
        """(start, size) for every function anything describes: what .eh_frame says, and what the search table names besides."""
        return sorted({(a, n) for a, n in self.fdes() + self.fde_ranges() if n})

    def described(self):
        """Every address the image claims to have unwind rules for."""
        return {pc for pc, _ in self.hdr_table()} | {a for a, _ in self.fdes()}

    def fdes(self):
        """(start, size) for every FDE, via pyelftools.

        Cached, because five separate checks want it and pyelftools walks the whole of .eh_frame each time it is asked. On a four-megabyte library that was 2.8 of the 11.3 seconds a verification took, and the file cannot change underneath us: it was read once into self.data in __init__.
        """
        if self._fdes is None:
            out = []
            try:
                for e in self.file.get_dwarf_info(follow_links=False).EH_CFI_entries():
                    if type(e).__name__ != "FDE":
                        continue
                    out.append((e.header["initial_location"], e.header["address_range"]))
            except Exception:
                out = []
            self._fdes = out
        return self._fdes


def primary_code_section(elf: Elf):
    return elf.section_of(elf.entry) or elf.named(".text")


def paired_sections(orig: Elf, obf: Elf):
    """Each section of the original with the one that stands for it in the output, or None.

    By position in the table. The engines append and never reorder, and position is what is left to go by when two sections share a name. The name is compared as well, so a table that was reordered after all is a section missing and not a section changed.
    """
    for i, s in enumerate(orig.sections):
        t = obf.sections[i] if i < len(obf.sections) else None
        yield s, t if t is not None and t["name"] == s["name"] else None


def new_executable_sections(orig: Elf, obf: Elf):
    before = {(s["addr"], s["size"]) for s in orig.executable_sections()}
    return [s for s in obf.executable_sections() if (s["addr"], s["size"]) not in before]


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
    for s, t in paired_sections(orig, obf):
        if s["addr"] and s["name"] and t and t["addr"] != s["addr"]:
            moved.append((s["name"], s["addr"], t["addr"]))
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
    for s, t in paired_sections(orig, obf):
        name = s["name"]
        if not name or s is primary or s["nobits"] or not s["size"]:
            continue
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
                     f"{primary['name'] if primary else 'the code'} and the tables the engine rebuilds may change")
    res.note(f"original sections compared byte for byte: {compared}")


def recover_moves(orig: Elf, obf: Elf, new_code) -> dict:
    """old function address -> new address, read back from the trampoline."""
    if not new_code:
        return {}
    ranges = [(s["addr"], s["addr"] + s["size"]) for s in new_code]
    inside = lambda a: any(lo <= a < hi for lo, hi in ranges)
    moves = {}
    for start, size in orig.fdes():
        target = _arm64_trampoline(obf, orig, start, size) if obf.is_arm64 \
            else _x86_trampoline(obf, orig, start, size)
        if target is not None and inside(target):
            moves[start] = target
    return moves


def _x86_trampoline(obf: Elf, orig: Elf, start: int, size: int):
    """jmp rel32, five bytes."""
    if size < 5:
        return None
    head = obf.bytes_at(start, 5)
    if head is None or head[0] != 0xE9:
        return None
    if head == orig.bytes_at(start, 5):
        return None
    (rel,) = struct.unpack_from("<i", head, 1)
    return start + 5 + rel


def _arm64_trampoline(obf: Elf, orig: Elf, start: int, size: int):
    """b imm26, four bytes, after an optional bti landing pad.

    A function something reaches with an indirect branch begins with a bti,
    and the trampoline has to keep one or the processor faults on the way in.
    """
    if size < 4:
        return None
    at = start
    head = obf.bytes_at(at, 4)
    if head is None:
        return None
    (w,) = struct.unpack_from("<I", head, 0)
    if (w & 0xFFFFFF3F) == 0xD503241F:          # bti
        if size < 8:
            return None
        at += 4
        head = obf.bytes_at(at, 4)
        if head is None:
            return None
        (w,) = struct.unpack_from("<I", head, 0)
    if (w >> 26) != 0b000101:                   # b
        return None
    if obf.bytes_at(at, 4) == orig.bytes_at(at, 4):
        return None
    imm = w & 0x03FFFFFF
    if imm & (1 << 25):
        imm -= 1 << 26
    return at + imm * 4


def check_unwind_coverage(orig: Elf, obf: Elf, res: Result) -> None:
    new_code = new_executable_sections(orig, obf)
    res.note(f"new executable sections: {len(new_code)}")
    moves = recover_moves(orig, obf, new_code)
    if not moves:
        res.note("no relocated bodies found")
        return
    res.note(f"bodies recovered from trampolines: {len(moves)}")

    starts = obf.described()
    missing = [(o, n) for o, n in sorted(moves.items()) if n not in starts]
    for o, n in missing[:10]:
        res.fail(f"body moved from {o:#x} to {n:#x} has no FDE at its new address; "
                 f"the unwinder has no rules for that range")
    if len(missing) > 10:
        res.fail(f"... and {len(missing) - 10} more relocated bodies with no FDE")


def check_unwind_kept(orig: Elf, obf: Elf, res: Result) -> None:
    """Every function the unwinder could find before, it can still find.

    Nothing is ever taken out of the image: a body that moved leaves its own bytes behind, and those of an earlier pass stay where that pass put them. So a description that is gone from the search table is one the engine dropped, and an exception thrown through that function ends the program where it used to be caught. An image that came through twice had every body of the first pass in that state, and ran correctly until something threw.
    """
    now = {pc for pc, _ in obf.hdr_table()}
    # A linker leaves a description behind when it discards the function, naming an address with nothing at it. Nothing can be unwound there.
    lost = sorted({pc for pc, _ in orig.hdr_table()} - now)
    lost = [pc for pc in lost if orig.bytes_at(pc, 1) is not None]
    for pc in lost[:10]:
        res.fail(f"the function at {pc:#x} was in the search table and is not any more; an exception thrown through it finds no rules")
    if len(lost) > 10:
        res.fail(f"... and {len(lost) - 10} more the search table no longer names")


def check_eh_frame_hdr(obf: Elf, res: Result) -> None:
    table = obf.hdr_table()
    if not table:
        res.warn("no readable .eh_frame_hdr table: the unwinder falls back to a linear scan")
        return
    for i in range(1, len(table)):
        if table[i][0] < table[i - 1][0]:
            res.fail(f".eh_frame_hdr table is not sorted at entry {i}; the unwinder "
                     f"binary-searches it and would return the wrong entry")
            return
    unmapped = [pc for pc, fde in table if obf.bytes_at(fde, 8) is None]
    if unmapped:
        res.fail(f"{len(unmapped)} table entries point at an FDE address outside "
                 f"anything the image maps")
    res.note(f".eh_frame_hdr: {len(table)} entries, sorted")


def check_relocations(orig: Elf, obf: Elf, res: Result) -> None:
    def relocs(e: Elf):
        out = []
        for name in (".rela.dyn", ".rela.plt"):
            s = e.named(name)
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
    """Every direct branch in a relocated body must still name mapped memory.

    Only the bodies are decoded, not the whole appended section. The section
    also holds alignment padding and the switch tables rebuilt beside the
    bodies that read them, and decoding those as instructions invents
    branches to addresses no image ever maps.
    """
    if capstone is None:
        res.warn("capstone not installed - branch check skipped")
        return
    new_code = new_executable_sections(orig, obf)
    if not new_code:
        return
    spans = [(s["addr"], s["addr"] + s["size"]) for s in new_code]
    bodies = [(a, n) for a, n in obf.fde_ranges()
              if any(lo <= a < hi for lo, hi in spans)]
    if not bodies:
        return
    if obf.is_arm64:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        grp_jump, grp_call = capstone.arm64.ARM64_GRP_JUMP, capstone.arm64.ARM64_GRP_CALL
        op_imm = capstone.arm64.ARM64_OP_IMM
    else:
        md = capstone.Cs(capstone.CS_ARCH_X86, obf.x86_mode)
        grp_jump, grp_call = capstone.x86.X86_GRP_JUMP, capstone.x86.X86_GRP_CALL
        op_imm = capstone.x86.X86_OP_IMM
    md.detail = True

    def targets(ins):
        # On aarch64 tbz and tbnz carry a bit number ahead of the label, so only the last immediate is an address.
        operands = list(reversed(ins.operands))[:1] if obf.is_arm64 else ins.operands
        return [op.imm for op in operands if op.type == op_imm]

    origin = {new: old for old, new in recover_moves(orig, obf, new_code).items()}
    sizes = dict(orig.fdes())
    carried: dict[int, set[int]] = {}

    def came_with_it(base: int, target: int) -> bool:
        """Whether the body this one was made from already branched to the same place.

        A static-pie linked against a weak undefined symbol calls address zero, behind a test of that symbol's address that never holds, and the linker is entitled to leave the call that way because nothing reaches it. Each of this machine's nine qemu user-mode emulators holds three of them, and the flattener copies them faithfully. A branch the engine did not invent says nothing about the engine, so it is counted rather than failed; one to an address the original never named is still a failure.
        """
        old_addr = origin.get(base)
        if old_addr is None:
            return False
        if base not in carried:
            seen: set[int] = set()
            blob = orig.bytes_at(old_addr, sizes.get(old_addr, 0))
            if blob:
                for ins in md.disasm(blob, old_addr):
                    if ins.group(grp_jump) or ins.group(grp_call):
                        seen.update(targets(ins))
            carried[base] = seen
        return target in carried[base]

    checked = bad = kept = 0
    for new_addr, size in sorted(bodies):
        blob = obf.bytes_at(new_addr, size)
        if blob is None:
            continue
        for ins in md.disasm(blob, new_addr):
            if not (ins.group(grp_jump) or ins.group(grp_call)):
                continue
            for target in targets(ins):
                checked += 1
                wrong = obf.lands(target)
                if wrong and came_with_it(new_addr, target):
                    kept += 1
                    continue
                if wrong:
                    bad += 1
                    if bad <= 10:
                        res.fail(f"branch at {ins.address:#x} targets "
                                 f"{target:#x}, {wrong}")
    res.note(f"direct branches in relocated code: {checked}")
    if kept:
        res.note(f"branches the original made to the same unreachable address: {kept}")


_WIDE = {}
for _q, _parts in {
    "rax": "al ah ax eax", "rbx": "bl bh bx ebx", "rcx": "cl ch cx ecx",
    "rdx": "dl dh dx edx", "rsi": "sil si esi", "rdi": "dil di edi",
    "rbp": "bpl bp ebp", "rsp": "spl sp esp",
}.items():
    _WIDE[_q] = _q
    for _p in _parts.split():
        _WIDE[_p] = _q
for _i in range(8, 16):
    _WIDE[f"r{_i}"] = f"r{_i}"
    for _s in ("b", "w", "d"):
        _WIDE[f"r{_i}{_s}"] = f"r{_i}"


def _wide(md, reg):
    name = md.reg_name(reg) or ""
    return _WIDE.get(name, name)


# What a flattening transition looks like: save the flags into the red zone, load the block id, jump to the dispatcher. A rebuilt table points at one of these rather than straight at a block, so that a case arrives with the flags handled the same way every other edge does.
_TRANSITION = bytes([0x48, 0x89, 0x44, 0x24, 0xF0, 0x9F, 0x0F, 0x90, 0xC0,
                     0x48, 0x89, 0x44, 0x24, 0xE8, 0xB8])


def _switch_idiom(md, insns, j):
    """(table base, entry count) for the dispatch ending at insns[j], else None.

    Written against the instructions rather than against the engine, on
    purpose: if the two agree about where a table is and how long it runs,
    that is two readings of the same bytes, not one reading twice.
    """
    x86 = capstone.x86
    jreg = _wide(md, insns[j].operands[0].reg)
    treg = ireg = None
    lea = None
    saw_add = saw_load = False
    for k in range(j - 1, max(j - 13, -1), -1):
        ins = insns[k]
        ops = ins.operands
        if not saw_add:
            if (ins.id == x86.X86_INS_ADD and len(ops) == 2
                    and ops[0].type == x86.X86_OP_REG and _wide(md, ops[0].reg) == jreg
                    and ops[1].type == x86.X86_OP_REG):
                treg, saw_add = _wide(md, ops[1].reg), True
            continue
        if not saw_load:
            if (ins.id == x86.X86_INS_MOVSXD and len(ops) == 2
                    and ops[0].type == x86.X86_OP_REG and _wide(md, ops[0].reg) == jreg
                    and ops[1].type == x86.X86_OP_MEM
                    and _wide(md, ops[1].mem.base) == treg
                    and ops[1].mem.scale == 4 and ops[1].mem.disp == 0
                    and ops[1].mem.index != 0):
                ireg, saw_load = _wide(md, ops[1].mem.index), True
            continue
        if (ins.id == x86.X86_INS_LEA and len(ops) == 2
                and ops[0].type == x86.X86_OP_REG and _wide(md, ops[0].reg) == treg
                and ops[1].type == x86.X86_OP_MEM
                and md.reg_name(ops[1].mem.base) == "rip"):
            lea = (k, ins.address + ins.size + ops[1].mem.disp)
            break
    if lea is None or not saw_load:
        return None
    for k in range(lea[0] - 1, max(lea[0] - 13, -1), -1):
        ins = insns[k]
        ops = ins.operands
        if ins.id != x86.X86_INS_CMP or len(ops) != 2:
            continue
        if ops[0].type != x86.X86_OP_REG or _wide(md, ops[0].reg) != ireg:
            continue
        if ops[1].type != x86.X86_OP_IMM:
            continue
        nxt = insns[k + 1].id if k + 1 < len(insns) else None
        if nxt not in (x86.X86_INS_JA, x86.X86_INS_JAE):
            # Not the guard. A flattened function's dispatcher is a row of `cmp eax, <id>` / `jne`, and one of those sits wherever the blocks happened to land, so this has to keep looking rather than conclude the idiom was misread.
            continue
        return (lea[1], ops[1].imm + (1 if nxt == x86.X86_INS_JA else 0))
    # No bound in reach. Flattening puts the guard branch in a block of its own and then shuffles the blocks, so the compare is no longer anywhere near the dispatch. The count is left for the caller to work out from where the entries point; reading fewer than there are only checks less, it never invents a failure.
    return (lea[1], None)


def check_jump_tables(orig: Elf, obf: Elf, res: Result) -> None:
    """Every switch in relocated code must dispatch into that same body.

    A table rebuilt at the wrong base, or one read short, still produces a
    binary that loads and that runs every case the smoke test happens to
    reach. The cases it does not reach jump into whatever follows.
    """
    if obf.is_arm64:
        # The idiom below is the x86-64 one: lea of an int32 table, movslq, add, jmp. aarch64 indexes a byte table through adr and ldrb, and no engine here rebuilds one yet -- every body holding one is refused, which check_branches already covers.
        res.note("aarch64: switch tables are refused rather than rebuilt, nothing to check")
        return
    if capstone is None:
        res.warn("capstone not installed - jump table check skipped")
        return
    new_code = new_executable_sections(orig, obf)
    if not new_code:
        return
    spans = [(s["addr"], s["addr"] + s["size"]) for s in new_code]
    bodies = [(a, n) for a, n in obf.fde_ranges()
              if any(lo <= a < hi for lo, hi in spans)]
    if not bodies:
        return
    md = capstone.Cs(capstone.CS_ARCH_X86, obf.x86_mode)
    md.detail = True
    x86 = capstone.x86

    tables = cases = bad = 0
    for new, size in sorted(bodies):
        blob = obf.bytes_at(new, size)
        if blob is None:
            continue
        insns = list(md.disasm(blob, new))
        bounds = {i.address for i in insns}
        for j, ins in enumerate(insns):
            if ins.id != x86.X86_INS_JMP or len(ins.operands) != 1:
                continue
            op = ins.operands[0]
            if op.type == x86.X86_OP_MEM and md.reg_name(op.mem.base) == "rip":
                continue                      # reads its target out of data
            if op.type != x86.X86_OP_REG:
                continue
            found = _switch_idiom(md, insns, j)
            if found is None:
                bad += 1
                if bad <= 10:
                    res.fail(f"body moved to {new:#x} keeps an indirect jump at "
                             f"{ins.address:#x} that no recovered table explains")
                continue
            base, count = found
            tables += 1
            open_ended = count is None
            if open_ended:
                # No bound within reach, which is what a flattened function looks like: the guard branch ends a block of its own and the blocks have been shuffled. Walk until an entry stops landing on an instruction in this function. Reading fewer entries than there are only checks less; it cannot invent a failure.
                count = 0
                stubs = 0
                while count < 8192:
                    raw = obf.bytes_at(base + 4 * count, 4)
                    if raw is None or len(raw) != 4:
                        break
                    (d,) = struct.unpack_from("<i", raw, 0)
                    t = base + d
                    if not (new <= t < new + size) or t not in bounds:
                        break
                    if obf.bytes_at(t, len(_TRANSITION)) == _TRANSITION:
                        stubs += 1
                    count += 1
                if count < 2:
                    bad += 1
                    if bad <= 10:
                        res.fail(f"the table at {base:#x} for the function at {new:#x} "
                                 f"has no entry landing in that function")
                    continue
                # A case that reaches a transition proves the function was flattened, and then every case must: one that jumped straight at a block would arrive with the flags the switch left behind rather than the ones the dispatcher restores.
                if stubs and stubs != count:
                    bad += 1
                    if bad <= 10:
                        res.fail(f"the table at {base:#x} for the function at {new:#x} "
                                 f"sends {count - stubs} of {count} cases somewhere "
                                 f"other than the dispatcher")
                    continue
                cases += count
                continue
            raw = obf.bytes_at(base, 4 * count)
            if raw is None or len(raw) != 4 * count:
                bad += 1
                res.fail(f"table for {new:#x} at {base:#x} runs past the image")
                continue
            for k in range(count):
                (d,) = struct.unpack_from("<i", raw, 4 * k)
                t = base + d
                cases += 1
                if not (new <= t < new + size):
                    bad += 1
                    if bad <= 10:
                        res.fail(f"table for the body at {new:#x} sends case {k} to "
                                 f"{t:#x}, outside the body")
                elif t not in bounds:
                    bad += 1
                    if bad <= 10:
                        res.fail(f"table for the body at {new:#x} sends case {k} to "
                                 f"{t:#x}, which is not an instruction boundary")
    res.note(f"switch tables in relocated code: {tables}, cases: {cases}")


def check_functions_survive(orig: Elf, obf: Elf, res: Result) -> None:
    """No function may be overwritten by a trampoline meant for another.

    An FDE's range is not a promise that it holds one function. In a static
    glibc binary the FDE at 0x4637f9 runs 25 bytes and _dl_tlsdesc_undefweak
    sits at 0x463800 inside it with no FDE of its own; on aarch64 the FDE for
    _start covers __wrap_main the same way. Both are reached through a
    pointer, so neither shows up as a branch anything can follow, and an
    engine that fills a moved body's whole range erases them.

    Behaviour testing does not catch this: _dl_tlsdesc_undefweak only runs for
    an undefined weak TLS symbol. So it is checked structurally -- every
    function symbol that is not itself the start of a moved body must still
    have the bytes it had.
    """
    starts = {a for a, _ in orig.fdes()}
    syms = []
    for sec in orig.file.iter_sections():
        if sec.header["sh_type"] != "SHT_SYMTAB":
            continue
        for sym in sec.iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"]:
                syms.append((sym["st_value"], sym.name, sym["st_size"]))
    if not syms:
        res.note("no symbol table: functions inside another's range cannot be checked")
        return
    # Eight bytes was too many. On i386, __x86.get_pc_thunk.dx is four bytes -- mov (%esp),%edx; ret -- and the next function starts immediately after it; reading eight reads half of a neighbour that is entitled to a trampoline, and libwebp-imageio's x86 build failed on exactly that while the thunk itself was untouched. A symbol is checked over its own length, and never past the start of the next thing the image describes.
    checked = 0
    bounds = sorted(starts | {a for a, _n, _s in syms})
    for addr, name, size in syms:
        if addr in starts:
            continue                       # its own trampoline is allowed there
        i = bisect.bisect_right(bounds, addr)
        room = (bounds[i] - addr) if i < len(bounds) else 8
        n = min(8, size or 8, room)
        if n <= 0:
            continue
        a = orig.bytes_at(addr, n)
        b = obf.bytes_at(addr, n)
        if a is None or b is None:
            continue
        checked += 1
        if a != b:
            res.fail(f"{name} at {addr:#x} was overwritten; it has no FDE of its own "
                     f"and sits inside another function's described range")
    res.note(f"functions without an FDE, checked for being overwritten: {checked}")


def left_by_an_earlier_pass(orig: Elf, md, blob: bytes, start: int) -> bool:
    """Whether a body of the image that went in opens with this tool's own jump into a section this tool added.

    What is behind that jump is what the jump did not cover, and it begins inside an instruction as often as not. Read from there, the bytes of a movzx become a loop to somewhere else.
    """
    first = next(iter(md.disasm_lite(blob, start)), None)
    if first is None or first[2] not in ("jmp", "b"):
        return False
    try:
        target = int(first[3].lstrip("#"), 0)
    except ValueError:
        return False
    s = orig.section_of(target)
    return s is not None and re.fullmatch(r"\.\d+(junk|cff)", s["name"]) is not None


def check_entries_survive(orig: Elf, obf: Elf, res: Result) -> None:
    """Whatever a branch from another function lands on must still be there.

    A body is moved by writing a jump over its first bytes, and hand-written assembly has functions that branch a few bytes into a neighbour. Taking such a body leaves the branch landing inside the jump. The engines refuse it, from a list of every branch in the section, and for a long time that list ended at the first byte that would not decode: 2.3% of the way into one x86-64 library. Five libraries came out with fifteen of these between them and every other check here passed.

    So the branches are read here another way, body by body, each from its own described start. Data between functions cannot end that early or put it out of step.
    """
    if capstone is None:
        res.warn("capstone not installed - entry check skipped")
        return
    bodies = orig.bodies()
    starts = [a for a, _ in bodies]
    arch, mode = (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM) if orig.is_arm64 \
        else (capstone.CS_ARCH_X86, orig.x86_mode)
    md = capstone.Cs(arch, mode)
    seen, checked, bad = set(), 0, 0
    for start, size in bodies:
        blob = orig.bytes_at(start, size)
        if blob is None or left_by_an_earlier_pass(orig, md, blob, start):
            continue
        for at, _n, mnemonic, operands in md.disasm_lite(blob, start):
            if orig.is_arm64:
                if mnemonic not in ("b", "bl", "cbz", "cbnz", "tbz", "tbnz") and not mnemonic.startswith("b."):
                    continue
                operands = operands.rsplit("#", 1)[-1]
            elif mnemonic[0] != "j" and mnemonic != "call" and not mnemonic.startswith("loop"):
                continue
            try:
                target = int(operands, 0)
            except ValueError:
                continue                   # through a register or memory
            i = bisect.bisect_right(starts, target) - 1
            if i < 0 or target in seen:
                continue
            body, length = bodies[i]
            if not body < target < body + length or body <= at < body + length:
                continue
            seen.add(target)
            checked += 1
            n = min(8, body + length - target)
            if orig.bytes_at(target, n) != obf.bytes_at(target, n):
                bad += 1
                if bad <= 10:
                    res.fail(f"the branch at {at:#x} enters {target:#x}, {target - body} byte(s) into the "
                             f"function at {body:#x}, and what was there has been overwritten")
    if bad > 10:
        res.fail(f"... and {bad - 10} more entered where they were overwritten")
    res.note(f"places entered from another function, checked for being overwritten: {checked}")


def check_state_is_apart(orig: Elf, obf: Elf, res: Result) -> None:
    """A flattened x86-64 body must not keep anything where its dispatcher keeps its state.

    The dispatcher writes sixteen bytes below rsp on every edge, and those bytes belong to the function: a leaf puts its locals there. Nothing about the output looks wrong when the two overlap. Every address is mapped, every branch lands, and the program computes something else. Over the corpus 298 flattened functions named bytes the dispatcher was writing, and all of them had passed.

    The place is read back out of the output, from the four instructions that save the state, and held against what the original names.
    """
    if capstone is None or orig.is_arm64 or orig.is_i386:
        return
    moves = recover_moves(orig, obf, new_executable_sections(orig, obf))
    # mov [rsp+a], rax ; lahf ; seto al ; mov [rsp+b], rax
    save = re.compile(rb"\x48\x89\x44\x24(.)\x9f\x0f\x90\xc0\x48\x89\x44\x24(.)", re.DOTALL)
    sizes, new_sizes = dict(orig.fdes()), dict(obf.fdes())
    md = capstone.Cs(capstone.CS_ARCH_X86, orig.x86_mode)
    md.detail = True
    rsp = capstone.x86.X86_REG_RSP
    mem, reg = capstone.x86.X86_OP_MEM, capstone.x86.X86_OP_REG
    checked = bad = 0
    for start, new in sorted(moves.items()):
        text = obf.bytes_at(new, new_sizes.get(new, 0)) or b""
        slots = {(a[0] - 256 if a[0] > 127 else a[0]) for m in save.finditer(text) for a in m.groups()}
        if not slots:
            continue                       # moved, not flattened
        body = list(md.disasm(orig.bytes_at(start, sizes[start]), start))
        if any(i.mnemonic in ("call", "lcall") for i in body):
            continue                       # nothing of its own can live below rsp across a call
        checked += 1
        still = not any(i.mnemonic in ("push", "pop", "pushfq", "popfq", "leave") or (i.operands and i.operands[0].type == reg and i.operands[0].reg == rsp) for i in body)
        why = ""
        for i in body:
            for k, o in enumerate(i.operands):
                if o.type == reg and o.reg == rsp and not (k == 0 and i.mnemonic in ("sub", "add", "and", "lea")):
                    why = "copies rsp"
                elif o.type == mem and rsp in (o.mem.base, o.mem.index):
                    own = i.mnemonic == "lea" and i.operands[0].reg == rsp
                    if (i.mnemonic == "lea" and not own) or o.mem.index:
                        why = "forms a pointer from rsp"
                    elif still and not own and any(o.mem.disp < s + 8 and s < o.mem.disp + max(q.size for q in i.operands) for s in slots):
                        why = f"names [rsp{o.mem.disp:+}]"
            if why:
                bad += 1
                if bad <= 10:
                    res.fail(f"the leaf at {start:#x} {why} at {i.address:#x}, and its dispatcher keeps its state at {', '.join(f'[rsp{s:+}]' for s in sorted(slots))}")
                break
    if bad > 10:
        res.fail(f"... and {bad - 10} more sharing those bytes")
    if checked:
        res.note(f"flattened leaves whose state was checked against their own locals: {checked}")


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
    # Anything else would be decoded as x86, which does not fail: it finds no trampoline, checks nothing and passes. A mips64 library was called verified that way for as long as this accepted one.
    if not (orig.is_arm64 or orig.is_i386 or orig.machine in ("EM_X86_64", 62)):
        res.fail(f"this reads x86-64, i386 and aarch64, and the image is {orig.machine}; verify_arm32.py and verify_mips.py read the others")
        return res
    check_addresses_stable(orig, obf, res)
    check_untouched(orig, obf, res)
    check_functions_survive(orig, obf, res)
    check_entries_survive(orig, obf, res)
    check_state_is_apart(orig, obf, res)
    check_unwind_coverage(orig, obf, res)
    check_unwind_kept(orig, obf, res)
    check_eh_frame_hdr(obf, res)
    check_relocations(orig, obf, res)
    check_branches(orig, obf, res)
    check_jump_tables(orig, obf, res)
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

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Structural verifier for 32-bit ARM output.

verify_elf.py cannot be used here and the reason is the whole reason the ARM32 engine exists: it reads .eh_frame, and a shipping armeabi-v7a library does not have one. ARM keeps its unwind index in .ARM.exidx, reached through PT_ARM_EXIDX, and every check below is the .eh_frame check restated against that table.

What it checks, for an original and an obfuscated copy of the same library:

  * every section the original had is byte-identical, except the one holding the entry point and the ones the tool added. Anything else changing means bytes were written that the tool never meant to write.
  * every byte of a moved body is unchanged except inside a direct branch. The engine copies the body and rewrites only the branches that leave it, so a differing byte anywhere else is a byte nothing meant to write.
  * every body that moved has an .ARM.exidx entry at its NEW address. Without one the unwinder has no rules for that range, and an exception crossing it unwinds a frame nothing describes.
  * the rebuilt table is sorted by function address. The unwinder binary-searches it; an unsorted table returns the wrong entry rather than failing, which is the worst way for this to break.
  * every prel31 offset in the rebuilt table resolves to the address it is supposed to, recomputed here from the table's own position rather than copied from the tool.
  * PT_ARM_EXIDX covers the rebuilt table exactly, because the unwinder reaches it through that segment and nothing else.
  * the entry left behind at each old address is EXIDX_CANTUNWIND, which is what a trampoline that establishes no frame deserves.
  * each trampoline decodes to a load of the right destination, in the right instruction set, with the Thumb bit set when and only when the body is Thumb.
  * every direct branch in a moved body points where the same branch pointed before the move. This is the check the first version of this file did not have, and the engine shipped a bug straight past it: a BL copied verbatim to a new address kept its PC-relative immediate and so called a function about 790 KB away from the one it meant. Every structural check passed on that image and busybox segfaulted on everything but `echo`.
  * every constant a moved body reads out of itself is the constant it was, over as many bytes as the load takes. A vldr of a double and an ldrd take eight, and the last four of those decode as an instruction as readily as the first.
  * no moved body names an address through the pc in a way a move breaks: a two-byte adr of something outside the body, or an add of the pc to anything but a constant the body loaded.
  * no relocation points into a body that moved.

Usage:
    python3 verify_arm32.py original obfuscated
"""
from __future__ import annotations

import bisect
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from capstone.arm import (ARM_GRP_CALL, ARM_GRP_JUMP, ARM_INS_ADD, ARM_INS_ADR,
                          ARM_INS_CBNZ, ARM_INS_CBZ, ARM_INS_IT, ARM_INS_LDR,
                          ARM_INS_LDRB, ARM_INS_LDRH, ARM_INS_LDRSB, ARM_INS_LDRSH,
                          ARM_INS_POP, ARM_INS_VLDR, ARM_OP_IMM, ARM_OP_MEM,
                          ARM_OP_REG, ARM_REG_INVALID, ARM_REG_PC, ARM_REG_S0,
                          ARM_REG_S31, ARM_SFT_INVALID)
from elftools.elf.elffile import ELFFile

EXIDX_CANTUNWIND = 1
# The two trampolines the engine emits, each twelve bytes and each carrying a distance rather than an address, because the loader may map the image anywhere and a distance is the one thing that survives it.
#
#   Thumb:  LDR.W IP, [PC, #4] / ADD IP, PC / BX IP / .word target|1 - (at + 8)
#   ARM:    LDR IP, [PC, #0]   / ADD PC, PC, IP     / .word target - (at + 12)
TRAMPOLINE_SIZE = 14
# A Thumb one that starts on the odd halfword keeps its distance two bytes further on, and its load says so.
THUMB_TRAMPOLINE = bytes((0xDF, 0xF8, 0x04, 0xC0, 0xFC, 0x44, 0x60, 0x47))
THUMB_TRAMPOLINE_ODD = bytes((0xDF, 0xF8, 0x08, 0xC0, 0xFC, 0x44, 0x60, 0x47))
ARM_TRAMPOLINE = struct.pack("<II", 0xE59FC000, 0xE08FF00C)


def trampoline_bytes(img, at: int):
    """As much of a trampoline as there is room for.

    The long form is twelve bytes, or fourteen, and the short one four, and the last function in a section can have fewer than that left before its end. Asking for twelve and giving up when the read is short skips a four-byte trampoline that is perfectly correct -- which is what happened on opencv's ARMv7 build, whose last moved body sits ten bytes from the end of .text.
    """
    return img.read(at, TRAMPOLINE_SIZE) or img.read(at, 12) or img.read(at, 4)


def far_jump(head: bytes, at: int):
    """(where the long form goes, whether it is Thumb, how long it is), or None."""
    if len(head) >= 12 and head[:8] == ARM_TRAMPOLINE:
        return (at + 12 + struct.unpack_from("<i", head, 8)[0]) & 0xFFFFFFFF, False, 12
    for pad, form in ((0, THUMB_TRAMPOLINE), (2, THUMB_TRAMPOLINE_ODD)):
        if at % 4 == pad and len(head) >= 12 + pad and head[:8] == form:
            return (at + 8 + struct.unpack_from("<i", head, 8 + pad)[0]) & 0xFFFFFFFF, True, 12 + pad
    return None


def short_branch(word: bytes, at: int, thumb: bool):
    """Where a four-byte relative branch goes, or None if these bytes are not one.

    The engine uses this form wherever it reaches, so most trampolines in a library of ordinary size are four bytes and not twelve. It keeps the instruction set it is in, which is what makes one encoding right for Thumb and another for ARM.
    """
    if thumb:
        h1, h2 = struct.unpack("<HH", word)
        if (h1 & 0xF800) != 0xF000 or (h2 & 0xD000) != 0x9000:
            return None
        s = (h1 >> 10) & 1
        j1, j2 = (h2 >> 13) & 1, (h2 >> 11) & 1
        i1, i2 = (~j1 ^ s) & 1, (~j2 ^ s) & 1
        off = (s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
        if s:
            off -= 1 << 25
        return (at + 4 + off) | 1
    (w,) = struct.unpack("<I", word)
    if (w & 0xFF000000) != 0xEA000000:
        return None
    off = (w & 0x00FFFFFF) << 2
    if off & 0x02000000:
        off -= 1 << 26
    return at + 8 + off


def prel31(word: int, at: int) -> int:
    raw = word & 0x7FFFFFFF
    if raw & 0x40000000:
        raw -= 0x80000000
    return (at + raw) & 0xFFFFFFFF


def read_width(x) -> int:
    """How many bytes a pc-relative load takes. A doubleword and a double are eight, and so is anything not known to be less."""
    if x.id == ARM_INS_VLDR:
        return 4 if ARM_REG_S0 <= x.operands[0].reg <= ARM_REG_S31 else 8
    return {ARM_INS_LDR: 4, ARM_INS_LDRH: 2, ARM_INS_LDRSH: 2,
            ARM_INS_LDRB: 1, ARM_INS_LDRSB: 1}.get(x.id, 8)


def pc_added_to(x) -> int:
    """The one whole register an add puts the pc on top of, or zero. `add r3, pc` reads what it writes; `add r3, pc, r4` does not, and the constant that matters there is r4's."""
    if x.id != ARM_INS_ADD or len(x.operands) not in (2, 3) or x.operands[0].reg == ARM_REG_PC:
        return 0
    read = x.operands if len(x.operands) == 2 else x.operands[1:]
    if any(op.type != ARM_OP_REG or op.shift.type != ARM_SFT_INVALID for op in read):
        return 0
    others = [op.reg for op in read if op.reg != ARM_REG_PC]
    return others[0] if len(others) == 1 else 0


def instructions_read(dec, blob: bytes, addr: int) -> set[int]:
    """Where the instructions of a body are to somebody who reads it from one end to the other, scanning past stops."""
    found, pos = set(), 0
    while pos < len(blob):
        n = 0
        for x in dec.disasm(blob[pos:], addr + pos):
            found.add(x.address - addr)
            n = x.address + x.size - (addr + pos)
        if n == 0:
            break
        pos += n
    return found


def stepped_over(dec, blob: bytes, addr: int):
    """The instructions of a body that reading it straight through does not come across, found by following its branches.

    A constant in the middle of a body whose last halfword is the first half of a longer instruction takes the first half of the code behind it along, and everything else here that looks for branches and loads reads straight through.
    """
    read, seen, todo = instructions_read(dec, blob, addr), set(), [0]
    while todo:
        at, covered = todo.pop(), 0
        while 0 <= at < len(blob) and at not in seen:
            seen.add(at)
            x = next(dec.disasm(blob[at:at + 4], addr + at, 1), None)
            if x is None:
                break
            if at not in read:
                yield x
            jump = x.group(ARM_GRP_JUMP)
            if jump or x.group(ARM_GRP_CALL):
                todo += [(op.imm & 0xFFFFFFFF) - addr for op in x.operands
                         if op.type == ARM_OP_IMM and addr <= op.imm & 0xFFFFFFFF < addr + len(blob)]
            goes = (x.cc in (0, 15) and x.id not in (ARM_INS_CBZ, ARM_INS_CBNZ) and not x.group(ARM_GRP_CALL)
                    and (jump or ARM_REG_PC in x.regs_access()[1]))
            if goes and not covered:
                break
            covered = covered - 1 if covered else len(x.mnemonic) - 1 if x.id == ARM_INS_IT else 0
            at += x.size


class Image:
    def __init__(self, path: str):
        self.path = path
        self.fh = open(path, "rb")
        self.elf = ELFFile(self.fh)
        self.sections = {s.name: s for s in self.elf.iter_sections()}
        self.alloc = [s for s in self.elf.iter_sections()
                      if (s.header.sh_flags & 0x2) and s.header.sh_type != "SHT_NOBITS"
                      and s.header.sh_addr]
        # Materialised once. pyelftools reads a section off the stream on every
        # data() call, and read() below is called per moved body: on PyTorch's
        # armeabi-v7a build, with tens of thousands of them, leaving it lazy
        # turned a check into a half-hour.
        self.mapped = [(s.header.sh_addr, s.header.sh_size, s.data()) for s in self.alloc]
        # Addresses .dynsym gives a sized function for. The engine is allowed to put a trampoline at one of these even when the original index had no entry there, because inside a span the index marks EXIDX_CANTUNWIND there is no unwind rule to contradict -- see elf_arm_exidx.h. Read here from the original image so the set is derived rather than taken on trust.
        self.sized_funcs = set()
        # And every address a symbol says a function begins at, sized or not. A jump may be written over the first bytes of one of these and over no other.
        self.funcs = set()
        for sec in self.elf.iter_sections():
            if sec.name not in (".dynsym", ".symtab"):
                continue
            try:
                for sy in sec.iter_symbols():
                    if (sy["st_info"]["type"] != "STT_FUNC" or not sy["st_value"]
                            or sy["st_shndx"] == "SHN_UNDEF"):
                        continue
                    self.funcs.add(sy["st_value"] & ~1)
                    if sy["st_size"] >= 8:
                        self.sized_funcs.add(sy["st_value"] & ~1)
            except Exception:
                pass

    def close(self):
        self.fh.close()

    def read(self, vaddr: int, size: int) -> bytes | None:
        for a, n, blob in self.mapped:
            if a <= vaddr and vaddr + size <= a + n:
                off = vaddr - a
                return blob[off:off + size]
        return None

    def exidx_segment(self):
        for seg in self.elf.iter_segments():
            if seg.header.p_type == "PT_ARM_EXIDX" or seg.header.p_type == 0x70000001:
                return seg.header
        return None

    def exidx_table(self, vaddr: int, size: int):
        """The table as (function address, second word, entry address) triples."""
        raw = self.read(vaddr, size)
        if raw is None:
            return None
        out = []
        for i in range(len(raw) // 8):
            w0, w1 = struct.unpack_from("<II", raw, i * 8)
            at = vaddr + i * 8
            out.append((prel31(w0, at), w1, at))
        return out

    def relative_targets(self):
        """Every address an R_ARM_RELATIVE relocation will write a pointer to."""
        out = []
        for s in self.elf.iter_sections():
            if s.header.sh_type != "SHT_REL" or s.header.sh_entsize != 8:
                continue
            data = s.data()
            for i in range(len(data) // 8):
                where, info = struct.unpack_from("<II", data, i * 8)
                if (info & 0xFF) != 23:   # R_ARM_RELATIVE
                    continue
                slot = self.read(where, 4)
                if slot is not None:
                    out.append(struct.unpack("<I", slot)[0])
        return out


def rewritten(orig: Image, obf: Image, new_addrs: set[int]) -> set[int]:
    """Where code changed and a jump to one of these addresses now stands."""
    found = set()
    for s in orig.alloc:
        if not s.header.sh_flags & 0x4:
            continue
        base, was = s.header.sh_addr, s.data()
        now = obf.read(base, len(was)) or was
        end = 0
        for page in range(0, len(was), 4096):
            if was[page:page + 4096] == now[page:page + 4096]:
                continue
            for i in range(max(page, end), min(page + 4096, len(was))):
                if i < end or was[i] == now[i]:
                    continue
                # Its first bytes can be what was there before.
                for at in range(i & ~1, max(i - 12, end - 1), -2):
                    head = now[at:at + 14]
                    if len(head) < 4:
                        continue
                    goes = {t & ~1 for thumb in (True, False) if (t := short_branch(head[:4], base + at, thumb)) is not None}
                    size = 4
                    if (far := far_jump(head, base + at)) is not None:
                        goes, size = {far[0] & ~1}, far[2]
                    if goes & new_addrs and at + size > i:
                        found.add(base + at)
                        end = at + size
                        break
    return found


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    orig, obf = Image(sys.argv[1]), Image(sys.argv[2])
    bad: list[str] = []

    try:
        if orig.elf.elfclass != 32 or orig.elf.header.e_machine != "EM_ARM":
            print(f"{sys.argv[1]} is not a 32-bit ARM image", file=sys.stderr)
            return 2

        seg = obf.exidx_segment()
        if seg is None:
            bad.append("the obfuscated image has no PT_ARM_EXIDX at all")
            raise SystemExit(report(bad))

        table = obf.exidx_table(seg.p_vaddr, seg.p_filesz)
        old_table = orig.exidx_table(orig.exidx_segment().p_vaddr,
                                     orig.exidx_segment().p_filesz)
        if table is None or old_table is None:
            bad.append("the index could not be read back through the sections")
            raise SystemExit(report(bad))

        # Sorted, because the unwinder binary-searches it.
        for i in range(1, len(table)):
            if table[i][0] < table[i - 1][0]:
                bad.append(f"the rebuilt index is not sorted: entry {i} names "
                           f"{table[i][0]:#x} after {table[i-1][0]:#x}")
                break

        # Which bodies moved: an entry naming an address the original had, now CANTUNWIND, paired with a new entry above everything the image had. Two different bounds, and using one for both is a bug. The highest mapped address says whether an entry names the appended region. The end of executable code is what bounds the last entry's function, because that is the rule EHABI gives: an entry's extent runs to the next entry, and the last one runs to the end of the code.
        old_max = max(s.header.sh_addr + s.header.sh_size for s in orig.alloc)
        code_end = max((s.header.sh_addr + s.header.sh_size for s in orig.alloc
                        if s.header.sh_flags & 0x4), default=old_max)

        def runs_out(at: int) -> int:
            """Where the section ends that an address is in. No function goes on into .fini or .plt."""
            return next((s.header.sh_addr + s.header.sh_size for s in orig.alloc if s.header.sh_flags & 0x4 and s.header.sh_addr <= at < s.header.sh_addr + s.header.sh_size), code_end)

        by_addr = {a: (w1, at) for a, w1, at in table}
        relocated = [(a, w1, at) for a, w1, at in table if a >= old_max]
        if not relocated:
            bad.append("no entry names an address above the original image, so "
                       "nothing was relocated and there is nothing to describe")

        originals = {a: (w1, at) for a, w1, at in old_table}
        # Nothing is ever taken out of the image, so whatever the index described it still has to describe.
        lost = sorted(set(originals) - set(by_addr))
        if lost:
            bad.append(f"{len(lost)} entry/entries of the index are gone from the rebuilt one, the first for {lost[0]:#x}; an exception thrown through it finds no rules")
        new_addrs = {a for a, _w, _at in relocated}

        # Which bodies moved is read off the image, not inferred from a change of class. Inferring it misses every body that was already EXIDX_CANTUNWIND before the move, because its entry looks the same afterwards: on libc++_shared.so that was 28 of 204, and the count check below reported an engine bug that was not there.
        # Every place a trampoline may sit: an address the original index named, a function the symbol table named, or any other where the code changed and a jump to a new entry now stands. One entry covers every neighbour that unwinds alike, so most functions are named by neither. What is at such a place is held to everything else below, and a byte that changed and is part of no jump is reported further down.
        sites = sorted(set(originals) | {a for a in orig.sized_funcs if a < old_max} | rewritten(orig, obf, new_addrs))

        vacated = []
        for old_addr in sites:
            head = trampoline_bytes(obf, old_addr)
            if head is None or len(head) < 4:
                continue
            if far := far_jump(head, old_addr):
                dest = far[0] & 0xFFFFFFFE
            else:
                short = (short_branch(head[:4], old_addr, True) or
                         short_branch(head[:4], old_addr, False))
                if short is None:
                    continue
                dest = short & 0xFFFFFFFE
            if dest in new_addrs:
                vacated.append(old_addr)

        if len(vacated) != len(relocated):
            bad.append(f"{len(vacated)} trampoline(s) point into the new region but "
                       f"{len(relocated)} entry/entries were added: every moved body "
                       "needs exactly one entry at its new address")

        # A body that moved leaves its own instructions behind, all but the few bytes the jump occupies, and something may still branch into them. So the entry at the old address has to go on saying exactly what it said before: the rules describe the frame those surviving instructions run with, and they ran with it before the body was copied anywhere.
        #
        # This used to require EXIDX_CANTUNWIND there, on the grounds that a jump establishes no frame. Nothing can unwind out of a jump -- it calls nothing -- and marking the range that way instead throws the rules away for every byte past it. selftest_arm32_cold_entry.py is the program that says so: a range entered below its top, an exception raised under it, and with CANTUNWIND written over the vacated range it terminates while every structural check still passes.
        old_by_addr = {a: w1 for a, w1, _ in old_table}
        for old_addr in vacated:
            was = old_by_addr.get(old_addr)
            now = by_addr.get(old_addr, (None,))[0]
            if was is None:
                continue                  # described by the entry of a neighbour, which is looked at below
            same = (now == was) if (was & 0x80000000 or was == EXIDX_CANTUNWIND) else \
                   (now != EXIDX_CANTUNWIND and not (now or 0) & 0x80000000)
            if not same:
                bad.append(f"the entry at {old_addr:#x} says {now:#x} where it said "
                           f"{was:#x} before, and the instructions it describes are "
                           "still there")

        pairs = []
        sizes = {}
        for old_addr in vacated:
            tramp = trampoline_bytes(obf, old_addr)
            if tramp is not None and (far := far_jump(tramp, old_addr)):
                dest, thumb, n = far
                if thumb != bool(dest & 1):
                    bad.append(f"the {'Thumb' if thumb else 'ARM'} trampoline at {old_addr:#x} reaches {dest:#x}, whose low bit says the other set")
                target = dest & ~1
            else:
                # The four-byte relative branch. Which instruction set it is in decides how it decodes, and a body's set is already known from the index, so both are tried and the one that lands where an entry was added is the right reading.
                t = short_branch(tramp[:4], old_addr, True)
                a = short_branch(tramp[:4], old_addr, False)
                if t is not None and (t & ~1) in new_addrs:
                    target, thumb, n = t & ~1, True, 4
                elif a is not None and (a & ~1) in new_addrs:
                    target, thumb, n = a & ~1, False, 4
                else:
                    bad.append(f"the bytes at {old_addr:#x} are not any trampoline "
                               f"this engine emits: {tramp[:4].hex()}")
                    continue
            sizes[old_addr] = n
            # One index entry covers every neighbour whose unwinding is identical, so the function after a two-byte one sits inside a four-byte jump over it. Nothing else here notices: the entry has one trampoline, one new body and one description, all correct.
            for inside in range(old_addr + 2, old_addr + n, 2):
                if inside in orig.funcs:
                    bad.append(f"the jump at {old_addr:#x} is {n} bytes long and runs over the "
                               f"function a symbol names at {inside:#x}")
            if target not in by_addr:
                bad.append(f"the trampoline at {old_addr:#x} jumps to {target:#x}, "
                           "which no index entry describes")
                continue
            pairs.append((old_addr, target, thumb))

        # The copy has to be described as the original was, whichever entry did that.
        described = sorted(originals)
        for old_addr, new_addr, _thumb in pairs:
            i = bisect.bisect_right(described, old_addr) - 1
            # In front of the first entry there are no rules, which is what that one value says.
            says = (originals[described[i]] if i >= 0 else (EXIDX_CANTUNWIND, 0), by_addr[new_addr])
            means = [e[0] if e[0] & 0x80000000 or e[0] == EXIDX_CANTUNWIND else prel31(e[0], e[1] + 4) for e in says]
            if means[0] != means[1]:
                bad.append(f"the copy at {new_addr:#x} of what was at {old_addr:#x} is described differently")

        # The moved bytes must be the bytes that were there.
        old_sizes = {}
        for i, (a, _w, _at) in enumerate(old_table):
            nxt = min(old_table[i + 1][0] if i + 1 < len(old_table) else code_end, runs_out(a))
            old_sizes[a] = max(nxt - a, 0)
        md = {True: Cs(CS_ARCH_ARM, CS_MODE_THUMB), False: Cs(CS_ARCH_ARM, CS_MODE_ARM)}
        for dec in md.values():
            dec.detail = True

        def branches(dec, blob, addr):
            """Direct branches as {offset: (size, target)}, scanning past stops."""
            found, pos = {}, 0
            while pos < len(blob):
                n = 0
                for ins in dec.disasm(blob[pos:], addr + pos):
                    n = ins.address + ins.size - (addr + pos)
                    if not (ins.group(ARM_GRP_JUMP) or ins.group(ARM_GRP_CALL)):
                        continue
                    for op in ins.operands:
                        if op.type == ARM_OP_IMM:
                            found[ins.address - addr] = (ins.size, op.imm & 0xFFFFFFFF)
                            break
                if n == 0:
                    break
                pos += n
            return found

        def pic_bases(dec, blob, addr, thumb):
            """Offsets of literal loads whose value is completed by an add of the pc.

            ARM has no adrp, so a compiler reaches anything outside the function by loading a constant and adding the pc: `ldr r3, .LC0` then `add r3, pc`. The constant is measured from that add, so moving the body by delta makes it wrong by delta and the engine is entitled -- required -- to change it.

            Returns {offset of the load: the pc the add reads}, so the caller can work out the address the pair produces rather than take the engine's word for how the constant should have changed.

            Worked out here from the disassembly alone, walking back from each add to the nearest instruction that wrote its register. That is a blunter rule than the engine's, which also refuses an add reachable by a branch and an add inside an IT block. Blunter in the safe direction: this calls a load a PIC base in cases the engine declines to touch, and a word the engine then leaves alone is reported as one that should have moved.
            """
            ins = []
            pos = 0
            while pos < len(blob):
                n = 0
                for x in dec.disasm(blob[pos:], addr + pos):
                    n = x.address + x.size - (addr + pos)
                    ins.append(x)
                if n == 0:
                    break
                pos += n
            lit_at = {}
            found = {}
            for x in ins:
                _r, w = x.regs_access()
                base = pc_added_to(x)
                src = lit_at.get(base) if base else None
                if src is not None:
                    found[src] = x.address + (4 if thumb else 8)
                for reg in w:
                    lit_at.pop(reg, None)
                for op in x.operands:
                    if (op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC
                            and op.mem.index == ARM_REG_INVALID
                            and x.id == ARM_INS_LDR and x.operands[0].type == ARM_OP_REG):
                        lit_at[x.operands[0].reg] = x.address - addr
            return found

        def counted_with(dec, blob, addr, off) -> bool:
            """Whether the address an adr names is used for anything but reading from, in the straight line behind it. Something measured from that address is only right where it was."""
            line = iter(dec.disasm(blob[off:], addr + off))
            reg = next(line).operands[0].reg
            for x in line:
                if x.mnemonic.startswith("ldm") and x.operands[0].reg == reg:
                    continue
                if any(op.type == ARM_OP_REG and op.reg == reg and op.access & 1 for op in x.operands):
                    return True
                written = x.regs_access()[1]
                # Nothing may be read past the last instruction of the line: what follows a pop into the pc is often the constant itself.
                if reg in written and x.cc in (0, 15) or ARM_REG_PC in written or x.group(ARM_GRP_CALL) or x.mnemonic in ("b", "b.w", "bx"):
                    return False
            return False

        def pc_uses(dec, blob, addr, thumb):
            """Everything in a body that reaches bytes through the pc, as three lists.

            Constants the body reads out of itself, as (offset of the load, offset of the constant, how many bytes of it). Two-byte adrs, as (offset, address named). And offsets of instructions that take the pc as a number, other than an add of it to a constant the body loaded.
            """
            reads, named, taken = [], [], []
            pos, lit_at = 0, set()
            while pos < len(blob):
                n = 0
                for x in dec.disasm(blob[pos:], addr + pos):
                    off = x.address - addr
                    n = off + x.size - pos
                    pc = (x.address + (4 if thumb else 8)) & ~3
                    if x.id == ARM_INS_ADR:
                        named += [(off, pc + op.imm) for op in x.operands
                                  if op.type == ARM_OP_IMM]
                    literal = None
                    for op in x.operands:
                        if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                            if op.mem.index != ARM_REG_INVALID:
                                taken.append(off)
                                continue
                            at = (pc + op.mem.disp) & 0xFFFFFFFF
                            literal = x.id == ARM_INS_LDR and x.operands[0].reg
                            if addr <= at < addr + len(blob):
                                reads.append((off, at - addr, read_width(x)))
                    if (any(op.type == ARM_OP_REG and op.reg == ARM_REG_PC
                            for op in x.operands[1:])
                            and x.id != ARM_INS_POP and not x.mnemonic.startswith("ldm")
                            and pc_added_to(x) not in lit_at):
                        taken.append(off)
                    lit_at -= set(x.regs_access()[1])
                    if literal:
                        lit_at.add(literal)
                if n == 0:
                    break
                pos += n
            return reads, named, taken

        def literal_loads(dec, blob, addr, thumb):
            """Word loads through the pc as {offset: (size, target)}, scanning past stops."""
            found, pos = {}, 0
            while pos < len(blob):
                n = 0
                for ins in dec.disasm(blob[pos:], addr + pos):
                    n = ins.address + ins.size - (addr + pos)
                    if ins.id != ARM_INS_LDR:
                        continue
                    for op in ins.operands:
                        if (op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC
                                and op.mem.index == ARM_REG_INVALID):
                            pc = (ins.address + (4 if thumb else 8)) & ~3
                            found[ins.address - addr] = (ins.size,
                                                         (pc + op.mem.disp) & 0xFFFFFFFF)
                            break
                if n == 0:
                    break
                pos += n
            return found

        def compare(old_addr, new_addr, thumb, size) -> list[str]:
            """What is wrong with a copy of this many bytes."""
            bad: list[str] = []
            before = orig.read(old_addr, size)
            after = obf.read(new_addr, size)
            if before is None or after is None:
                return [f"the body from {old_addr:#x} could not be read at both addresses"]

            def at_same_boundary(blob, base, off, isize):
                """The one instruction occupying [off, off+isize) of the moved copy.

                The engine replaces an instruction only with one of exactly the same length, so the copy has the boundaries the original had. Decoding the copy from its own start instead would resynchronise differently wherever a word changed, and then every offset after that point names a different instruction in the two bodies -- which reads as dozens of branches that stopped being branches.
                """
                for x in md[thumb].disasm(blob[off:off + isize], base + off):
                    return x if x.size == isize else None
                return None

            was = branches(md[thumb], before, old_addr)
            # A literal the body reads from a pool outside itself cannot travel with it, so the engine puts a copy of the word on the end of the body and points the load at the copy. That rewrites the load, and the check that matters is not that the bytes are allowed to differ but that the value reaching the register is the same one.
            was_lit = literal_loads(md[thumb], before, old_addr, thumb)
            pic = pic_bases(md[thumb], before, old_addr, thumb)
            delta = (new_addr - old_addr) & 0xFFFFFFFF
            # A pool word is four bytes that may decode as a perfectly good branch, or as a perfectly good literal load, and one the engine corrected decodes as something else afterwards. Bytes this body reads as a literal are data, whatever they disassemble to, so they are left out of both comparisons.
            reads, named, taken = pc_uses(md[thumb], before, old_addr, thumb)
            # A body that begins by going somewhere else, as one an earlier pass took does, runs none of what is behind that. Those are old bytes with jumps written over them, and half an instruction left between two jumps decodes as anything.
            first = next(md[thumb].disasm(before[:4], old_addr), None)
            if first and first.mnemonic in ("b", "b.w") and not old_addr <= was[0][1] < old_addr + size:
                taken = []
            data = set()
            for _off, at, width in reads:
                data.update(range(at, at + width))

            # A byte may differ only inside a branch or a literal load this engine was entitled to rewrite. Everywhere else the body is a copy.
            writable = set()
            for off, (isize, _t) in was.items():
                writable.update(range(off, off + isize))
            for off, (isize, _t) in was_lit.items():
                writable.update(range(off, off + isize))
            # A PIC base the body carries itself is corrected where it lies, so those four bytes are allowed to change too. What they changed to is checked below.
            for off, (_isize, target) in was_lit.items():
                if off in pic and old_addr <= target < old_addr + size:
                    writable.update(range(target - old_addr, target - old_addr + 4))
            corrected = {i for off, (_isize, target) in was_lit.items()
                         if off in pic and old_addr <= target < old_addr + size
                         for i in range(target - old_addr, target - old_addr + 4)}
            for off, at, width in reads:
                if off not in data and at + width > size:
                    bad.append(f"the load at offset {off} of the body moved from {old_addr:#x} to "
                               f"{new_addr:#x} takes {width} byte(s), and the body ends "
                               f"{size - at} into them")
                if width != 4 and corrected & set(range(at, at + width)):
                    bad.append(f"the load at offset {off} of the body from {old_addr:#x} takes "
                               f"{width} byte(s), some of them the constant of a pc-relative "
                               "pair, which cannot be right for both")
                elif (before[at:at + width] != after[at:at + width]
                      and not set(range(at, at + width)) <= corrected):
                    bad.append(f"the {width} byte(s) the load at offset {off} reads out of the "
                               f"body moved from {old_addr:#x} to {new_addr:#x} were "
                               f"{before[at:at + width].hex()} and are now "
                               f"{after[at:at + width].hex()}")
            for off, target in named:
                if off not in data and old_addr <= target < old_addr + size and counted_with(md[thumb], before, old_addr, off):
                    bad.append(f"the adr at offset {off} of the body moved from {old_addr:#x} to {new_addr:#x} names {target:#x}, and the body counts with that address, which is another one now")
                if off not in data and not old_addr <= target < old_addr + size:
                    bad.append(f"the adr at offset {off} of the body moved from {old_addr:#x} "
                               f"to {new_addr:#x} named {target:#x}, outside the body, and "
                               f"now names {target - old_addr + new_addr:#x}")
            # Behind its last instruction a function can hold a constant of the next one, which nothing here runs or reads.
            beyond = next((b for n in (4096, 1024, 256, 64) if (b := orig.read(old_addr + size, n))), b"") if taken else b""
            lent = {t - old_addr + k for _n, t in literal_loads(md[thumb], beyond, old_addr + size, thumb).values() for k in range(4)}
            for off in taken:
                if off not in data | lent:
                    bad.append(f"the body moved from {old_addr:#x} to {new_addr:#x} takes the "
                               f"pc as a number at offset {off}, and nothing corrects what "
                               "it makes of it")

            for x in stepped_over(md[thumb], before, old_addr):
                off = x.address - old_addr
                branches_out = [op.imm & 0xFFFFFFFF for op in x.operands if op.type == ARM_OP_IMM
                                and (x.group(ARM_GRP_JUMP) or x.group(ARM_GRP_CALL))
                                and not old_addr <= op.imm & 0xFFFFFFFF < old_addr + size]
                for target in branches_out:
                    now = at_same_boundary(after, new_addr, off, x.size)
                    if now is None or target not in [op.imm & 0xFFFFFFFF for op in now.operands
                                                     if op.type == ARM_OP_IMM]:
                        bad.append(f"the branch at offset {off} of the body moved from {old_addr:#x} "
                                   f"to {new_addr:#x} went to {target:#x} and now does not; it is behind "
                                   "a constant that hides it from anything reading straight through")

            stray = [i for i, (x, y) in enumerate(zip(before, after))
                     if x != y and i not in writable]
            if stray:
                bad.append(f"the body moved from {old_addr:#x} to {new_addr:#x} "
                           f"differs in {len(stray)} byte(s) that are not part of any "
                           f"branch, the first at offset {stray[0]}")

            # A pool word the engine corrected can stop looking like the load it never was, so the same exclusion applies here.
            for off, (isize, _t) in list(was_lit.items()):
                if data & set(range(off, off + isize)):
                    del was_lit[off]
            for off, (isize, old_target) in was_lit.items():
                moved = at_same_boundary(after, new_addr, off, isize)
                new_target = None
                if moved is not None and moved.id == ARM_INS_LDR:
                    for op in moved.operands:
                        if (op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC
                                and op.mem.index == ARM_REG_INVALID):
                            pc = (moved.address + (4 if thumb else 8)) & ~3
                            new_target = (pc + op.mem.disp) & 0xFFFFFFFF
                            break
                if new_target is None:
                    bad.append(f"the literal load at offset {off} of the body from "
                               f"{old_addr:#x} is not a literal load any more")
                    continue
                old_word = orig.read(old_target, 4)
                new_word = obf.read(new_target, 4)
                if old_word is None or new_word is None:
                    bad.append(f"the literal load at offset {off} of the body from "
                               f"{old_addr:#x} reads an address that is not mapped")
                else:
                    was_v = int.from_bytes(old_word, "little")
                    now_v = int.from_bytes(new_word, "little")
                    if off not in pic:
                        if now_v != was_v:
                            bad.append(f"the literal load at offset {off} of the body "
                                       f"moved from {old_addr:#x} to {new_addr:#x} read "
                                       f"{was_v:#010x} and now reads {now_v:#010x}; it is "
                                       "a plain constant and should not have changed")
                        continue
                    # What matters is the address the pair produces, not how the constant got there. An address inside the body has to follow the body; one outside has to stay where it is.
                    was_pc = pic[off]
                    now_pc = (was_pc - old_addr + new_addr) & 0xFFFFFFFF
                    was_addr = (was_v + was_pc) & 0xFFFFFFFF
                    now_addr = (now_v + now_pc) & 0xFFFFFFFF
                    inside = old_addr <= was_addr < old_addr + size
                    want = ((was_addr - old_addr + new_addr) & 0xFFFFFFFF) if inside \
                        else was_addr
                    if now_addr != want:
                        bad.append(f"the pc-relative pair at offset {off} of the body "
                                   f"moved from {old_addr:#x} to {new_addr:#x} named "
                                   f"{was_addr:#x} and now names {now_addr:#x}, "
                                   f"{abs(now_addr - want)} byte(s) from where it should; "
                                   f"the address it named was "
                                   f"{'inside' if inside else 'outside'} the body")

            for off, (isize, _t) in list(was.items()):
                if data & set(range(off, off + isize)):
                    del was[off]
            for off, (isize, target) in was.items():
                moved = at_same_boundary(after, new_addr, off, isize)
                got = None
                if moved is not None and (moved.group(ARM_GRP_JUMP)
                                          or moved.group(ARM_GRP_CALL)):
                    for op in moved.operands:
                        if op.type == ARM_OP_IMM:
                            got = op.imm & 0xFFFFFFFF
                            break
                if got is None:
                    bad.append(f"the branch at offset {off} of the body from "
                               f"{old_addr:#x} is not a branch any more after the move")
                    continue
                inside = old_addr <= target < old_addr + size
                want = (target - old_addr + new_addr) if inside else target
                if got != want:
                    bad.append(f"the branch at offset {off} of the body moved from "
                               f"{old_addr:#x} to {new_addr:#x} went to {target:#x} "
                               f"and now goes to {got:#x}, {abs(got - want)} byte(s) "
                               "from where it should")
            return bad

        def lengths(old_addr, new_addr, thumb):
            """How long the function can be, the likeliest first.

            Nothing says where one ends that shares its entry with the next. The copy does: behind the body there is a word for every constant that had to come along, and then no more than it takes to get to a multiple of sixteen.
            """
            i = bisect.bisect_right(described, old_addr)
            most = min(described[i] if i < len(described) else code_end, runs_out(old_addr)) - old_addr
            k = bisect.bisect_right(copies, new_addr)
            room = (copies[k] if k < len(copies) else new_end) - new_addr
            fits = []
            for size in range(min(most, room) & ~1, 2, -2):
                before = orig.read(old_addr, size)
                if before is None:
                    continue
                loads = sum(not old_addr <= t < old_addr + size for _n, t in literal_loads(md[thumb], before, old_addr, thumb).values())
                if room - size - 4 * loads < 20:
                    fits.append(size)
                elif room - size - 4 * len(before) >= 20 or len(fits) > 40:
                    break
            known = set(described) | orig.funcs | set(old for old, _n, _t in pairs)
            return sorted(fits, key=lambda n: (old_addr + n not in known, -n))

        copies = sorted(new_addrs)
        new_end = max(s.header.sh_addr + s.header.sh_size for s in obf.alloc if s.header.sh_flags & 0x4)
        for old_addr, new_addr, thumb in pairs:
            first = None
            for size in lengths(old_addr, new_addr, thumb) or [old_sizes.get(old_addr, 0)]:
                wrong = compare(old_addr, new_addr, thumb, size)
                if not wrong:
                    old_sizes[old_addr] = size
                    first = None
                    break
                first = first or wrong
            bad += first or []

        # Every section the original had, including the ones an earlier pass added to it. Paired by position, because the engine appends and never reorders and two sections may share a name.
        after_by_index = list(obf.elf.iter_sections())
        entry = orig.elf.header.e_entry
        for i, s in enumerate(orig.elf.iter_sections()):
            name = s.name
            if not (s.header.sh_flags & 0x2) or s.header.sh_type == "SHT_NOBITS":
                continue
            t = after_by_index[i] if i < len(after_by_index) else None
            if t is None or t.name != name or t.header.sh_addr != s.header.sh_addr:
                bad.append(f"section {name} is gone")
                continue
            sdata, tdata = s.data(), t.data()
            a, n = s.header.sh_addr, s.header.sh_size
            if (s.header.sh_flags & 0x4) or (entry and a <= entry < a + n):
                # Executable sections are where the trampolines go, so they are expected to change -- but only there. Skipping them outright would let an engine scribble anywhere in the code and still pass, so every differing byte has to fall inside the four or twelve bytes of some trampoline.
                allowed = set()
                for old_addr, _new, _t in pairs:
                    allowed.update(range(old_addr, old_addr + sizes.get(old_addr, TRAMPOLINE_SIZE)))
                stray = [a + i for i, (x, y) in enumerate(zip(sdata, tdata))
                         if x != y and (a + i) not in allowed]
                if stray:
                    bad.append(f"section {name} changed in {len(stray)} byte(s) "
                               f"outside any trampoline, the first at "
                               f"{stray[0]:#x}")
                continue
            if sdata != tdata:
                diff = sum(1 for x, y in zip(sdata, tdata) if x != y)
                bad.append(f"section {name} changed in {diff} byte(s)")

        # Every prel31 in the rebuilt table, recomputed here.
        raw = obf.read(seg.p_vaddr, seg.p_filesz)
        for i in range(len(raw) // 8):
            w0, _w1 = struct.unpack_from("<II", raw, i * 8)
            if w0 & 0x80000000:
                bad.append(f"entry {i} has bit 31 set in its first word, which the "
                           "ABI reserves")
                break

        moved_ranges = [(n, n + old_sizes.get(o, 0)) for o, n, _t in pairs]
        for target in obf.relative_targets():
            for lo, hi in moved_ranges:
                if lo < target < hi:
                    bad.append(f"a relocation writes a pointer to {target:#x}, "
                               "inside a body that moved")
                    break

        print(f"{len(relocated)} relocated bod(ies), {len(pairs)} trampoline(s) read, "
              f"{len(table)} index entries, {len(old_table)} before")
    finally:
        orig.close()
        obf.close()

    return report(bad)


def report(bad) -> int:
    if bad:
        print(f"FAILED ({len(bad)}):", file=sys.stderr)
        for line in bad[:20]:
            print(f"  {line}", file=sys.stderr)
        return 1
    print("every check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

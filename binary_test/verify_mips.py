#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""A relocated 32-bit MIPS body must still mean what it meant.

MIPS finds its functions in .eh_frame, the way x86-64 does, so the shape of this is verify_elf.py's rather than verify_arm32.py's. What differs is what can go wrong when a word moves.

  * A conditional branch is PC-relative over a 16-bit word offset. Inside the body the distance does not change; leaving it, the distance does, and the engine has to re-encode it. Either way the address it names must be the same address it named before.
  * `j` and `jal` are not relative: they carry 26 bits of word address and take the top four bits from the delay slot's own program counter. The same word at a new address names the same place only while both sit in one 256 MB region.
  * An indirect jump through anything but $ra or $t9 is a dispatch whose table the engine cannot see, and must not have been moved.
  * The trampoline left behind is sixteen bytes -- lui $at, ori $at, jr $at, nop -- and must not touch $t9, because the body it jumps to builds $gp out of $t9 and would otherwise compute it from nothing.

Usage:
    python3 verify_mips.py original.so obfuscated.so
"""
from __future__ import annotations

import bisect
import struct
import sys
from pathlib import Path

try:
    from elftools.elf.elffile import ELFFile
except ImportError:
    print("pyelftools is not installed - cannot verify")
    sys.exit(2)

try:
    import capstone
    from capstone import mips as M
except ImportError:
    print("capstone is not installed - cannot verify")
    sys.exit(2)

SAFE_INDIRECT = {M.MIPS_REG_RA, M.MIPS_REG_T9}
ABSOLUTE = {M.MIPS_INS_J, M.MIPS_INS_JAL}
INDIRECT = {M.MIPS_INS_JR, M.MIPS_INS_JALR}


class Image:
    def __init__(self, path: Path):
        self.fh = path.open("rb")
        self.elf = ELFFile(self.fh)
        self.wide = self.elf.elfclass == 64
        self.mask = 0xFFFFFFFFFFFFFFFF if self.wide else 0xFFFFFFFF
        self.alloc = [s for s in self.elf.iter_sections()
                      if s.header.sh_flags & 0x2 and s.header.sh_type != "SHT_NOBITS"]
        self.mapped = [(s.header.sh_addr, s.header.sh_size, s.data()) for s in self.alloc]

    def read(self, addr: int, n: int):
        for base, size, data in self.mapped:
            if base <= addr and addr + n <= base + size:
                off = addr - base
                return data[off:off + n]
        return None

    def fdes(self):
        """(start, length) for every FDE. The engine does not grow the original .eh_frame -- it cannot, without moving everything after it -- so it writes a complete replacement into .0ehfrm and repoints PT_GNU_EH_FRAME at a rebuilt header. Both are read here, because the output's description of itself is whichever one the unwinder will reach."""
        out = []
        for name in (".0ehfrm", ".eh_frame"):
            s = self.elf.get_section_by_name(name)
            if s is None:
                continue
            d, base, off = s.data(), s.header.sh_addr, 0
            while off + 16 <= len(d):
                (ln,) = struct.unpack_from("<I", d, off)
                if ln == 0 or ln == 0xFFFFFFFF:
                    break
                (cie,) = struct.unpack_from("<I", d, off + 4)
                if cie != 0:
                    # A 64-bit MIPS linker writes initial_location and address_range as eight bytes each. Everything else in the entry is unchanged, including the four-byte CIE pointer.
                    if self.wide:
                        (pc,) = struct.unpack_from("<q", d, off + 8)
                        (rng,) = struct.unpack_from("<Q", d, off + 16)
                    else:
                        (pc,) = struct.unpack_from("<i", d, off + 8)
                        (rng,) = struct.unpack_from("<I", d, off + 12)
                    out.append(((base + off + 8 + pc) & self.mask, rng))
                off += 4 + ln
        return out

    def eh_frame_hdr_entries(self):
        """Every address the binary-search table indexes, which is what the unwinder actually consults. A body described by an FDE the header does not index is described by nothing at run time."""
        s = self.elf.get_section_by_name(".0ehhdr") or self.elf.get_section_by_name(".eh_frame_hdr")
        if s is None:
            return None
        d, base = s.data(), s.header.sh_addr
        if len(d) < 12 or d[0] != 1 or d[3] != 0x3B:
            return None                      # not the sdata4|datarel table this reads
        (count,) = struct.unpack_from("<I", d, 8)
        if len(d) < 12 + 8 * count:
            return None
        # DW_EH_PE_datarel: measured from the start of the section, not from the entry. Reading it as pcrel yields addresses that are plausible, sorted, and wrong by the entry's own offset -- here that put every one of them between 12 and 24 bytes past the function it names.
        out = []
        for i in range(count):
            (loc,) = struct.unpack_from("<i", d, 12 + i * 8)
            out.append((base + loc) & 0xFFFFFFFF)
        return out


def region(addr: int) -> int:
    return addr & ~0x0FFFFFFF


def targets_of(md, blob: bytes, at: int):
    """Every address the instructions in blob name, and every unsafe indirect jump."""
    named, unsafe, covered = {}, [], 0
    for ins in md.disasm(blob, at):
        covered += ins.size
        if ins.id in INDIRECT:
            ops = ins.operands
            if not ops or ops[0].type != M.MIPS_OP_REG or ops[0].reg not in SAFE_INDIRECT:
                unsafe.append(ins.address)
            continue
        if not (capstone.CS_GRP_JUMP in ins.groups or capstone.CS_GRP_CALL in ins.groups):
            continue
        ops = ins.operands
        if not ops or ops[-1].type != M.MIPS_OP_IMM:
            continue
        named[ins.address - at] = (ins.id, ops[-1].imm)
    return named, unsafe, covered


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    orig, obf = Image(Path(sys.argv[1])), Image(Path(sys.argv[2]))
    bad: list[str] = []

    for im, name in ((orig, "original"), (obf, "obfuscated")):
        if im.elf.header.e_machine != "EM_MIPS":
            print(f"the {name} is not a MIPS image")
            return 2
        if not im.elf.little_endian:
            print(f"the {name} is big-endian, which this does not read")
            return 2

    wide = orig.wide
    md = capstone.Cs(capstone.CS_ARCH_MIPS,
                     (capstone.CS_MODE_MIPS64 if wide else capstone.CS_MODE_MIPS32)
                     | capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    # ET_DYN. The trampoline's shape follows from it: five words that add $t9 rather than four that name an address.
    relocatable = orig.elf.header.e_type == "ET_DYN"
    tramp = 20 if relocatable else 16

    old_max = max(s.header.sh_addr + s.header.sh_size for s in orig.alloc)
    old_fdes = dict(orig.fdes())
    new_fdes = obf.fdes()
    moved = [(a, n) for a, n in new_fdes if a >= old_max]
    if not moved:
        print("no FDE names an address above the original image, so nothing moved")
        return 1

    # Which body each moved one came from: the FDE the engine copied keeps its length, and the trampoline left behind names the new address.
    pairs = []
    for old_addr, old_len in sorted(old_fdes.items()):
        head = orig.read(old_addr, tramp)
        now = obf.read(old_addr, tramp)
        if head is None or now is None or head == now:
            continue
        now = now + b"\x00" * (20 - len(now))
        words = list(struct.unpack("<5I", now))
        lui, ori = words[0], words[1]
        if (lui >> 26) != 0x0F or ((lui >> 16) & 0x1F) != 1:
            bad.append(f"the bytes at {old_addr:#x} changed but do not begin a trampoline")
            continue
        if (ori >> 26) != 0x0D or ((ori >> 21) & 0x1F) != 1 or ((ori >> 16) & 0x1F) != 1:
            bad.append(f"the trampoline at {old_addr:#x} does not complete its address with ori $at")
            continue
        value = ((lui & 0xFFFF) << 16) | (ori & 0xFFFF)
        # In a relocatable image the third word must add $t9, because the loader's bias is in $t9 and in nothing else the trampoline can reach. Its absence is not a style difference: the jump would name a link-time address and land outside the library.
        if relocatable:
            addu = words[2]
            # daddu where the registers are 64 bits: addu would add the low half and sign-extend, which is right only while every address fits in 32 bits.
            want_funct = 0x2D if wide else 0x21
            if (addu & 0x3F) != want_funct or ((addu >> 21) & 0x1F) != 1 or \
                    ((addu >> 16) & 0x1F) != 25 or ((addu >> 11) & 0x1F) != 1:
                bad.append(f"the trampoline at {old_addr:#x} is in a relocatable image and "
                           "does not add $t9, so it names a link-time address")
                continue
            jr, nop = words[3], words[4]
            # lui/ori builds a sign-extended 32-bit distance, so a body placed below the original comes out right.
            dest = (old_addr + struct.unpack('<i', struct.pack('<I', value))[0]) & orig.mask
        else:
            jr, nop = words[2], words[3]
            dest = value
        if (jr & 0x3F) != 0x08 or ((jr >> 21) & 0x1F) != 1:
            bad.append(f"the trampoline at {old_addr:#x} does not jump through $at, "
                       "which is the one register it may use")
            continue
        if nop != 0:
            bad.append(f"the trampoline at {old_addr:#x} has something other than nop "
                       "in its delay slot")
            continue
        if dest < old_max:
            bad.append(f"the trampoline at {old_addr:#x} jumps to {dest:#x}, which is not "
                       "in the appended region")
            continue
        pairs.append((old_addr, old_len, dest))

    if len(pairs) != len(moved):
        bad.append(f"{len(pairs)} trampoline(s) point into the new region but "
                   f"{len(moved)} FDE(s) describe it: every moved body needs exactly one")

    checked = 0
    kinds = {"in": 0, "out": 0, "abs": 0}
    for old_addr, length, new_addr in pairs:
        described = [n for a, n in new_fdes if a == new_addr]
        if not described:
            bad.append(f"the body moved from {old_addr:#x} to {new_addr:#x} has no FDE "
                       "at its new address, so an exception crossing it unwinds nothing")
            continue
        if described[0] != length:
            bad.append(f"the FDE at {new_addr:#x} covers {described[0]} bytes but the body "
                       f"it came from was {length}")
            continue
        before, after = orig.read(old_addr, length), obf.read(new_addr, length)
        if before is None or after is None:
            bad.append(f"the body at {old_addr:#x} or its copy at {new_addr:#x} is not mapped")
            continue
        was, was_unsafe, was_cov = targets_of(md, before, old_addr)
        now, now_unsafe, now_cov = targets_of(md, after, new_addr)
        if was_cov != length or now_cov != length:
            bad.append(f"the body at {new_addr:#x} does not decode end to end "
                       f"({now_cov} of {length} bytes)")
            continue
        if now_unsafe:
            bad.append(f"the body moved to {new_addr:#x} keeps an indirect jump at "
                       f"{now_unsafe[0]:#x} through neither $ra nor $t9")
            continue
        if set(was) != set(now):
            bad.append(f"the body moved to {new_addr:#x} has branches at different offsets "
                       "than the body it came from")
            continue
        for off, (ident, target) in was.items():
            new_id, new_target = now[off]
            kinds["abs" if ident in ABSOLUTE
                  else "in" if old_addr <= target < old_addr + length
                  else "out"] += 1
            if new_id != ident:
                bad.append(f"the instruction at offset {off} of the body from {old_addr:#x} "
                           "is a different jump after the move")
                break
            if ident in ABSOLUTE:
                if region(new_addr + off + 4) != region(old_addr + off + 4):
                    bad.append(f"the j/jal at offset {off} of the body from {old_addr:#x} "
                               "crossed a 256 MB region, so its target moved with it")
                    break
                if new_target != target:
                    bad.append(f"the j/jal at offset {off} of the body from {old_addr:#x} "
                               f"named {target:#x} and now names {new_target:#x}")
                    break
            else:
                # A branch into the body names a place that moved with it, so the address must move by exactly as much. A branch out of the body names a place that did not move, so the address must not change at all.
                inside = old_addr <= target < old_addr + length
                want = (new_addr + (target - old_addr)) if inside else target
                if new_target != want:
                    where = "inside its own body" if inside else "outside its body"
                    bad.append(f"the branch at offset {off} of the body moved from "
                               f"{old_addr:#x} to {new_addr:#x} named {target:#x} "
                               f"{where}, so it should now name {want:#x}, and it "
                               f"names {new_target:#x}")
                    break
        checked += 1

    # A branch from another function has to find what it always found. Past the top, that means the instructions are still there. At the top of a relocatable image it means there is no trampoline at all: one gets its address from $t9, and a branch does not set $t9.
    bodies = sorted((a, n) for a, n in old_fdes.items() if n)
    starts = [a for a, _n in bodies]
    entered = 0
    for start, size in bodies:
        body = orig.read(start, size)
        if body is None:
            continue
        for off, (_ident, target) in targets_of(md, body, start)[0].items():
            i = bisect.bisect_right(starts, target) - 1
            if i < 0 or start <= target < start + size:
                continue
            into, length = bodies[i]
            if target >= into + length or (target == into and not relocatable):
                continue
            entered += 1
            n = min(8, into + length - target)
            if orig.read(target, n) != obf.read(target, n):
                bad.append(f"the branch at {start + off:#x} enters {target:#x}, {target - into} byte(s) into the function at {into:#x}, and what was there has been overwritten")

    # The header is what the unwinder binary-searches, so an FDE it does not index describes nothing at run time. The engine appends its new FDEs in .0ehfrm and leaves the original .eh_frame alone, which only works because the rebuilt header indexes both.
    indexed = obf.eh_frame_hdr_entries()
    if indexed is None:
        bad.append("the output has no readable .eh_frame_hdr, so nothing can find its "
                   "unwind tables")
    else:
        have = set(indexed)
        for a, _n in new_fdes:
            if a not in have:
                bad.append(f"the FDE at {a:#x} is not in the search table, so the "
                           "unwinder will never find it")
                break
        if sorted(indexed) != indexed:
            bad.append("the search table is not sorted, so the unwinder's binary search "
                       "cannot work")

    # Nothing outside a trampoline may change in executable memory.
    tramp_at = {a for a, _l, _d in pairs}
    for s in orig.alloc:
        if not (s.header.sh_flags & 0x4):
            continue
        o = s.data()
        n = obf.elf.get_section_by_name(s.name)
        if n is None:
            bad.append(f"section {s.name} is gone from the output")
            continue
        nd = n.data()
        if len(nd) < len(o):
            bad.append(f"section {s.name} got shorter")
            continue
        base = s.header.sh_addr
        stray = [base + i for i in range(len(o))
                 if o[i] != nd[i]
                 and not any(a <= base + i < a + tramp for a in tramp_at)]
        if stray:
            bad.append(f"section {s.name} changed in {len(stray)} byte(s) outside any "
                       f"trampoline, the first at {stray[0]:#x}")

    # What was actually exercised, not just how much of it. A library whose every branch stays inside its own body says nothing about re-encoding however many bodies it has, and reporting the count makes that visible instead of leaving it assumed.
    print(f"{len(pairs)} relocated bod(ies) behind a "
          f"{'$t9-relative' if relocatable else 'fixed'} trampoline, {checked} checked, "
          f"{len(new_fdes)} FDEs, {len(old_fdes)} before; "
          f"{kinds['in']} branch(es) inside a moved body, {kinds['out']} leaving one, "
          f"{kinds['abs']} j/jal; {entered} place(s) entered from another function")
    if bad:
        for b in bad[:10]:
            print(f"  X {b}")
        if len(bad) > 10:
            print(f"  ... and {len(bad) - 10} more")
        return 1
    print("every check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

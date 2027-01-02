#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Check that every 32-bit ARM body --cff took apart still does what it did, by reading it.

The original and the copy are walked side by side from the entry of each, down every path, and at each step the two have to be at the same instruction. Where the copy has something the original does not -- a state written, a dispatcher, a branch back to the old bytes -- it is followed and not compared, and the walk goes on where it leads.

What has to hold on every path:

  * the next instruction of the original is the next one of the copy, to the bit. Where it reaches something through the pc the copy has to load the same constant, call the same place, or arrive at the same address, and may use more than one instruction for it as long as none of them touches the flags
  * a conditional branch is the same condition, and each side of it leads to where that side led
  * a state goes to a dispatcher that knows it
  * wherever the walk passes the dispatcher, neither the condition flags nor the register the state travels in is read before something writes it again, by the body or by code it calls
  * the unwind index has every entry it had, and describes each copy as it described the original
  * every byte that changed among the old code belongs to a branch into a copy, and that branch leads to where the code it replaced is now. Whatever still runs at its old address never runs into the middle of one

The engine writes no map, so all of this is found from what changed between the two files, and nothing here shares code with what it judges. A callee is read for the first couple of hundred instructions on any path before it is taken not to want a register nobody is supposed to hand it.

usage: verify_arm32_cff.py <before> <after> [--verbose]
"""
from __future__ import annotations

import argparse
import bisect
import heapq
import io
import re
import struct
import sys
from pathlib import Path

try:
    import capstone
    from capstone import arm
    from elftools.elf.elffile import ELFFile
except ImportError as missing:
    print(f"skipped: {missing.name} is not installed")
    sys.exit(2)

FLAGS = "flags"
ALWAYS = (arm.ARM_CC_AL, arm.ARM_CC_INVALID)
NUMBER = {getattr(arm, f"ARM_REG_R{n}"): n for n in range(13)} | {arm.ARM_REG_SP: 13, arm.ARM_REG_LR: 14, arm.ARM_REG_PC: 15}
COMPARES = ("cmp", "cmn", "tst", "teq")
READS_FLAGS = ("adc", "sbc", "rsc", "rrx", "mrs", "vsel", "sel")
# Capstone calls the pair these add to written and not read.
ADDS_TO_RESULT = ("umlal", "umaal", "smlal", "smlsl")
LOADED = {arm.ARM_INS_LDR: 4, arm.ARM_INS_LDRD: 8, arm.ARM_INS_LDRB: 1, arm.ARM_INS_LDRSB: 1, arm.ARM_INS_LDRH: 2, arm.ARM_INS_LDRSH: 2}


class Image:
    def __init__(self, path: Path):
        self.data = path.read_bytes()
        self.elf = ELFFile(io.BytesIO(self.data))
        self.loads = sorted((g["p_vaddr"], g["p_filesz"], g["p_offset"]) for g in self.elf.iter_segments() if g["p_type"] == "PT_LOAD")
        self.starts = [v for v, _n, _o in self.loads]
        self.code = [(s["sh_addr"], s["sh_size"]) for s in self.elf.iter_sections() if s["sh_flags"] & 4 and s["sh_addr"] and s["sh_type"] != "SHT_NOBITS"]
        self.cs = {thumb: capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB if thumb else capstone.CS_MODE_ARM) for thumb in (False, True)}
        for cs in self.cs.values():
            cs.detail = True
        self.seen: dict[tuple, object] = {}

    def read(self, at: int, n: int) -> bytes:
        i = bisect.bisect_right(self.starts, at) - 1
        if i < 0:
            return b""
        va, size, off = self.loads[i]
        return self.data[off + at - va:off + at - va + n] if at + n <= va + size else b""

    def word(self, at: int) -> int:
        raw = self.read(at, 4)
        return struct.unpack("<I", raw)[0] if raw else 0

    def unit(self, at: int, thumb: bool):
        """The instruction at an address, with the ones behind it when it is an it, or None."""
        key = (at, thumb)
        if key not in self.seen:
            # An it and four wide instructions. Near the end of a segment there are fewer bytes than that.
            raw = next((r for n in range(18 if thumb else 4, 1, -2) if (r := self.read(at, n))), b"")
            got = list(self.cs[thumb].disasm(raw, at, 1)) if raw and not at % (2 if thumb else 4) else []
            if got and got[0].id == arm.ARM_INS_IT:
                want = len(got[0].mnemonic)
                got = list(self.cs[thumb].disasm(raw, at, want))
                got = got if len(got) == want else []
            self.seen[key] = tuple(got) or None
        return self.seen[key]

    def pointers(self) -> list[int]:
        """Every address the loader writes into the data, where that is written down as a plain list of relocations or as RELR. Android's packed form is not read."""
        where = set()
        for s in self.elf.iter_sections():
            words = struct.unpack(f"<{s['sh_size'] // 4}I", s.data()[:s["sh_size"] & ~3]) if s["sh_type"] in ("SHT_REL", "SHT_RELR", 19) else ()
            if s["sh_type"] == "SHT_REL":
                where |= {words[k] for k in range(0, len(words) - 1, 2) if words[k + 1] & 0xFF == 23}
                continue
            base = 0
            for w in words:
                if w & 1:
                    where |= {base + 4 * k for k in range(31) if w >> (k + 1) & 1}
                    base += 31 * 4
                else:
                    where.add(w)
                    base = w + 4
        return sorted({self.word(a) & ~1 for a in where})

    def index(self) -> list[tuple[int, object]]:
        """The unwind index as [(start, what it says)], with the pointers in it followed."""
        seg = next(g for g in self.elf.iter_segments() if g["p_type"] == "PT_ARM_EXIDX")
        out = []
        for at in range(seg["p_vaddr"], seg["p_vaddr"] + seg["p_memsz"], 8):
            first, second = struct.unpack("<II", self.read(at, 8))
            says = "cannot" if second == 1 else ("inline", second) if second >> 31 else ("table", self.prel31(at + 4, second))
            out.append((self.prel31(at, first), says))
        return out

    @staticmethod
    def prel31(at: int, word: int) -> int:
        off = word & 0x7FFFFFFF
        return (at + off - ((off & 0x40000000) << 1)) & 0xFFFFFFFF


def after(unit) -> int:
    return unit[-1].address + unit[-1].size


def always(i) -> bool:
    return i.cc in ALWAYS


def opposite(cc: int) -> int:
    """The condition that holds when this one does not: the two differ in the lowest bit."""
    return (cc - arm.ARM_CC_EQ ^ 1) + arm.ARM_CC_EQ


def is_call(i) -> bool:
    return i.id in (arm.ARM_INS_BL, arm.ARM_INS_BLX)


def target(i):
    """Where a branch or a call that names its target goes, or None."""
    if i.id in (arm.ARM_INS_B, arm.ARM_INS_BL, arm.ARM_INS_BLX, arm.ARM_INS_CBZ, arm.ARM_INS_CBNZ) and i.operands[-1].type == arm.ARM_OP_IMM:
        return i.operands[-1].imm & 0xFFFFFFFF
    return None


def jumps(unit) -> bool:
    """An unconditional branch to a place it names."""
    return len(unit) == 1 and unit[0].id == arm.ARM_INS_B and always(unit[0])


def kept(work):
    """An instruction is asked the same thing thousands of times, and capstone works the answer out again each time."""
    name = "_" + work.__name__

    def ask(i) -> frozenset:
        if name not in i.__dict__:
            i.__dict__[name] = frozenset(work(i))
        return i.__dict__[name]
    return ask


@kept
def reads(i) -> set:
    got = {NUMBER.get(r) for r in i.regs_access()[0]}
    for o in i.operands:
        if o.type == arm.ARM_OP_REG and (not o.access or i.mnemonic.startswith(ADDS_TO_RESULT)):
            got.add(NUMBER.get(o.reg))
    if not always(i) and i.id != arm.ARM_INS_IT or i.mnemonic.startswith(READS_FLAGS) or any(o.type == arm.ARM_OP_REG and o.shift.type == arm.ARM_SFT_RRX for o in i.operands):
        got.add(FLAGS)
    return got


def reads_pc(i) -> bool:
    """Whether what it does depends on where it is, going by what is written in it. A call leaves an address behind too, and that one is for coming back."""
    return any(o.type == arm.ARM_OP_MEM and arm.ARM_REG_PC in (o.mem.base, o.mem.index) or o.type == arm.ARM_OP_REG and (o.reg == arm.ARM_REG_PC and o.access != capstone.CS_AC_WRITE or o.shift.type >= arm.ARM_SFT_ASR_REG and o.shift.value == arm.ARM_REG_PC) for o in i.operands)


@kept
def writes(i) -> set:
    got = {NUMBER.get(r) for r in i.regs_access()[1]}
    if i.update_flags or i.mnemonic.startswith(COMPARES) or i.mnemonic.startswith("vmrs") and "apsr" in i.op_str:
        got.add(FLAGS)
    return got


def leaves(i) -> bool:
    return not is_call(i) and (i.id in (arm.ARM_INS_BX, arm.ARM_INS_BXJ, arm.ARM_INS_TBB, arm.ARM_INS_TBH, arm.ARM_INS_UDF, arm.ARM_INS_TRAP) or 15 in writes(i) and i.id != arm.ARM_INS_B)


def is_table(i) -> bool:
    if i.id in (arm.ARM_INS_TBB, arm.ARM_INS_TBH):
        return True
    w = int.from_bytes(bytes(i.bytes), "little")
    # Written to the pc, which a Thumb add with the same bytes is not.
    return i.size == 4 and ((w & 0x0FFFFFF0) in (0x008FF100, 0x079FF100)) and i.id in (arm.ARM_INS_ADD, arm.ARM_INS_LDR) and 15 in writes(i)


def literal(i, thumb: bool):
    """(address, width) of a constant an instruction loads through the pc, or None."""
    o = i.operands[-1] if i.operands else None
    if o is None or o.type != arm.ARM_OP_MEM or o.mem.base != arm.ARM_REG_PC or o.mem.index:
        return None
    width = LOADED.get(i.id) or (0 if i.id != arm.ARM_INS_VLDR else 8 if i.op_str.startswith("d") else 4)
    pc = (i.address + 4) & ~3 if thumb else i.address + 8
    return ((pc + o.mem.disp) & 0xFFFFFFFF, width) if width else None


def address_made(i, thumb: bool):
    """(register, value) when an instruction makes an address out of the pc and a number."""
    if not i.operands or i.operands[0].type != arm.ARM_OP_REG:
        return None
    rd, pc = NUMBER.get(i.operands[0].reg), i.address + (4 if thumb else 8)
    if i.id == arm.ARM_INS_ADR:
        return rd, (pc & ~3) + i.operands[1].imm
    if i.id == arm.ARM_INS_MOV and len(i.operands) == 2 and i.operands[1].type == arm.ARM_OP_REG and i.operands[1].reg == arm.ARM_REG_PC and i.operands[1].shift.type == 0:
        return rd, pc
    if i.id in (arm.ARM_INS_ADD, arm.ARM_INS_SUB) and len(i.operands) == 3 and i.operands[1].type == arm.ARM_OP_REG and i.operands[1].reg == arm.ARM_REG_PC and i.operands[2].type == arm.ARM_OP_IMM:
        n = i.operands[2].imm
        return rd, ((pc & ~3) + (n if i.id == arm.ARM_INS_ADD else -n)) & 0xFFFFFFFF
    return None


def takes_off(i, rd: int):
    """How much an instruction takes off a register, touching nothing else, or None."""
    if i.id == arm.ARM_INS_SUB and not i.update_flags and len(i.operands) == 3 and i.operands[2].type == arm.ARM_OP_IMM and [NUMBER.get(o.reg) for o in i.operands[:2]] == [rd, rd]:
        return i.operands[2].imm
    return None


class Needs:
    """Whether code goes on to use a register, or the flags, as it finds them."""

    def __init__(self, image: Image, named: set, constants: set, taken: set = frozenset()):
        """`named` is where the index or a symbol says a function begins, and `taken` where the engine says so, which can be a label that only ever stood in a table."""
        self.image, self.starts, self.constants = image, named | taken, constants
        self.calls: dict[tuple, bool] = {}
        self.scanned: set[int] = set()
        self.landed: dict[tuple, bool] = {}
        self.order, self.all, self.pointers = sorted(named), sorted(self.starts), image.pointers()
        self.walked: dict[tuple, tuple] = {}
        self.tables: dict[int, list[int]] = {}
        self.text = max(image.code, key=lambda s: s[1])

    def scan(self, start: int, thumb: bool):
        """Find the constants among the code that runs from here on. The lowest address first, because a constant is loaded before the code gets to where it is kept."""
        todo, came, steps = [start], {start: None}, 0
        while todo and steps < 4000:
            at = heapq.heappop(todo)
            if at in self.scanned or at in self.constants:
                continue
            self.scanned.add(at)
            steps += 1
            unit = self.image.unit(at, thumb)
            if unit is None:
                continue
            self.loaded(unit, thumb)
            on = self.onward(unit, thumb)
            if is_table(unit[-1]):
                on += self.table(unit, thumb, came) or []
            for t in on:
                came.setdefault(t, at)
                heapq.heappush(todo, t)

    def loaded(self, unit, thumb: bool):
        """Take note of the constants an instruction reads."""
        for i in unit:
            if lit := literal(i, thumb):
                self.constants |= set(range(lit[0] & ~1, lit[0] + lit[1], 2))
            # A vector is loaded through its address. How much of it there is is not written anywhere, and where it begins is enough.
            elif (made := address_made(i, thumb)) and i.id != arm.ARM_INS_MOV and made[1] > i.address:
                self.constants.add(made[1] & ~1)

    def onward(self, unit, thumb: bool) -> list[int]:
        """Where control can go after a unit, a table aside."""
        on, last = [target(i) for i in unit if i.id in (arm.ARM_INS_B, arm.ARM_INS_CBZ, arm.ARM_INS_CBNZ)], unit[-1]
        if not (jumps(unit) or len(unit) == 1 and always(last) and leaves(last)) and not (is_call(last) and not self.comes_back(after(unit), thumb)):
            on.append(after(unit))
        return on

    def over(self, at: int) -> bool:
        """Another function, or constants."""
        return at in self.starts or at in self.constants

    def comes_back(self, at: int, thumb: bool) -> bool:
        """Whether what follows a call is something it could come back to, and not constants, another function, or what a linker puts in between."""
        while not self.over(at):
            unit = self.image.unit(at, thumb)
            if unit is None or thumb and bytes(unit[0].bytes) == b"\xd4\xd4":
                return False
            if unit[0].mnemonic not in ("nop", "nop.w"):
                return True
            at = after(unit)
        return False

    def table(self, unit, thumb: bool, came: dict):
        """Where a jump through a table goes, or None. The compare that guards it is on the way the walk came, or was on the way another one did, or is in what stands right above it."""
        i = unit[-1]
        if i.address not in self.tables:
            to = self.guarded(unit, thumb, came) or self.guarded(unit, thumb, self.above(unit[0].address, thumb))
            if to is None:
                return None
            self.tables[i.address] = to
        return list(self.tables[i.address])

    def above(self, at: int, thumb: bool) -> dict[int, int]:
        """For an instruction and those in front of it, each of which goes on to the next, the one before."""
        found = {}
        while len(found) < 16:
            before = next((b for b in ((at - 2, at - 4) if thumb else (at - 4,)) if b in self.scanned and (u := self.image.unit(b, thumb)) and after(u) == at and at in self.onward(u, thumb)), None)
            if before is None:
                break
            found[at] = before
            at = before
        return found

    def guarded(self, unit, thumb: bool, came: dict):
        i = unit[-1]
        raw = int.from_bytes(bytes(i.bytes), "little")
        # Only a table right behind the jump is read here.
        if thumb and raw & 15 != 15:
            return None
        index = raw >> 16 & 15 if thumb else raw & 15
        last = {arm.ARM_CC_LS: 1, arm.ARM_CC_LO: 0}.get(i.cc)
        at, count = unit[0].address, None
        for _ in range(16):
            below, at = at, came.get(at)
            if at is None:
                return None
            j = self.image.unit(at, thumb)[-1]
            if last is None and j.id == arm.ARM_INS_B:
                # Either the branch leads past the table and this is what is behind it, or it leads here.
                last = ({arm.ARM_CC_LS: 1, arm.ARM_CC_LO: 0} if target(j) == below else {arm.ARM_CC_HI: 1, arm.ARM_CC_HS: 0}).get(j.cc)
            elif last is not None and j.id == arm.ARM_INS_CMP and j.operands[1].type == arm.ARM_OP_IMM and NUMBER.get(j.operands[0].reg) == index:
                count = j.operands[1].imm + last
                break
            elif index in writes(j):
                return None
        if count is None:
            return None
        pc = i.address + (4 if thumb else 8)
        if i.id == arm.ARM_INS_TBB:
            return [pc + 2 * b for b in self.image.read(pc, count)]
        if i.id == arm.ARM_INS_TBH:
            return [pc + 2 * h for h in struct.unpack(f"<{count}H", self.image.read(pc, 2 * count))]
        if i.id == arm.ARM_INS_ADD:
            return [pc + 4 * k for k in range(count)]
        return list(struct.unpack(f"<{count}I", self.image.read(pc, 4 * count)))

    def last_one(self, at: int, thumb: bool) -> bool:
        """Whether the jump at an address ends a function: the return address came off the stack, and the stack with it, in the straight line that leads here, or the jump is one a linker wrote to reach far."""
        k = bisect.bisect_right(self.all, at) - 1
        if k < 0:
            return False
        heads, above = self.joins(self.all[k], thumb)
        if at not in heads and self.reaches_far(at, thumb):
            return True
        pc = at
        while pc not in heads and above.get(pc) is not None:
            pc = above[pc]
            unit = self.image.unit(pc, thumb)
            i = unit[0]
            if len(unit) != 1 or jumps(unit) or leaves(i) or is_call(i) or i.id in (arm.ARM_INS_CBZ, arm.ARM_INS_CBNZ, arm.ARM_INS_B):
                return False
            if always(i) and (i.mnemonic.startswith(("pop", "ldm")) and "lr" in i.op_str.split("{")[-1] and (i.mnemonic.startswith("pop") or i.op_str.startswith("sp!")) or i.mnemonic.startswith("ldr") and i.op_str.startswith("lr, [sp], #")):
                return True
        return False

    def around(self, at: int) -> tuple[int, int]:
        """The function an address is in: from the last start something names up to the next one, or to the end of the section, whichever is first."""
        k = bisect.bisect_right(self.order, at)
        end = next((s + n for s, n in self.image.code if s <= at < s + n), at)
        return self.order[k - 1] if k else 0, min(end, self.order[k]) if k < len(self.order) else end

    def reaches_far(self, at: int, thumb: bool) -> bool:
        """Whether the three instructions above a jump put a constant distance from the pc into r12, and that leads out of the function around them."""
        text = "".join(f"{u[0].mnemonic.removesuffix('.w')} {u[0].op_str}; " for a in ((at - 10, at - 6, at - 2, at) if thumb else (at - 12, at - 8, at - 4, at)) if (u := self.image.unit(a, thumb)))
        found = re.fullmatch(r"movw (?:ip|r12), #(\w+); movt (?:ip|r12), #(\w+); add (?:ip|r12)(?:, (?:ip|r12))?, pc; bx (?:ip|r12); ", text)
        if not found:
            return False
        to = at + (2 if thumb else 4) + (int(found[1], 0) | int(found[2], 0) << 16) & 0xFFFFFFFE
        lo, hi = self.around(at)
        return not lo <= to < hi

    def joins(self, lo: int, thumb: bool):
        """What a walk from a start reaches: the places something branches to, and for each instruction the one right above it."""
        if (lo, thumb) not in self.walked:
            heads, above, todo = {lo}, {}, [(lo, None)]
            while todo and len(above) < 20000:
                pc, before = todo.pop()
                if pc in above or before is not None and self.over(pc):
                    continue
                unit = self.image.unit(pc, thumb)
                if unit is None:
                    continue
                above[pc] = before
                on = [*self.onward(unit, thumb), *(is_table(unit[-1]) and self.table(unit, thumb, above) or ())]
                to = [t for t in on if t != after(unit)]
                heads |= set(to)
                todo += [(t, pc) for t in to]
                if after(unit) in on:
                    todo.append((after(unit), pc))
            self.walked[lo, thumb] = heads, above
        return self.walked[lo, thumb]

    def lands_on(self, at: int, thumb: bool, what) -> bool:
        """Whether anything in the function around an address uses it, when a jump through a register there can go to any of it. A tail call through a pointer looks no different from a goto through a table of labels."""
        # What a linker puts beside the code to reach another library is no function of its own.
        if not self.text[0] <= at < sum(self.text):
            return False
        lo, hi = self.around(at)
        if (lo, thumb, what) not in self.landed:
            # The ways in that are known: pointers in the data, and wherever a branch in here goes. Everything no path comes to is one as well, for want of knowing better.
            reached, heads, todo = {}, {lo}, [lo]
            while todo:
                pc = todo.pop()
                while lo <= pc < hi and pc not in reached and (pc == lo or not self.over(pc)):
                    unit = self.image.unit(pc, thumb)
                    if unit is None:
                        break
                    reached[pc] = after(unit)
                    on = self.onward(unit, thumb)
                    to = [t for t in on if t != after(unit)]
                    heads |= set(to)
                    if to and after(unit) in on:
                        heads.add(after(unit))
                    todo += to
                    if after(unit) not in on or is_table(unit[-1]) and always(unit[-1]):
                        break
                    pc = after(unit)
            # The first instruction of a piece no path comes to is one, and so is each behind an instruction that does not go on. Where instructions begin there is a guess, so anything there that reads the register will do.
            for pc in reached:
                self.loaded(self.image.unit(pc, thumb), thumb)
            step, pc, runs_on, found = 2 if thumb else 4, lo, False, False
            while pc < hi and not found:
                unit = None if pc in reached or pc in self.constants else self.image.unit(pc, thumb)
                if unit is None or not runs_on and (unit[0].mnemonic in ("nop", "nop.w") or thumb and bytes(unit[0].bytes) == b"\xd4\xd4"):
                    pc, runs_on = reached.get(pc) or (after(unit) if unit else pc + step), False
                    continue
                self.loaded(unit, thumb)
                if not runs_on or pc in self.starts:
                    heads.add(pc)
                runs_on = after(unit) in self.onward(unit, thumb) and not (is_table(unit[-1]) and always(unit[-1]))
                found = what != FLAGS and any(what in reads(i) for t in range(pc, after(unit), step) for i in self.image.unit(t, thumb) or ())
                pc = after(unit)
            heads |= set(self.pointers[bisect.bisect_right(self.pointers, lo):bisect.bisect_left(self.pointers, hi)])
            self.landed[lo, thumb, what] = found or any(self.from_(h, thumb, what, nowhere=True) for h in heads if lo <= h < hi)
        return self.landed[lo, thumb, what]

    def taken(self, unit, thumb: bool, what, inside: bool, sure: set, nowhere: bool = False):
        """True when the unit uses it as it was, False when it is gone afterwards, None when neither. `sure` holds the conditions under which it has been written since the flags were last set."""
        for i in unit:
            if i.id == arm.ARM_INS_IT:
                continue
            # A callee that puts it away first has no use for what was in it, and gives it back at the end.
            stored = inside and always(i) and what != FLAGS and (i.id in (arm.ARM_INS_PUSH, arm.ARM_INS_STMDB, arm.ARM_INS_STM) or i.id in (arm.ARM_INS_STR, arm.ARM_INS_STRD) and i.operands[-1].type == arm.ARM_OP_MEM and i.operands[-1].mem.base == arm.ARM_REG_SP)
            if what in reads(i) and i.cc not in sure:
                return not stored
            if is_call(i):
                if what in (0, 1, 2, 3):
                    return True
                to = target(i)
                if not inside and to is not None and what != 14 and self.by_callee(to, thumb != (i.id == arm.ARM_INS_BLX), what):
                    return True
                if always(i) and (what == 14 or inside and what == 12):
                    return False
                continue
            # Where a table leads is followed by whoever asked.
            if is_table(i) and len(unit) == 1:
                return None
            if leaves(i):
                back = i.id in (arm.ARM_INS_POP, arm.ARM_INS_LDM) or 14 in reads(i)
                if inside or i.id in (arm.ARM_INS_UDF, arm.ARM_INS_TRAP) or what == FLAGS and (back or nowhere):
                    if always(i):
                        return False
                    continue
                if what == FLAGS or what not in writes(i):
                    if what not in (12, 14, FLAGS) or what == 14 and not back:
                        return True
                    if not back and not nowhere and not self.last_one(i.address, thumb) and self.lands_on(i.address, thumb, what):
                        return True
            if what in writes(i):
                sure.add(i.cc)
            # An it covers a condition and its opposite.
            if always(i) and (what in writes(i) or leaves(i)) or any(opposite(cc) in sure for cc in sure if cc not in ALWAYS):
                return False
            # When something under a condition sets the flags and the condition holds afterwards, it held before.
            if FLAGS in writes(i) or is_call(i):
                sure &= {i.cc} - set(ALWAYS)
        return None

    def by_callee(self, at: int, thumb: bool, what) -> bool:
        key = (at, thumb, what)
        if key not in self.calls:
            self.calls[key] = False
            self.scan(at, thumb)
            self.calls[key] = self.from_(at, thumb, what, True)
        return self.calls[key]

    def from_(self, start: int, thumb: bool, what, inside: bool = False, nowhere: bool = False) -> bool:
        """Whether what runs from an address on uses it as it was. With `nowhere`, a jump through a register is taken to add nothing: whoever asks is asking about every place it could go."""
        # A place reached two ways is known for what both of them wrote.
        todo, came, known = [start], {start: None}, {start: frozenset()}
        while todo:
            at = todo.pop()
            sure = set(known[at])
            if len(came) > (200 if inside else 50000):
                return not inside
            unit = self.image.unit(at, thumb)
            if unit is None:
                return not inside
            used = self.taken(unit, thumb, what, inside, sure, nowhere)
            if used:
                return True
            if used is False:
                continue
            on = self.onward(unit, thumb)
            if is_table(unit[-1]):
                to = self.table(unit, thumb, came)
                if to is None:
                    return not inside
                on += to
            for t in on:
                # Down one side of a branch the condition holds, down the other its opposite.
                if unit[-1].id == arm.ARM_INS_B and not always(unit[-1]) and (unit[-1].cc if t != after(unit) else opposite(unit[-1].cc)) in sure:
                    continue
                if t not in known or known[t] - sure:
                    came.setdefault(t, at)
                    known[t] = frozenset(sure) & known.get(t, frozenset(sure))
                    todo.append(t)
        return False


class Copy:
    """One body taken apart: its dispatcher, and what it was."""

    def __init__(self, image: Image, lo: int, hi: int):
        self.image, self.lo, self.hi = image, lo, hi
        self.register = self.dispatcher = None
        self.blocks: dict[int, int] = {}
        self.thumb = True
        best = 0
        for thumb in (True, False):
            at = lo
            while at + 8 <= hi:
                found, end = self.arms(at, thumb)
                if len(found) > best and image.read(end, 2 if thumb else 4) == (b"\x00\xde" if thumb else b"\xf0\x00\xf0\xe7"):
                    best, self.dispatcher, self.blocks, self.thumb = len(found), at, {s: t for _r, s, t in found}, thumb
                    self.register = found[0][0]
                    if len(self.blocks) != len(found):
                        self.blocks = {}
                at = max(end, at + (2 if thumb else 4))

    def arms(self, at: int, thumb: bool):
        found = []
        while True:
            w = self.image.word(at)
            likely = (w & 0x8F00FBF0) == 0x0F00F1B0 if thumb else w >> 20 == 0xE35
            pair = [self.image.unit(at, thumb), self.image.unit(at + 4, thumb)] if likely and at + 8 <= self.hi else [None, None]
            if None in pair or pair[0][0].id != arm.ARM_INS_CMP or pair[1][0].id != arm.ARM_INS_B or pair[1][0].cc != arm.ARM_CC_EQ:
                return found, at
            reg, state, to = NUMBER.get(pair[0][0].operands[0].reg), pair[0][0].operands[1].imm & 0xFFFFFFFF, target(pair[1][0])
            if found and found[0][0] != reg or not self.lo <= to < self.hi:
                return found, at
            found.append((reg, state, to))
            at += 8


class Body:
    """The original and the copy, side by side."""

    def __init__(self, old: Image, new: Image, needs: Needs, copy: Copy, lo: int):
        self.old, self.new, self.needs, self.copy, self.lo, self.thumb = old, new, needs, copy, lo, copy.thumb
        self.bad: list[str] = []
        self.pairs: dict[int, int] = {}         # an address in the copy -> the one it is a copy of
        self.passed: set[int] = set()           # where the original was each time the copy went through the dispatcher
        self.back: set[int] = set()             # where the copy goes back to the old bytes
        self.targets: set[int] = set()
        self.todo: list[tuple[int, int]] = []

    def wrong(self, text: str):
        self.bad.append(text)

    def state(self, unit):
        """(condition, state) when this puts a number into the register the dispatcher tests."""
        i = unit[-1]
        if i.id == arm.ARM_INS_MOV and len(i.operands) == 2 and i.operands[1].type == arm.ARM_OP_IMM and not i.update_flags and NUMBER.get(i.operands[0].reg) == self.copy.register:
            return i.cc, i.operands[1].imm & 0xFFFFFFFF
        return None

    def to_dispatcher(self, at: int) -> bool:
        unit = self.new.unit(at, self.thumb)
        return unit is not None and jumps(unit) and target(unit[0]) == self.copy.dispatcher

    def arrive(self, a: int, state: int, where: int):
        if state not in self.copy.blocks:
            return self.wrong(f"{where:#x}: no dispatcher arm for state {state:#x}")
        self.passed.add(a)
        self.todo.append((a, self.copy.blocks[state]))
        return None

    def walk(self, roots):
        self.todo = list(roots)
        while self.todo and len(self.bad) < 3:
            self.follow(*self.todo.pop())

    def follow(self, a: int, c: int):
        gone = set()
        while len(self.bad) < 3:
            # What the engine put in: on over constants, back to the old bytes, or through the dispatcher.
            unit = self.new.unit(c, self.thumb)
            if unit is None:
                return self.wrong(f"{c:#x}: the copy of {a:#x} does not decode")
            chain = [a]
            while (u := self.old.unit(chain[-1], self.thumb)) is not None and jumps(u) and target(u[0]) not in chain:
                chain.append(target(u[0]))
            if jumps(unit):
                to = target(unit[0])
                if not self.copy.lo <= to < self.copy.hi:
                    if to not in chain:
                        self.wrong(f"{c:#x}: goes back to {to:#x}, and the original is at {a:#x}")
                    # Behind a call that does not return stands a constant, and that one can look like a branch.
                    self.targets |= set(chain[1:chain.index(to) + 1] if to in chain else ())
                    self.back.add(to)
                    return None
                if c in gone:
                    return None if len(chain) > 1 or jumps(u) else self.wrong(f"{c:#x}: goes round without end")
                gone.add(c)
                c = to
                continue
            said = self.state(unit)
            if said and len(unit) == 1 and always(unit[0]) and self.to_dispatcher(after(unit)):
                if c in gone:
                    return None
                gone.add(c)
                if said[1] not in self.copy.blocks:
                    return self.wrong(f"{c:#x}: no dispatcher arm for state {said[1]:#x}")
                self.targets |= set(chain[1:])
                self.passed.add(chain[-1])
                c = self.copy.blocks[said[1]]
                continue
            gone.clear()
            self.targets |= set(chain[1:])
            a = chain[-1]
            if c in self.pairs:
                return None if self.pairs[c] == a else self.wrong(f"{c:#x}: a copy of {self.pairs[c]:#x} and of {a:#x}")
            self.pairs[c] = a

            was = self.old.unit(a, self.thumb)
            if was is None:
                return self.wrong(f"{c:#x}: a copy of {a:#x}, which is no instruction")
            if len(was) == 1 and was[0].id in (arm.ARM_INS_B, arm.ARM_INS_CBZ, arm.ARM_INS_CBNZ):
                return self.fork(was[0], unit, a, c)
            nxt = self.same(was, unit, a, c)
            if nxt is None:
                return None
            for i in was:
                if i.id == arm.ARM_INS_B:
                    self.targets.add(target(i))
            if len(was) == 1 and always(was[0]) and leaves(was[0]):
                return None
            a, c = after(was), nxt
        return None

    def fork(self, was, unit, a: int, c: int):
        taken, on, now = target(was), a + was.size, unit[0]
        self.targets |= {taken, on}
        if was.id == arm.ARM_INS_B and (said := self.state(unit)) and len(unit) == 1 and always(now):
            second = self.new.unit(after(unit), self.thumb)
            other = self.state(second) if second else None
            if not other or other[0] != was.cc or len(second) != (2 if self.thumb else 1) or not self.to_dispatcher(after(second)):
                return self.wrong(f"{c:#x}: {was.mnemonic} at {a:#x} became something that is no choice between two states")
            self.arrive(on, said[1], c)
            return self.arrive(taken, other[1], c)
        same = len(unit) == 1 and now.id == was.id and now.cc == was.cc and (was.id == arm.ARM_INS_B or now.operands[0].reg == was.operands[0].reg)
        if not same:
            return self.wrong(f"{c:#x}: {was.mnemonic} {was.op_str} at {a:#x} became {now.mnemonic} {now.op_str}")
        self.todo += [(taken, target(now)), (on, c + now.size)]
        return None

    def same(self, was, now, a: int, c: int):
        """Where the copy goes on after doing what the original does here, or None."""
        if len(was) > 1:
            if len(now) != len(was) or bytes(was[0].bytes) != bytes(now[0].bytes):
                return self.wrong(f"{c:#x}: the it at {a:#x} covers something else")
            for p, q in zip(was[1:], now[1:]):
                if not self.one(p, q):
                    return self.wrong(f"{q.address:#x}: {p.mnemonic} {p.op_str} at {p.address:#x} became {q.mnemonic} {q.op_str}")
            return after(now)
        p, q = was[0], now[0]
        made = address_made(p, self.thumb)
        pc, ahead = (4, 2) if self.thumb else (8, 4)
        if made:
            rd, value = made
            first = address_made(q, self.thumb)
            if not first or first[0] != rd or q.cc != p.cc or q.update_flags:
                return self.wrong(f"{c:#x}: the address made at {a:#x} is not made here")
            return self.down_to(value, first[1], rd, p.cc, c + q.size, a)
        ops = [o.reg for o in p.operands if o.type == arm.ARM_OP_REG]
        if p.id == arm.ARM_INS_ADD and arm.ARM_REG_PC in ops[1:] and ops[0] != arm.ARM_REG_PC:
            if bytes(p.bytes) != bytes(q.bytes):
                return self.wrong(f"{c:#x}: {p.mnemonic} {p.op_str} at {a:#x} became {q.mnemonic} {q.op_str}")
            return self.down_to(0, (c - a) & 0xFFFFFFFF, NUMBER.get(ops[0]), p.cc, c + q.size, a)
        mem = p.operands[-1] if p.operands else None
        if mem is not None and mem.type == arm.ARM_OP_MEM and mem.mem.base == arm.ARM_REG_PC and mem.mem.index and p.id in (arm.ARM_INS_LDR, arm.ARM_INS_LDRB) and not leaves(p):
            w, v = self.old.word(a), self.new.word(c)
            rd = NUMBER.get(p.operands[0].reg)
            if v != ((w & 0xF0000000) | 0x008F0000 | rd << 12 | (w & 0xFFF)):
                return self.wrong(f"{c:#x}: the load through the pc at {a:#x} became {q.mnemonic} {q.op_str}")
            c = self.down_to(0, (c - a) & 0xFFFFFFFF, rd, p.cc, c + 4, a)
            if c is not None and self.new.word(c) != ((w & 0xF0400000) | 0x05900000 | rd << 16 | rd << 12):
                return self.wrong(f"{c:#x}: the load at {a:#x} does not follow")
            return None if c is None else c + 4
        if not self.one(p, q):
            return self.wrong(f"{c:#x}: {p.mnemonic} {p.op_str} at {a:#x} became {q.mnemonic} {q.op_str}")
        return c + q.size

    def down_to(self, want: int, have: int, rd: int, cc: int, c: int, a: int):
        while have != want:
            unit = self.new.unit(c, self.thumb)
            less = takes_off(unit[0], rd) if unit and len(unit) == 1 else None
            if not less or unit[0].cc != cc:
                return self.wrong(f"{c:#x}: the copy of {a:#x} is {(have - want) & 0xFFFFFFFF:#x} away from the address it should have")
            have = (have - less) & 0xFFFFFFFF
            c = after(unit)
        return c

    def one(self, p, q) -> bool:
        """One instruction for one."""
        to = target(p)
        if to is not None:
            return p.id == q.id and p.cc == q.cc and to == target(q)
        lit = literal(p, self.thumb)
        if lit:
            there = literal(q, self.thumb)
            regs = [[o.reg for o in i.operands if o.type == arm.ARM_OP_REG] for i in (p, q)]
            return p.id == q.id and p.cc == q.cc and regs[0] == regs[1] and there is not None and there[1] == lit[1] and self.copy.lo <= there[0] and there[0] + there[1] <= self.copy.hi and self.old.read(*lit) == self.new.read(*there) != b""
        return bytes(p.bytes) == bytes(q.bytes) and not reads_pc(p)

    def hand_over(self):
        """What the dispatcher destroys has to be of no use to whatever comes after it."""
        self.needs.scan(self.lo, self.thumb)
        for a in sorted(self.passed):
            for what in (self.copy.register, FLAGS):
                if self.needs.from_(a, self.thumb, what):
                    self.wrong(f"{a:#x} is reached through the dispatcher and wants {'the flags' if what == FLAGS else f'r{what}'}")


def entrance(image: Image, at: int, thumb: bool):
    """(where it goes, how long it is) for a branch the engine could have written at an address, or None."""
    w = image.word(at)
    if thumb and (w & 0xD000F800) == 0x9000F000 or not thumb and w >> 24 == 0xEA and not at % 4:
        unit = image.unit(at, thumb)
        return (target(unit[0]), 4) if unit and unit[0].id == arm.ARM_INS_B else None
    # ldr ip, [pc, #n] ; add ip, pc ; bx ip, or ldr ip, [pc] ; add pc, pc, ip, and the distance
    if thumb and w in (0xC004F8DF, 0xC008F8DF):
        rest = [image.unit(at + 4, True), image.unit(at + 6, True)]
        if None not in rest and rest[0][0].mnemonic == "add" and rest[1][0].id == arm.ARM_INS_BX:
            slot = ((at + 4) & ~3) + (w >> 16 & 0xFFF)
            return (image.word(slot) + at + 8) & 0xFFFFFFFE, slot + 4 - at
    if not thumb and w == 0xE59FC000 and image.word(at + 4) == 0xE08FF00C:
        return (image.word(at + 8) + at + 12) & 0xFFFFFFFF, 12
    return None


def changed(before: Image, new: Image, lands) -> tuple[list, list]:
    """Every branch into a copy that stands where old code was, as (from, to, length, thumb), and the changed bytes that are no part of one. Halves of two instructions can look like a branch in the other set, so `lands` says whether anything is there for one to arrive at."""
    found, loose = [], []
    for start, size in before.code:
        was, now = before.read(start, size), new.read(start, size)
        if was == now:
            continue
        at, end = 0, 0
        for page in range(0, size, 4096):
            if was[page:page + 4096] == now[page:page + 4096]:
                continue
            for at in range(max(page, end), min(page + 4096, size)):
                if at < end or was[at] == now[at]:
                    continue
                # The first bytes of it may be what was there before.
                for back in range(at & ~1, max(at - 13, end - 1), -2):
                    got = [(back + start, e[0], e[1], t) for t in (True, False) if (e := entrance(new, back + start, t)) and lands(e[0], t) and back + e[1] > at]
                    if got:
                        found += got[:1]
                        end = back + got[0][2]
                        break
                else:
                    loose.append(start + at)
    return found, loose


def left_behind(before: Image, needs: Needs, patches: dict, back, thumb: bool):
    """Follow the old bytes from wherever a copy goes back to them, up to the next branch into a copy. Yields what is wrong."""
    came, todo = {a: None for a in back}, list(back)
    covered = {a + k for a, n in patches.items() for k in range(n)}
    while todo:
        at = todo.pop()
        # Where a call does not return the copy still goes back to what is behind it, and that never happens.
        if at in patches or came[at] is None and not needs.comes_back(at, thumb):
            continue
        unit = before.unit(at, thumb)
        if unit is None or not any(s <= at < s + n for s, n in before.code):
            continue
        if any(k in covered for k in range(at, after(unit))):
            yield f"{at:#x} still runs where it was, and a branch was written over part of it"
            continue
        on = needs.onward(unit, thumb)
        if is_table(unit[-1]):
            # How far the table goes is written in front of it, where nothing is run any more.
            prior, back_to = {}, at
            for _ in range(16):
                step = next((n for n in (2, 4) if (u := before.unit(back_to - n, thumb)) and after(u) == back_to), None)
                if step is None:
                    break
                prior[back_to] = back_to - step
                back_to -= step
            on += needs.table(unit, thumb, prior) or []
        for t in on:
            if t not in came:
                came[t] = at
                todo.append(t)


def apart(index: list) -> list:
    """An index without the entries that only say again what the one before them did: that there is no unwinding from here on, which may be said of a stretch or of each function in it."""
    return [e for k, e in enumerate(index) if e[1] != "cannot" or not k or index[k - 1][1] != "cannot"]


def check(before_path: Path, after_path: Path, verbose: bool = False, limit: int = 12, keep: dict | None = None) -> tuple[int, int, int]:
    """(bodies taken apart, instructions compared, bodies that are wrong). With `keep`, every body read goes in there under the address it used to start at."""
    before, new = Image(before_path), Image(after_path)
    was, now = before.index(), new.index()
    flat = new.elf.get_section_by_name(".0flat")
    if flat is None:
        return 0, 0, 0
    top = flat["sh_addr"] + flat["sh_size"]
    complaints = []
    copies = [(a, says) for a, says in now if flat["sh_addr"] <= a < top]
    if apart([e for e in now if not flat["sh_addr"] <= e[0] < top]) != apart(was):
        complaints.append("the unwind index does not say about the old code what it said")
    if now != sorted(now, key=lambda e: e[0]):
        complaints.append("the unwind index is not in order")

    begins = [a for a, _ in copies]
    taken = [Copy(new, a, b) for a, b in zip(begins, [*begins[1:], top])]

    def lands(to: int, thumb: bool) -> bool:
        k = bisect.bisect_right(begins, to) - 1
        return k >= 0 and to < top and taken[k].thumb == thumb and (to == begins[k] or to in taken[k].blocks.values())

    patches, loose = changed(before, new, lands)
    if loose:
        complaints.append(f"{len(loose)} byte(s) of the old code changed and are no branch into a copy, the first at {loose[0]:#x}")
    into: dict[int, list] = {}
    for patch in patches:
        into.setdefault(bisect.bisect_right(begins, patch[1]) - 1, []).append(patch)

    named = {a for a, _ in was}
    for s in before.elf.iter_sections():
        if s["sh_type"] in ("SHT_DYNSYM", "SHT_SYMTAB"):
            named |= {y["st_value"] & ~1 for y in s.iter_symbols() if y["st_info"]["type"] == "STT_FUNC" and y["st_shndx"] != "SHN_UNDEF"}
    needs = Needs(before, named, set(), {p[0] for p in patches if p[1] in set(begins)})
    rules, lows = {a: says for a, says in was}, [a for a, _ in was]

    bodies = []
    for k, ((c, says), copy) in enumerate(zip(copies, taken)):
        tops = [p for p in into.get(k, []) if p[1] == c]
        if len(tops) != 1:
            complaints.append(f"{c:#x}: {len(tops)} jumps lead to the top of this copy")
            continue
        lo, _, length, thumb = tops[0]
        body = Body(before, new, needs, copy, lo)
        bodies.append(body)
        if keep is not None:
            keep[lo] = body
        if not copy.blocks or thumb != copy.thumb or any(p[3] != thumb for p in into[k]):
            body.wrong("no dispatcher in the set the jump to it is in")
            continue
        # In front of the first entry there are no rules, which is what "cannot" says.
        covering = bisect.bisect_right(lows, lo) - 1
        if (rules[lows[covering]] if covering >= 0 else "cannot") != says:
            body.wrong("the unwind index describes the copy differently")
        body.entries = {p[0]: p[2] for p in into[k]}
        body.long = length > 4
        body.walk([(p[0], p[1]) for p in into[k]])
        for image in (before, new):
            if len(image.seen) > 100000:
                image.seen.clear()
        for a in body.pairs.values():
            for i in before.unit(a, thumb):
                if lit := literal(i, thumb):
                    needs.constants |= set(range(lit[0] & ~1, lit[0] + lit[1], 2))

    compared = wrong = 0
    everywhere = {p[0]: p[2] for p in patches}
    for body in bodies:
        if not body.bad:
            for image in (before, new):
                if len(image.seen) > 100000:
                    image.seen.clear()
            body.hand_over()
            if body.long and needs.from_(body.lo, body.thumb, 12):
                body.wrong("the jump at the top goes through r12, and the body wants it")
            body.bad += list(left_behind(before, needs, everywhere, body.back, body.thumb))[:3]
            # Something that comes in from elsewhere arrives in the middle of a branch.
            for a, n in body.entries.items():
                if a != body.lo and any(t in body.targets or t in needs.starts for t in range(a + 1, a + n)):
                    body.wrong(f"{a:#x}: the branch written here goes over another way in")
        compared += len(body.pairs)
        if body.bad:
            wrong += 1
            if wrong <= limit:
                print(f"  {body.lo:#x} -> {body.copy.lo:#x}:")
                for line in body.bad[:3]:
                    print(f"      {line}")
        elif verbose:
            print(f"  {body.lo:#x}: {len(body.pairs)} instructions, {len(body.copy.blocks)} blocks, {len(body.entries) - 1} ways back in, agreed")
    for line in complaints[:limit]:
        print(f"  {line}")
    return len(bodies), compared, wrong + len(complaints)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("before", type=Path)
    ap.add_argument("after", type=Path)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    done, compared, wrong = check(args.before, args.after, args.verbose)
    print(f"{args.after.name}: {done} bodies taken apart, {compared} instructions followed through both, {wrong} wrong")
    return 1 if wrong or not done else 0


if __name__ == "__main__":
    sys.exit(main())

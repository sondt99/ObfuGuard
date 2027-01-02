#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Check that every aarch64 body --cff took apart still does what it did, by reading it.

Running a program says something about the paths it took. A library has thousands of functions and no main, so this walks the original and the copy side by side instead, from the entry of each, down every path, and asks at each step whether the two are at the same instruction. Where the copy has something the original does not -- a state written, a dispatcher, a branch back to the old bytes -- it is followed and not compared, and the walk goes on where it leads.

What has to hold on every path:

  * the next instruction of the original is the next one of the copy, to the bit, or names the same address where the two are relative to the pc
  * a conditional branch is the same condition, and each side of it leads to where that side led
  * a state goes to a dispatcher that knows it, every arm of a dispatcher is reached by counting down and testing for zero, and nothing added touches the flags
  * the register the state travels in is never read before something writes it again, by the body or by code it calls
  * the unwind rules in force at an instruction of the copy are the rules that were in force at the one it came from, and at anything added, the rules of the instruction it follows or of the one it leads to. Those two can differ in the original: a compiler that only describes calls leaves the frame described as standing after it has been taken down
  * in the old bytes nothing changed but the top and the branches into the copy, and each of those leads to the block that used to start there

The engine writes no map, so all of this is found from the jump at the top, and nothing here shares code with what it judges.

usage: verify_arm64_cff.py <before> <after> [--verbose]
"""
from __future__ import annotations

import argparse
import bisect
import io
import struct
import sys
from pathlib import Path

try:
    import capstone
    from capstone import arm64
    from elftools.dwarf.callframe import FDE, CallFrameInfo
    from elftools.dwarf.structs import DWARFStructs
    from elftools.elf.elffile import ELFFile
except ImportError as missing:
    print(f"skipped: {missing.name} is not installed")
    sys.exit(2)

COND = {"cbz", "cbnz", "tbz", "tbnz"}
ENDS = {"ret", "retaa", "retab", "eret", "br", "braa", "brab", "braaz", "brabz"}
# capstone gives the destination of these as read.
ONLY_WRITES_FIRST = {"lsl", "lsr", "asr", "ror", "ubfx", "sbfx", "ubfiz", "sbfiz", "sxtb", "sxth", "sxtw", "uxtb", "uxth", "uxtw", "umov", "smov"}
BRK = 0xD4200020


class Image:
    def __init__(self, path: Path):
        self.data = path.read_bytes()
        self.elf = ELFFile(io.BytesIO(self.data))
        self.loads = sorted((g["p_vaddr"], g["p_filesz"], g["p_offset"], g["p_flags"]) for g in self.elf.iter_segments() if g["p_type"] == "PT_LOAD")
        self.starts = [v for v, _n, _o, _f in self.loads]
        self.md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        self.md.detail = True
        self.seen: dict[int, object] = {}
        self._rules = None

    def read(self, at: int, n: int) -> bytes:
        i = bisect.bisect_right(self.starts, at) - 1
        if i < 0:
            return b""
        va, size, off, _flags = self.loads[i]
        return self.data[off + at - va:off + at - va + n] if at + n <= va + size else b""

    def insn(self, at: int):
        """The instruction at an address, or None."""
        if at not in self.seen:
            raw = self.read(at, 4)
            self.seen[at] = next(self.md.disasm(raw, at), None) if raw else None
        return self.seen[at]

    def rules(self):
        """{start: (size, FDE)} for what the table behind PT_GNU_EH_FRAME names, which is all an unwinder looks at."""
        if self._rules is not None:
            return self._rules
        hdr = next(g for g in self.elf.iter_segments() if g["p_type"] == "PT_GNU_EH_FRAME")["p_vaddr"]
        count = struct.unpack("<I", self.read(hdr + 8, 4))[0]
        table = struct.unpack(f"<{2 * count}i", self.read(hdr + 12, 8 * count))
        want = {hdr + table[2 * k + 1]: hdr + table[2 * k] for k in range(count)}
        self._rules = {}
        sections = [s for s in self.elf.iter_sections() if s["sh_addr"] and s["sh_type"] != "SHT_NOBITS" and any(s["sh_addr"] <= a < s["sh_addr"] + s["sh_size"] for a in want)]
        for s in sections:
            data, at = s.data(), s["sh_addr"]
            structs = DWARFStructs(little_endian=True, dwarf_format=32, address_size=8)
            for e in CallFrameInfo(io.BytesIO(data), len(data), at, structs, for_eh_frame=True).get_entries():
                if isinstance(e, FDE) and at + e.offset in want:
                    self._rules[want[at + e.offset]] = (e["address_range"], e)
        return self._rules


class Rows:
    """The unwind rules of one FDE, asked by address."""

    def __init__(self, fde):
        self.pcs, self.rows = [], []
        for line in fde.get_decoded().table:
            cfa = line["cfa"]
            said = (cfa.reg, cfa.offset, repr(cfa.expr))
            regs = {k: (v.type, repr(v.arg)) for k, v in line.items() if isinstance(k, int) and v.type not in ("UNDEFINED", "SAME_VALUE")}
            self.pcs.append(line["pc"])
            self.rows.append((said, regs))

    def at(self, pc: int):
        i = bisect.bisect_right(self.pcs, pc) - 1
        return self.rows[i] if i >= 0 else None


def relative_to(i):
    """What a pc-relative instruction names, or None when it is not one."""
    m = i.mnemonic
    if m in ("b", "bl", "adr", "adrp") or m in COND or m.startswith("b."):
        return i.operands[-1].imm
    if m.startswith("ldr") and len(i.operands) == 2 and i.operands[1].type == arm64.ARM64_OP_IMM:
        return i.operands[1].imm
    return None


def word(i) -> int:
    return struct.unpack("<I", bytes(i.bytes))[0]


def same_but_for_the_distance(a, b) -> bool:
    m = a.mnemonic
    if m != b.mnemonic:
        return False
    field = 0x03FFFFFF if m in ("b", "bl") else 0x0007FFE0 if m in ("tbz", "tbnz") else 0x60FFFFE0 if m in ("adr", "adrp") else 0x00FFFFE0
    return not (word(a) ^ word(b)) & ~field & 0xFFFFFFFF


def conditional(i) -> bool:
    return i.mnemonic in COND or i.mnemonic.startswith("b.")


class Register:
    """One general register in both widths, and who reads and writes it."""

    def __init__(self, n: int, image: Image):
        self.n, self.image = n, image
        self.ids = {getattr(arm64, f"ARM64_REG_W{n}"), getattr(arm64, f"ARM64_REG_X{n}")}
        self.called: dict[int, bool] = {}
        self.jumped: dict[int, bool] = {}

    def read_by(self, i) -> bool:
        if i.mnemonic.endswith("1716"):
            return self.n > 15
        reads, writes = (set(x) for x in i.regs_access())
        if i.mnemonic in ("cmp", "cmn", "tst", "ccmp", "ccmn"):
            reads |= writes
        elif i.mnemonic in ONLY_WRITES_FIRST:
            reads = {o.reg for o in i.operands[1:] if o.type == arm64.ARM64_OP_REG}
        return bool(reads & self.ids)

    def written_by(self, i) -> bool:
        return i.mnemonic not in ("cmp", "cmn", "tst", "ccmp", "ccmn", "bl", "blr") and bool(set(i.regs_access()[1]) & self.ids) or \
            i.mnemonic in ("umov", "smov") and i.operands[0].reg in self.ids

    def last_call(self, i) -> bool:
        """A function that ends in a call is one whose last call does not return, and what follows it is somebody else's."""
        return i.mnemonic == "bl" and i.address + 4 in self.image.rules()

    def taken_by_call(self, i) -> bool:
        """Whether what an instruction calls reads the register before writing it. Only a straight line is read: that is all outlined code is, and an ordinary function takes nothing here."""
        if i.mnemonic.startswith("blr") or i.mnemonic in ENDS and not i.mnemonic.startswith(("ret", "eret")):
            return self.n < 16
        return i.mnemonic == "bl" and self.taken_at(i.operands[0].imm)

    def taken_at(self, to: int) -> bool:
        if to not in self.called:
            self.called[to] = False
            # unw_getcontext writes every register down in order from x0, and what a temporary held when it was called means nothing to anybody.
            dump = [f"x{2 * k}, x{2 * k + 1}, [x0" + (f", #{16 * k:#x}]" if k else "]") for k in range(6)]
            stores = [j.op_str for j in map(self.image.insn, range(to, to + 48, 4)) if j is not None and j.mnemonic == "stp"]
            at, found = to, False
            for _ in range(0 if stores[:6] == dump else 64):
                j = self.image.insn(at)
                if j is None:
                    found = self.n < 16 and at == to
                    break
                if self.read_by(j) or self.taken_by_call(j) or j.mnemonic == "b" and self.live_at(j.operands[0].imm):
                    found = True
                    break
                if self.written_by(j) or conditional(j) or j.mnemonic in ENDS or j.mnemonic == "b" or self.last_call(j):
                    break
                at += 4
            self.called[to] = found
        return self.called[to]

    def live_at(self, start: int) -> bool:
        """Whether some path from an address reads the register before writing it."""
        if start in self.jumped:
            return self.jumped[start]
        self.jumped[start] = True
        seen, todo, found = set(), [start], False
        while todo and not found:
            at = todo.pop()
            while at not in seen:
                seen.add(at)
                i = self.image.insn(at)
                if i is None:
                    found = found or self.n < 16
                    break
                if self.read_by(i) or self.taken_by_call(i) or len(seen) > 50000:
                    found = True
                    break
                if conditional(i):
                    todo.append(i.operands[-1].imm)
                if self.written_by(i) or i.mnemonic in ENDS or self.last_call(i):
                    break
                at = i.operands[0].imm if i.mnemonic == "b" else at + 4
        self.jumped[start] = found
        return found


class Body:
    """One body and its copy, walked together."""

    def __init__(self, before: Image, after: Image, lo: int, size: int, entry: int, new_size: int, registers: dict):
        self.before, self.after, self.lo, self.hi, self.entry, self.end = before, after, lo, lo + size, entry, entry + new_size
        self.bad: list[str] = []
        self.dispatchers: dict[int, tuple[dict[int, int], int] | None] = {}
        self.pairs: dict[int, int] = {}           # an instruction of the copy -> the one it is
        self.added: dict[int, tuple[int, int]] = {}   # something the engine wrote -> the instructions of the original it is between
        self.register = None
        first = after.insn(entry)
        name = first.op_str.split(",")[0] if first is not None and first.mnemonic == "mov" else ""
        if name[:1] == "w" and name[1:].isdigit() and 10 <= int(name[1:]) <= 17:
            n = int(name[1:])
            self.register = registers.setdefault(n, Register(n, before))
        else:
            self.bad.append("the copy does not begin by writing a state to a register nobody owns")

    # ---- reading what the engine added

    def arms(self, at: int):
        """{state: block} for the dispatcher at an address, or None when there is none there."""
        if at not in self.dispatchers:
            found, gone, pos, w = {}, 0, at, f"w{self.register.n}"
            while self.entry <= pos < self.end:
                step, test = self.after.insn(pos), self.after.insn(pos + 4)
                if step is None or test is None or step.mnemonic not in ("sub", "add") or not step.op_str.startswith(f"{w}, {w}, #") \
                        or test.mnemonic != "cbz" or not test.op_str.startswith(f"{w}, "):
                    break
                gone += step.operands[2].imm if step.mnemonic == "sub" else -step.operands[2].imm
                if gone in found:
                    self.bad.append(f"two arms of the dispatcher at {at:#x} answer to one state")
                found[gone] = test.operands[1].imm
                pos += 8
            stop = self.after.insn(pos)
            self.dispatchers[at] = (found, pos + 4) if found and stop is not None and word(stop) == BRK else None
        return self.dispatchers[at][0] if self.dispatchers[at] else None

    def state_at(self, at: int):
        i = self.after.insn(at)
        return i.operands[1].imm if i is not None and i.mnemonic == "mov" and i.op_str.startswith(f"w{self.register.n}, #") else None

    def way_out(self, at: int):
        """Where a state written at an address leads, or None when nothing of the kind is there."""
        state, jump = self.state_at(at), self.after.insn(at + 4)
        arms = self.arms(jump.operands[0].imm) if state is not None and jump is not None and jump.mnemonic == "b" else None
        if arms is None:
            return None
        if state not in arms:
            self.bad.append(f"{at:#x} writes a state its dispatcher does not know")
        return arms.get(state)

    def choice(self, at: int):
        """(the branch, where it leads when taken, and when not) for two states written around a conditional branch, or None."""
        state, branch = self.state_at(at), self.after.insn(at + 4)
        if state is None or branch is None or not conditional(branch) or branch.operands[-1].imm != at + 12:
            return None
        fall, jump = self.way_out(at + 8), self.after.insn(at + 12)
        if fall is None:
            return None
        taken = self.arms(jump.operands[0].imm).get(state)
        if taken is None:
            self.bad.append(f"{at:#x} writes a state its dispatcher does not know")
            return None
        return branch, taken, fall

    # ---- walking

    def through(self, o: int) -> int:
        """Where the original really is, a branch to somewhere else in the body being no more than a way to get there."""
        went = set()
        while self.lo <= o < self.hi and o not in went:
            went.add(o)
            i = self.before.insn(o)
            if i is None or i.mnemonic != "b" or not self.lo <= i.operands[0].imm < self.hi:
                break
            o = i.operands[0].imm
        return o

    def walk(self, roots):
        todo, seen = list(roots), set()
        while todo and len(self.bad) < 4:
            o, n, lost, after = todo.pop()
            went = set()
            while n not in went:
                went.add(n)
                to = self.way_out(n)
                if to is None:
                    break
                self.added[n] = self.added[n + 4] = (after, o)
                n, lost = to, True
            o = self.through(o)
            if (o, n, lost) in seen:
                continue
            seen.add((o, n, lost))
            self.step(o, n, lost, after, todo)

    def step(self, o: int, n: int, lost: bool, after: int, todo: list):
        a, b, reg = self.before.insn(o) if self.lo <= o < self.hi else None, self.after.insn(n), self.register
        here = f"{n:#x}, which should be {o:#x}"
        if b is None or not self.entry <= n < self.end:
            self.bad.append(f"{here}, is not in the copy")
            return
        if b.mnemonic == "b":
            # Out of the copy: a tail call, or back to where the original still is.
            to = b.operands[0].imm
            if a is not None and a.mnemonic == "b" and a.operands[0].imm == to:
                self.pairs[n] = o
            elif self.through(to) == o:
                self.added[n] = (after, to)
            else:
                self.bad.append(f"{here}, leaves for {to:#x}")
                return
            # What follows a call at the very end of a body is the next function: the call does not return, and nothing is passed on.
            if lost and (reg.taken_at(to) if to == self.hi and self.before.insn(after).mnemonic.startswith("bl") else reg.live_at(to)):
                self.bad.append(f"{here}, leaves for {to:#x}, which wants x{reg.n}")
            return
        if a is None:
            self.bad.append(f"{here}, goes on where the original has no instruction")
            return
        picked = self.choice(n) if conditional(a) else None
        if picked:
            branch, taken, fall = picked
            if not same_but_for_the_distance(a, branch):
                self.bad.append(f"{here}, chooses by another condition")
            if reg.read_by(a):
                self.bad.append(f"{here}, tests x{reg.n} after writing a state to it")
            self.added[n] = self.added[n + 8] = self.added[n + 12] = (o, o)
            self.pairs[n + 4] = o
            todo += [(a.operands[-1].imm, taken, True, o), (o + 4, fall, True, o)]
            return
        if lost and (reg.read_by(a) or reg.taken_by_call(a)):
            self.bad.append(f"{here}, wants what the dispatcher overwrote in x{reg.n}")
            return
        self.pairs[n] = o
        if conditional(a):
            if not same_but_for_the_distance(a, b):
                self.bad.append(f"{here}, is not the same branch")
                return
            todo += [(a.operands[-1].imm, b.operands[-1].imm, lost, o), (o + 4, n + 4, lost, o)]
            return
        step, named = 4, relative_to(a)
        if a.mnemonic == "adr" and b.mnemonic == "adrp":
            low = self.after.insn(n + 4)
            rd = a.op_str.split(",")[0]
            if low is None or low.mnemonic != "add" or not low.op_str.startswith(f"{rd}, {rd}, #") or not b.op_str.startswith(f"{rd}, ") or b.operands[1].imm + low.operands[2].imm != named:
                self.bad.append(f"{here}, does not make the address {named:#x}")
            self.added[n + 4] = (o, o)
            step = 8
        elif named is not None:
            if not same_but_for_the_distance(a, b) or relative_to(b) != named:
                self.bad.append(f"{here}, names something else: {a.mnemonic} {a.op_str} became {b.mnemonic} {b.op_str}")
        elif word(a) != word(b):
            self.bad.append(f"{here}: {a.mnemonic} {a.op_str} became {b.mnemonic} {b.op_str}")
        if a.mnemonic not in ENDS:
            todo.append((o + 4, n + step, lost and not reg.written_by(a), o))

    # ---- what the walk does not see

    def left_behind(self):
        """Code nothing was seen to reach, in a body that jumps through a register, still runs where it was, and may want what an earlier block put in the register."""
        reached = set(self.pairs.values())
        if not any(self.before.insn(o).mnemonic in ENDS - {"ret", "retaa", "retab", "eret"} for o in reached):
            return
        for o in range(self.lo, self.hi, 4):
            i = self.before.insn(o)
            if o not in reached and i is not None and i.mnemonic not in ("b", "udf") and self.register.read_by(i):
                self.bad.append(f"{o:#x} was left behind and reads x{self.register.n}")
                return

    def old_bytes(self):
        """The (original, copy) pairs that the branches written into the old bytes claim, and a complaint about anything else that changed there."""
        was, now = self.before.read(self.lo, self.hi - self.lo), self.after.read(self.lo, self.hi - self.lo)
        pad = is_pad(self.before.insn(self.lo))
        claims = []
        for k in range(0, len(was), 4):
            if was[k:k + 4] == now[k:k + 4]:
                continue
            at, i = self.lo + k, self.after.insn(self.lo + k)
            if i is None or i.mnemonic != "b" or not self.entry <= i.operands[0].imm < self.end:
                self.bad.append(f"{at:#x} changed, and not into a branch to the copy")
            elif k == 4 * pad:
                if i.operands[0].imm != self.entry:
                    self.bad.append("the jump at the top does not go to the start of the copy")
            else:
                # Behind a landing pad, which stays where it is and is also the first instruction of the block.
                head = at - 4 * is_pad(self.before.insn(at - 4))
                claims.append((head, i.operands[0].imm, True, head))
        return claims

    def rules(self, old, new):
        """The unwind rules, at every instruction compared and everything added."""
        for n, o in self.pairs.items():
            if new.at(n) != old.at(o):
                self.bad.append(f"{n:#x} is described as {new.at(n)}, and {o:#x} was {old.at(o)}")
                return
        for n, (last, to) in self.added.items():
            if new.at(n) not in (old.at(last), old.at(to), old.at(self.through(to))):
                self.bad.append(f"{n:#x} was added between {last:#x} and {to:#x} and is described as {new.at(n)}, not {old.at(last)} or {old.at(to)}")
                return
        for at, found in self.dispatchers.items():
            if found and any(new.at(pc) != new.at(to) for pc in range(at, found[1], 4) for to in found[0].values()):
                self.bad.append(f"the dispatcher at {at:#x} is not described as the blocks it leads to")
                return


def is_pad(i) -> bool:
    return i is not None and i.mnemonic == "bti"


def check(before_path: Path, after_path: Path, verbose: bool = False, limit: int = 12, keep: dict | None = None) -> tuple[int, int, int]:
    """(bodies taken apart, instructions compared, bodies that are wrong). With `keep`, every body read goes in there under the address it used to start at."""
    before, after = Image(before_path), Image(after_path)
    old, new, registers = before.rules(), after.rules(), {}
    done = compared = wrong = 0
    for lo, (size, fde) in sorted(old.items()):
        if before.read(lo, 8) == after.read(lo, 8):
            continue
        # A decoded instruction is a few kilobytes of Python, and a library has a million of them.
        for image in (before, after):
            if len(image.seen) > 100000:
                image.seen.clear()
        jump = after.insn(lo + 4 * is_pad(before.insn(lo)))
        entry = jump.operands[0].imm if jump is not None and jump.mnemonic == "b" else 0
        if entry not in new or entry in old:
            continue                                        # the junk engine moves whole bodies, and is not what this reads
        done += 1
        body = Body(before, after, lo, size, entry, new[entry][0], registers)
        if keep is not None:
            keep[lo] = body
        if body.register is not None:
            body.walk([(lo, entry, True, lo)] + body.old_bytes())
            compared += len(body.pairs)
            body.left_behind()
            if not body.bad:
                body.rules(Rows(fde), Rows(new[entry][1]))
        if body.bad:
            wrong += 1
            if wrong <= limit:
                print(f"  {lo:#x} -> {entry:#x}:")
                for line in body.bad[:3]:
                    print(f"      {line}")
        elif verbose:
            print(f"  {lo:#x}: {len(body.pairs)} instructions, {sum(len(d[0]) for d in body.dispatchers.values() if d)} blocks behind {sum(bool(d) for d in body.dispatchers.values())} dispatcher(s), agreed")
    return done, compared, wrong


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

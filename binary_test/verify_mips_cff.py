#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""A flattened MIPS body has to still be a dispatcher that can reach every block it was cut into.

verify_mips.py asks whether a body that moved still means what it meant, and that question is still the right one here: a flattened body is a moved body with its middle taken apart, and every branch in it was re-encoded at a new address. What it cannot ask is whether the loop built around those pieces holds together, and running the library answers only for the blocks the run happened to reach. A state nothing tests is a `break` on a path that may not be taken until a customer takes it, and a state the dispatcher tests but nothing assigns is a block that is simply gone.

So this reads the shape elf_mips_cff.cpp emits and checks it holds together, for every body at once and without running any of it. The shape, as words in .text.unlikely: the head copied verbatim, one `ori $at, $zero, state` entering the chain, the chain itself -- `addiu $at, $at, -delta`, `beqz $at, block`, `nop` per arm, and a `break` where the arms run out -- and behind that the blocks, in whatever order the shuffle put them.

What it checks, for each body named by an FDE inside the flattened section:

  * The trampoline left at the old entry resolves to the new address. The words are carried out rather than matched, because how many it takes depends on the address. It must not write $t9: the body it lands in builds $gp out of $t9 and would otherwise compute it from nothing.
  * The FDE's range is the range of the bytes actually emitted -- the blocks tile it end to end, and the padding behind it reaches the next body exactly. An FDE that stops short describes part of a body, which is worse than describing none of it.
  * The head is the original body's first instructions, word for word, with only re-pointed branches allowed to differ. That is also what says this is the body the trampoline claims it is.
  * Every state any transition assigns reaches a block, carried out arm by arm the way the processor would. This is the check that catches a dispatcher handed a register the body also writes; verify_arm32_cff.py has the same one for the same reason, and on MIPS the register is $at and the arms subtract rather than compare.
  * The deltas, applied in order, reach each state the chain tests, each at its own arm. A delta that is not positive makes an earlier arm catch a later arm's state, and the block behind the later one becomes unreachable.
  * Every `beqz` in the chain lands on the first word of a block and every block is named by one, so nothing is entered in its middle and nothing is laid out that cannot be reached.
  * Every `b` that goes back into the body lands on the chain's first arm, with a state in its delay slot. Anywhere else is a jump into the middle of the dispatcher.
  * Every branch names a word inside the body or an address outside it that the original body also named. The distance is in the instruction, and copied as it was it leads somewhere else from the new place.
  * `j` and `jal` carry no distance at all -- 26 bits of word address, and the top four from the delay slot's own program counter -- so the word still names the same place only while the new location shares a 256 MB region with the old one.
  * No indirect jump through anything but $ra or $t9, and nothing that transfers control sitting in another's delay slot.
  * A conditional block end is re-pointed to offset 3, over its delay slot and the transition it skips, and the word it lands on starts a transition.

Usage:
    python3 verify_mips_cff.py original.so obfuscated.so
"""
from __future__ import annotations

import re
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

AT, T9 = 1, 25                   # the hardware numbers, which is what a word carries
SAFE_INDIRECT = {M.MIPS_REG_RA, M.MIPS_REG_T9}
ABSOLUTE = {M.MIPS_INS_J, M.MIPS_INS_JAL}
INDIRECT = {M.MIPS_INS_JR, M.MIPS_INS_JALR, M.MIPS_INS_JALRC, M.MIPS_INS_JALRS,
            M.MIPS_INS_JRADDIUSP, M.MIPS_INS_JR16}
# Listed rather than asked of capstone's groups, which do not cover them: 5.0.7 gives `jal` no generic group at all and `bal` only CS_GRP_BRANCH_RELATIVE, so anything that reads the groups alone sees a body full of calls as a body with no control flow in it. That is not a hypothetical -- in asset_cache the two `bal`s of the flattened body came out naming an address 245,920 bytes from the one they named before, outside everything the new image maps, and this list is the only reason they were looked at.
CALLS = {M.MIPS_INS_JAL, M.MIPS_INS_JALX, M.MIPS_INS_JALR, M.MIPS_INS_JALRC, M.MIPS_INS_JALRS,
         M.MIPS_INS_BAL, M.MIPS_INS_BGEZAL, M.MIPS_INS_BLTZAL, M.MIPS_INS_BGEZALL,
         M.MIPS_INS_BLTZALL}
UNCONDITIONAL = {M.MIPS_INS_B, M.MIPS_INS_J}
BREAK = 0x0000000D
TRAMPOLINE_MAX = 28              # lui, ori, dsll, ori, daddu, jr, nop
MAX_BLOCKS = 1000                # kMaxBlocks, so a body that does not end stops this rather than hanging it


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
        """(start, length) for every FDE. The engine cannot grow the original .eh_frame without moving everything behind it, so what it moved is described in a section of its own -- .eh_frame.1 for the first pass over an image, .1ehfrm for the next -- and all of them are read here."""
        out = []
        for s in self.elf.iter_sections():
            if s.name != ".eh_frame" and not re.fullmatch(r"\.eh_frame\.\d+", s.name):
                continue
            d, base, off = s.data(), s.header.sh_addr, 0
            while off + 16 <= len(d):
                (ln,) = struct.unpack_from("<I", d, off)
                if ln == 0 or ln == 0xFFFFFFFF:
                    break
                (cie,) = struct.unpack_from("<I", d, off + 4)
                if cie != 0:
                    # A 64-bit MIPS linker writes initial_location and address_range as eight bytes each, and leaves the four-byte CIE pointer alone.
                    if self.wide:
                        (pc,) = struct.unpack_from("<q", d, off + 8)
                        (rng,) = struct.unpack_from("<Q", d, off + 16)
                    else:
                        (pc,) = struct.unpack_from("<i", d, off + 8)
                        (rng,) = struct.unpack_from("<I", d, off + 12)
                    out.append(((base + off + 8 + pc) & self.mask, rng))
                off += 4 + ln
        return out


def signed16(v: int) -> int:
    v &= 0xFFFF
    return v - (1 << 16) if v >> 15 else v


def ori_at(w: int):
    """The state an `ori $at, $zero, imm` puts in the scratch register, or None when the word is something else."""
    return w & 0xFFFF if (w >> 26) == 0x0D and (w >> 21 & 31) == 0 and (w >> 16 & 31) == AT else None


def addiu_at(w: int):
    """What an `addiu $at, $at, imm` adds. The engine writes these with a negative immediate, so the chain counts a state down."""
    return signed16(w) if (w >> 26) == 0x09 and (w >> 21 & 31) == AT and (w >> 16 & 31) == AT else None


def beqz_at(w: int):
    """The word offset of a `beqz $at, somewhere`, which is one arm of the chain."""
    return signed16(w) if (w >> 26) == 0x04 and (w >> 21 & 31) == AT and (w >> 16 & 31) == 0 else None


def uncond_b(w: int):
    """The word offset of a `b somewhere`, which the hardware spells as beq $zero, $zero."""
    return signed16(w) if (w >> 26) == 0x04 and (w >> 21 & 31) == 0 and (w >> 16 & 31) == 0 else None


def destination(w: int):
    """Which register a word leaves a value in, read for the handful of forms a trampoline is made of and nothing else.

    The walk below already refuses every register but $at, so today this says the same thing twice. It is worth saying twice because the two say it for different reasons: the walk is about what this script can carry out, and this is about what the body on the other side needs, which is that $t9 still holds the address the function was entered at. Widen the walk and the second reason does not come along by itself.
    """
    op, funct = w >> 26, w & 63
    if op in (0x0F, 0x0D, 0x09):                       # lui, ori, addiu: the destination is rt
        return w >> 16 & 31
    if op == 0 and funct in (0x21, 0x2D, 0x38, 0x3C):  # addu, daddu, dsll, dsll32: it is rd
        return w >> 11 & 31
    return None


def trampoline(blob: bytes, entered_at: int, wide: bool, relocatable: bool):
    """(where it goes, how long it is, "") for the jump at the start of `blob`, or (None, 0, what is wrong with it).

    The words are carried out one at a time the way the processor would, with $t9 holding the address the function was entered at when the image is relocatable and nothing when it is not. Anything but the few instructions a trampoline is made of, and any register but $at, is a reason to stop.
    """
    top = (1 << 64) - 1 if wide else (1 << 32) - 1

    def signed32(v: int) -> int:
        v &= 0xFFFFFFFF
        return (v - (1 << 32) if v >> 31 else v) & top

    at, bias_added = None, False
    words = struct.unpack(f"<{len(blob) // 4}I", blob[:len(blob) // 4 * 4])
    for i, w in enumerate(words):
        op, rs, rt, rd, shift, funct = w >> 26, w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63
        if op == 0x0F and rs == 0 and rt == AT:
            at = signed32((w & 0xFFFF) << 16)
        elif op == 0x0D and rt == AT and rs in (0, AT):
            if rs == AT and at is None:
                return None, 0, "uses $at before anything is in it"
            at = (at if rs == AT else 0) | (w & 0xFFFF)
        elif op == 0 and funct == 0x38 and rs == 0 and rt == rd == AT and wide and at is not None:
            at = (at << shift) & top
        elif op == 0 and funct == (0x2D if wide else 0x21) and {rs, rt} == {AT, T9} and rd == AT and at is not None:
            if not relocatable:
                return None, 0, "adds $t9 in an image that is not relocatable, where nothing promises what $t9 holds"
            at, bias_added = (at + entered_at) & top, True
        elif op == 0 and funct == 0x08 and rs == AT and at is not None:
            if i + 1 >= len(words) or words[i + 1] != 0:
                return None, 0, "has something other than nop in its delay slot"
            if relocatable and not bias_added:
                return None, 0, "is in a relocatable image and does not add $t9, so it names a link-time address"
            return at, 4 * (i + 2), ""
        else:
            return None, 0, f"is not one this knows: word {i} is {w:#010x}"
    return None, 0, "does not reach a jump"


def region(addr: int) -> int:
    return addr & ~0x0FFFFFFF


def decode(md, blob: bytes, at: int):
    """Every instruction of a body, by address, and how many bytes came back. A word capstone will not read ends the walk, and the caller compares what it got against the length it asked for."""
    out, covered = {}, 0
    for ins in md.disasm(blob, at):
        out[ins.address] = ins
        covered += ins.size
    return out, covered


def transfers(ins) -> bool:
    """Whether this transfers control, which on MIPS is also whether the instruction behind it is a delay slot."""
    return (capstone.CS_GRP_JUMP in ins.groups or capstone.CS_GRP_CALL in ins.groups
            or ins.id in ABSOLUTE or ins.id in INDIRECT or ins.id in CALLS)


def is_call(ins) -> bool:
    return capstone.CS_GRP_CALL in ins.groups or ins.id in CALLS


def imm_target(ins):
    """Where the instruction says it goes. Every MIPS branch and jump that names a place puts it last: beq has two registers in front of it, bgtz one, j and b none."""
    ops = ins.operands
    if not ops or ops[-1].type != M.MIPS_OP_IMM:
        return None
    return ops[-1].imm


def lands_on(deltas: list[int], state: int):
    """Which arm of the chain a state stops at, carried out the way the processor would rather than looked up: each arm subtracts in turn, and the one that leaves zero in $at is the one that branches."""
    at = state
    for k, d in enumerate(deltas):
        at = (at - d) & 0xFFFFFFFF
        at = at - (1 << 32) if at >> 31 else at
        if at == 0:
            return k
    return None


def transition(words: list[int], j: int, n: int, base: int, arms_addr: int):
    """(the state it assigns, "") for the two words at j when they are a jump back to the chain with the state in the delay slot, or (None, what they are instead)."""
    if j + 1 >= n:
        return None, "it runs off the end of the body"
    off = uncond_b(words[j])
    if off is None:
        return None, f"{words[j]:#010x} is no unconditional branch"
    goes = base + (j + 1) * 4 + off * 4
    if goes != arms_addr:
        return None, f"it branches to {goes:#x} and the chain's first arm is at {arms_addr:#x}"
    state = ori_at(words[j + 1])
    if state is None:
        return None, f"its delay slot holds {words[j + 1]:#010x} and not an `ori $at, $zero, state`"
    return state, ""


def check_body(obf: Image, md, old: tuple, new: tuple, limit: int, tally: dict, bad: list) -> None:
    """One flattened body, read as the words the engine wrote: the head, the chain, and the blocks behind it. Nothing of it reaches limit, which is where the next body begins or where the section ends."""
    old_addr, old_len, old_bytes = old
    new_va, new_len = new
    blob = obf.read(new_va, new_len)
    if blob is None or new_len % 4:
        bad.append(f"the body at {new_va:#x} is not {new_len} mapped and word-aligned bytes, which is what its FDE claims")
        return
    words = list(struct.unpack(f"<{new_len // 4}I", blob))
    n = len(words)
    insns, covered = decode(md, blob, new_va)
    if covered != new_len:
        bad.append(f"the flattened body at {new_va:#x} does not decode end to end ({covered} of {new_len} bytes)")
        return
    was, was_covered = decode(md, old_bytes, old_addr)
    if was_covered != old_len:
        bad.append(f"the body at {old_addr:#x} this came from does not decode end to end ({was_covered} of {old_len} bytes)")
        return

    # Where the original body went, and which 256 MB region each of its absolute jumps was in. A `j` copied verbatim names the same place only from the same region, and the same word in another region names another address entirely.
    named, elsewhere, was_absolute = set(), set(), {}
    for a, ins in was.items():
        if ins.id in ABSOLUTE:
            (w,) = struct.unpack_from("<I", old_bytes, a - old_addr)
            was_absolute.setdefault(w, set()).add(region(a + 4))
        t = imm_target(ins)
        if t is None or not transfers(ins):
            continue
        named.add(t)
        if not old_addr <= t < old_addr + old_len:
            elsewhere.add(t)

    # The dispatcher is looked for rather than assumed to be first, because the head in front of it is as long as the unwind rules make it: three words of $gp prologue in a position-independent body, one in a leaf.
    head_words = None
    for i in range(max(0, n - 3)):
        if (ori_at(words[i]) is not None and addiu_at(words[i + 1]) is not None
                and beqz_at(words[i + 2]) is not None and words[i + 3] == 0):
            head_words = i
            break
    if head_words is None:
        bad.append(f"the body at {new_va:#x} holds no `ori $at` followed by a chain of subtractions, so nothing in it dispatches")
        return
    entry_state = ori_at(words[head_words])
    arms_at = head_words + 1
    arms_addr = new_va + arms_at * 4

    deltas, arm_target, k = [], [], arms_at
    while k + 2 < n and words[k] != BREAK and len(deltas) <= MAX_BLOCKS:
        step, off = addiu_at(words[k]), beqz_at(words[k + 1])
        if step is None or off is None or words[k + 2] != 0:
            bad.append(f"arm {len(deltas)} of the chain at {arms_addr:#x} is {words[k]:#010x} {words[k + 1]:#010x} {words[k + 2]:#010x} and not an addiu, a beqz on $at and a nop")
            return
        deltas.append(-step)
        arm_target.append(new_va + (k + 2) * 4 + off * 4)
        k += 3
    if len(deltas) > MAX_BLOCKS:
        bad.append(f"the chain at {arms_addr:#x} runs past {MAX_BLOCKS} arms, which is past kMaxBlocks and past anything this reads as a chain")
        return
    if k >= n or words[k] != BREAK:
        bad.append(f"the chain at {arms_addr:#x} does not end in a break, so a state matching no arm falls into whichever block the shuffle laid out first")
        return
    tally["arm"] += len(deltas)

    reached, assigned, at, guard = [], [(new_va + head_words * 4, entry_state)], k + 1, 0
    while at < n and guard <= MAX_BLOCKS:
        guard += 1
        start, ended = at, None
        while at < n:
            here = new_va + at * 4
            ins = insns[here]
            if not transfers(ins) or is_call(ins):
                # A call comes back, so its delay slot is read as the ordinary instruction it is rather than skipped over.
                at += 1
                continue
            if ins.id in INDIRECT:
                ended, at = "terminal", at + 2                  # jr $ra, or a tail call through $t9
                break
            goes = imm_target(ins)
            if goes is None:
                bad.append(f"the instruction at {here:#x} transfers control and names no place, and this knows no such block end")
                return
            inside = new_va <= goes < new_va + new_len
            unconditional = uncond_b(words[at]) is not None or ins.id in UNCONDITIONAL
            if unconditional and (not inside or goes < new_va + head_words * 4):
                # A tail call keeps its own target, and so does a branch back into the head, which is not a shape to be surprised by: the head runs as far as the last unwind rule, which in the six bodies here was 1, 1, 4, 10, 36 and 52 words, and the long ones hold the whole epilogue. Three of the six end a block by branching into it -- thirteen blocks between them -- and such a block re-enters the chain through the `ori` the head ends on rather than through a transition of its own.
                ended, at = "terminal", at + 2
                break
            if unconditional:
                state, why = transition(words, at, n, new_va, arms_addr)
                if state is None:
                    bad.append(f"the block at {new_va + start * 4:#x} ends in a branch back into the body that is no transition: {why}")
                    return
                assigned.append((here, state))
                ended, at = "transition", at + 2
                break
            if not inside:
                bad.append(f"the block at {new_va + start * 4:#x} ends in a conditional branch out of the body at {here:#x}, so the path that does not take it runs into whatever the shuffle laid out behind")
                return
            # A conditional end: the branch keeps its condition and is re-pointed three words on, over its own delay slot and the transition for the side it did not take.
            if words[at] & 0xFFFF != 3:
                bad.append(f"the conditional branch at {here:#x} ending the block at {new_va + start * 4:#x} carries offset {signed16(words[at])} and the shape the engine writes puts the transition it skips exactly three words on")
                return
            for step, side in ((2, "falls through to"), (4, "branches to")):
                state, why = transition(words, at + step, n, new_va, arms_addr)
                if state is None:
                    bad.append(f"the block at {new_va + start * 4:#x} ends conditionally and what it {side} at {new_va + (at + step) * 4:#x} is no transition: {why}")
                    return
                assigned.append((new_va + (at + step) * 4, state))
            tally["conditional"] += 1
            ended, at = "conditional", at + 6
            break
        if ended is None:
            bad.append(f"the block at {new_va + start * 4:#x} runs to the end of the body without reaching a transition, a return or a tail call")
            return
        reached.append(new_va + start * 4)
    tally["block"] += len(reached)
    tally["transition"] += len(assigned) - 1

    # What the blocks cover is what was emitted, and the FDE has to say so: an unwinder that stops part-way through a body describes a frame it cannot describe.
    if at != n:
        bad.append(f"the blocks of the body at {new_va:#x} cover {at * 4} bytes and its FDE covers {new_len}, so what was emitted and what is described are not the same body")
        return
    pad = -new_len % 16
    behind = obf.read(new_va + new_len, pad)
    if behind is None or behind.strip(b"\0"):
        bad.append(f"the {pad} byte(s) behind the body at {new_va:#x} are not the zero padding the engine writes out to the next sixteen, so its FDE stops short of what was emitted there")
    elif new_va + new_len + pad != limit:
        bad.append(f"the body at {new_va:#x} and its padding end at {new_va + new_len + pad:#x} and the next body begins at {limit:#x}")

    # Every arm names the first word of a block and every block is named by an arm. A target one word into a block runs the block from the middle; a block no arm names is dead weight the shuffle moved for nothing.
    starts = set(reached)
    for i, t in enumerate(arm_target):
        if t % 4 or not new_va <= t < new_va + new_len:
            bad.append(f"arm {i} of the chain at {arms_addr:#x} branches to {t:#x}, which is no word inside the body")
        elif t not in starts:
            bad.append(f"arm {i} of the chain at {arms_addr:#x} branches to {t:#x}, which is inside a block and not the first word of one")
    if len(set(arm_target)) != len(arm_target):
        bad.append(f"two arms of the chain at {arms_addr:#x} branch to the same block, so one state can never be told from another")
    for s in sorted(starts - set(arm_target)):
        bad.append(f"the block at {s:#x} is named by no arm of the chain at {arms_addr:#x}, so nothing can ever reach it")

    # The chain carried out, once per state anything assigns and once per state it tests. The first catches a dispatcher handed a state it has no arm for; the second catches a delta that does not step the chain forward, which makes an earlier arm answer for a later one's state.
    tested = []
    running = 0
    for d in deltas:
        running += d
        tested.append(running)
    for where, state in assigned:
        if lands_on(deltas, state) is None:
            bad.append(f"the state {state} set at {where:#x} runs the whole chain down to the break at {new_va + k * 4:#x}, so the dispatcher traps instead of reaching a block")
        else:
            tally["state"] += 1
    for i, state in enumerate(tested):
        got = lands_on(deltas, state)
        if got != i:
            bad.append(f"arm {i} of the chain at {arms_addr:#x} tests state {state}, and the chain stops that state at arm {got}, so the block at {arm_target[i]:#x} is unreachable")

    # The head keeps its bytes where they are so the unwind rules keep meaning what they meant, which is also what says this is the body the trampoline claimed. Only a re-pointed branch may differ: a MIPS instruction cannot change length, so nothing else in it had a reason to.
    for i in range(head_words):
        (before,) = struct.unpack_from("<I", old_bytes, i * 4)
        if words[i] == before:
            tally["head"] += 1
            continue
        ins = was.get(old_addr + i * 4)
        t = imm_target(ins) if ins is not None else None
        want = None
        if (ins is not None and transfers(ins) and ins.id not in ABSOLUTE
                and ins.id not in INDIRECT and t is not None):
            want = new_va + (t - old_addr) if old_addr <= t < old_addr + head_words * 4 else t
        if want is None or imm_target(insns[new_va + i * 4]) != want:
            bad.append(f"word {i} of the head of the body moved from {old_addr:#x} to {new_va:#x} is {words[i]:#010x} and was {before:#010x}, and no re-pointed branch accounts for the difference")
            break
        tally["head"] += 1

    for addr, ins in sorted(insns.items()):
        if ins.id in INDIRECT:
            ops = ins.operands
            if not ops or ops[0].type != M.MIPS_OP_REG or ops[0].reg not in SAFE_INDIRECT:
                bad.append(f"the body at {new_va:#x} jumps indirectly at {addr:#x} through neither $ra nor $t9, and what that reads is a table nothing here can follow")
            else:
                tally["indirect"] += 1
        if not transfers(ins):
            continue
        behind = insns.get(addr + 4)
        if behind is not None and transfers(behind):
            bad.append(f"the word at {addr + 4:#x} sits in the delay slot of the branch at {addr:#x} and transfers control itself, which MIPS does not define")
        else:
            tally["slot"] += 1
        if ins.id in ABSOLUTE:
            w = words[(addr - new_va) // 4]
            tally["absolute"] += 1
            if w not in was_absolute:
                bad.append(f"the j/jal at {addr:#x} is {w:#010x}, a word the body at {old_addr:#x} never held")
            elif region(addr + 4) not in was_absolute[w]:
                bad.append(f"the j/jal at {addr:#x} is in the 256 MB region at {region(addr + 4):#x} and every copy of that word in the body at {old_addr:#x} was in another, so it names somewhere else now")
        t = imm_target(ins)
        if t is None:
            continue
        if new_va <= t < new_va + new_len:
            tally["in"] += 1
            if t % 4:
                bad.append(f"the branch at {addr:#x} names {t:#x} inside its own body, which is no word boundary")
            elif t < new_va + head_words * 4 and old_addr + (t - new_va) not in named:
                # The head sits at the same offsets it had, so a branch into it is the one place inside the body where the original still says what the right answer is.
                bad.append(f"the branch at {addr:#x} names {t:#x}, word {(t - new_va) // 4} of the head, and the body at {old_addr:#x} never branched to its word {(t - new_va) // 4}")
        elif old_addr <= t < old_addr + old_len:
            tally["out"] += 1
            bad.append(f"the branch at {addr:#x} still names {t:#x} inside the body it was copied from, where a trampoline is now")
        else:
            tally["out"] += 1
            if t not in elsewhere:
                bad.append(f"the branch at {addr:#x} goes to {t:#x}, where the body at {old_addr:#x} never went")


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    orig, obf = Image(Path(sys.argv[1])), Image(Path(sys.argv[2]))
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
    # ET_DYN. The trampoline has to add $t9 there, because the loader's bias is in $t9 and in nothing else it can reach.
    relocatable = orig.elf.header.e_type == "ET_DYN"

    # The section this pass added. An image flattened before has that pass's as well, under a lower number.
    flat = next((s for s in obf.elf.iter_sections() if re.fullmatch(r"\.text\.unlikely(\.\d+)?", s.name)
                 and orig.elf.get_section_by_name(s.name) is None), None)
    if flat is None:
        print("the obfuscated image has no flattened section")
        return 1
    lo, hi = flat.header.sh_addr, flat.header.sh_addr + flat.header.sh_size

    bad: list[str] = []
    moved = sorted((a, n) for a, n in obf.fdes() if lo <= a < hi)
    if not moved:
        print("no FDE describes the flattened section, so nothing can be checked there")
        return 1

    tally = {"tramp": 0, "head": 0, "arm": 0, "block": 0, "transition": 0, "state": 0,
             "conditional": 0, "in": 0, "out": 0, "absolute": 0, "indirect": 0, "slot": 0}
    pairs, landed = [], {}
    for old_addr, old_len in sorted(dict(orig.fdes()).items()):
        shown = min(old_len, TRAMPOLINE_MAX)
        head, now = orig.read(old_addr, shown), obf.read(old_addr, shown)
        if head is None or now is None or head == now:
            continue
        dest, taken, wrong = trampoline(now, old_addr, wide, relocatable)
        if wrong:
            bad.append(f"the trampoline at {old_addr:#x} {wrong}")
            continue
        if not lo <= dest < hi:
            bad.append(f"the trampoline at {old_addr:#x} resolves to {dest:#x}, which is not in {flat.name}")
            continue
        if any(destination(w) == T9 for w in struct.unpack(f"<{taken // 4}I", now[:taken])):
            bad.append(f"the trampoline at {old_addr:#x} writes $t9, and the body it jumps to builds $gp out of $t9")
            continue
        tally["tramp"] += 1
        landed.setdefault(dest, []).append(old_addr)
        pairs.append((old_addr, old_len, dest))

    described = dict(moved)
    for dest, froms in sorted(landed.items()):
        if len(froms) > 1:
            bad.append(f"{len(froms)} trampolines resolve to {dest:#x}, and the body there is the body of one of them")
        if dest not in described:
            bad.append(f"the trampoline at {froms[0]:#x} resolves to {dest:#x}, where no FDE begins, so an exception crossing it unwinds nothing")
    for a, _n in moved:
        if a not in landed:
            bad.append(f"the body at {a:#x} is described by an FDE and reached by no trampoline, so nothing in the image can run it")

    checked = 0
    edges = [a for a, _n in moved] + [hi]
    for old_addr, old_len, dest in pairs:
        if dest not in described:
            continue
        body = orig.read(old_addr, old_len)
        if body is None:
            bad.append(f"the body at {old_addr:#x} is not mapped for the {old_len} bytes its FDE claims")
            continue
        limit = next(e for e in edges if e > dest)
        check_body(obf, md, (old_addr, old_len, body), (dest, described[dest]), limit, tally, bad)
        checked += 1

    print(f"{len(pairs)} flattened bod(ies) behind a "
          f"{'$t9-relative' if relocatable else 'fixed'} trampoline, {checked} checked, "
          f"{tally['tramp']} trampoline(s) carried out and none writing $t9; "
          f"{tally['head']} head word(s) unchanged, {tally['arm']} dispatcher arm(s), "
          f"{tally['block']} block(s), {tally['transition']} transition(s), "
          f"{tally['conditional']} conditional end(s)")
    print(f"{tally['state']} state(s) assigned and run down the chain to a block; "
          f"{tally['in']} branch(es) inside a flattened body, {tally['out']} leaving one, "
          f"{tally['absolute']} j/jal, {tally['indirect']} indirect through $ra or $t9, "
          f"{tally['slot']} delay slot(s)")
    if bad:
        for b in bad[:10]:
            print(f"  X {b}")
        if len(bad) > 10:
            print(f"  ... and {len(bad) - 10} more")
        return 1
    if not checked:
        print("no body was checked")
        return 1
    print("every check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

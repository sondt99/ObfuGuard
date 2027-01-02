#!/usr/bin/env python3
"""Flatten arm64 Mach-O function bodies: every basic block reached through one dispatcher.

macho_junk.py moves a body and scatters it. This takes the body apart into basic blocks and
rebuilds it so that no block falls into another: each one ends by writing the number of the
block that should run next and branching back to a dispatcher, and the dispatcher is the only
thing that ever decides where control goes. What was a shape an analyst could read off a graph
becomes a loop with a switch in it.

The awkward part on arm64 Darwin is where to keep that number.

It cannot live in a register. Every register that survives a call is one the caller expects
back, and every register that does not survive is clobbered by the call -- including x16 and
x17, which the dyld stub for any external call uses to get there. Measuring jq bears that out:
of the bodies worth flattening at all, not one of them calls nothing.

So it lives on the stack, in sixteen bytes taken by growing the frame the function already makes. `sub sp, sp, #N` becomes `sub sp, sp, #N+16`, the matching `add` grows to match, and the new bytes go in the one place nobody else counts across: above the function's locals and below the registers it saved for its caller.

Three readers fix that place. A callee finds its stack arguments at `[sp]`, which on Darwin is every variadic argument, and code the compiler outlined reads the frame of whoever called it: both count from the bottom, so the bottom must not move. The unwinder finds the caller's registers directly below x29 and the caller's sp directly above it, so the top must not move either. What is left is the gap between them. An offset from sp that reaches the saved registers or beyond grows by sixteen, and an offset from x29 that reaches down to the locals does too.

The first version put the number at `[sp]` and moved everything else up. Every instruction it wrote was right and sixteen of the 481 bodies it took from jq handed printf the dispatcher's block number.

x16 is still used, but only to carry the number from a `str` to the `ldr` a few instructions later, which is what a scratch register is.

That restricts this to bodies whose frame is a constant `sub sp` and whose every use of sp is
one this can shift. It refuses anything else by name rather than guessing, and it refuses what
macho_junk.py refuses as well: a body the unwinder describes, an indirect branch, a udf.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import macho_segment as seg
import macho_unwind
from macho_junk import FORMS, Refused, bodies, classify, describe, install, retarget, target_of, text_of, unwind_table, write_imm

try:
    import capstone
except ImportError:
    capstone = None
else:
    from capstone.arm64 import ARM64_REG_SP as SP, ARM64_REG_W16, ARM64_REG_W17, ARM64_REG_X16, ARM64_REG_X17, ARM64_REG_X29 as X29
    SCRATCH = {ARM64_REG_W16, ARM64_REG_W17, ARM64_REG_X16, ARM64_REG_X17}
    SAVED = {getattr(capstone.arm64, f"ARM64_REG_{r}") for r in [f"X{n}" for n in range(19, 31)] + [f"D{n}" for n in range(8, 16)]}

B_OPC = 0x14000000
BRK1 = 0xD4200020
STR_W16_SP = 0xB90003F0          # str w16, [sp, #0]; slot_at() puts the offset in
LDR_W16_SP = 0xB94003F0          # ldr w16, [sp, #0]
SLOT = 16                        # bytes added to the frame, keeping sp sixteen-byte aligned

NUM = r"-?(?:0x[0-9a-f]+|\d+)"
SP_MEM = re.compile(rf"\[sp(?:, #({NUM}))?\]")
ADD_SP = re.compile(rf"^(x\d+), sp(?:, #({NUM}))?$")
X29_MEM = re.compile(rf"\[x29(?:, #({NUM}))?\]")
OF_X29 = re.compile(rf"^x\d+, x29(?:, #({NUM}))?$")
COND = ("b.eq", "b.ne", "b.hs", "b.lo", "b.mi", "b.pl", "b.vs", "b.vc",
        "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le", "cbz", "cbnz", "tbz", "tbnz")


READS_FLAGS = {"csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg", "ccmp", "ccmn",
               "fcsel", "fccmp", "fccmpe", "adc", "adcs", "sbc", "sbcs", "ngc", "ngcs", "mrs"}
COMPARES = {"cmp", "cmn", "tst", "ccmp", "ccmn"}
SETS_FLAGS = {"cmp", "cmn", "tst", "adds", "subs", "ands", "bics", "negs", "fcmp", "fcmpe", "bl", "blr"}


def needs_flags(block) -> bool:
    """Whether a block reads the flags before setting them. The dispatcher compares, so they do not survive it."""
    for i in block:
        if i.mnemonic.startswith("b.") or i.mnemonic in READS_FLAGS:
            return True
        if i.mnemonic in SETS_FLAGS:
            return False
    return False


def uses_scratch(ins) -> bool:
    """Whether an instruction touches x16 or x17. The dispatcher carries block numbers in x16, so neither may hold anything between blocks."""
    return re.search(r"\b[xw]1[67]\b", ins.op_str) is not None


class Callees:
    """What the code a body calls takes from it that the calling convention does not mention.

    A function takes its arguments and nothing else. Code the compiler outlined -- a sequence two functions had in common, made into one and called from both -- goes on using whatever its callers had in hand: the flags, x16, an address counted from their sp or from their x29.

    Outlined code is a straight line, because it is cut from inside one basic block, and opens no frame, except that it may push x30 to make a call of its own. So reading stops at the first conditional and at the first frame: what comes after either is an ordinary function.
    """

    def __init__(self, read, md):
        self.read, self.md, self.known = read, md, {}

    def wants(self, at: int):
        """(flags, x16 or x17, highest offset from its caller's sp, whether it uses its caller's x29), or None when it pops its caller's frame."""
        if at not in self.known:
            self.known[at] = (False, False, -1, False)         # for a cycle of calls, which adds nothing to what its first pass finds
            self.known[at] = self.follow(at)
        return self.known[at]

    def follow(self, at: int):
        flags = scratch = flags_set = scratch_set = own_x29 = False
        above_sp, uses_x29, pushed, hops = -1, False, 0, 0
        code = iter(list(self.md.disasm(self.read(at, 256), at)))
        while (i := next(code, None)) is not None:
            m, op = i.mnemonic, i.op_str
            if not flags_set and (m.startswith("b.") or m in READS_FLAGS):
                flags = True
            reads, writes = (set(regs) for regs in i.regs_access())
            if m in COMPARES:                               # capstone lists the first operand of one as written, and not as read
                reads |= writes & (SCRATCH | {SP})
                writes -= SCRATCH | {SP}
            scratch = scratch or bool(reads & SCRATCH and not scratch_set)
            if m in COND or m in ("ret", "br", "brk", "udf"):
                break
            if op == "x30, [sp, #-0x10]!":
                pushed += 16
                continue
            if op == "x30, [sp], #0x10":
                pushed -= 16
                continue
            if SP in writes:
                if m == "sub" or "[sp, #-" in op:
                    break
                return None
            for o in i.operands:
                if o.type == capstone.arm64.ARM64_OP_MEM and o.mem.base == SP:
                    above_sp = max(above_sp, o.mem.disp - pushed)
            taken = re.match(rf"^x\d+, sp(?:, #({NUM}))?$", op) if m in ("add", "mov") else None
            if taken:
                above_sp = max(above_sp, int(taken[1] or "0", 0) - pushed)
            uses_x29 = uses_x29 or X29 in reads and not own_x29
            if m == "bl":
                inner = self.wants(i.operands[0].imm)
                if inner is None:
                    return None
                flags, scratch = flags or inner[0] and not flags_set, scratch or inner[1] and not scratch_set
                above_sp, uses_x29 = max(above_sp, inner[2] - pushed), uses_x29 or inner[3] and not own_x29
            own_x29 = own_x29 or X29 in writes
            scratch_set = scratch_set or bool(writes & SCRATCH) or m in ("bl", "blr")
            flags_set = flags_set or m in SETS_FLAGS
            if m == "b":
                hops += 1
                to = i.operands[0].imm
                code = iter(list(self.md.disasm(self.read(to, 256), to)) if hops < 8 else [])
        return flags, scratch, above_sp, uses_x29


def callees_of(data: bytes, text_addr: int, text_size: int, text_off: int, md) -> Callees:
    def read(at, n):
        return data[text_off + at - text_addr:text_off + min(at + n - text_addr, text_size)] if text_addr <= at < text_addr + text_size else b""
    return Callees(read, md)


def callee_objects(ins, addr: int, size: int, slot: int, callees: Callees) -> str | None:
    """Why what this body calls would notice that the body was flattened, or None."""
    x29 = x29_of(ins)
    for i in ins:
        if i.mnemonic not in ("bl", "b") or addr <= i.operands[-1].imm < addr + size:
            continue
        wants = callees.wants(i.operands[-1].imm)
        if wants is None:
            return "it calls code that moves its sp"
        if wants[0] or wants[1]:
            return "it calls code that takes its flags, x16 or x17"
        if i.mnemonic == "bl" and wants[2] >= slot:
            return "it calls code that reaches past its locals"
        if i.mnemonic == "bl" and x29 is not None and wants[3]:
            return "it calls code that counts from its x29"
    return None


def x29_of(ins) -> int | None:
    """Where x29 points, counted from sp, when the body makes it a frame pointer."""
    for i in ins:
        found = re.match(rf"^x29, sp(?:, #({NUM}))?$", i.op_str)
        if found and i.mnemonic in ("add", "mov"):
            return int(found[1] or "0", 0)
    return None


def slot_for(ins, frame: int, encoding: int) -> tuple[int | None, str | None]:
    """(where the new bytes go, counted from sp, why not). Directly below the registers the body saved for its caller, which are stored in pairs from the top of the frame down."""
    x29 = x29_of(ins)
    if x29 is not None and x29 != frame - 16:
        return None, "x29 is not at the top of its frame"
    if encoding & macho_unwind.MODE_MASK == macho_unwind.MODE_FRAME and x29 is None:
        return None, "it is described as having a frame pointer and sets none"
    stored, written = set(), set()
    for i in ins[1:]:
        if i.mnemonic in COND or i.mnemonic in ("b", "bl", "blr", "ret"):
            break
        found = SP_MEM.search(i.op_str)
        if i.mnemonic in ("stp", "str") and found and "!" not in i.op_str and "]," not in i.op_str:
            regs = [o.reg for o in i.operands if o.type == capstone.arm64.ARM64_OP_REG]
            if all(r in SAVED and r not in written for r in regs):
                at = int(found.group(1) or "0", 0)
                stored |= {at + 8 * k for k in range(len(regs))}
        written |= set(i.regs_access()[1])
    slot = frame
    while slot - 16 in stored and slot - 8 in stored:
        slot -= 16
    if encoding:
        promised = frame - macho_unwind.saved_bytes(encoding)
        if slot > promised:
            return None, "its saved registers are not where its unwind description has them"
        slot = promised
    if x29 is not None and slot > x29:
        return None, "x29 and x30 are not saved at the top of its frame"
    return slot, None


def slot_at(word: int, slot: int) -> int:
    """str or ldr w16, [sp, #slot]. The field counts in fours."""
    return word | (slot // 4) << 10


def movz_w(reg: int, value: int) -> int:
    """mov w<reg>, #value, for a value that fits sixteen bits."""
    return 0x52800000 | ((value & 0xFFFF) << 5) | reg


def cmp_w16(value: int) -> int:
    """cmp w16, #value, for a value that fits the twelve-bit field."""
    return 0x7100001F | ((value & 0xFFF) << 10) | (16 << 5)


def b_eq(delta: int):
    return write_imm(0x54000000, FORMS[2], delta)


def leaders_of(ins, addr: int, size: int) -> list[int]:
    out = {addr}
    for i in ins:
        m = i.mnemonic
        if m.startswith("b.") or m in ("cbz", "cbnz", "tbz", "tbnz", "b"):
            t = i.operands[-1].imm if i.operands else None
            if t is not None and addr <= t < addr + size:
                out.add(t)
            if m != "b":
                out.add(i.address + 4)
    return sorted(a for a in out if addr <= a < addr + size)


def frame_of(ins) -> int:
    """The constant this body subtracts from sp, or 0 when it is not that shape."""
    if ins[0].mnemonic != "sub" or not ins[0].op_str.startswith("sp, sp, #"):
        return 0
    return int(ins[0].op_str.rsplit("#", 1)[1], 0)


def moved_offset(word: int, ins, at: int, slot: int, by: int):
    """A load or store whose address is `at` bytes above the old sp, with its offset changed by `by` when that is on the far side of the new bytes, or (None, why).

    `by` is positive for an offset counted from sp, where the far side is above, and negative for one counted from x29, where it is below.
    """
    op, m = ins.op_str, ins.mnemonic
    far = (lambda width: at >= slot) if by > 0 else (lambda width: at + width <= slot)
    near = (lambda width: at + width <= slot) if by > 0 else (lambda width: at >= slot)
    # The scale is the access size, and for one case the size field does not say it: a 128-bit vector has size 00 and is told apart by the vector bit with opc above one.
    size, vector, opc = (word >> 30) & 3, (word >> 26) & 1, (word >> 22) & 3
    scale = 16 if (vector and size == 0 and opc >= 2) else 1 << size
    if m in ("stp", "ldp"):
        # Signed seven-bit field, scaled by the size of one register of the pair: four for w and s, eight for x and d, sixteen for q.
        scale = 16 if op.startswith("q") else 4 if op.startswith(("w", "s")) else 8
        if near(2 * scale):
            return word, None
        raw = (word >> 15) & 0x7F
        new = (raw - 128 if raw >> 6 else raw) + by // scale
        if not far(2 * scale) or not -64 <= new < 64:
            return None, "the pair offset has no room for the slot"
        return (word & ~(0x7F << 15)) | ((new & 0x7F) << 15), None
    if (word & 0x3B000000) == 0x39000000:             # ldr/str, unsigned scaled offset
        if near(scale):
            return word, None
        new = ((word >> 10) & 0xFFF) + by // scale
        if not far(scale) or not 0 <= new <= 0xFFF:
            return None, "the offset has no room for the slot"
        return (word & ~(0xFFF << 10)) | (new << 10), None
    if (word & 0x3B200C00) == 0x38000000:             # ldur/stur, signed nine-bit
        if near(scale):
            return word, None
        raw = (word >> 12) & 0x1FF
        new = (raw - 512 if raw >> 8 else raw) + by
        if not far(scale) or not -256 <= new < 256:
            return None, "the unscaled offset has no room for the slot"
        return (word & ~(0x1FF << 12)) | ((new & 0x1FF) << 12), None
    # Nothing one instruction moves is wider than sixty-four bytes.
    return (word, None) if near(64) else (None, f"an access this cannot shift: {m}")


def shift_sp(word: int, ins, frame: int, slot: int, x29: int | None, popped: bool = False):
    """The instruction as it has to read once there are SLOT more bytes at [sp, #slot], or (None, why)."""
    op, m = ins.op_str, ins.mnemonic
    if op.startswith("sp, sp, #"):
        if m == "add" and int(op.rsplit("#", 1)[1], 0) == frame:
            return word + (SLOT << 10), None          # add sp, sp, #frame+SLOT
        return None, "an sp adjustment that is not the frame"
    if op.startswith("sp,"):
        return None, "sp set from a register"
    if popped:
        return word, None                             # sp is the caller's again, and so is every offset from it
    if "[" in op and ("!" in op or "]," in op) and ("[sp" in op or x29 is not None and "[x29" in op):
        return None, "writeback on sp"
    found = SP_MEM.search(op)
    if found:
        return moved_offset(word, ins, int(found.group(1) or "0", 0), slot, SLOT)
    taken = ADD_SP.match(op) if m in ("add", "mov") else None
    if taken:
        at = int(taken.group(2) or "0", 0)
        if taken.group(1) == "x29":
            return word + (SLOT << 10), None          # the frame pointer stays with the registers it points at
        # An address at the slot is one past the end of the last local. With registers saved above it nothing else has that address; with none it could be the first stack argument as well, and the instruction does not say.
        if at < slot or at == slot < frame:
            return word, None
        return (word + (SLOT << 10), None) if at >= frame > slot else (None, "an address this cannot place")
    if re.search(r"\bsp\b", op):
        return None, f"another use of sp: {m}"
    if x29 is None or not re.search(r"\b[xw]29\b", op):
        return word, None
    found = X29_MEM.search(op)
    if found:
        return moved_offset(word, ins, x29 + int(found.group(1) or "0", 0), slot, -SLOT)
    taken = OF_X29.match(op) if m in ("add", "sub", "mov") else None
    if taken:
        by = int(taken.group(1) or "0", 0) * (-1 if m == "sub" else 1)
        if m == "sub" and x29 + by <= slot and -by + SLOT <= 0xFFF:
            return word + (SLOT << 10), None
        return (word, None) if m == "mov" or x29 + by >= frame else (None, "an address this cannot place")
    return None, f"another use of x29: {m}"


def flatten(body: bytes, addr: int, base: int, md, rng, callees: Callees, encoding: int = 0):
    """(bytes, placement, why). placement records what the checker needs to look at."""
    n = len(body) // 4
    words = list(struct.unpack_from(f"<{n}I", body, 0))
    ins = list(md.disasm(body, addr))
    if len(ins) != n:
        return None, None, "does not decode as instructions"
    for i in ins:
        if i.mnemonic in ("br", "braa", "brab", "braaz", "brabz"):
            return None, None, "indirect branch"
        if i.mnemonic == "udf":
            return None, None, "udf in the body"
        if uses_scratch(i):
            return None, None, "the body uses x16 or x17, which the dispatcher overwrites"
        if "[sp, #-" in i.op_str and "!" not in i.op_str:
            return None, None, "it reaches below sp, where the slot goes"
        if "sp, #" in i.op_str and "lsl" in i.op_str:
            return None, None, "a shifted sp immediate"

    frame = frame_of(ins)
    if not frame:
        return None, None, "the frame is not a constant sub sp"
    if frame + SLOT > 0xFFF:
        return None, None, "the frame has no room for the slot"
    heads = leaders_of(ins, addr, len(body))
    if len(heads) < 4:
        return None, None, "fewer than four basic blocks, so there is nothing to flatten"

    slot, why = slot_for(ins, frame, encoding)
    why = why or callee_objects(ins, addr, len(body), slot, callees)
    if why:
        return None, None, why
    described, x29 = macho_unwind.grown(encoding, SLOT), x29_of(ins)
    if described is None:
        return None, None, "its unwind description has no room for a larger frame"

    # Every instruction as it has to read in the larger frame. A pop hands sp back for the rest of its block, and no block goes on to another after one.
    shifted, popped = [words[0] + (SLOT << 10)], False         # sub sp, sp, #frame+SLOT
    for k in range(1, n):
        popped = popped and ins[k].address not in heads
        w, why = shift_sp(words[k], ins[k], frame, slot, x29, popped)
        if w is None:
            return None, None, why
        popped = popped or ins[k].op_str.startswith("sp, sp, #")
        shifted.append(w)

    blocks = []                                        # (first index, last index)
    for b, head in enumerate(heads):
        lo = (head - addr) // 4
        hi = ((heads[b + 1] - addr) // 4) if b + 1 < len(heads) else n
        blocks.append((lo, hi))
    if blocks[0][0] != 0:
        return None, None, "the first block does not start at the entry"
    if blocks[0][1] < 2:
        return None, None, "the first block is only the prologue"
    for lo, hi in blocks:
        last = ins[hi - 1]
        inside = last.mnemonic in COND or last.mnemonic == "b"
        t = last.operands[-1].imm if inside else None
        if t == addr:
            return None, None, "a branch back to the prologue"
        if needs_flags(ins[lo:hi]):
            return None, None, "the flags are live into a block, and the dispatcher sets them"
        leaves = last.mnemonic == "ret" or (last.mnemonic == "b" and not addr <= t < addr + 4 * n)
        pops = sum(i.op_str.startswith("sp, sp, #") and i.mnemonic == "add" for i in ins[lo:hi])
        if pops and not leaves:
            return None, None, "it goes on after popping its frame, where the slot is the caller's"
        if leaves and pops != 1:
            return None, None, "it leaves with its frame still there, for something else to pop"

    def first_of(b):
        """Where a block's instructions start once the entry has taken the prologue.

        Block zero begins at the function's first instruction, and that instruction is the
        `sub sp` the entry has already run -- it has to run before anything can use the slot
        it makes. Emitting it again inside block zero subtracts the frame twice, which is a
        function that returns to the wrong place, and is what the checker caught.
        """
        return 1 if b == 0 else blocks[b][0]

    def tail_shape(b):
        """(kind, emitted length) for a block, from its last instruction alone."""
        lo, hi = first_of(b), blocks[b][1]
        last = ins[hi - 1]
        m = last.mnemonic
        body_end = addr + 4 * n
        if m == "ret":
            return "ret", hi - lo
        if m == "b":
            t = last.operands[-1].imm
            if addr <= t < body_end:
                return "b-in", hi - lo + 2        # mov, str, b, replacing the branch
            return "b-out", hi - lo
        if m in COND:
            return "cond", hi - lo + 4            # mov, cond, mov, str, b, replacing the branch
        return "fall", hi - lo + 3                # the instruction stays, then mov, str, b

    ids = rng.sample(range(1, 4000), len(blocks))

    # Block zero keeps the prologue, because the slot it writes does not exist until sp moves.
    store = slot_at(STR_W16_SP, slot)
    entry = [shifted[0], movz_w(16, ids[0]), store, 0]    # last is the branch, filled later
    order = list(range(len(blocks)))
    rng.shuffle(order)

    # Lay everything out: entry, dispatcher, then the blocks in a shuffled order.
    disp_at = base + 4 * len(entry)
    disp_len = 1 + 2 * len(blocks) + 1
    at = disp_at + 4 * disp_len
    where = {}
    for b in order:
        where[b] = at
        at += 4 * tail_shape(b)[1]
    total_end = at

    # Now emit, knowing every address.
    def dispatch_to(block_index, here):
        d = write_imm(B_OPC, FORMS[0], disp_at - here)
        return [movz_w(16, ids[block_index]), store, d] if d is not None else None

    out_blocks = {}
    for b in order:
        lo, hi = first_of(b), blocks[b][1]
        here, seq = where[b], []
        kind, _length = tail_shape(b)
        upto = hi - 1 if kind != "fall" else hi
        for k in range(lo, upto):
            w = relocate_one(shifted[k], ins[k], addr, n, here + 4 * (k - lo))
            if w is None:
                return None, None, f"cannot relocate {ins[k].mnemonic} at {ins[k].address:#x}"
            seq.append(w)
        last, lk = ins[hi - 1], hi - 1
        pos = here + 4 * (hi - 1 - lo)

        def block_at(index_in_body):
            return next((bi for bi, (l2, _h) in enumerate(blocks) if l2 == index_in_body), None)

        if kind == "ret":
            seq.append(shifted[lk])
        elif kind == "b-out":
            w = retarget(shifted[lk], pos, last.operands[-1].imm, classify(shifted[lk]))
            if w is None:
                return None, None, "a branch out of the body cannot reach from here"
            seq.append(w)
        elif kind == "b-in":
            nxt = block_at((last.operands[-1].imm - addr) // 4)
            if nxt is None:
                return None, None, "a branch inside the body does not land on a block"
            d = write_imm(B_OPC, FORMS[0], disp_at - (pos + 8))
            if d is None:
                return None, None, "the dispatcher is out of reach"
            seq += [movz_w(16, ids[nxt]), store, d]
        elif kind == "cond":
            t = last.operands[-1].imm
            taken = block_at((t - addr) // 4) if addr <= t < addr + 4 * n else None
            fall = block_at(hi)
            if taken is None:
                return None, None, "a conditional leaves the body, which this does not flatten"
            if fall is None:
                return None, None, "a conditional has no fallthrough block"
            # Assume taken; the original condition, aimed four bytes on, skips the correction.
            cond = retarget(shifted[lk], pos + 4, pos + 12, classify(shifted[lk]))
            d = write_imm(B_OPC, FORMS[0], disp_at - (pos + 16))
            if cond is None or d is None:
                return None, None, "the condition or the dispatcher is out of reach"
            seq += [movz_w(16, ids[taken]), cond, movz_w(16, ids[fall]), store, d]
        else:                                            # falls into whatever comes next
            fall = block_at(hi)
            if fall is None:
                # The body runs on into the next function. Nothing flattens that, but a branch
                # to where it used to continue keeps it running there.
                d = write_imm(B_OPC, FORMS[0], (addr + 4 * n) - (pos + 4))
                if d is None:
                    return None, None, "cannot reach the instruction after the body"
                seq += [d, BRK1, BRK1]
            else:
                d = write_imm(B_OPC, FORMS[0], disp_at - (pos + 12))
                if d is None:
                    return None, None, "the dispatcher is out of reach"
                seq += [movz_w(16, ids[fall]), store, d]
        if len(seq) != tail_shape(b)[1]:
            return None, None, "a block came out a different length than it was given"
        out_blocks[b] = seq

    entry[3] = write_imm(B_OPC, FORMS[0], disp_at - (base + 12))
    if entry[3] is None:
        return None, None, "the dispatcher is out of reach from the entry"

    disp = [slot_at(LDR_W16_SP, slot)]
    for b in order:
        pos = disp_at + 4 * len(disp)
        disp.append(cmp_w16(ids[b]))
        d = b_eq(where[b] - (pos + 4))
        if d is None:
            return None, None, "a dispatcher arm cannot reach its block"
        disp.append(d)
    disp.append(BRK1)
    if len(disp) != disp_len:
        return None, None, "the dispatcher came out a different length than planned"

    blob = list(entry) + disp
    for b in order:
        blob += out_blocks[b]
    if base + 4 * len(blob) != total_end:
        return None, None, "the layout and the emission disagree about where things went"
    return (struct.pack(f"<{len(blob)}I", *blob),
            {"addr": addr, "entry": base, "dispatcher": disp_at, "frame": frame, "encoding": described,
             "blocks": [{"id": ids[b], "at": where[b],
                         "first": first_of(b), "last": blocks[b][1]} for b in range(len(blocks))]},
            None)


def relocate_one(word, ins, addr, n, pos):
    """An ordinary instruction at its new address, with any pc-relative field rewritten.

    A call to an address inside the body is left pointing where it pointed. The original
    instructions are still there -- only the entry was overwritten, with a branch here -- so a
    call to the entry arrives flattened and a call to anywhere else runs the untouched code
    that was always at that address. Both are the behaviour the body had.
    """
    form = classify(word)
    if form is None:
        return word
    t = target_of(word, ins.address, form)
    if addr <= t < addr + 4 * n and form[0] in ("ldr.lit", "adr"):
        return None                                    # data sits inside the body
    return retarget(word, pos, t, form)


def run(path: Path, out_path: Path, seed: int, smallest: int, largest: int, limit: int,
        reclaim: bool, quiet: bool, map_path: Path | None, move_unwinding: bool):
    if capstone is None:
        raise Refused("capstone is not installed, and this cannot read arm64 without it")
    data = path.read_bytes()
    if data[:4] != seg.MH_MAGIC_64:
        raise Refused("not a 64-bit little-endian Mach-O")
    if struct.unpack_from("<i", data, 4)[0] != seg.CPU_TYPE_ARM64:
        raise Refused("not arm64")

    text_addr, text_size, text_off, vmaddr = text_of(data)
    found, named = bodies(data, text_addr, text_size, text_off, vmaddr, smallest, largest)
    base = seg.planned_vmaddr(data)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    rng = random.Random(seed)
    callees = callees_of(data, text_addr, text_size, text_off, md)
    table = unwind_table(data, move_unwinding)
    payload, done, described, refused = bytearray(), [], [], {}
    def no(why):
        refused[why] = refused.get(why, 0) + 1
    for addr, off, n in found:
        if limit and len(done) >= limit:
            break
        encoding = table.encoding_at(addr - vmaddr) if table else 0
        lost = macho_unwind.objection(encoding)
        if lost and not move_unwinding:
            no(lost)
            continue
        blob, plan, why = flatten(data[off:off + n], addr, base + len(payload), md, rng, callees, 0 if lost else encoding)
        if blob is None:
            no(why)
            continue
        reach = write_imm(B_OPC, FORMS[0], plan["entry"] - addr)
        if reach is None:
            no("the trampoline cannot reach")
            continue
        described.append((base + len(payload), base + len(payload) + len(blob), plan["encoding"]))
        payload += blob
        plan["off"] = off
        done.append((plan, reach))

    if not done:
        raise Refused(f"nothing could be flattened: {refused}")

    whole, patches = describe(bytes(payload), base, vmaddr, table, described)
    out_path.write_bytes(install(data, whole, base, [(plan["off"], reach) for plan, reach in done], reclaim, patches))

    if map_path is not None:
        map_path.write_text(json.dumps({"segment": {"vmaddr": base, "bytes": len(payload)},
                                        "bodies": [p for p, _r in done]}))
    if not quiet:
        blocks = sum(len(p["blocks"]) for p, _r in done)
        print(f"{path.name}: {named} functions named, {len(found)} eligible, "
              f"{len(done)} flattened into {blocks} dispatched blocks at {base:#x} "
              f"({len(payload)} bytes)")
        for why, count in sorted(refused.items(), key=lambda kv: -kv[1])[:6]:
            print(f"    refused {count:5d}  {why}")
        grew = out_path.stat().st_size
        print(f"    {out_path.name}: {len(data)} -> {grew} bytes "
              f"(+{100.0 * (grew - len(data)) / len(data):.1f}%)")
    return len(done)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--smallest", type=int, default=32)
    ap.add_argument("--largest", type=int, default=8192)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--reclaim", action="store_true")
    ap.add_argument("--map", type=Path, dest="map_path")
    ap.add_argument("--move-unwinding", action="store_true", dest="move_unwinding")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    out = args.out or args.image.with_name(args.image.name + "_cff")
    try:
        run(args.image, out, args.seed, args.smallest, args.largest, args.limit,
            args.reclaim, args.quiet, args.map_path, args.move_unwinding)
    except (Refused, seg.Refused) as exc:
        print(f"{args.image.name}: refused -- {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

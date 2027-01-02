#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Flatten arm64 Mach-O function bodies: every basic block reached through one dispatcher.

macho_junk.py moves a body and scatters it. This takes the body apart into basic blocks and rebuilds it so that no block falls into another. Each one ends by putting the number of the block that should run next in a register and branching to a dispatcher, and the dispatcher is the only thing that ever decides where control goes. What was a shape an analyst could read off a graph becomes a loop with a switch in it.

The number is in that register for as long as it takes to get from the end of one block to the top of the next, and no longer. Nothing in between is a call, so it does not matter that a call would destroy it, and inside a block the register is the function's again. So the blocks are the original instructions as they were, in the frame they were in: nothing is pushed, no offset changes, and what the unwinder was told about the body is still true.

Two versions before this one kept the number on the stack, on the grounds that no register both survives a call and is free to take. That is true and it is beside the point, because nothing has to survive a call. It cost the engine every body without a constant frame, which was most of them, and it cost two rounds of bugs about who else counts offsets in a frame that has grown.

The dispatcher counts the number down to zero and branches on that, with sub and cbz, because neither touches the flags. Comparing did, and a body that compares once and branches twice had to be refused.

That leaves one thing a body can lose on the way through, which is the register. Any will do that no block reads before writing it: x16 and x17 for most, since the linker may overwrite them in any call and nobody keeps anything there for long, and for code that uses both, one of the temporaries. Code that is called counts as well. The calling convention says none of these is an argument, but the compiler's outliner has its own, and so do some of Apple's runtime functions, so a temporary is only taken where no call could be handed it.

An indirect branch is refused, and so is data inside the body, for the reasons macho_junk.py gives.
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

B_OPC = 0x14000000
BRK1 = 0xD4200020
COND = ("b.eq", "b.ne", "b.hs", "b.lo", "b.mi", "b.pl", "b.vs", "b.vc",
        "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le", "cbz", "cbnz", "tbz", "tbnz")
LEAVES = ("ret", "retaa", "retab")

# What the block number may travel in, in the order they are tried. x9 is left out: ___chkstk_darwin takes the size of a frame in it.
CARRIERS = (16, 17, 15, 14, 13, 12, 11, 10)
NAMED = {r: re.compile(rf"\b[xw]{r}\b") for r in CARRIERS}
# What names a register first and reads it: stores, comparisons, tests, and the moves that replace only part of one.
READS_FIRST = re.compile(r"^(st|cmp|cmn|tst|ccm|cb|tb|br|blr|movk|bfi|bfxil|bfm|msr|prfm|cas|swp|pac|aut|xpac|ld(add|clr|set|eor|smax|smin|umax|umin))")


def takes(i, r: int) -> bool:
    """Whether an instruction reads a register. Everything that names it does, unless it is only named first and the instruction writes what it names first."""
    if i.mnemonic.endswith("1716"):                        # pacia1716 and its kin, which sign x17 with x16 and name neither
        return r > 15
    if not NAMED[r].search(i.op_str):
        return False
    first, _, rest = i.op_str.partition(",")
    if READS_FIRST.match(i.mnemonic) or "[" in first:
        return True
    if i.mnemonic in ("ldp", "ldpsw", "ldnp", "ldxp", "ldaxp"):
        rest = rest.partition(",")[2]
    return bool(NAMED[r].search(rest))


def sets(i, r: int) -> bool:
    """Whether what a register held is gone after an instruction. A call may overwrite x16 and x17 and is allowed to overwrite the others, but one to outlined code does not, and its caller goes on using what it had in them."""
    if i.mnemonic in ("bl", "blr"):
        return r > 15
    return bool(NAMED[r].search(i.op_str)) and not READS_FIRST.match(i.mnemonic)


class Callees:
    """What the code a body calls takes from it that the calling convention does not mention.

    A function takes its arguments and nothing else. Code the compiler outlined -- a sequence two functions had in common, made into one and called from both -- goes on using whatever its callers had in hand. It is cut from inside one basic block, so it is a straight line, and reading stops at the first conditional.
    """

    def __init__(self, read, md):
        self.read, self.md, self.known = read, md, {}

    def want(self, i, r: int) -> bool:
        """Whether the code that an instruction calls, or goes on to, reads a register before setting it."""
        if i.mnemonic == "blr":
            return r < 16
        if i.mnemonic not in ("bl", "b"):
            return False
        key = (i.operands[0].imm, r)
        if key not in self.known:
            self.known[key] = False                        # for a cycle of calls, which adds nothing to what its first pass finds
            self.known[key] = self.follow(*key)
        return self.known[key]

    def follow(self, at: int, r: int) -> bool:
        code = self.read(at, 256)
        if not code:
            return r < 16                                  # an import. _objc_retain_x10 is one
        for i in self.md.disasm(code, at):
            if takes(i, r) or self.want(i, r):
                return True
            if sets(i, r) or i.mnemonic in COND or i.mnemonic in LEAVES or i.mnemonic in ("b", "br", "brk", "udf"):
                return False
        return False


def callees_of(data: bytes, text_addr: int, text_size: int, text_off: int, md) -> Callees:
    def read(at, n):
        return data[text_off + at - text_addr:text_off + min(at + n - text_addr, text_size)] if text_addr <= at < text_addr + text_size else b""
    return Callees(read, md)


def needs(block, r: int, callees) -> bool:
    """Whether a block reads a register before setting it, or ends in a test of it. The number of the next block is written before the test runs."""
    if block[-1].mnemonic in COND and takes(block[-1], r):
        return True
    for i in block:
        if takes(i, r) or callees.want(i, r):
            return True
        if sets(i, r):
            return False
    return False


def carrier(ins, blocks, callees):
    """The register the block number can travel in, or None when every one is live from some block into another."""
    return next((r for r in CARRIERS if not any(needs(ins[lo:hi], r, callees) for lo, hi in blocks)), None)


def movz(r: int, value: int) -> int:
    """mov wR, #value, for a value that fits sixteen bits."""
    return 0x52800000 | ((value & 0xFFFF) << 5) | r


def count_down(r: int, by: int) -> int:
    """sub wR, wR, #by, or the add that a negative one is. Neither sets the flags."""
    return (0x51000000 if by > 0 else 0x11000000) | (abs(by) << 10) | (r << 5) | r


def cbz(r: int, delta: int):
    return write_imm(0x34000000 | r, FORMS[2], delta)


def leaders_of(ins, addr: int, size: int) -> list[int]:
    out = {addr}
    for i in ins:
        m = i.mnemonic
        if m in COND or m == "b":
            t = i.operands[-1].imm
            if addr <= t < addr + size:
                out.add(t)
        if m in COND or m == "b" or m in LEAVES:
            out.add(i.address + 4)
    return sorted(a for a in out if addr <= a < addr + size)


def flatten(body: bytes, addr: int, base: int, md, rng, callees: Callees):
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

    heads = leaders_of(ins, addr, len(body))
    if len(heads) < 3:                                     # the floor the ELF engines have
        return None, None, "fewer than three basic blocks, so there is nothing to flatten"
    if len(heads) > 3000:
        return None, None, "more basic blocks than there are numbers for"
    bounds = [(h - addr) // 4 for h in heads] + [n]
    blocks = list(zip(bounds, bounds[1:]))                 # (first index, one past the last)
    starts = {lo: b for b, (lo, _hi) in enumerate(blocks)}
    r = carrier(ins, blocks, callees)
    if r is None:
        return None, None, "no register is free between blocks to carry the number in"

    def shape(b):
        """(kind, emitted length) for a block, from its last instruction alone."""
        lo, hi = blocks[b]
        m = ins[hi - 1].mnemonic
        if m in LEAVES:
            return "ret", hi - lo
        if m == "b":
            inside = addr <= ins[hi - 1].operands[-1].imm < addr + 4 * n
            return ("b-in", hi - lo + 1) if inside else ("b-out", hi - lo)      # mov, b in place of the branch
        if m in COND:
            return "cond", hi - lo + 3                     # mov, cond, mov, b in place of the branch
        return "fall", hi - lo + 2                         # the instruction stays, then mov, b

    ids = rng.sample(range(1, 4000), len(blocks))
    order = list(range(len(blocks)))
    rng.shuffle(order)

    # Lay everything out: entry, dispatcher, then the blocks in a shuffled order.
    disp_at = base + 8
    where, at = {}, disp_at + 4 * (2 * len(blocks) + 1)
    for b in order:
        where[b] = at
        at += 4 * shape(b)[1]
    total_end = at

    def dispatch(block_index, pos):
        """mov wR, #number; b dispatcher, for a block that is next."""
        return [movz(r, ids[block_index]), write_imm(B_OPC, FORMS[0], disp_at - (pos + 4))]

    blob, gone = dispatch(0, base), 0
    for b in order:
        blob += [count_down(r, ids[b] - gone), cbz(r, where[b] - (base + 4 * (len(blob) + 1)))]
        gone = ids[b]
    blob.append(BRK1)
    for b in order:
        (lo, hi), (kind, length) = blocks[b], shape(b)
        seq = []
        for k in range(lo, hi if kind == "fall" else hi - 1):
            w = relocate_one(words[k], ins[k], addr, n, where[b] + 4 * (k - lo))
            if w is None:
                return None, None, f"cannot relocate {ins[k].mnemonic} at {ins[k].address:#x}"
            seq.append(w)
        last, pos = ins[hi - 1], where[b] + 4 * len(seq)
        if kind == "ret":
            seq.append(words[hi - 1])
        elif kind == "b-out":
            seq.append(retarget(words[hi - 1], pos, last.operands[-1].imm, classify(words[hi - 1])))
        elif kind == "b-in":
            seq += dispatch(starts[(last.operands[-1].imm - addr) // 4], pos)
        elif kind == "cond":
            t = last.operands[-1].imm
            if not addr <= t < addr + 4 * n:
                return None, None, "a conditional leaves the body, which this does not flatten"
            if hi == n:
                return None, None, "a conditional has no fallthrough block"
            # Assume taken; the original condition, aimed eight bytes on, skips the correction.
            seq += [movz(r, ids[starts[(t - addr) // 4]]), retarget(words[hi - 1], pos + 4, pos + 12, classify(words[hi - 1]))] + dispatch(starts[hi], pos + 8)
        elif hi < n:                                       # falls into whatever comes next
            seq += dispatch(starts[hi], pos)
        else:
            # The body runs on into the next function. Nothing flattens that, but a branch to where it used to continue keeps it running there.
            seq += [write_imm(B_OPC, FORMS[0], addr + 4 * n - pos), BRK1]
        if len(seq) != length:
            return None, None, "a block came out a different length than it was given"
        blob += seq
    if None in blob:
        return None, None, "a branch has become too long for its encoding"
    if base + 4 * len(blob) != total_end:
        return None, None, "the layout and the emission disagree about where things went"
    return (struct.pack(f"<{len(blob)}I", *blob),
            {"addr": addr, "entry": base, "dispatcher": disp_at, "register": r,
             "blocks": [{"id": ids[b], "at": where[b], "first": lo, "last": hi} for b, (lo, hi) in enumerate(blocks)]},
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
        blob, plan, why = flatten(data[off:off + n], addr, base + len(payload), md, rng, callees)
        if blob is None:
            no(why)
            continue
        reach = write_imm(B_OPC, FORMS[0], plan["entry"] - addr)
        if reach is None:
            no("the trampoline cannot reach")
            continue
        described.append((base + len(payload), base + len(payload) + len(blob), 0 if lost else encoding))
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

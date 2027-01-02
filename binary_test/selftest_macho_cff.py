#!/usr/bin/env python3
"""Check that a flattened Mach-O body still does what it did, by reading it rather than running it.

Flattening breaks the thing macho_junk.py's checker relies on: there is no longer an
instruction-for-instruction correspondence to walk, because the branches between blocks are
gone and a dispatcher stands where they were. What survives, and what this checks, is that
every piece is present and every piece is wired to the right other piece.

  * the trampoline at the original entry branches to the entry the map names
  * the entry grows the frame by exactly sixteen, writes block zero's number into the new slot,
    which is the sixteen bytes at the top of the larger frame, and branches to the dispatcher
  * the dispatcher reads that slot and has one arm per block, each comparing against that
    block's number and branching to that block's address -- every block reachable, no number
    claimed twice, nothing reachable that the map does not name
  * each block holds its own original instructions, in order, compared after disassembling both
    sides rather than by encoding: same mnemonic, same operands, except that an offset from sp
    that reached past the old frame must have grown by exactly sixteen, one inside it must not
    have moved at all, and a pc-relative operand must resolve to the address it did before
  * each block ends the way its original last instruction says it should -- a return returns, a
    branch out of the body still goes there, a branch inside it writes the target block's
    number, and a conditional writes one of two numbers with the original condition choosing

  * nothing the body relies on is lost at the dispatcher or moved by the larger frame: no flag or
    x16 wanted from another block, no caller's frame reached through x29, no callee that takes
    flags or x16 or reaches past the frame it is called from, no way out that leaves the frame behind

Comparing through the disassembler is the point of the fourth check. The engine computes the
new encodings; if this verified them by computing the same encodings it would agree with the
engine about a shared mistake and call it a pass.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import macho_segment as seg
from macho_cff import COND, SLOT, run as engine_run
from macho_junk import classify, target_of, text_of
from selftest_macho_junk import imm_mask

try:
    import capstone
except ImportError:
    capstone = None

BRK1 = 0xD4200020
if capstone is not None:
    from capstone.arm64 import ARM64_REG_NZCV as NZCV, ARM64_REG_W16, ARM64_REG_W17, ARM64_REG_X16, ARM64_REG_X17
    SCRATCH = {ARM64_REG_W16, ARM64_REG_W17, ARM64_REG_X16, ARM64_REG_X17}


def obfu_span(data: bytes):
    for cmd, _size, off in seg.commands(data):
        if cmd == seg.LC_SEGMENT_64 and data[off + 8:off + 24].rstrip(b"\0") == b"__OBFU":
            vmaddr, vmsize, fileoff, _fs = struct.unpack_from("<4Q", data, off + 24)
            return vmaddr, vmsize, fileoff
    return None


def one(md, word: int, addr: int):
    for i in md.disasm(struct.pack("<I", word), addr):
        return i
    return None


def sp_offset(ins):
    """The displacement from sp this instruction uses, or None when it does not use one."""
    if ins is None:
        return None
    op = ins.op_str
    if "[sp" in op or ", sp, #" in op:
        for o in ins.operands:
            if o.type == capstone.arm64.ARM64_OP_MEM and o.mem.base in (
                    capstone.arm64.ARM64_REG_SP, capstone.arm64.ARM64_REG_WSP):
                return o.mem.disp
        if op.startswith("sp, sp, #") or ", sp, #" in op:
            return int(op.rsplit("#", 1)[1], 0)
    return None


def same(md, before: int, b_at: int, after: int, a_at: int, frame: int, popped: bool = False):
    """Whether two encodings are the same instruction once the move is allowed for."""
    x, y = one(md, before, b_at), one(md, after, a_at)
    if x is None or y is None:
        return False, "one side does not disassemble"
    if x.mnemonic != y.mnemonic:
        return False, f"{x.mnemonic} became {y.mnemonic}"
    bo, ao = sp_offset(x), sp_offset(y)
    if bo is not None or ao is not None:
        if bo is None or ao is None:
            return False, "one side stopped using sp"
        want = bo + SLOT if x.op_str.startswith("sp, sp,") or bo >= frame and not popped else bo
        if ao != want:
            return False, f"the sp offset went from {bo} to {ao}, expected {want}"
        return True, None
    fx, fy = classify(before), classify(after)
    if fx is not None or fy is not None:
        if fx is None or fy is None or fx[0] != fy[0]:
            return False, "one side stopped being pc-relative"
        if target_of(before, b_at, fx) != target_of(after, a_at, fy):
            return False, (f"it reached {target_of(before, b_at, fx):#x} and now "
                           f"{target_of(after, a_at, fy):#x}")
        return True, None
    if before != after:
        return False, f"{x.mnemonic} {x.op_str} became {y.mnemonic} {y.op_str}"
    return True, None


def lent(read, md, at: int):
    """({"flags", "x16", "sp"} as code called at this address takes them from its caller, how far past its caller's sp it reaches, how far past its x29).

    Only code cut out of the middle of a block does this, so it is read up to the first conditional, or the first frame that is more than a saved x30.
    """
    takes, sp, x29, pushed, written = set(), -1, -1, 0, set()
    MEM, LINK = capstone.arm64.ARM64_OP_MEM, capstone.arm64.ARM64_REG_X30
    SPR, FP = capstone.arm64.ARM64_REG_SP, capstone.arm64.ARM64_REG_X29
    for _hop in range(8):
        onward = None
        for i in md.disasm(read(at, 256), at):
            reads, writes = (set(r) for r in i.regs_access())
            if i.mnemonic in ("cmp", "cmn", "tst", "ccmp", "ccmn"):
                # Capstone lists the first operand of a comparison as written, and not as read.
                mistaken = writes - {NZCV}
                reads, writes = reads | mistaken, writes - mistaken
            if NZCV in reads - written and i.mnemonic not in ("cbz", "cbnz"):
                takes.add("flags")
            if reads & SCRATCH and not written & SCRATCH:
                takes.add("x16")
            if i.mnemonic in COND or i.mnemonic in ("ret", "br", "brk", "udf"):
                break
            mem = next((o.mem for o in i.operands if o.type == MEM), None)
            if SPR in writes:
                if len(i.operands) < 4 and i.operands[0].reg == LINK and i.mnemonic in ("str", "ldr"):
                    pushed += 16 if i.mnemonic == "str" else -16
                    written |= writes
                    continue
                if i.mnemonic not in ("sub", "stp", "str"):
                    takes.add("sp")
                break
            if mem is not None and mem.base == SPR:
                sp = max(sp, mem.disp - pushed)
            elif mem is not None and mem.base == FP and FP not in written:
                x29 = max(x29, mem.disp)
            if i.mnemonic in ("add", "mov") and len(i.operands) > 1 and i.operands[1].reg in (SPR, FP):
                d = i.operands[2].imm if len(i.operands) > 2 else 0
                if i.operands[1].reg == SPR:
                    sp = max(sp, d - pushed)
                elif FP not in written:
                    x29 = max(x29, d)
            if i.mnemonic == "bl" and i.operands[0].imm != at:
                more, sp2, x2 = lent(read, md, i.operands[0].imm)
                takes |= {t for t in more if t == "sp" or not written & ({NZCV} if t == "flags" else SCRATCH)}
                sp, x29 = max(sp, sp2 - pushed), max(x29, -1 if FP in written else x2)
            written |= writes | ({NZCV} | SCRATCH if i.mnemonic in ("bl", "blr") else set())
            if i.mnemonic == "b":
                onward = i.operands[0].imm
                break
        if onward is None:
            break
        at = onward
    return takes, sp, x29


def check_body(plan, words, out, ob, oa, oo, md, read):
    ob_base, ob_size, ob_off = ob
    bad = []

    def at(a):
        if not (ob_base <= a < ob_base + ob_size - 4):
            return None
        return struct.unpack_from("<I", out, ob_off + (a - ob_base))[0]

    addr, entry, disp = plan["addr"], plan["entry"], plan["dispatcher"]
    blocks = plan["blocks"]
    first = one(md, words[0], addr)
    if first.mnemonic != "sub" or not first.op_str.startswith("sp, sp, #"):
        return ["the body does not open a constant frame"]
    frame = first.operands[2].imm

    def slot(a, what):
        """a must hold the str or ldr of w16 at the first byte above the old frame."""
        i = one(md, at(a), a) if at(a) is not None else None
        return i is not None and i.mnemonic == what and i.operands[0].reg == ARM64_REG_W16 and i.operands[1].mem.base == capstone.arm64.ARM64_REG_SP \
            and i.operands[1].mem.disp == frame and not i.operands[1].mem.index

    tramp = struct.unpack_from("<I", out, oo + (addr - oa))[0]
    f = classify(tramp)
    if f is None or f[0] != "b" or target_of(tramp, addr, f) != entry:
        bad.append("the trampoline does not branch to the entry the map names")

    # the entry: grow the frame, write block zero, go to the dispatcher
    ok, why = same(md, words[0], addr, at(entry), entry, frame)
    if not ok:
        bad.append(f"the entry's frame instruction: {why}")
    mv = one(md, at(entry + 4), entry + 4)
    if mv is None or mv.mnemonic != "mov" or f"#{blocks[0]['id']}" not in mv.op_str.replace("0x", "#").replace("##", "#") and mv.operands[-1].imm != blocks[0]["id"]:
        bad.append("the entry does not load block zero's number")
    if not slot(entry + 8, "str"):
        bad.append("the entry does not store the number at the top of the frame")
    if not slot(disp, "ldr"):
        bad.append("the dispatcher does not load the number from the top of the frame")
    fb = classify(at(entry + 12))
    if fb is None or fb[0] != "b" or target_of(at(entry + 12), entry + 12, fb) != disp:
        bad.append("the entry does not branch to the dispatcher")

    # the dispatcher: one arm per block, each to the right place
    arms, seen = {}, set()
    for k in range(len(blocks)):
        cpos = disp + 4 + 8 * k
        c, br = one(md, at(cpos), cpos), at(cpos + 4)
        fbr = classify(br)
        if c is None or c.mnemonic != "cmp" or fbr is None or fbr[0] != "b.cond":
            bad.append(f"dispatcher arm {k} is not a compare and a conditional branch")
            break
        arms[c.operands[-1].imm] = target_of(br, cpos + 4, fbr)
    tail = at(disp + 4 + 8 * len(blocks))
    if tail != BRK1:
        bad.append("the dispatcher does not end in a trap for a number it does not know")
    for b in blocks:
        if b["id"] in seen:
            bad.append(f"two blocks claim the number {b['id']}")
        seen.add(b["id"])
        if arms.get(b["id"]) != b["at"]:
            bad.append(f"number {b['id']} dispatches to {arms.get(b['id'])}, "
                       f"and its block is at {b['at']:#x}")
    if len(arms) != len(blocks):
        bad.append(f"the dispatcher has {len(arms)} arms for {len(blocks)} blocks")

    # Block zero starts at instruction one, its prologue having been taken by the entry, but it is still the block headed by instruction zero.
    by_head = {(0 if k == 0 else b["first"]): b["id"] for k, b in enumerate(blocks)}
    for b in blocks:
        lo, hi, here = b["first"], b["last"], b["at"]
        last = one(md, words[hi - 1], addr + 4 * (hi - 1))
        kind = ("ret" if last.mnemonic == "ret" else
                "cond" if last.mnemonic in COND else
                "b" if last.mnemonic == "b" else "fall")
        upto = hi - 1 if kind != "fall" else hi
        pops = 0
        for k in range(lo, upto):
            ok, why = same(md, words[k], addr + 4 * k, at(here + 4 * (k - lo)),
                           here + 4 * (k - lo), frame, pops > 0)
            if not ok:
                bad.append(f"block {b['id']}, instruction {k}: {why}")
                break
            i = one(md, words[k], addr + 4 * k)
            pops += i.mnemonic == "add" and i.op_str.startswith("sp, sp, #")
        pos = here + 4 * (hi - 1 - lo)
        end = addr + 4 * len(words)
        target = last.operands[-1].imm if kind in ("b", "cond") else None
        if pops != (kind == "ret" or kind == "b" and not addr <= target < end):
            bad.append(f"block {b['id']} pops its frame {pops} time(s) on the way {'out' if kind in ('ret', 'b') else 'on'}")

        def number(a, head, what):
            """a must hold `mov w16, #id` for the block starting at original instruction `head`."""
            want, got = by_head.get(head), one(md, at(a), a)
            if want is None or got is None or got.mnemonic != "mov" or not got.op_str.startswith("w16, ") \
                    or got.operands[-1].imm != want:
                bad.append(f"block {b['id']} does not write the number of its {what}")

        def dispatches(a):
            f = classify(at(a + 4))
            if not slot(a, "str") or f is None or f[0] != "b" or target_of(at(a + 4), a + 4, f) != disp:
                bad.append(f"block {b['id']} does not store its number and go to the dispatcher")

        if kind == "cond":
            number(pos, (target - addr) // 4, "taken branch")
            f, g = classify(words[hi - 1]), classify(at(pos + 4))
            if g is None or f[0] != g[0] or (at(pos + 4) ^ words[hi - 1]) & imm_mask(f) \
                    or target_of(at(pos + 4), pos + 4, g) != pos + 12:
                bad.append(f"block {b['id']} does not choose with its original condition")
            number(pos + 8, hi, "fallthrough")
            dispatches(pos + 12)
        elif kind == "b" and addr <= target < end:
            number(pos, (target - addr) // 4, "branch")
            dispatches(pos + 4)
        elif kind in ("ret", "b"):
            ok, why = same(md, words[hi - 1], addr + 4 * (hi - 1), at(pos), pos, frame, pops > 0)
            if not ok:
                bad.append(f"block {b['id']} does not leave the way it did: {why}")
        elif hi < len(words):
            number(pos + 4, hi, "successor")
            dispatches(pos + 8)
        else:
            f = classify(at(pos + 4))
            if f is None or f[0] != "b" or target_of(at(pos + 4), pos + 4, f) != end:
                bad.append(f"block {b['id']} ran on past the body and no longer does")

        # What the dispatcher overwrites must not be wanted on the other side of it. Asked of the disassembler's own register lists, not of the engine's list of mnemonics.
        written = set()
        for k in range(lo, hi):
            reads, writes = one(md, words[k], addr + 4 * k).regs_access()
            # Capstone lists the flags among what cbz and cbnz read. They compare a register with zero and neither read nor set a flag, and believing it failed 79 correct bodies in jq.
            if NZCV in reads and NZCV not in written and one(md, words[k], 0).mnemonic not in ("cbz", "cbnz"):
                bad.append(f"block {b['id']}, instruction {k} needs flags from before the dispatcher")
                break
            if (set(reads) | set(writes)) & SCRATCH:
                bad.append(f"block {b['id']}, instruction {k} uses x16 or x17, which the dispatcher overwrites")
                break
            written |= set(writes)
            if one(md, words[k], 0).mnemonic in ("bl", "blr"):
                # What a call leaves in the flags it left there itself: outlined code returns a comparison that way. Whether it also took them from here is asked below.
                written |= {NZCV}

    x29 = None
    for k, w in enumerate(words):
        i = one(md, w, addr + 4 * k)
        if i.op_str.startswith("x29, sp"):
            x29 = i.operands[2].imm if len(i.operands) > 2 else 0
    for k, w in enumerate(words):
        i = one(md, w, addr + 4 * k)
        through = [o.mem.disp for o in i.operands if o.type == capstone.arm64.ARM64_OP_MEM and o.mem.base == capstone.arm64.ARM64_REG_X29]
        if i.mnemonic == "add" and i.operands[1].reg == capstone.arm64.ARM64_REG_X29 and i.operands[2].type == capstone.arm64.ARM64_OP_IMM:
            through.append(i.operands[2].imm)
        if x29 is not None and any(x29 + d >= frame for d in through):
            bad.append(f"instruction {k} reaches its caller's frame through x29, and that is sixteen bytes further away now")
        if i.mnemonic in ("bl", "b") and not addr <= i.operands[-1].imm < addr + 4 * len(words):
            takes, past_sp, past_x29 = lent(read, md, i.operands[-1].imm)
            if takes:
                bad.append(f"instruction {k} calls code that takes its caller's {' and '.join(sorted(takes))}")
            elif i.mnemonic == "bl" and (past_sp >= frame or x29 is not None and past_x29 >= 0 and x29 + past_x29 >= frame):
                bad.append(f"instruction {k} calls code that reaches past this frame")
    return bad


def reader(data: bytes):
    """A function giving the bytes of __text at an address, and nothing for anywhere else."""
    ta, ts, to, _vm = text_of(data)
    return lambda a, n: data[to + a - ta:to + min(a - ta + n, ts)] if ta <= a < ta + ts else b""


def check(before: Path, after: Path, mapping: Path, verbose: bool) -> int:
    orig, out = before.read_bytes(), after.read_bytes()
    span = obfu_span(out)
    if span is None:
        print(f"{after.name}: no __OBFU segment", file=sys.stderr)
        return 1
    plan = json.loads(mapping.read_text())
    ta, _ts, to, _vm = text_of(orig)
    oa, _os, oo, _ov = text_of(out)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    failed = checked = 0
    read = reader(orig)
    for b in plan["bodies"]:
        n = b["blocks"][-1]["last"]
        words = list(struct.unpack_from(f"<{n}I", orig, to + (b['addr'] - ta)))
        bad = check_body(b, words, out, span, oa, oo, md, read)
        checked += n
        if bad:
            failed += 1
            print(f"  {b['addr']:#x}:")
            for line in bad[:3]:
                print(f"      {line}")
            if failed >= 15:
                print("  ... stopping after fifteen bodies")
                break
        elif verbose:
            print(f"  {b['addr']:#x}: {len(b['blocks'])} blocks, agreed")
    print(f"{after.name}: {len(plan['bodies'])} flattened bodies, "
          f"{sum(len(b['blocks']) for b in plan['bodies'])} blocks, "
          f"{checked} instructions checked, {failed} failing")
    return 1 if failed else 0


def self_test() -> int:
    """Flatten an image built here, check it, then break it and check it again."""
    if capstone is None:
        print("capstone is not installed, so the engine cannot be exercised")
        return 2
    from macho_cff import Refused
    import macho_selftest_image as mk
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        src, out, mp = Path(tmp) / "synthetic", Path(tmp) / "cff", Path(tmp) / "map.json"
        src.write_bytes(mk.build())
        try:
            engine_run(src, out, seed=3, smallest=16, largest=4096, limit=0, reclaim=False,
                       quiet=True, map_path=mp, move_unwinding=True)
        except (Refused, seg.Refused) as exc:
            print(f"the engine refused the image built for it: {exc}")
            return 1
        if check(src, out, mp, False) != 0:
            print("the image this built does not pass its own check")
            return 1

        image = bytearray(out.read_bytes())
        ob_base, _sz, ob_off = obfu_span(bytes(image))
        plan = json.loads(mp.read_text())
        got = {b["addr"] for b in plan["bodies"]}
        for addr, name, _moves, flattens in mk.bodies_expected():
            if (addr in got) != flattens:
                print(f"  {name!r} was {'flattened' if addr in got else 'refused'}, which is wrong")
                bad += 1
        body = plan["bodies"][0]

        def poke(buf, a, w):
            struct.pack_into("<I", buf, ob_off + (a - ob_base), w)

        breaks = {}
        m = bytearray(image); poke(m, body["blocks"][0]["at"], 0xD503201F)
        breaks["an instruction inside a block replaced"] = m
        m = bytearray(image); poke(m, body["dispatcher"] + 8, 0xD503201F)
        breaks["a dispatcher arm removed"] = m
        m = bytearray(image); poke(m, body["entry"] + 4, 0x52800020)
        breaks["the entry loading the wrong block number"] = m
        m = bytearray(image); poke(m, body["entry"] + 8, 0xB90003F0)
        breaks["the number stored at the bottom of the frame, where an argument goes"] = m
        for name, buf in breaks.items():
            broken = Path(tmp) / "broken"
            broken.write_bytes(bytes(buf))
            if check(src, broken, mp, False) == 0:
                print(f"  MISSED: {name} was not caught")
                bad += 1
    print("every check passed" if not bad else f"{bad} check(s) failed")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("before", type=Path, nargs="?")
    ap.add_argument("after", type=Path, nargs="?")
    ap.add_argument("map", type=Path, nargs="?")
    ap.add_argument("--self-test", action="store_true", dest="selftest")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return self_test()
    if capstone is None:
        print("capstone is not installed", file=sys.stderr)
        return 2
    if not (args.before and args.after and args.map):
        ap.error("before, after and map, or --self-test")
    return check(args.before, args.after, args.map, args.verbose)


if __name__ == "__main__":
    raise SystemExit(main())

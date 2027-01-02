#!/usr/bin/env python3
"""Check that a flattened Mach-O body still does what it did, by reading it rather than running it.

Flattening breaks the thing macho_junk.py's checker relies on: there is no longer an
instruction-for-instruction correspondence to walk, because the branches between blocks are
gone and a dispatcher stands where they were. What survives, and what this checks, is that
every piece is present and every piece is wired to the right other piece.

  * the trampoline at the original entry branches to the entry the map names
  * the entry grows the frame by exactly sixteen, writes block zero's number into the new slot,
    which is between the body's locals and the registers it saved, and branches to the dispatcher
  * the dispatcher reads that slot and has one arm per block, each comparing against that
    block's number and branching to that block's address -- every block reachable, no number
    claimed twice, nothing reachable that the map does not name
  * each block holds its own original instructions, in order, compared after disassembling both
    sides rather than by encoding: same mnemonic, same operands, except that an offset from sp
    or from x29 must have changed by sixteen when the new bytes are in between and not at all when
    they are not, and a pc-relative operand must resolve to the address it did before
  * each block ends the way its original last instruction says it should -- a return returns, a
    branch out of the body still goes there, a branch inside it writes the target block's
    number, and a conditional writes one of two numbers with the original condition choosing

  * nothing the body relies on is lost at the dispatcher or moved by the larger frame: no flag or
    x16 wanted from another block, no callee that takes flags or x16, counts from its caller's x29
    or reaches past its caller's locals, no way out that leaves the frame behind
  * the unwinder finds every address of the new body, and what it is told still says where the
    saved registers are

Comparing through the disassembler is the point of the fourth check. The engine computes the
new encodings; if this verified them by computing the same encodings it would agree with the
engine about a shared mistake and call it a pass.
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import macho_segment as seg
import macho_unwind
from macho_cff import COND, SLOT, run as engine_run
from macho_junk import classify, target_of, text_of
from selftest_macho_junk import imm_mask
from selftest_macho_unwind import complaints, lookup
from survey_macho import PAIR_BITS, sections

try:
    import capstone
except ImportError:
    capstone = None

BRK1 = 0xD4200020
if capstone is not None:
    from capstone.arm64 import ARM64_REG_NZCV as NZCV, ARM64_REG_W16, ARM64_REG_W17, ARM64_REG_X16, ARM64_REG_X17
    from capstone.arm64 import ARM64_REG_SP as SPR, ARM64_REG_X29 as FP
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


WIDTHS = {"b": 1, "h": 2, "w": 4, "s": 4, "x": 8, "d": 8, "q": 16}


def width(ins) -> int:
    """How many bytes a load or store moves, or 64, which is more than any other one does."""
    m = ins.mnemonic
    if m in ("stp", "ldp"):
        return 2 * WIDTHS[ins.op_str[0]]
    if m in ("str", "ldr", "stur", "ldur"):
        return WIDTHS[ins.op_str[0]]
    return {"b": 1, "h": 2, "w": 4}.get(m[-1], 64) if m.startswith(("str", "ldr", "stur", "ldur")) else 64


def stack_use(ins, x29):
    """(how it is used, offset from the old sp, offset as written, the rest of the instruction, whether it counts from x29) when it addresses the frame, or None."""
    rest = re.sub(r"(, )?#-?(0x)?[0-9a-f]+", "", ins.op_str)
    for o in ins.operands:
        if o.type == capstone.arm64.ARM64_OP_MEM and (o.mem.base == SPR or o.mem.base == FP and x29 is not None):
            return "access", o.mem.disp + (x29 if o.mem.base == FP else 0), o.mem.disp, rest, o.mem.base == FP
    if ins.mnemonic in ("add", "sub", "mov") and len(ins.operands) > 1 and ins.operands[1].type == capstone.arm64.ARM64_OP_REG \
            and (ins.operands[1].reg == SPR or ins.operands[1].reg == FP and x29 is not None) and not (len(ins.operands) > 2 and ins.operands[2].type != capstone.arm64.ARM64_OP_IMM):
        d = ins.operands[2].imm if len(ins.operands) > 2 else 0
        d = -d if ins.mnemonic == "sub" else d
        kind = "frame" if ins.operands[0].reg == SPR else "x29" if ins.operands[0].reg == FP else "address"
        return kind, d + (x29 if ins.operands[1].reg == FP else 0), d, rest, ins.operands[1].reg == FP
    return None


def same(md, before: int, b_at: int, after: int, a_at: int, frame: int, slot: int, x29, popped: bool = False):
    """Whether two encodings are the same instruction, when SLOT bytes appeared at [sp, #slot] and x29 stayed with what is above them."""
    x, y = one(md, before, b_at), one(md, after, a_at)
    if x is None or y is None:
        return False, "one side does not disassemble"
    b, a = stack_use(x, x29), stack_use(y, x29)
    if b is not None or a is not None:
        if b is None or a is None or b[0] != a[0] or b[3:] != a[3:] or x.mnemonic != y.mnemonic and not {x.mnemonic, y.mnemonic} <= {"add", "mov"}:
            return False, f"{x.mnemonic} {x.op_str} became {y.mnemonic} {y.op_str}"
        kind, at, was, _rest, from_x29 = b
        if popped:
            by = 0
        elif kind == "frame":
            by = SLOT if was > 0 else -SLOT
        elif kind == "x29":
            by = SLOT
        else:
            above = at >= slot if kind == "access" else at > slot or at == slot == frame
            if kind == "access" and at < slot < at + width(x):
                return False, f"{x.mnemonic} {x.op_str} reaches across the new bytes"
            if kind == "address" and slot < at < frame or kind == "address" and at == slot == frame:
                return False, f"{x.mnemonic} {x.op_str} takes an address this cannot place"
            by = (0 if above else -SLOT) if from_x29 else (SLOT if above else 0)
        if a[2] != was + by:
            return False, f"{x.mnemonic} {x.op_str} became {y.mnemonic} {y.op_str}, and its offset should have changed by {by}"
        return True, None
    if x.mnemonic != y.mnemonic:
        return False, f"{x.mnemonic} became {y.mnemonic}"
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
    """({"flags", "x16", "x29", "sp"} as code called at this address takes them from its caller, how far past its caller's sp it reaches).

    Only code cut out of the middle of a block does this, so it is read up to the first conditional, or the first frame that is more than a saved x30.
    """
    takes, sp, pushed, written = set(), -1, 0, set()
    MEM, LINK = capstone.arm64.ARM64_OP_MEM, capstone.arm64.ARM64_REG_X30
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
            if FP in reads - written:
                takes.add("x29")
            if i.mnemonic in ("add", "mov") and len(i.operands) > 1 and i.operands[1].reg == SPR:
                sp = max(sp, (i.operands[2].imm if len(i.operands) > 2 else 0) - pushed)
            if i.mnemonic == "bl" and i.operands[0].imm != at:
                more, sp2 = lent(read, md, i.operands[0].imm)
                takes |= {t for t in more if t == "sp" or not written & {"flags": {NZCV}, "x16": SCRATCH, "x29": {FP}}[t]}
                sp = max(sp, sp2 - pushed)
            written |= writes | ({NZCV} | SCRATCH if i.mnemonic in ("bl", "blr") else set())
            if i.mnemonic == "b":
                onward = i.operands[0].imm
                break
        if onward is None:
            break
        at = onward
    return takes, sp


def check_body(plan, words, out, ob, oa, oo, md, read, encoding):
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

    def kept_at(a, what):
        """Where the str or ldr of w16 at `a` keeps the block number, counted from sp, or None when it is no such thing."""
        i = one(md, at(a), a) if at(a) is not None else None
        good = i is not None and i.mnemonic == what and i.operands[0].reg == ARM64_REG_W16 and i.operands[1].mem.base == SPR and not i.operands[1].mem.index
        return i.operands[1].mem.disp if good else None

    x29 = None
    for k, w in enumerate(words):
        i = one(md, w, addr + 4 * k)
        if i.op_str.startswith("x29, sp") and i.mnemonic in ("add", "mov"):
            x29 = i.operands[2].imm if len(i.operands) > 2 else 0
    slot = kept_at(entry + 8, "str")
    if slot is None or slot % 16 or not 0 <= slot <= frame:
        return [f"the entry keeps the block number at {slot}, in a frame of {frame}"]
    # x29 and the registers below it move together only if the new bytes are below all of them, which the description says where to find.
    if slot > frame - 16 * (x29 is not None) - 16 * sum(bool(encoding & bit) for bit in PAIR_BITS) * (not macho_unwind.objection(encoding)):
        bad.append(f"the new bytes at {slot} are in among the registers saved at the top of a frame of {frame}")

    tramp = struct.unpack_from("<I", out, oo + (addr - oa))[0]
    f = classify(tramp)
    if f is None or f[0] != "b" or target_of(tramp, addr, f) != entry:
        bad.append("the trampoline does not branch to the entry the map names")

    # the entry: grow the frame, write block zero, go to the dispatcher
    ok, why = same(md, words[0], addr, at(entry), entry, frame, slot, x29)
    if not ok:
        bad.append(f"the entry's frame instruction: {why}")
    mv = one(md, at(entry + 4), entry + 4)
    if mv is None or mv.mnemonic != "mov" or f"#{blocks[0]['id']}" not in mv.op_str.replace("0x", "#").replace("##", "#") and mv.operands[-1].imm != blocks[0]["id"]:
        bad.append("the entry does not load block zero's number")
    if kept_at(disp, "ldr") != slot:
        bad.append("the dispatcher does not load the number from where the entry stores it")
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
                           here + 4 * (k - lo), frame, slot, x29, pops > 0)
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
            if kept_at(a, "str") != slot or f is None or f[0] != "b" or target_of(at(a + 4), a + 4, f) != disp:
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
            ok, why = same(md, words[hi - 1], addr + 4 * (hi - 1), at(pos), pos, frame, slot, x29, pops > 0)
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

    for k, w in enumerate(words):
        i = one(md, w, addr + 4 * k)
        if i.mnemonic in ("bl", "b") and not addr <= i.operands[-1].imm < addr + 4 * len(words):
            takes, past = lent(read, md, i.operands[-1].imm)
            takes -= {"x29"} if i.mnemonic == "b" or x29 is None else set()
            if takes:
                bad.append(f"instruction {k} calls code that takes its caller's {' and '.join(sorted(takes))}")
            elif i.mnemonic == "bl" and past >= slot:
                bad.append(f"instruction {k} calls code that reaches past this body's locals")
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
    read, vm, moved = reader(orig), sections(orig)[1], []
    for b in plan["bodies"]:
        n = b["blocks"][-1]["last"]
        words = list(struct.unpack_from(f"<{n}I", orig, to + (b['addr'] - ta)))
        bad = check_body(b, words, out, span, oa, oo, md, read, (lookup(orig, b["addr"] - vm) or (0,))[0])
        last = max(x["at"] + 4 * (x["last"] - x["first"]) for x in b["blocks"])
        moved.append((b["addr"], range(b["entry"], last, 4), SLOT))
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
    lost = complaints(orig, out, moved)
    for line in lost[:5]:
        print(f"  unwinding: {line}")
    failed += bool(lost)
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
        for forced in (False, True):
            try:
                engine_run(src, out, seed=3, smallest=16, largest=4096, limit=0, reclaim=False,
                           quiet=True, map_path=mp, move_unwinding=forced)
            except (Refused, seg.Refused) as exc:
                print(f"the engine refused the image built for it: {exc}")
                return 1
            if check(src, out, mp, False) != 0:
                print("the image this built does not pass its own check")
                return 1
            plan = json.loads(mp.read_text())
            got = {b["addr"] for b in plan["bodies"]}
            for addr, name, _moves, flattens in mk.bodies_expected(forced):
                if (addr in got) != flattens:
                    print(f"  {name!r} was {'flattened' if addr in got else 'refused'}, which is wrong")
                    bad += 1

        image = bytearray(out.read_bytes())
        ob_base, _sz, ob_off = obfu_span(bytes(image))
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
        table = macho_unwind.read(src.read_bytes())
        m = bytearray(image); m[table.file_offset:table.file_offset + 28] = src.read_bytes()[table.file_offset:table.file_offset + 28]
        breaks["the linker's own unwind table put back"] = m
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

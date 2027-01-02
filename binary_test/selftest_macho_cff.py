#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Check that a flattened Mach-O body still does what it did, by reading it rather than running it.

Flattening breaks the thing macho_junk.py's checker relies on: there is no longer an instruction-for-instruction correspondence to walk, because the branches between blocks are gone and a dispatcher stands where they were. What survives, and what this checks, is that every piece is present and every piece is wired to the right other piece.

  * the trampoline at the original entry branches to the entry the map names, which writes block zero's number and goes to the dispatcher
  * the dispatcher has one arm per block, each comparing against that block's number and branching to that block's address: every block reachable, no number claimed twice, and a trap for a number it does not know
  * each block holds its own original instructions, in order and to the bit, except that a pc-relative one must resolve to the address it did before
  * each block ends the way its original last instruction says it should: a return returns, a branch out of the body still goes there, a branch inside it writes the target block's number, and a conditional writes one of two numbers with the original condition choosing
  * nothing the body relies on is lost at the dispatcher: it sets no flag, and no block wants what another left in the register the number travels in, for itself or for code it calls
  * the unwinder finds every address of the new body, described as the old one was

The engine decides and this reads, and the two do not share a helper that decides anything. That separation is the only reason a mistake in the engine's own idea of what it built can show up.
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
import macho_unwind
from macho_cff import COND, run as engine_run
from macho_junk import classify, target_of, text_of
from selftest_macho_junk import imm_mask
from selftest_macho_unwind import complaints

try:
    import capstone
except ImportError:
    capstone = None

BRK1 = 0xD4200020
if capstone is not None:
    from capstone import arm64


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


def same(md, before: int, b_at: int, after: int | None, a_at: int):
    """(whether two encodings are the same instruction at two addresses, why not)."""
    if after is None:
        return False, "it is outside the segment"
    fx, fy = classify(before), classify(after)
    if fx is None and fy is None:
        x, y = one(md, before, b_at), one(md, after, a_at)
        return before == after, f"{x.mnemonic} {x.op_str} became {y.mnemonic + ' ' + y.op_str if y else 'nothing that decodes'}"
    if fx is None or fy is None or fx[0] != fy[0] or (before ^ after) & imm_mask(fx):
        return False, "a pc-relative instruction became another one"
    was, now = target_of(before, b_at, fx), target_of(after, a_at, fy)
    return was == now, f"it reached {was:#x} and now {now:#x}"


def takes(read, md, code, r: int, seen=frozenset()) -> bool:
    """Whether a run of instructions reads x<r> before it sets it, going on into what it calls and where it branches.

    Asked of the disassembler's own register lists, not of the engine's list of mnemonics. Those lists have faults, each found by believing them: the first operand of a comparison is given as written and not as read, the destination of a constant shift, an extension or a field extraction is given as read, umov out of lane zero is given as touching nothing, and a call is not given as destroying anything.
    """
    same_register = {getattr(arm64, f"ARM64_REG_W{r}"), getattr(arm64, f"ARM64_REG_X{r}")}
    for i in code:
        reads, writes = (set(x) for x in i.regs_access())
        if i.mnemonic in ("cmp", "cmn", "tst", "ccmp", "ccmn"):
            reads, writes = reads | writes, set()
        elif i.mnemonic in ("lsl", "lsr", "asr", "ror", "ubfx", "sbfx", "ubfiz", "sbfiz", "sxtb", "sxth", "sxtw", "uxtb", "uxth", "uxtw", "umov", "smov"):
            reads = {i.operands[k].reg for k in range(1, len(i.operands)) if i.operands[k].type == arm64.ARM64_OP_REG}
            writes = {i.operands[0].reg}
        if reads & same_register:
            return True
        if i.mnemonic == "blr" and r < 16:
            return True                              # somewhere that cannot be read from here, and x10 to x15 are only free by convention
        if i.mnemonic in ("bl", "b") and i.operands[0].imm not in seen:
            to = i.operands[0].imm
            if not read(to, 4) and r < 16 or len(seen) < 40 and takes(read, md, straight(read, md, to), r, seen | {to}):
                return True
        if writes & same_register or r > 15 and i.mnemonic in ("bl", "blr"):
            return False
    return False


def straight(read, md, at: int):
    """The instructions from an address up to the first that may go elsewhere."""
    for i in md.disasm(read(at, 256), at):
        yield i
        if i.mnemonic in COND or i.mnemonic in ("b", "ret", "br", "brk", "udf"):
            return


def check_body(plan, words, out, ob, oa, oo, md, read):
    ob_base, ob_size, ob_off = ob
    bad = []

    def at(a):
        if not (ob_base <= a < ob_base + ob_size - 4):
            return None
        return struct.unpack_from("<I", out, ob_off + (a - ob_base))[0]

    def goes_to(a, where=at):
        """Where the unconditional branch at `a` goes, or None when there is none."""
        w = where(a)
        f = classify(w) if w is not None else None
        return target_of(w, a, f) if f is not None and f[0] == "b" and w >> 26 == 5 else None

    addr, entry, disp, blocks, r = plan["addr"], plan["entry"], plan["dispatcher"], plan["blocks"], plan["register"]
    if r not in range(8, 18):
        return [f"x{r} is not one the convention gives to nobody"]
    end = addr + 4 * len(words)
    if [b["first"] for b in blocks] != [0] + [b["last"] for b in blocks][:-1] or blocks[-1]["last"] != len(words):
        return ["the blocks do not cover the body once each, in order"]
    number_of = {b["first"]: b["id"] for b in blocks}

    def writes_number(a, head):
        """Whether `a` holds `mov wR, #id` for the block that starts at original instruction `head`."""
        got = one(md, at(a), a) if at(a) is not None else None
        return got is not None and got.mnemonic == "mov" and got.op_str.startswith(f"w{r}, #") and head in number_of and got.operands[-1].imm == number_of[head]

    if goes_to(addr, lambda a: struct.unpack_from("<I", out, oo + (a - oa))[0]) != entry:
        bad.append("the trampoline does not branch to the entry the map names")
    if not writes_number(entry, 0) or goes_to(entry + 4) != disp:
        bad.append("the entry does not write block zero's number and go to the dispatcher")

    # the dispatcher: one arm per block, each to the right place. It counts down, so the number an arm answers to is everything taken off so far.
    arms, gone = {}, 0
    for k in range(len(blocks)):
        cpos = disp + 8 * k
        c, z = one(md, at(cpos), cpos), one(md, at(cpos + 4), cpos + 4)
        if c is None or z is None or c.mnemonic not in ("sub", "add") or not c.op_str.startswith(f"w{r}, w{r}, #") or z.mnemonic != "cbz" or not z.op_str.startswith(f"w{r}, "):
            bad.append(f"dispatcher arm {k} is not a step down and a branch if zero")
            break
        gone += c.operands[2].imm if c.mnemonic == "sub" else -c.operands[2].imm
        arms[gone] = z.operands[1].imm
    if at(disp + 8 * len(blocks)) != BRK1:
        bad.append("the dispatcher does not end in a trap for a number it does not know")
    if len(arms) != len(blocks) or len({b["id"] for b in blocks}) != len(blocks):
        bad.append(f"the dispatcher has {len(arms)} arms for {len(blocks)} blocks")
    for b in blocks:
        if arms.get(b["id"]) != b["at"]:
            bad.append(f"number {b['id']} dispatches to {arms.get(b['id'])}, and its block is at {b['at']:#x}")

    for b in blocks:
        lo, hi, here = b["first"], b["last"], b["at"]
        code = [one(md, words[k], addr + 4 * k) for k in range(lo, hi)]
        last, pos = code[-1], here + 4 * (hi - 1 - lo)
        target = last.operands[-1].imm if last.mnemonic in COND or last.mnemonic == "b" else None
        inside = target is not None and addr <= target < end
        # Everything up to the last instruction is as it was, and so is the last one unless it chose between blocks.
        for k in range(lo, hi if target is None or not inside else hi - 1):
            ok, why = same(md, words[k], addr + 4 * k, at(here + 4 * (k - lo)), here + 4 * (k - lo))
            if not ok:
                bad.append(f"block {b['id']}, instruction {k}: {why}")
                break
        if last.mnemonic in COND:
            f, g = classify(words[hi - 1]), classify(at(pos + 4))
            if not inside or hi not in number_of:
                bad.append(f"block {b['id']} ends in a conditional that leaves the body")
            elif not (writes_number(pos, (target - addr) // 4) and g is not None and f[0] == g[0] and not (at(pos + 4) ^ words[hi - 1]) & imm_mask(f)
                      and target_of(at(pos + 4), pos + 4, g) == pos + 12 and writes_number(pos + 8, hi) and goes_to(pos + 12) == disp):
                bad.append(f"block {b['id']} does not choose between its two successors with its original condition")
            elif last.op_str.startswith((f"w{r},", f"x{r},")):
                bad.append(f"block {b['id']} tests x{r} after writing a number to it")
        elif inside:
            if not writes_number(pos, (target - addr) // 4) or goes_to(pos + 4) != disp:
                bad.append(f"block {b['id']} does not go on to the block its branch named")
        elif target is None and last.mnemonic not in ("ret", "retaa", "retab"):
            if hi < len(words):
                if not writes_number(pos + 4, hi) or goes_to(pos + 8) != disp:
                    bad.append(f"block {b['id']} does not go on to the one after it")
            elif goes_to(pos + 4) != end:
                bad.append(f"block {b['id']} ran on past the body and no longer does")
        if takes(read, md, code, r):
            bad.append(f"block {b['id']} needs x{r} from before the dispatcher")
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
    read, moved = reader(orig), []
    for b in plan["bodies"]:
        n = b["blocks"][-1]["last"]
        words = list(struct.unpack_from(f"<{n}I", orig, to + (b['addr'] - ta)))
        bad = check_body(b, words, out, span, oa, oo, md, read)
        last = max(x["at"] + 4 * (x["last"] - x["first"]) for x in b["blocks"])
        moved.append((b["addr"], range(b["entry"], last, 4)))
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
        m = bytearray(image); poke(m, body["dispatcher"] + 4, 0xD503201F)
        breaks["a dispatcher arm removed"] = m
        m = bytearray(image); poke(m, body["entry"], 0x52800020 | body["register"])
        breaks["the entry loading the wrong block number"] = m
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

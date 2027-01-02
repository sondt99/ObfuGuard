#!/usr/bin/env python3
"""Check that every body macho_junk.py moved still says exactly what it said before.

These are macOS binaries on a Linux host, so they cannot be run here and "it still works"
cannot be shown by running it. It can be shown by reading, and reading is the stronger claim:
a run exercises the paths that happened to run, while this checks every instruction of every
body that moved.

The engine writes a placement map saying where each instruction of each body ended up. This
reads that map for *where to look* and takes nothing else from it:

  * the map must be consistent on its own terms -- every address inside the new segment, no two
    instructions claiming one address, the entry equal to the first instruction's position, and
    the trampoline at the original entry actually branching there
  * at each claimed position the image must hold that instruction: byte for byte when nothing
    about it is pc-relative, and otherwise the same instruction with a new distance
  * every pc-relative instruction must still reach what it reached before -- an address outside
    the body unchanged, and a target inside the body followed to wherever that instruction went
  * wherever two consecutive instructions were split apart, an unconditional branch must sit
    after the first one carrying control to the second

Those four together are sufficient. If each instruction is present, each reference resolves to
what it used to resolve to, and the pieces are chained in the original order, the body computes
what it computed before, wherever its pieces physically sit. A map that lies fails the second
check; a map that is merely odd but self-consistent describes a body that is still correct.
"""

from __future__ import annotations

import argparse
import json
import tempfile
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import macho_segment as seg
from macho_junk import build_image, classify, run as engine_run, target_of, text_of
from macho_unwind import Table
from selftest_macho_unwind import complaints

try:
    import capstone
except ImportError:
    capstone = None

NOP = 0xD503201F


def obfu_span(data: bytes):
    for cmd, _size, off in seg.commands(data):
        if cmd == seg.LC_SEGMENT_64 and data[off + 8:off + 24].rstrip(b"\0") == b"__OBFU":
            vmaddr, vmsize, fileoff, _fs = struct.unpack_from("<4Q", data, off + 24)
            return vmaddr, vmsize, fileoff
    return None


def imm_mask(form) -> int:
    _n, _mask, _match, bit, width, _scale, _page = form
    if bit < 0:
        return ~((0x7FFFF << 5) | (3 << 29)) & 0xFFFFFFFF
    return ~(((1 << width) - 1) << bit) & 0xFFFFFFFF


def show(md, word: int, addr: int) -> str:
    for ins in md.disasm(struct.pack("<I", word), addr):
        return f"{ins.mnemonic} {ins.op_str}".strip()
    return f"{word:#010x}"


def check_body(entry_word, b, orig_words, out, ob, md):
    """Every complaint about one body, as strings."""
    ob_base, ob_size, ob_off = ob
    addr, placed = b["addr"], b["placed"]
    n = len(orig_words)
    bad = []

    def at(a):
        return struct.unpack_from("<I", out, ob_off + (a - ob_base))[0]

    if len(placed) != n:
        return [f"map claims {len(placed)} instructions, the body has {n}"]
    if placed[0] != b["entry"]:
        bad.append(f"entry {b['entry']:#x} is not where instruction zero went ({placed[0]:#x})")
    form = classify(entry_word)
    if form is None or form[0] != "b":
        bad.append("the original entry does not hold a branch")
    elif target_of(entry_word, addr, form) != b["entry"]:
        bad.append(f"the trampoline goes to {target_of(entry_word, addr, form):#x}, "
                   f"not to the claimed entry {b['entry']:#x}")

    for k, a in enumerate(placed):
        if not (ob_base <= a < ob_base + ob_size - 4):
            bad.append(f"instruction {k} is claimed at {a:#x}, outside the new segment")
            return bad

    for k in range(n):
        want, here, pos = orig_words[k], addr + 4 * k, placed[k]
        got = at(pos)
        wf = classify(want)
        if wf is None:
            if got != want:
                bad.append(f"{here:#x}: was {show(md, want, here)}, "
                           f"found {show(md, got, pos)} at {pos:#x}")
            continue
        gf = classify(got)
        if gf is None or gf[0] != wf[0] or got & imm_mask(gf) != want & imm_mask(wf):
            bad.append(f"{here:#x}: was {show(md, want, here)}, "
                       f"found {show(md, got, pos)} at {pos:#x}")
            continue
        want_t, got_t = target_of(want, here, wf), target_of(got, pos, gf)
        if addr <= want_t < addr + 4 * n:
            j = (want_t - addr) // 4
            if (want_t - addr) % 4:
                bad.append(f"{here:#x}: {wf[0]} pointed inside the body but not at an instruction")
            elif got_t != placed[j]:
                bad.append(f"{here:#x}: {wf[0]} reached instruction {j} before, now goes to "
                           f"{got_t:#x} and instruction {j} is at {placed[j]:#x}")
        elif got_t != want_t:
            bad.append(f"{here:#x}: {wf[0]} reached {want_t:#x} before and {got_t:#x} now")

    # Wherever the next instruction is not physically next, something has to carry control.
    for k in range(n - 1):
        if placed[k + 1] == placed[k] + 4:
            continue
        join = at(placed[k] + 4)
        jf = classify(join)
        if jf is None or jf[0] != "b":
            bad.append(f"instruction {k} at {placed[k]:#x} is split from {k + 1} at "
                       f"{placed[k + 1]:#x} with no branch after it, found {show(md, join, placed[k] + 4)}")
        elif target_of(join, placed[k] + 4, jf) != placed[k + 1]:
            bad.append(f"the branch after instruction {k} goes to "
                       f"{target_of(join, placed[k] + 4, jf):#x}, not to {placed[k + 1]:#x}")
    return bad


def check(before: Path, after: Path, mapping: Path, verbose: bool) -> int:
    orig, out = before.read_bytes(), after.read_bytes()
    span = obfu_span(out)
    if span is None:
        print(f"{after.name}: no __OBFU segment", file=sys.stderr)
        return 1
    plan = json.loads(mapping.read_text())
    if plan["segment"]["vmaddr"] != span[0]:
        print(f"{after.name}: the map was written for {plan['segment']['vmaddr']:#x}, "
              f"the segment is at {span[0]:#x}", file=sys.stderr)
        return 1

    ta, _ts, to, _vm = text_of(orig)
    oa, _os, oo, _ov = text_of(out)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)

    taken: dict[int, int] = {}
    failed = walked = 0
    for b in plan["bodies"]:
        addr, placed = b["addr"], b["placed"]
        for k, a in enumerate(placed):
            if a in taken:
                print(f"  {addr:#x}: instruction {k} claims {a:#x}, already used by "
                      f"{taken[a]:#x}")
                failed += 1
                break
            taken[a] = addr
        n = len(placed)
        words = list(struct.unpack_from(f"<{n}I", orig, to + (addr - ta)))
        entry_word = struct.unpack_from("<I", out, oo + (addr - oa))[0]
        bad = check_body(entry_word, b, words, out, span, md)
        walked += n
        if bad:
            failed += 1
            print(f"  {addr:#x}:")
            for line in bad[:4]:
                print(f"      {line}")
            if failed >= 20:
                print("  ... stopping after twenty bodies")
                break
        elif verbose:
            print(f"  {addr:#x}: {n} instructions, agreed")

    lost = complaints(orig, out, [(b["addr"], b["placed"], 0) for b in plan["bodies"]])
    for line in lost[:5]:
        print(f"  unwinding: {line}")
    failed += bool(lost)
    print(f"{after.name}: {len(plan['bodies'])} moved bodies, {walked} instructions checked, "
          f"{failed} failing")
    return 1 if failed else 0


def self_test() -> int:
    """Obfuscate an image built here, check it, then break it four ways and check it again.

    The point of the second half is that "nothing failed" is only worth something from a check
    that fails when it should. Each mutation is one of the four things this verifies -- the
    instruction, the reference out, the reference in, the chain -- and each has to be caught.
    """
    if capstone is None:
        print("capstone is not installed, so the engine cannot be exercised")
        return 2
    bad = 0
    # Entries are ranges: an address between two of them belongs to the one below it.
    table = Table(0, 0, ((0x10, 7), (0x40, 0), (0x80, 9)), (), (), 0xA0)
    if [table.encoding_at(a) for a in (0x0, 0x10, 0x20, 0x40, 0x50, 0x90, 0xA0)] != [0, 7, 7, 0, 0, 9, 0]:
        print("an address inside an unwind range was not recognised as described")
        bad += 1
    data = build_image()
    with tempfile.TemporaryDirectory() as tmp:
        src, out, mp = Path(tmp) / "synthetic", Path(tmp) / "junk", Path(tmp) / "map.json"
        src.write_bytes(data)
        counts = []
        for forced in (True, False):
            engine_run(src, out, chunks=3, seed=1, smallest=8, largest=4096,
                       limit=0, reclaim=False, quiet=True, map_path=mp, move_unwinding=forced)
            if check(src, out, mp, False) != 0:
                print("the image this built does not pass its own check")
                return 1
            counts.append(len(json.loads(mp.read_text())["bodies"]))
        if counts[0] != counts[1] + 2:
            print(f"{counts[0]} bodies moved with --move-unwinding and {counts[1]} without, and two of them cannot be described once moved")
            bad += 1

        image = bytearray(out.read_bytes())
        span = obfu_span(bytes(image))
        ob_base, _ob_size, ob_off = span
        plan = json.loads(mp.read_text())
        body = next(b for b in plan["bodies"] if len(b["placed"]) >= 3)
        split = next((k for k in range(len(body["placed"]) - 1)
                      if body["placed"][k + 1] != body["placed"][k] + 4), None)
        oa, _os2, oo, _ov = text_of(bytes(image))

        def poke(buf, addr, word):
            struct.pack_into("<I", buf, ob_off + (addr - ob_base), word)

        breaks = {}
        m = bytearray(image); poke(m, body["placed"][1], NOP)
        breaks["an instruction replaced"] = m
        m = bytearray(image)
        struct.pack_into("<I", m, oo + (body["addr"] - oa), 0x14000001)
        breaks["the trampoline sent elsewhere"] = m
        if split is not None:
            m = bytearray(image); poke(m, body["placed"][split] + 4, NOP)
            breaks["the chain broken"] = m
        for b2 in plan["bodies"]:
            k = next((k for k, a in enumerate(b2["placed"])
                      if classify(struct.unpack_from("<I", image, ob_off + (a - ob_base))[0])), None)
            if k is not None:
                m = bytearray(image)
                w = struct.unpack_from("<I", m, ob_off + (b2["placed"][k] - ob_base))[0]
                poke(m, b2["placed"][k], w ^ 0x20)
                breaks["a reference pointed somewhere else"] = m
                break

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
    ap.add_argument("--self-test", action="store_true", dest="selftest",
                    help="build an image, put it through the engine and check it, with no files")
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

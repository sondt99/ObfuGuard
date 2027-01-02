#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Check an image both Mach-O engines have been over, one engine at a time and with each engine's own checker.

The map carries the flattened code as it was before it was scattered. That is the engine's word, and it is not taken: the scattering checker has to find exactly that code in the image, and the flattening checker, given that code put back where it was written for, has to find it equivalent to the original function. Code that passes the first and not the second is what was emitted and wrong; code that passes the second and not the first is right and not what was emitted.
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import selftest_macho_cff as flattening
import selftest_macho_junk as scattering
from selftest_macho_unwind import complaints, lookup
from survey_macho import sections
from macho_junk import FORMS, capstone, classify, target_of, text_of, write_imm


def check(before: Path, after: Path, mapping: Path) -> int:
    orig, out = before.read_bytes(), after.read_bytes()
    span = scattering.obfu_span(out)
    if span is None:
        print(f"{after.name}: no __OBFU segment")
        return 1
    ob_base, _size, ob_off = span
    (ta, _, to, _), (oa, _, oo, _) = text_of(orig), text_of(out)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    read, vm, moved = flattening.reader(orig), sections(orig)[1], []
    taken, failed, flat, instructions = set(), 0, 0, 0
    bodies = json.loads(mapping.read_text())["bodies"]
    for b in bodies:
        addr, at, placed, plan = b["addr"], b["lives_at"], b["placed"], b["plan"]
        bad = []
        if taken & set(placed) or len(set(placed)) != len(placed):
            bad.append("two instructions claim one address")
        taken |= set(placed)
        raw = bytes.fromhex(b["flat"]) if plan else orig[to + addr - ta:to + addr - ta + 4 * len(placed)]
        words = list(struct.unpack(f"<{len(raw) // 4}I", raw))
        tramp = struct.unpack_from("<I", out, oo + addr - oa)[0]
        form = classify(tramp)
        if form is None or form[0] != "b" or target_of(tramp, addr, form) != placed[0]:
            bad.append("the trampoline does not go to where the first instruction went")
        # The checker for scattering wants the branch as it would read at the address the code was written for.
        bad += scattering.check_body(write_imm(0x14000000, FORMS[0], placed[0] - at),
                                     {"addr": at, "entry": placed[0], "placed": placed}, words, out, span, md)
        if plan:
            flat += 1
            whole = bytearray(out)
            whole[ob_off + at - ob_base:ob_off + at - ob_base + len(raw)] = raw
            struct.pack_into("<I", whole, oo + addr - oa, write_imm(0x14000000, FORMS[0], at - addr))
            n = plan["blocks"][-1]["last"]
            bad += flattening.check_body(plan, list(struct.unpack_from(f"<{n}I", orig, to + addr - ta)), whole, span, oa, oo, md, read, (lookup(orig, addr - vm) or (0,))[0])
        instructions += len(words)
        moved.append((addr, placed, flattening.SLOT if plan else 0))
        if bad:
            failed += 1
            if failed <= 10:
                print(f"  {addr:#x}: " + "; ".join(bad[:3]))
    lost = complaints(orig, out, moved)
    for line in lost[:5]:
        print(f"  unwinding: {line}")
    failed += bool(lost)
    print(f"{after.name}: {flat} flattened and scattered, {len(bodies) - flat} scattered only, {instructions} instructions checked, {failed} failing")
    return 1 if failed else 0


def self_test() -> int:
    import macho_obf
    import macho_selftest_image as image
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        src, out, mp, broken = (Path(tmp) / n for n in ("image", "obf", "map.json", "broken"))
        src.write_bytes(image.build())
        macho_obf.run(src, out, seed=5, smallest=8, quiet=True, map_path=mp, move_unwinding=True)
        if check(src, out, mp):
            print("the image this built does not pass its own check")
            return 1
        done = {b["addr"]: bool(b["plan"]) for b in json.loads(mp.read_text())["bodies"]}
        for addr, name, moves, flattens in image.bodies_expected(True):
            if (addr in done) != moves or done.get(addr, False) != flattens:
                print(f"  {name!r}: expected moved={moves} flattened={flattens}, got moved={addr in done} flattened={done.get(addr, False)}")
                bad += 1
        ob_base, _size, ob_off = scattering.obfu_span(out.read_bytes())
        plan = json.loads(mp.read_text())
        body = next(b for b in plan["bodies"] if b["plan"])
        wrong = bytearray(out.read_bytes())
        struct.pack_into("<I", wrong, ob_off + body["placed"][4] - ob_base, 0xD503201F)
        broken.write_bytes(wrong)
        if not check(src, broken, mp):
            print("  MISSED: an instruction of the dispatcher replaced in the image")
            bad += 1
        # And the other half: an image and a map that agree with each other about code that is not the original function.
        k = 1
        struct.pack_into("<I", wrong := bytearray(out.read_bytes()), ob_off + body["placed"][k] - ob_base, 0x52800030)
        flat = bytearray.fromhex(body["flat"])
        struct.pack_into("<I", flat, 4 * k, 0x52800030)
        body["flat"] = flat.hex()
        broken.write_bytes(wrong)
        (Path(tmp) / "map2.json").write_text(json.dumps(plan))
        if not check(src, broken, Path(tmp) / "map2.json"):
            print("  MISSED: a wrong block number that the map vouches for")
            bad += 1
    print("every check passed" if not bad else f"{bad} check(s) failed")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", type=Path, nargs="*", metavar="before after map")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if capstone is None:
        print("skipped: capstone is not installed")
        return 2
    if args.self_test:
        return self_test()
    if len(args.files) != 3:
        ap.error("before, after and map, or --self-test")
    return check(*args.files)


if __name__ == "__main__":
    raise SystemExit(main())

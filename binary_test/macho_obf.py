#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Both engines over one arm64 Mach-O: flatten every body that can be flattened, then scatter it, and scatter the rest.

Running the two scripts one after the other does not do this. The second would find each flattened function's entry replaced by a branch and scatter the dead original behind it, leaving the dispatcher as it was, and it would want a second segment command out of header padding that is scarce enough for one. So the two are joined per function: what flatten() returns for an address is handed to relocate() as though it were a function that lived at that address, and both end up in one segment.
"""
from __future__ import annotations

import argparse
import json
import random
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import macho_cff
import macho_junk
import macho_segment as seg
import macho_unwind
from macho_junk import FORMS, Refused, bodies, capstone, describe, install, text_of, unwind_table, write_imm


def both(body: bytes, addr: int, at: int, md, rng, chunks: int, callees, encoding: int = 0):
    """(bytes, entry, record, None) for one function, or (None, None, None, why not)."""
    flat, plan, why_flat = macho_cff.flatten(body, addr, at, md, rng, callees, encoding)
    source, lives_at = (flat, at) if flat else (body, addr)
    blob, placed, why = macho_junk.relocate(source, lives_at, at, md, rng, chunks)
    if blob is None:
        return None, None, None, why
    record = {"addr": addr, "lives_at": lives_at, "placed": [placed[k] for k in sorted(placed)],
              "plan": plan if flat else None, "flat": flat.hex() if flat else None, "why_not_flat": why_flat,
              "encoding": plan["encoding"] if flat else encoding}
    return blob, placed[0], record, None


def run(path: Path, out_path: Path, seed: int = 0, chunks: int = 4, smallest: int = 16, largest: int = 8192,
        reclaim: bool = False, quiet: bool = False, map_path: Path | None = None, move_unwinding: bool = False):
    if capstone is None:
        raise Refused("capstone is not installed, and this cannot read arm64 without it")
    data = path.read_bytes()
    if data[:4] != seg.MH_MAGIC_64 or struct.unpack_from("<i", data, 4)[0] != seg.CPU_TYPE_ARM64:
        raise Refused("not a 64-bit arm64 Mach-O")
    text_addr, text_size, text_off, vmaddr = text_of(data)
    found, named = bodies(data, text_addr, text_size, text_off, vmaddr, smallest, largest)
    base = seg.planned_vmaddr(data)
    table = unwind_table(data, move_unwinding)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    callees = macho_cff.callees_of(data, text_addr, text_size, text_off, md)
    rng, payload, records, trampolines, described, refused = random.Random(seed), bytearray(), [], [], [], {}
    for addr, off, n in found:
        encoding = table.encoding_at(addr - vmaddr) if table else 0
        why = macho_unwind.objection(encoding)
        if move_unwinding and why:
            encoding, why = 0, None
        if not why:
            blob, entry, record, why = both(data[off:off + n], addr, base + len(payload), md, rng, chunks, callees, encoding)
        reach = None if why else write_imm(0x14000000, FORMS[0], entry - addr)
        if why or reach is None:
            key = (why or "the trampoline cannot reach").split(" at ")[0]
            refused[key] = refused.get(key, 0) + 1
            continue
        described.append((base + len(payload), base + len(payload) + len(blob), record["encoding"]))
        payload += blob
        records.append(record)
        trampolines.append((off, reach))
    if not records:
        raise Refused(f"nothing could be moved: {refused}")
    whole, patches = describe(bytes(payload), base, vmaddr, table, described)
    out_path.write_bytes(install(data, whole, base, trampolines, reclaim, patches))
    if map_path is not None:
        map_path.write_text(json.dumps({"segment": {"vmaddr": base, "bytes": len(payload)}, "bodies": records}))
    flat = [r for r in records if r["plan"]]
    if not quiet:
        grew = out_path.stat().st_size
        print(f"{path.name}: {named} functions named, {len(found)} eligible, {len(flat)} flattened into "
              f"{sum(len(r['plan']['blocks']) for r in flat)} blocks and scattered, {len(records) - len(flat)} scattered only")
        for why, count in sorted(refused.items(), key=lambda kv: -kv[1])[:6]:
            print(f"    refused {count:5d}  {why}")
        print(f"    {out_path.name}: {len(data)} -> {grew} bytes (+{100.0 * (grew - len(data)) / len(data):.1f}%)")
    return len(flat), len(records) - len(flat)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", type=Path)
    ap.add_argument("--out", type=Path, help="default: the image with _obf after its name")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--chunks", type=int, default=4, help="pieces to scatter each body into")
    ap.add_argument("--smallest", type=int, default=16)
    ap.add_argument("--largest", type=int, default=8192)
    ap.add_argument("--reclaim", action="store_true", help="drop the load commands a rewritten image invalidates")
    ap.add_argument("--map", type=Path, dest="map_path", help="write what selftest_macho_obf.py needs to check the result")
    ap.add_argument("--move-unwinding", action="store_true", help="move bodies the unwinder describes too; only safe where nothing unwinds")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    try:
        run(a.image, a.out or a.image.with_name(a.image.name + "_obf"), a.seed, a.chunks, a.smallest, a.largest,
            a.reclaim, a.quiet, a.map_path, a.move_unwinding)
    except (Refused, seg.Refused) as exc:
        print(f"{a.image.name}: refused -- {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

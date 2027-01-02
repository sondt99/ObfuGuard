#!/usr/bin/env python3
"""Relocate arm64 Mach-O function bodies into a new segment, split and re-ordered, reached by a trampoline.

This is the Mach-O side of what elf_junk.cpp does for ELF, and it is written in Python for the
reason the reader survey and the segment writer are: the engine's C++ writers are built around
ElfWriter and PeWriter, and a third container does not fit behind either of them without a
rewrite that would put the ELF and PE engines at risk to gain a format neither of them uses.

What it does to a body, in order:

  * reads every function start from LC_FUNCTION_STARTS, which is the one place a Mach-O image
    states where its functions begin -- no scanning for prologues and no guessing from unwind
  * refuses the body unless every instruction in it decodes and none of them is an indirect
    branch, because a `br` computed from a table in __text lands wherever the table says and
    this moves the code the table is pointing at
  * cuts the body into chunks at instruction boundaries, emits the chunks in a shuffled order,
    and joins them with unconditional branches so control still runs through them in the
    original sequence
  * rewrites every pc-relative immediate against a map from old address to new, so a branch
    inside the body follows its target to wherever that target was emitted, and a branch or
    adrp out of the body still reaches what it always reached
  * leaves the original bytes where they were and overwrites only the body's first instruction
    with a branch to the relocated entry

The last point is what makes it safe to do at all. Anything that jumped into the middle of the
original body -- a switch elsewhere in the image, a handler address in unwind data -- still
finds the original instructions at the original addresses, unchanged. Only the entry moves.

The junk is the shuffle, not inserted instructions. Nothing is pushed, no register is touched
and sp is never moved, so a body obfuscated here unwinds exactly as it did before: these images
are Rust, and a panic walks back through frames that the unwinder has to recognise. An engine
that wins a complexity number by breaking a panic has not won anything.
"""

from __future__ import annotations

import argparse
import bisect
import json
import random
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import macho_segment as seg
from survey_macho import MODE_DWARF, MODE_MASK, function_starts, sections, unwind_entries

try:
    import capstone
except ImportError:
    capstone = None

B_OPC = 0x14000000

# From libunwind's compact encoding. An entry that carries an LSDA or names a personality
# routine is a function the unwinder has real work to do in; MODE_DWARF means the compact form
# gave up and pointed at an FDE instead.
UNWIND_HAS_LSDA = 0x40000000
UNWIND_PERSONALITY_MASK = 0x30000000


class Refused(Exception):
    pass


# Every pc-relative form this knows how to move, as (mask, match, how to read and write the
# immediate). Reading the field out of the encoding and writing a new one back is what keeps
# the condition code, the register and everything else exactly as the compiler chose it: the
# only bits that change are the ones that say "how far from here".
#
# name            mask        match       bit  width  scale  page
FORMS = [
    ("b",         0xFC000000, 0x14000000,   0,    26,     4, False),
    ("bl",        0xFC000000, 0x94000000,   0,    26,     4, False),
    ("b.cond",    0xFF000010, 0x54000000,   5,    19,     4, False),
    ("cbz",       0x7E000000, 0x34000000,   5,    19,     4, False),
    ("tbz",       0x7E000000, 0x36000000,   5,    14,     4, False),
    ("ldr.lit",   0x3B000000, 0x18000000,   5,    19,     4, False),
    ("adr",       0x9F000000, 0x10000000,  -1,    21,     1, False),
    ("adrp",      0x9F000000, 0x90000000,  -1,    21,  4096, True),
]


def classify(word: int):
    for form in FORMS:
        if word & form[1] == form[2]:
            return form
    return None


def read_imm(word: int, form) -> int:
    _n, _mask, _match, bit, width, scale, _page = form
    if bit < 0:                                   # adr and adrp split their immediate in two
        raw = ((word >> 5) & 0x7FFFF) << 2 | ((word >> 29) & 3)
        width = 21
    else:
        raw = (word >> bit) & ((1 << width) - 1)
    if raw >> (width - 1):
        raw -= 1 << width
    return raw * scale


def write_imm(word: int, form, value: int):
    """The encoding with a new immediate, or None when the distance does not fit the field."""
    _n, _mask, _match, bit, width, scale, _page = form
    if value % scale:
        return None
    raw = value // scale
    if not (-(1 << (width - 1)) <= raw < (1 << (width - 1))):
        return None
    raw &= (1 << width) - 1
    if bit < 0:
        word &= ~((0x7FFFF << 5) | (3 << 29)) & 0xFFFFFFFF
        return word | ((raw >> 2) & 0x7FFFF) << 5 | (raw & 3) << 29
    word &= ~(((1 << width) - 1) << bit) & 0xFFFFFFFF
    return word | (raw << bit)


def target_of(word: int, addr: int, form) -> int:
    value = read_imm(word, form)
    if form[6]:                                    # adrp counts from the page, not the address
        return (addr & ~0xFFF) + value
    return addr + value


def retarget(word: int, new_addr: int, target: int, form):
    base = (new_addr & ~0xFFF) if form[6] else new_addr
    return write_imm(word, form, target - base)


def unwinding(data: bytes):
    """[(offset from the image base, encoding)], sorted, for every range __unwind_info describes.

    Ranges, not functions. The linker folds neighbours with the same encoding into one entry, so an address is described by the last entry at or below it: read this through encoding_at.

    Moving a body out of __TEXT leaves this table pointing at the address the body used to
    have, and nothing at all covering the address it now has. The instructions are all correct
    -- the checker in this directory confirms that and confirmed it here -- but the unwinder
    looks a program counter up in this table, and a program counter in __OBFU is not in it.

    What that costs depends on the function. One that catches, or that has cleanups to run,
    fails the moment it throws: the macOS job caught exactly that, a std::runtime_error that
    the catch block four lines below the throw no longer received, reported as an uncaught
    exception and a dead process. One that merely happens to be on the stack while something
    else unwinds past it fails only then. Neither is acceptable by default, so both are
    refused, and --move-unwinding is there for images where nothing ever unwinds -- a C
    program, or Rust built with panic=abort.
    """
    secs, _vm = sections(data)
    if ("__TEXT", "__unwind_info") not in secs:
        return []
    addr, size, off = secs[("__TEXT", "__unwind_info")]
    if not size:
        return []
    try:
        return sorted(unwind_entries(data[off:off + size], 0, 0))
    except Exception:
        # A table this cannot read is a reason to refuse everything, not to move everything.
        return None


def encoding_at(ranges, offset: int) -> int:
    """The encoding covering an offset, or 0. An exact match here missed every folded function: all 1039 bodies it let through in jq were described."""
    i = bisect.bisect_right(ranges, offset, key=lambda entry: entry[0]) - 1
    return ranges[i][1] if i >= 0 else 0


def why_not_move(ranges, offset: int) -> str | None:
    """What moving the function at this offset would cost the unwinder, or None when it describes nothing there."""
    enc = encoding_at(ranges, offset)
    if not enc:
        return None
    if enc & (UNWIND_HAS_LSDA | UNWIND_PERSONALITY_MASK):
        return "catches or has cleanups, and would lose its unwind info"
    if enc & MODE_MASK == MODE_DWARF:
        return "unwinds through an FDE, which does not follow the body"
    return "unwinding passes through it"


def install(data: bytes, payload: bytes, base: int, trampolines, reclaim: bool) -> bytes:
    """The image with payload in __OBFU and each (file offset, branch) written over a function's first instruction."""
    out = bytearray(seg.add_segment(data, payload, b"__OBFU", reclaim=reclaim))
    placed = None
    for cmd, _size, off in seg.commands(bytes(out)):
        if cmd == seg.LC_SEGMENT_64 and out[off + 8:off + 24].rstrip(b"\0") == b"__OBFU":
            placed = struct.unpack_from("<Q", out, off + 24)[0]
    # Every branch in the payload was computed for base, so a segment anywhere else makes all of them wrong by the difference.
    if placed != base:
        raise Refused(f"segment landed at {placed}, the payload was built for {base:#x}")
    for off, reach in trampolines:
        struct.pack_into("<I", out, off, reach)
    return bytes(out)


def text_of(data: bytes):
    secs, text_vmaddr = sections(data)
    if ("__TEXT", "__text") not in secs:
        raise Refused("no __TEXT,__text section")
    addr, size, off = secs[("__TEXT", "__text")]
    return addr, size, off, text_vmaddr


def bodies(data: bytes, text_addr: int, text_size: int, text_off: int,
           vmaddr: int, smallest: int, largest: int):
    """Every function the image names, as (address, file offset, length), entry-sorted."""
    starts = sorted(a for a in function_starts(data, vmaddr)
                    if text_addr <= a < text_addr + text_size)
    if not starts:
        raise Refused("LC_FUNCTION_STARTS named no function inside __TEXT,__text")
    out = []
    for i, a in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else text_addr + text_size
        n = end - a
        if smallest <= n <= largest and n % 4 == 0:
            out.append((a, text_off + (a - text_addr), n))
    return out, len(starts)


def relocate(body: bytes, addr: int, new_addr: int, md, rng, chunks_wanted: int):
    """(bytes, entry, None) for the body re-emitted at new_addr in shuffled chunks, else (None, None, why).

    `entry` is where the body's *first* instruction ended up, which after a shuffle is not
    new_addr: the chunk holding instruction zero can be emitted anywhere in the block, and a
    trampoline sent to the start of the block would enter the function in the middle.
    """
    n = len(body) // 4
    words = list(struct.unpack_from(f"<{n}I", body, 0))

    decoded = list(md.disasm(body, addr))
    if len(decoded) != n:
        return None, None, "does not decode as %d instructions" % n
    for ins in decoded:
        if ins.mnemonic in ("br", "braa", "brab", "braaz", "brabz"):
            return None, None, "indirect branch"
        if ins.mnemonic == "udf":
            # udf is how a compiler spells "this is not code". brk is not: Rust puts one after
            # a call that cannot return, and it relocates like any other instruction.
            return None, None, "udf in the body, which is how data in __text usually reads"

    # Chunk boundaries. A chunk may end anywhere: a conditional branch keeps its own target and
    # gets an explicit branch for the path that used to fall through, and an unconditional one
    # gets a branch after it that never runs. What may not happen is a chunk of nothing.
    cuts = sorted(rng.sample(range(1, n), min(chunks_wanted - 1, max(0, n - 1))))
    spans = []
    prev = 0
    for c in list(cuts) + [n]:
        spans.append((prev, c))
        prev = c
    order = list(range(len(spans)))
    rng.shuffle(order)

    # Where every instruction ends up. Each chunk but the last in program order needs one extra
    # word for the branch that carries control to whatever follows it.
    placed, at = {}, new_addr
    for oi in order:
        lo, hi = spans[oi]
        for k in range(lo, hi):
            placed[lo + (k - lo)] = at + 4 * (k - lo)
        at += 4 * (hi - lo) + 4

    out = []
    for oi in order:
        lo, hi = spans[oi]
        for k in range(lo, hi):
            word, here = words[k], addr + 4 * k
            form = classify(word)
            if form is not None:
                tgt = target_of(word, here, form)
                if addr <= tgt < addr + len(body) and form[0] in ("ldr.lit", "adr"):
                    # A load or an address-of pointing inside the body means the body holds
                    # data, not only code: a literal pool between two function starts. The
                    # shuffle tracks one word at a time, so an eight- or sixteen-byte constant
                    # can be cut across two chunks and read back as a word of it followed by
                    # whatever the compiler happened to put after that chunk. Nothing later in
                    # this file would notice -- the checker walks words too, and would find
                    # every word present and agree with itself about a broken constant.
                    return None, None, f"{form[0]} reaches data inside the body"
                if addr <= tgt < addr + len(body):
                    if (tgt - addr) % 4:
                        return None, None, "pc-relative target inside the body is not an instruction"
                    tgt = placed[(tgt - addr) // 4]
                fixed = retarget(word, placed[k], tgt, form)
                if fixed is None:
                    return None, None, f"{form[0]} at {here:#x} cannot reach {tgt:#x} from {placed[k]:#x}"
                word = fixed
            out.append(word)
        # the branch to whatever came next in the original order
        nxt = placed[hi] if hi < n else None
        here = placed[hi - 1] + 4
        if nxt is None:
            out.append(0xD503201F)                 # nop: nothing follows the last chunk
        else:
            delta = nxt - here
            word = write_imm(B_OPC, FORMS[0], delta)
            if word is None:
                return None, None, "chunks too far apart to join"
            out.append(word)
    return struct.pack(f"<{len(out)}I", *out), placed, None


def run(path: Path, out_path: Path, chunks: int, seed: int, smallest: int, largest: int,
        limit: int, reclaim: bool, quiet: bool, map_path: Path | None = None,
        move_unwinding: bool = False):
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
    rng = random.Random(seed)

    unwind = [] if move_unwinding else unwinding(data)
    if unwind is None:
        raise Refused("__unwind_info is there and cannot be read, so which bodies are safe "
                      "to move is unknown; --move-unwinding says to move them anyway")

    payload, moved, refused = bytearray(), [], {}
    for addr, off, n in found:
        if limit and len(moved) >= limit:
            break
        why = why_not_move(unwind, addr - vmaddr)
        if why:
            refused[why] = refused.get(why, 0) + 1
            continue
        new_addr = base + len(payload)
        blob, placed, why = relocate(data[off:off + n], addr, new_addr, md, rng, chunks)
        if blob is None:
            refused[why.split(" at ")[0]] = refused.get(why.split(" at ")[0], 0) + 1
            continue
        reach = write_imm(B_OPC, FORMS[0], placed[0] - addr)
        if reach is None:
            refused["trampoline out of range"] = refused.get("trampoline out of range", 0) + 1
            continue
        payload += blob
        moved.append((addr, off, placed, reach))

    if not moved:
        raise Refused(f"nothing could be moved: {refused}")

    out_path.write_bytes(install(data, bytes(payload), base, [(off, reach) for _a, off, _p, reach in moved], reclaim))

    if map_path is not None:
        # Where each instruction of each moved body ended up. The checker reads this to know
        # where to look; it does not take the engine's word for what is there. A map that
        # disagrees with the image fails the instruction check, and a map that is internally
        # wrong -- two instructions claimed at one address, an address outside the segment --
        # fails its own consistency check before a single instruction is read.
        map_path.write_text(json.dumps({
            "segment": {"vmaddr": base, "bytes": len(payload)},
            "bodies": [{"addr": a, "entry": pl[0], "placed": [pl[k] for k in sorted(pl)]}
                       for a, _o, pl, _r in moved],
        }))

    if not quiet:
        print(f"{path.name}: {named} functions named, {len(found)} eligible, "
              f"{len(moved)} moved into __OBFU at {base:#x} ({len(payload)} bytes)")
        for why, count in sorted(refused.items(), key=lambda kv: -kv[1]):
            print(f"    refused {count:5d}  {why}")
        print(f"    {out_path.name}: {len(data)} -> {out_path.stat().st_size} bytes "
              f"(+{100.0 * (out_path.stat().st_size - len(data)) / len(data):.1f}%)")
    return len(moved)


# The image these gates work on is built by macho_selftest_image, which both engines' gates
# share: one description of what a body can look like, rather than two that drift apart.
from macho_selftest_image import build as build_image, bodies_expected   # noqa: E402


def self_test() -> int:
    if capstone is None:
        print("capstone is not installed, so the engine cannot be exercised")
        return 2
    import tempfile
    bad = 0
    data = build_image()
    want = bodies_expected()
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "synthetic"
        src.write_bytes(data)
        out = Path(tmp) / "synthetic_junk"
        mp = Path(tmp) / "map.json"
        try:
            moved = run(src, out, chunks=3, seed=1, smallest=8, largest=4096,
                        limit=0, reclaim=False, quiet=True, map_path=mp)
        except (Refused, seg.Refused) as exc:
            print(f"the engine refused the whole synthetic image: {exc}")
            return 1

        expect = sum(1 for _a, _name, e, _f in want if e)
        if moved != expect:
            print(f"moved {moved} bodies, expected {expect}")
            bad += 1
        plan = json.loads(mp.read_text())
        got = {b["addr"] for b in plan["bodies"]}
        for addr, name, e, _f in want:
            if e and addr not in got:
                print(f"the body for {name!r} at {addr:#x} should have moved and did not")
                bad += 1
            if not e and addr in got:
                print(f"the body for {name!r} at {addr:#x} should have been refused")
                bad += 1
    print("every check passed" if not bad else f"{bad} check(s) failed")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", type=Path, nargs="?")
    ap.add_argument("--self-test", action="store_true", dest="selftest",
                    help="build an image, obfuscate it and check the result, with no file")
    ap.add_argument("--out", type=Path, help="default: the image with _junk before its suffix")
    ap.add_argument("--chunks", type=int, default=4, help="pieces to cut each body into")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--smallest", type=int, default=16, help="shortest body to move, in bytes")
    ap.add_argument("--largest", type=int, default=8192, help="longest body to move, in bytes")
    ap.add_argument("--limit", type=int, default=0, help="stop after this many bodies")
    ap.add_argument("--reclaim", action="store_true",
                    help="drop the load commands a rewritten image invalidates")
    ap.add_argument("--map", type=Path, dest="map_path",
                    help="write where every moved instruction landed, for selftest_macho_junk.py")
    ap.add_argument("--move-unwinding", action="store_true", dest="move_unwinding",
                    help="move bodies the unwinder describes too; only safe where nothing unwinds")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return self_test()
    if args.image is None:
        ap.error("an image, or --self-test")

    out = args.out or args.image.with_name(args.image.name + "_junk")
    try:
        run(args.image, out, args.chunks, args.seed, args.smallest, args.largest,
            args.limit, args.reclaim, args.quiet, args.map_path, args.move_unwinding)
    except (Refused, seg.Refused) as exc:
        print(f"{args.image.name}: refused -- {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

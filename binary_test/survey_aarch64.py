#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""What an aarch64 engine would face, counted before one is written.

Both ELF engines are x86-64 only. Whether to write an aarch64 twin is a
question about numbers nobody had: how many function bodies in a real Android
library could be moved with the machinery that already exists, how many need
machinery that does not, and how many could never be moved at all.

This answers it by reading, and writing nothing. It finds bodies the way the
engines do -- through the FDEs of .eh_frame, which an aarch64 image carries in
exactly the same shape -- then decodes each one and asks what would break if
it were moved to the appended region the writer would put it in.

The distinction that decides the answer: a branch to a label inside the same
body keeps its displacement when the whole body moves, so it costs nothing. It
is the references that LEAVE the body that have to reach a new distance, and
on aarch64 most of them cannot:

    b, bl                      +/- 128 MB   far enough
    b.cond, cbz, cbnz          +/-   1 MB   needs a veneer
    adr, ldr literal           +/-   1 MB   needs a veneer
    tbz, tbnz                  +/-  32 KB   needs a veneer
    adrp                       page-relative, so it changes whatever the
                               distance is, and must be recomputed

Run it over libraries you care about. The last table is the gate.
"""
from __future__ import annotations

import argparse
import collections
import sys
from pathlib import Path

try:
    import capstone
    from capstone import arm64_const as A
except ImportError:
    sys.exit("capstone is not installed")

EM_AARCH64 = 183

# Reach of each PC-relative form, in bytes either way. None means the target
# is not a displacement at all.
REACH = {
    "b": 128 << 20, "bl": 128 << 20,
    "b.cond": 1 << 20, "cbz": 1 << 20, "cbnz": 1 << 20,
    "adr": 1 << 20, "ldr-lit": 1 << 20,
    "tbz": 32 << 10, "tbnz": 32 << 10,
}

# The smallest body worth moving, matching what the x86 engines ask for.
MIN_SIZE = 16


def kind_of(ins) -> str:
    """The name this counts an instruction under, or "" if it is not PC-relative."""
    m = ins.mnemonic
    if m in ("b", "bl"):
        return m
    if m.startswith("b."):
        return "b.cond"
    if m in ("cbz", "cbnz", "tbz", "tbnz", "adr", "adrp"):
        return m
    if m == "ldr" and len(ins.operands) == 2 and ins.operands[1].type == A.ARM64_OP_IMM:
        return "ldr-lit"
    return ""


def target_of(ins) -> int | None:
    """Where a PC-relative instruction points, or None if it cannot be read.

    The LAST immediate, not the first: tbz and tbnz carry the bit number
    before the label, and reading that as an address makes every one of them
    look like it leaves the body.
    """
    for op in reversed(ins.operands):
        if op.type == A.ARM64_OP_IMM:
            return op.imm
    return None


# capstone's regs_access says `cmp x16, x8` WRITES x16. It does not -- cmp is
# `subs xzr, x16, x8`, which writes NZCV and nothing else. Reading it the
# wrong way ends the walk below at an instruction that defined nothing, and
# calls an indirect branch safe on the strength of it.
READ_ONLY_FIRST = {"cmp", "cmn", "tst", "ccmp", "ccmn"}
LOADS = ("ldr", "ldp", "ldur", "ldax", "ldar", "ldtr")
# Exactly what the engine stops a backward walk at. Spelled out rather than
# matched on a leading "b", which would also catch bti, bic and bfi and make
# this survey report fewer safe branches than the engine actually allows.
STOPPERS = {"b", "bl", "br", "blr", "ret", "cbz", "cbnz", "tbz", "tbnz",
            "eret", "braa", "brab", "braaz", "brabz",
            "blraa", "blrab", "blraaz", "blrabz", "retaa", "retab",
            "eretaa", "eretab"}


def _canon(reg: str) -> str:
    """w8 and x8 are one register: writing the low half defines the whole."""
    return "x" + reg[1:] if reg and reg[0] == "w" else reg


def _writes(ins, reg: str) -> bool:
    if ins.mnemonic in READ_ONLY_FIRST:
        return False
    try:
        _, written = ins.regs_access()
    except Exception:
        return True
    return any(_canon(ins.reg_name(r) or "") == reg for r in written)


def safe_indirect(seen, idx, lo, hi, targets) -> bool:
    """Can moving the body leave this indirect branch alone?

    Yes when the address came from memory -- a vtable slot, a GOT entry, a
    pointer in a struct -- because the load finds the same value wherever the
    loading instruction sits. Yes when the base is an adr naming a byte INSIDE
    the body, which is the dense-switch dispatch: the table holds offsets from
    that byte, and base and cases move together.

    The walk has to stay on a stretch that certainly ran, or it reports a
    definition from a path never taken. It stops at any branch, and at any
    instruction something else can jump to. This is the same rule the engine
    applies in ObfuGuard/elf/elf_arm64.cpp; the two are kept in step so this
    survey predicts what the engine will actually do.
    """
    ops = seen[idx].operands
    if not ops or ops[0].type != A.ARM64_OP_REG:
        return False
    want = _canon(seen[idx].reg_name(ops[0].reg) or "")
    for j in range(idx - 1, max(-1, idx - 26), -1):
        ins = seen[j]
        if ins.mnemonic in STOPPERS or ins.mnemonic.startswith("b."):
            return False
        if ins.address in targets:
            return False
        if not _writes(ins, want):
            continue
        m, o = ins.mnemonic, ins.operands
        if any(m.startswith(x) for x in LOADS):
            return True
        if not o or o[0].type != A.ARM64_OP_REG or \
                _canon(ins.reg_name(o[0].reg) or "") != want:
            return False
        if m == "adr":
            t = o[-1].imm if o[-1].type == A.ARM64_OP_IMM else -1
            return lo <= t < hi
        if m == "adrp":
            return False
        if m in ("add", "mov", "orr") and len(o) >= 2 and o[1].type == A.ARM64_OP_REG:
            want = _canon(ins.reg_name(o[1].reg) or "")
            continue
        return False
    return False


class Body:
    """One function, and everything about it that bears on moving it."""

    def __init__(self, start: int, size: int) -> None:
        self.start, self.size = start, size
        self.blocked = ""              # why it could never move
        self.external = collections.Counter()   # kind -> count, leaving the body
        self.adrp = 0
        self.indirect = 0
        self.indirect_call = 0
        self.indirect_safe = 0     # indirect branches moving cannot disturb
        self.bti = self.pac = 0
        self.scratch = False           # the body uses x16 or x17 itself
        self.insns = 0

    @property
    def end(self) -> int:
        return self.start + self.size

    def verdict(self) -> str:
        if self.blocked:
            return self.blocked
        if self.indirect > self.indirect_safe:
            return "indirect branch not recognised"
        needs = []
        if any(k for k in self.external if REACH.get(k, 0) < (1 << 20) + 1 and k not in ("b", "bl")):
            needs.append("veneers")
        if self.adrp:
            needs.append("adrp")
        return " + ".join(needs) if needs else "moves as it is"


SCRATCH = frozenset()   # filled in once capstone is imported


def survey(path: Path, min_size: int) -> tuple[list[Body], str]:
    # Imported here rather than at the top so that --self-test, which reads no
    # image, needs nothing but capstone.
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.dwarf.callframe import FDE
    except ImportError:
        sys.exit("pyelftools is not installed")

    with open(path, "rb") as f:
        e = ELFFile(f)
        if e.header["e_machine"] != "EM_AARCH64" and e.header["e_machine"] != EM_AARCH64:
            return [], f"not aarch64 ({e.header['e_machine']})"
        text = e.get_section_by_name(".text")
        if text is None:
            return [], "no .text"
        lo, hi = text["sh_addr"], text["sh_addr"] + text.data_size
        code, base = text.data(), text["sh_addr"]
        if e.get_section_by_name(".eh_frame") is None:
            return [], "no .eh_frame: the engines would find no bodies at all"

        # Which CIEs carry a personality routine: those bodies are refused on
        # x86 too, and for the same reason.
        starts: list[tuple[int, int, bool]] = []
        for ent in e.get_dwarf_info().EH_CFI_entries():
            if not isinstance(ent, FDE):
                continue
            cie = ent.cie
            aug = cie.header.get("augmentation", b"")
            aug = aug.decode("latin1") if isinstance(aug, bytes) else str(aug)
            starts.append((ent.header["initial_location"],
                           ent.header["address_range"], "P" in aug))
        starts.sort()
        inner = {s for s, _, _ in starts}

        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        md.detail = True
        global SCRATCH
        SCRATCH = frozenset({capstone.arm64.ARM64_REG_X16, capstone.arm64.ARM64_REG_X17,
                             capstone.arm64.ARM64_REG_W16, capstone.arm64.ARM64_REG_W17})

        bodies: list[Body] = []
        for start, size, has_personality in starts:
            b = Body(start, size)
            bodies.append(b)
            if has_personality:
                b.blocked = "personality routine"
                continue
            if size < min_size:
                b.blocked = "too small"
                continue
            if not (lo <= start and start + size <= hi):
                b.blocked = "outside .text"
                continue
            if any(start < s < start + size for s in inner):
                b.blocked = "contains another described range"
                continue

            body = code[start - base:start + size - base]
            seen = []
            for ins in md.disasm(body, start):
                seen.append(ins)
            if sum(i.size for i in seen) != size:
                # On a fixed-width machine a short decode means the bytes are
                # not all instructions: a literal pool sits in the middle.
                b.blocked = "decode did not cover the body"
                continue
            b.insns = len(seen)
            # Flattening needs two registers that stay free across a jump to
            # the dispatcher and back: x16 takes the state, x17 the saved
            # NZCV. AAPCS64 reserves both for a linker's veneers, so a body
            # that names neither lends them for nothing -- no stack, no store,
            # and SP never moves, which is what keeps every CFI rule true.
            b.scratch = any(SCRATCH & (set(i.regs_access()[0]) | set(i.regs_access()[1]))
                            for i in seen)

            # Every address something in this body jumps to. Reaching one of
            # them while walking back from an indirect branch means control
            # could have arrived there from elsewhere, so what came before it
            # did not necessarily run.
            targets = set()
            for x in seen:
                if x.group(A.ARM64_GRP_JUMP):
                    for o in reversed(x.operands):
                        if o.type == A.ARM64_OP_IMM:
                            targets.add(o.imm)
                            break

            for i, ins in enumerate(seen):
                m = ins.mnemonic
                if m == "bti":
                    b.bti += 1
                elif m in ("paciasp", "pacibsp", "autiasp", "autibsp"):
                    b.pac += 1
                elif m in ("blr", "blraa", "blrab", "blraaz", "blrabz"):
                    # An indirect CALL needs nothing. The address it jumps to
                    # was computed at run time, and the only part of that
                    # computation which depends on where the code sits is an
                    # adrp, which is repaired like any other.
                    b.indirect_call += 1
                    continue
                elif m in ("br", "braa", "brab", "braaz", "brabz"):
                    b.indirect += 1
                    if safe_indirect(seen, i, b.start, b.end, targets):
                        b.indirect_safe += 1
                    continue
                k = kind_of(ins)
                if not k:
                    continue
                if k == "adrp":
                    b.adrp += 1
                    continue
                t = target_of(ins)
                if t is None or not (b.start <= t < b.end):
                    b.external[k] += 1
        return bodies, ""


# Ten instructions, assembled by aarch64-linux-gnu-as, every one of them
# pointing at the same label 0x28 bytes from the start -- except adrp, which
# names a page, and br, which names a register. Reading an operand wrongly is
# the one mistake in here that produces a plausible wrong number rather than a
# crash: tbz and tbnz carry a bit position BEFORE the label, and taking the
# first immediate turns every one of them into a branch out of the body.
SELF_TEST = bytes.fromhex(
    "40011836"   # tbz   w0, #3, +0x28
    "210140b7"   # tbnz  x1, #40, +0x24
    "02010034"   # cbz   w2, +0x20
    "e0000054"   # b.eq  +0x1c
    "c3000010"   # adr   x3, +0x18
    "04000090"   # adrp  x4, page 0
    "85000058"   # ldr   x5, +0x10
    "03000014"   # b     +0x0c
    "02000094"   # bl    +0x08
    "c0001fd6"   # br    x6
)
SELF_TEST_WANT = [
    ("tbz", 0x28), ("tbnz", 0x28), ("cbz", 0x28), ("b.cond", 0x28),
    ("adr", 0x28), ("adrp", None), ("ldr-lit", 0x28), ("b", 0x28),
    ("bl", 0x28), ("", None),
]


def self_test() -> int:
    """Checks the decoding this leans on, against known answers."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    got = [(kind_of(i), None if kind_of(i) in ("adrp", "") else target_of(i))
           for i in md.disasm(SELF_TEST, 0)]
    if len(got) != len(SELF_TEST_WANT):
        print(f"decoded {len(got)} instructions, expected {len(SELF_TEST_WANT)}")
        return 1
    bad = 0
    for (k, t), (wk, wt) in zip(got, SELF_TEST_WANT):
        if k != wk or t != wt:
            print(f"  FAIL  read {k!r} -> {t!r}, expected {wk!r} -> {wt!r}")
            bad += 1
    print("the aarch64 reading this leans on is correct" if not bad
          else f"{bad} instruction(s) read wrongly")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("images", nargs="*", type=Path)
    ap.add_argument("--min-size", type=int, default=MIN_SIZE)
    ap.add_argument("--quiet", action="store_true", help="totals only")
    ap.add_argument("--self-test", action="store_true",
                    help="check the decoding, and read no images")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.images:
        ap.error("give at least one image, or --self-test")

    verdicts: collections.Counter[str] = collections.Counter()
    kinds: collections.Counter[str] = collections.Counter()
    total = bti = pac = calls = scratch = 0
    looked_at = 0

    for p in args.images:
        try:
            bodies, why = survey(p, args.min_size)
        except Exception as ex:                      # a corpus holds odd files
            if not args.quiet:
                print(f"{p.name:<34} unreadable: {ex}")
            continue
        if why:
            if not args.quiet:
                print(f"{p.name:<34} {why}")
            continue
        looked_at += 1
        for b in bodies:
            total += 1
            verdicts[b.verdict()] += 1
            kinds.update(b.external)
            kinds["adrp"] += b.adrp
            bti += b.bti
            pac += b.pac
            calls += b.indirect_call
            scratch += 1 if b.scratch else 0
        if not args.quiet:
            movable = sum(1 for b in bodies if not b.blocked)
            print(f"{p.name:<34} {len(bodies):>6} bodies, {movable:>6} not blocked outright")

    if not total:
        print("\nno aarch64 body was looked at - nothing to report")
        return 2

    print(f"\n{looked_at} image(s), {total} function bodies\n")
    print("  what it would take to move each body")
    for v, n in verdicts.most_common():
        print(f"    {v:<36} {n:>7}  ({100.0 * n / total:5.1f}%)")

    print("\n  references that LEAVE a body, by reach")
    for k, n in sorted(kinds.items(), key=lambda kv: -kv[1]):
        r = REACH.get(k)
        reach = ("page-relative" if k == "adrp"
                 else f"+/-{r >> 20} MB" if r and r >= (1 << 20) else f"+/-{r >> 10} KB")
        print(f"    {k:<12} {n:>8}  {reach}")

    print(f"\n  BTI landing pads: {bti}, pointer-authentication pairs: {pac}, "
          f"indirect calls: {calls} (these need nothing)")
    readable = total - scratch
    print(f"  bodies leaving x16 and x17 free, which is what a dispatcher needs: "
          f"{readable} of {total} ({100 * readable / max(total, 1):.1f}%)")
    if bti or pac:
        print("    emitted code reached by an indirect branch needs its own bti,")
        print("    and paciasp/autiasp have to stay balanced across any rewrite")

    free = verdicts["moves as it is"]
    print(f"\n  gate: {free} of {total} ({100.0 * free / total:.1f}%) would move with the "
          f"machinery that already exists.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

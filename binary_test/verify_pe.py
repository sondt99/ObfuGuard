#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""Structural verifier for ObfuGuard output.

match_check.py proves only that one canned input produces the same stdout. That
oracle cannot see the two failure modes that actually break obfuscated binaries
in the field, because both only fire on code paths a smoke test never reaches:

  1. x64 unwind data (.pdata / RUNTIME_FUNCTION) that still describes the
     original .text range after the body moved, so any exception or stack walk
     crossing a moved frame unwinds a leaf frame that is not one.

  2. A direct branch in relocated code that lands on a byte the obfuscator
     overwrote with junk/padding. MSVC emits these routinely: /OPT:ICF folds
     identical tails and shared epilogues are reached by `jmp rel32` from a
     sibling function, so the target is *not* the function entry where the
     trampoline sits.

This script checks both statically, on the produced file, and needs no Windows.

Usage:
    python verify_pe.py <original.exe> <obfuscated.exe> [...]
    python verify_pe.py --suite            # walk binary_test/ pairs

Exit code 0 when every check passes, 1 otherwise.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

try:
    import capstone
except ImportError:  # pragma: no cover
    capstone = None

DIR_NAMES = [
    "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC",
    "DEBUG", "ARCH", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT",
    "IAT", "DELAY_IMPORT", "COM", "RESERVED",
]

IMAGE_SCN_MEM_EXECUTE = 0x20000000


class PEError(Exception):
    pass


class PE:
    """Minimal PE32+ reader: just enough for the structural checks below."""

    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        d = self.data
        if d[:2] != b"MZ":
            raise PEError(f"{path.name}: not an MZ image")
        (e_lfanew,) = struct.unpack_from("<I", d, 0x3C)
        if e_lfanew <= 0 or e_lfanew + 24 > len(d):
            raise PEError(f"{path.name}: bad e_lfanew")
        if d[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise PEError(f"{path.name}: missing PE signature")

        self.nt = e_lfanew
        self.machine, self.num_sections = struct.unpack_from("<HH", d, e_lfanew + 4)
        (self.size_of_opt,) = struct.unpack_from("<H", d, e_lfanew + 20)
        opt = e_lfanew + 24
        (magic,) = struct.unpack_from("<H", d, opt)
        if magic != 0x20B:
            raise PEError(f"{path.name}: not PE32+ (magic {magic:#x})")

        (self.image_base,) = struct.unpack_from("<Q", d, opt + 24)
        self.section_alignment, self.file_alignment = struct.unpack_from("<II", d, opt + 32)
        self.size_of_image, self.size_of_headers = struct.unpack_from("<II", d, opt + 56)

        self.dirs = {}
        for i in range(16):
            va, size = struct.unpack_from("<II", d, opt + 112 + i * 8)
            self.dirs[DIR_NAMES[i]] = (va, size)

        self.sections = []
        table = opt + self.size_of_opt
        for i in range(self.num_sections):
            off = table + i * 40
            if off + 40 > len(d):
                raise PEError(f"{path.name}: section table truncated")
            raw = d[off:off + 40]
            vsize, va, rsize, praw = struct.unpack_from("<IIII", raw, 8)
            (chars,) = struct.unpack_from("<I", raw, 36)
            self.sections.append({
                "name": raw[:8].rstrip(b"\0").decode("latin1"),
                "vsize": vsize, "va": va, "rsize": rsize, "praw": praw,
                "chars": chars,
            })

    def section_of(self, rva: int):
        for s in self.sections:
            span = max(s["vsize"], s["rsize"])
            if s["va"] <= rva < s["va"] + span:
                return s
        return None

    def rva_to_off(self, rva: int):
        s = self.section_of(rva)
        if s is None:
            return None
        # section_of() matches the VIRTUAL span, which may exceed SizeOfRawData
        # (.textbss has vsize 0x10000 and rsize 0 in every MSVC debug build).
        # Converting such an RVA with PointerToRawData silently returns the NEXT
        # section's bytes, so every read past the raw data must fail instead.
        delta = rva - s["va"]
        if delta >= s["rsize"]:
            return None
        off = s["praw"] + delta
        return off if off < len(self.data) else None

    def read_rva(self, rva: int, length: int):
        off = self.rva_to_off(rva)
        if off is None:
            return None
        chunk = self.data[off:off + length]
        return chunk if len(chunk) == length else None

    def runtime_function_slots(self):
        """Every slot in the exception directory, zeros included, in table order."""
        va, size = self.dirs.get("EXCEPTION", (0, 0))
        if not va or not size:
            return []
        out = []
        for i in range(size // 12):
            raw = self.read_rva(va + i * 12, 12)
            if raw is None:
                break
            out.append(struct.unpack("<III", raw))
        return out

    def runtime_functions(self):
        """Live entries only. Zero slots are classified by check_pdata()."""
        return [e for e in self.runtime_function_slots() if e != (0, 0, 0)]

    def code_sections(self):
        return [s for s in self.sections if s["chars"] & IMAGE_SCN_MEM_EXECUTE]


class Result:
    def __init__(self):
        self.failures: list[str] = []
        self.warnings: list[str] = []
        self.notes: list[str] = []

    def fail(self, msg): self.failures.append(msg)
    def warn(self, msg): self.warnings.append(msg)
    def note(self, msg): self.notes.append(msg)

    @property
    def ok(self): return not self.failures


def check_structure(pe: PE, res: Result) -> None:
    """Section table and image-size sanity."""
    max_end = 0
    for s in pe.sections:
        if s["rsize"] and s["praw"] + s["rsize"] > len(pe.data):
            res.fail(f"section {s['name']}: raw data runs past end of file "
                     f"({s['praw'] + s['rsize']:#x} > {len(pe.data):#x})")
        max_end = max(max_end, s["va"] + max(s["vsize"], s["rsize"]))

    if pe.size_of_image < max_end:
        res.fail(f"SizeOfImage {pe.size_of_image:#x} < last section end {max_end:#x}")

    if pe.section_alignment and pe.size_of_image % pe.section_alignment:
        res.fail(f"SizeOfImage {pe.size_of_image:#x} is not SectionAlignment-aligned")


def check_pdata(pe: PE, res: Result) -> list[tuple[int, int, int]]:
    """.pdata must stay sorted and in-bounds: the unwinder binary-searches it."""
    slots = pe.runtime_function_slots()
    entries = [e for e in slots if e != (0, 0, 0)]
    if not entries:
        res.note("no exception directory (nothing to validate)")
        return entries

    # A zero slot is only harmless where RtlLookupFunctionEntry's binary search can
    # never be steered wrong by it: before the first live entry (0 <= any key, so the
    # search always moves right). A zero run in the middle or at the tail breaks the
    # ascending invariant, and an obfuscator that nulls the entry of a function it
    # moved produces exactly that -- which the old blanket "table is zero-padded"
    # skip reported as clean padding.
    seen_live = False
    for i, slot in enumerate(slots):
        if slot != (0, 0, 0):
            seen_live = True
        elif seen_live:
            res.fail(f".pdata slot {i} is all zeroes but follows a live entry; "
                     f"the table is no longer ascending and RtlLookupFunctionEntry "
                     f"will mis-resolve frames")
            break

    prev_begin = -1
    prev_end = 0
    for begin, end, unwind in entries:
        if begin <= prev_begin:
            res.fail(f".pdata is not sorted ascending at entry {begin:#x} "
                     f"(previous {prev_begin:#x}); RtlLookupFunctionEntry will miss entries")
            break
        if begin < prev_end:
            res.fail(f".pdata entry {begin:#x} overlaps the previous range "
                     f"which ends at {prev_end:#x}")
            break
        prev_begin, prev_end = begin, end

    for begin, end, unwind in entries:
        if end <= begin:
            res.fail(f".pdata entry {begin:#x} has End {end:#x} <= Begin")
            continue
        begin_sec = pe.section_of(begin)
        if begin_sec is None:
            res.fail(f".pdata entry Begin {begin:#x} is outside every section")
            continue
        if not begin_sec["chars"] & IMAGE_SCN_MEM_EXECUTE:
            res.fail(f".pdata entry Begin {begin:#x} is in non-executable section "
                     f"{begin_sec['name']}")
        # End is exclusive; the last covered byte must be in the same section.
        end_sec = pe.section_of(end - 1)
        if end_sec is None:
            res.fail(f".pdata entry {begin:#x} has End {end:#x} outside every section")
        elif end_sec is not begin_sec:
            res.fail(f".pdata entry {begin:#x} spans from section {begin_sec['name']} "
                     f"into {end_sec['name']}")
        if unwind and pe.section_of(unwind) is None:
            res.fail(f".pdata entry {begin:#x} points at unmapped UNWIND_INFO {unwind:#x}")

    res.note(f".pdata: {len(entries)} RUNTIME_FUNCTION entries "
             f"({len(slots) - len(entries)} zero slots)")
    return entries


UNWIND_FLAG_EHANDLER = 0x1
UNWIND_FLAG_UHANDLER = 0x2
UNWIND_FLAG_CHAININFO = 0x4


def classify_unwind(pe: PE, unwind_rva: int) -> str:
    """Class of an UNWIND_INFO block; mirrors ObfuGuard/common/unwind_index.cpp.

    'none'/'trivial' describe a frame the unwinder can handle with no help: no
    entry at all, or an entry with no prolog codes and no handler. Everything
    else encodes something about a specific instruction stream.
    """
    if not unwind_rva:
        return "none"
    hdr = pe.read_rva(unwind_rva, 4)
    if hdr is None:
        return "malformed"
    version = hdr[0] & 0x07
    flags = hdr[0] >> 3
    code_count = hdr[2]
    if version not in (1, 2):
        return "malformed"
    if flags & UNWIND_FLAG_CHAININFO:
        return "chained"
    if flags & (UNWIND_FLAG_EHANDLER | UNWIND_FLAG_UHANDLER):
        return "handler"
    return "prolog" if code_count > 0 else "trivial"


def relocated_sections(orig: PE, obf: PE):
    """Executable regions of `obf` that are not present in the original image.

    Identified by (VirtualAddress, size), never by name. Code written into a .text
    cave, an extended .text, or a second section that is also called ".text" (PE
    permits duplicate 8-byte names) would otherwise look like nothing moved, and
    both checks below would report a clean PASS on a binary with no unwind coverage.
    """
    orig_ranges = {(s["va"], max(s["vsize"], s["rsize"])) for s in orig.sections}
    out = []
    for s in obf.code_sections():
        if (s["va"], max(s["vsize"], s["rsize"])) in orig_ranges:
            continue
        out.append(s)
    return out


def recover_moves(orig: PE, obf: PE, entries, new_code):
    """old function RVA -> new RVA, read back from the trampoline left behind.

    Junk mode overwrites the original entry with `E9 rel32` to the relocated copy,
    and each copy starts at the base of its own section. Requiring the target to be
    a section base, and requiring a 1:1 match, keeps a stray 0xE9 inside junk from
    inventing a mapping. Validated against real output by the Python prototype this
    check was derived from.
    """
    bases = {s["va"] for s in new_code}
    if not bases:
        return {}

    claims: dict[int, list[int]] = {}
    for begin, end, _unwind in entries:
        # Scan this function and NOTHING ELSE. A fixed 59-byte window reads past
        # the end of any function shorter than that and can pick up the next
        # one's trampoline: a 0x11-byte function was credited with the jump that
        # belonged to its neighbour 0x20 bytes later, and then reported as
        # relocated-without-an-entry. A jmp rel32 needs five bytes, so the last
        # offset worth testing is span - 5.
        span = max(end - begin, 0)
        if span < 5:
            continue
        probe = min(span, 64)
        a = obf.read_rva(begin, probe)
        b = orig.read_rva(begin, probe)
        if a is None or b is None or a == b:
            continue  # untouched function
        for off in range(0, len(a) - 4):
            if a[off] != 0xE9:
                continue
            (rel,) = struct.unpack_from("<i", a, off + 1)
            target = begin + off + 5 + rel
            if target in bases:
                claims.setdefault(target, []).append(begin)
                break

    return {owners[0]: target for target, owners in claims.items() if len(owners) == 1}


def check_unwind_coverage(orig: PE, obf: PE, entries, res: Result) -> None:
    """Every function body that moved needs its own RUNTIME_FUNCTION entry."""
    new_code = relocated_sections(orig, obf)
    if not new_code:
        # NOT a reason to stop: a body can be damaged in place without any new
        # section at all, and returning here skipped the unwind-damage check
        # entirely for that case. (Caught by selftest case 7.)
        res.note("no new executable sections")

    by_begin = {b: (b, e, u) for b, e, u in entries}

    # Per-function check. Counting entries per SECTION is not an oracle: CFF puts
    # every relocated body into a single .0Cff, so one entry anywhere inside it made
    # the whole section look covered while dozens of frames were still bare.
    moves = recover_moves(orig, obf, entries, new_code) if new_code else {}
    orig_class = {b: classify_unwind(orig, u) for b, _e, u in orig.runtime_functions()}

    missing = []
    wrong_size = []
    for old_rva, new_rva in sorted(moves.items()):
        if new_rva not in by_begin:
            # A function that needed no unwind data at its old address needs none
            # at its new one: for a leaf, the ABSENCE of an entry is the correct
            # description of the frame. Demanding one for every relocated function
            # flagged correctly relocated leaves.
            if orig_class.get(old_rva) in ("none", "trivial"):
                continue
            missing.append((old_rva, new_rva))
            continue
        old_b, old_e, _ = by_begin[old_rva] if old_rva in by_begin else (0, 0, 0)
        new_b, new_e, _ = by_begin[new_rva]
        if old_e > old_b and (new_e - new_b) != (old_e - old_b):
            wrong_size.append((new_rva, new_e - new_b, old_e - old_b))

    if moves:
        res.note(f"relocated functions recovered from trampolines: {len(moves)}, "
                 f"with a matching RUNTIME_FUNCTION: {len(moves) - len(missing)}")

    for old_rva, new_rva in missing[:10]:
        res.fail(f"function moved from RVA {old_rva:#x} to {new_rva:#x} has no "
                 f"RUNTIME_FUNCTION entry; an exception or stack walk through it "
                 f"unwinds a frame the OS believes is a leaf")
    if len(missing) > 10:
        res.fail(f"... and {len(missing) - 10} more relocated functions with no unwind entry")

    for new_rva, got, want in wrong_size[:10]:
        res.fail(f"RUNTIME_FUNCTION at {new_rva:#x} covers {got:#x} bytes but the "
                 f"original body was {want:#x}")

    # The real invariant, and the one that does not need to know where anything
    # went: a function carrying NON-TRIVIAL unwind data must not have been
    # touched. Its UNWIND_INFO describes one specific instruction stream --
    # flattening rewrites that stream in place, and no mode can rewrite prolog
    # codes -- so the only safe outcomes are "left alone" or "moved with a new
    # entry covering the copy", which is the junk-mode case handled above.
    #
    # This replaces a blanket "any new executable section with zero entries
    # fails" rule, which was wrong: CFF's gate deliberately restricts flattening
    # to functions that need no unwind data, and for a true leaf the ABSENCE of
    # an entry is the correct description. That rule failed every correctly
    # gated CFF binary.
    # Identify a relocated copy by its ENTRY, not by finding its trampoline.
    # pdata_builder emits exactly {new_rva, new_rva + size, original
    # UnwindInfoAddress}, so an entry that is absent from the original table but
    # carries this function's UnwindInfoAddress and its exact length IS the copy.
    # recover_moves() only sees functions whose trampoline target is a section
    # base, which under-counted by 10 of 68 on the first real junk output and
    # reported all ten as damaged.
    orig_entry_keys = {(b, e, u) for b, e, u in orig.runtime_functions()}
    relocated_copies = {(u, e - b) for b, e, u in entries
                        if (b, e, u) not in orig_entry_keys and u}

    damaged = []
    classes: dict[str, int] = {}
    for begin, end, unwind in orig.runtime_functions():
        cls = classify_unwind(orig, unwind)
        classes[cls] = classes.get(cls, 0) + 1
        if cls in ("none", "trivial"):
            continue
        if begin in moves and moves[begin] in by_begin:
            continue  # relocated with its own entry (found via trampoline)
        if (unwind, end - begin) in relocated_copies:
            continue  # relocated with its own entry (found via unwind + length)
        probe = min(max(end - begin, 1), 64)
        a = obf.read_rva(begin, probe)
        b = orig.read_rva(begin, probe)
        if a is None or b is None or a == b:
            continue
        damaged.append((begin, cls))

    res.note("original unwind classes: " +
             ", ".join(f"{k}={v}" for k, v in sorted(classes.items())))

    for begin, cls in damaged[:10]:
        res.fail(f"function at RVA {begin:#x} has {cls} unwind data but its body was "
                 f"modified with no replacement RUNTIME_FUNCTION; its UNWIND_INFO now "
                 f"describes instructions that are no longer there")
    if len(damaged) > 10:
        res.fail(f"... and {len(damaged) - 10} more functions with stale unwind data")

    if not new_code:
        return

    covered = 0
    uncovered = []
    for s in new_code:
        lo, hi = s["va"], s["va"] + max(s["vsize"], s["rsize"])
        n = sum(1 for b, _e, _u in entries if lo <= b < hi)
        covered += n
        if n == 0:
            uncovered.append(s)

    res.note(f"relocated code sections: {len(new_code)}, unwind entries inside them: "
             f"{covered}, sections with none: {len(uncovered)}")


def check_branch_targets(orig: PE, obf: PE, entries, res: Result) -> None:
    """No branch in relocated code may land on a byte the obfuscator destroyed."""
    if capstone is None:
        res.warn("capstone not installed - branch-target check skipped "
                 "(pip install -r ../benchmark/requirements.txt)")
        return

    new_code = relocated_sections(orig, obf)
    if not new_code:
        return

    entry_rvas = {b for b, _e, _u in entries}
    new_ranges = [(s["va"], s["va"] + max(s["vsize"], s["rsize"])) for s in new_code]

    def in_relocated(rva: int) -> bool:
        return any(lo <= rva < hi for lo, hi in new_ranges)

    def classify(rva: int):
        """None if the target is fine, else a reason string."""
        a = obf.read_rva(rva, 1)
        if a is not None and a[0] == 0xE9:
            # A relocated function whose original body had NO RUNTIME_FUNCTION --
            # an import thunk or any other leaf stub -- still gets a jmp rel32 at
            # its old entry, and that IS the correct redirect. Skipping only
            # targets that appear as a .pdata Begin missed exactly those, and
            # reported three valid trampolines per binary as branches into junk.
            tramp = obf.read_rva(rva, 5)
            if tramp is not None:
                rel = struct.unpack_from("<i", tramp, 1)[0]
                if in_relocated(rva + 5 + rel):
                    return None
        if a is None:
            # Not backed by raw data in the OBFUSCATED image at all: the branch
            # points into nothing. Previously this returned "fine".
            return "is not backed by any section's raw data"
        if in_relocated(rva):
            return None  # inside code we just wrote; nothing to compare against
        b = orig.read_rva(rva, 1)
        if b is None:
            return "is absent from the original image and outside relocated code"
        if a != b:
            return "was overwritten with junk/padding and is not a function entry"
        return None

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    # detail=True is what makes conditional branches visible. Matching on
    # mnemonic in ("jmp","call") plus bytes[0] in (0xE8,0xE9) discarded every jcc
    # -- including the jcc rel32 that binary_test/shared_tail was written to emit.
    md.detail = True
    md.skipdata = True

    bad = []
    total = 0
    for s in new_code:
        off = s["praw"]
        code = obf.data[off:off + s["rsize"]]
        base = obf.image_base + s["va"]
        for insn in md.disasm(code, base):
            try:
                groups = insn.groups
                ops = insn.operands
            except capstone.CsError:
                continue
            if not (capstone.CS_GRP_JUMP in groups or capstone.CS_GRP_CALL in groups):
                continue
            if len(ops) != 1 or ops[0].type != capstone.CS_OP_IMM:
                continue  # indirect: not statically resolvable
            total += 1
            trva = ops[0].imm - obf.image_base
            if trva in entry_rvas:
                continue  # function entry: the trampoline/stub lives there
            reason = classify(trva)
            if reason:
                bad.append((s["name"], insn.address - obf.image_base, trva, reason))

    res.note(f"direct branches (jmp/call/jcc) in relocated code: {total}")
    for sec, src, dst, reason in bad[:10]:
        res.fail(f"{sec}: branch at RVA {src:#x} targets RVA {dst:#x}, which {reason}")
    if len(bad) > 10:
        res.fail(f"... and {len(bad) - 10} more branches into destroyed or unmapped code")


def check_rip_targets(orig: PE, obf: PE, entries, res: Result) -> None:
    """A relocated instruction must still reach the SAME absolute address.

    Nothing else here covers this. The branch check verifies where control goes;
    this verifies where *data* references go. A RIP-relative displacement that
    was copied without adjustment points `new_rva - old_rva` bytes away from its
    operand, which is an access violation at runtime and completely invisible to
    a .pdata or branch-target audit -- exactly how a junk binary passed every
    structural check and still crashed.
    """
    if capstone is None:
        res.warn("capstone not installed - RIP-relative check skipped")
        return

    new_code = relocated_sections(orig, obf)
    if not new_code:
        return
    bases = {s["va"] for s in new_code}

    # old entry RVA -> new RVA, read off the trampoline left behind.
    moves = {}
    for begin, _end, _u in orig.runtime_functions():
        t = obf.read_rva(begin, 5)
        if t and t[0] == 0xE9:
            target = begin + 5 + struct.unpack_from("<i", t, 1)[0]
            if target in bases:
                moves[begin] = target

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def decode(pe: PE, rva: int, length: int):
        buf = pe.read_rva(rva, length)
        return list(md.disasm(buf, pe.image_base + rva)) if buf else []

    sizes = {b: e - b for b, e, _u in orig.runtime_functions()}
    checked = 0
    bad = []
    for old_rva, new_rva in sorted(moves.items()):
        length = sizes.get(old_rva, 0)
        if not length:
            continue
        before = decode(orig, old_rva, length)
        after = decode(obf, new_rva, length)
        if len(before) != len(after):
            continue  # lengths must be preserved; a mismatch is reported elsewhere
        for a, c in zip(before, after):
            if a.mnemonic != c.mnemonic or a.size != c.size:
                continue
            for ao, co in zip(a.operands, c.operands):
                if ao.type != capstone.CS_OP_MEM or ao.mem.base != capstone.x86.X86_REG_RIP:
                    continue
                checked += 1
                want = a.address + a.size + ao.mem.disp - orig.image_base
                got = c.address + c.size + co.mem.disp - obf.image_base
                if want != got:
                    bad.append((old_rva, new_rva, a.address - orig.image_base,
                                a.mnemonic, want, got))

    res.note(f"RIP-relative operands re-checked in relocated code: {checked}")
    for old_rva, new_rva, src, mn, want, got in bad[:10]:
        res.fail(f"function {old_rva:#x} moved to {new_rva:#x}: `{mn}` at original RVA "
                 f"{src:#x} referenced {want:#x} but its copy references {got:#x} "
                 f"(off by {got - want:+#x}); the displacement was not adjusted")
    if len(bad) > 10:
        res.fail(f"... and {len(bad) - 10} more unadjusted RIP-relative displacements")


# .text is where trampolines and overwritten bodies go, so it is expected to
# differ. Nothing else is: ObfuGuard adds sections and patches code, it never
# edits data.
WRITABLE_SECTIONS = {".text"}


def check_untouched_sections(orig: PE, obf: PE, res: Result) -> None:
    """No original section except .text may have its bytes changed.

    This exists because a junk binary once passed every other check here --
    relocated bodies byte-identical to their originals, every RIP-relative
    operand resolving correctly, every branch target intact, the exception
    directory sound -- and still died with an access violation, because the PE
    writer had rewritten the CodeView debug record and the replacement, built
    from a longer PDB path, ran 771 bytes past the old one and over live
    .rdata. One of the casualties was the CRT's power-of-ten table. Every
    invariant about *code* held; the damage was in data the tool never meant to
    write at all, and nothing was looking there.
    """
    by_name = {s["name"]: s for s in orig.sections}
    damaged = []
    for s in obf.sections:
        t = by_name.get(s["name"])
        if t is None or s["name"] in WRITABLE_SECTIONS:
            continue
        if t["rsize"] != s["rsize"]:
            damaged.append((s["name"], -1, t["rsize"], s["rsize"]))
            continue
        n = t["rsize"]
        if n == 0:
            continue
        a = orig.data[t["praw"]: t["praw"] + n]
        b = obf.data[s["praw"]: s["praw"] + n]
        if len(a) != n or len(b) != n or a == b:
            continue
        changed = sum(1 for x, y in zip(a, b) if x != y)
        first = next(k for k in range(n) if a[k] != b[k])
        damaged.append((s["name"], t["va"] + first, changed, n))

    res.note(f"original sections compared: "
             f"{sum(1 for s in obf.sections if s['name'] in by_name)}")

    for name, rva, changed, total in damaged:
        if rva < 0:
            res.fail(f"section {name}: SizeOfRawData changed {changed:#x} -> {total:#x}; "
                     f"the tool does not resize sections it did not create")
        else:
            res.fail(f"section {name}: {changed} of {total:#x} bytes were modified, "
                     f"first at RVA {rva:#x}. Only .text may change -- anything else "
                     f"means data the tool never meant to write was overwritten")


def verify_pair(original: Path, obfuscated: Path) -> Result:
    res = Result()
    try:
        orig = PE(original)
        obf = PE(obfuscated)
    except PEError as e:
        res.fail(str(e))
        return res

    check_structure(obf, res)
    entries = check_pdata(obf, res)
    check_unwind_coverage(orig, obf, entries, res)
    check_branch_targets(orig, obf, entries, res)
    check_rip_targets(orig, obf, entries, res)
    check_untouched_sections(orig, obf, res)
    return res


def discover_suite(root: Path, with_source: bool = False):
    for folder in sorted(p for p in root.iterdir() if p.is_dir()):
        if with_source and not (folder / f"{folder.name}.cpp").is_file():
            continue
        for original in sorted(folder.glob("*.exe")):
            if original.name.endswith((".cff.exe", ".junk.exe")):
                continue
            for suffix in (".cff.exe", ".junk.exe"):
                variant = folder / f"{original.stem}{suffix}"
                if variant.is_file():
                    yield original, variant


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pair", nargs="*", help="original.exe obfuscated.exe")
    ap.add_argument("--suite", action="store_true",
                    help="verify every original/variant pair under binary_test/")
    ap.add_argument("--quiet", action="store_true", help="only print failures")
    ap.add_argument("--allow-empty", action="store_true",
                    help="with --suite, succeed when no pairs are discovered")
    ap.add_argument("--with-source", action="store_true", help="only test folders holding <name>/<name>.cpp, i.e. the ones build_tests.ps1 can rebuild. Use this in CI so the gate never runs against committed artifacts from an older build.")
    args = ap.parse_args()

    if args.suite:
        pairs = list(discover_suite(Path(__file__).resolve().parent, args.with_source))
        if not pairs:
            # A gate that passes having checked nothing is worse than no gate: a run
            # where obfuscation silently produced no output would go green.
            print("No original/obfuscated pairs found.")
            if args.allow_empty:
                return 0
            print("Nothing was verified. Pass --allow-empty if that is expected.")
            return 1
    else:
        if len(args.pair) != 2:
            ap.error("give exactly two files, or use --suite")
        pairs = [(Path(args.pair[0]), Path(args.pair[1]))]

    failed = 0
    for original, obfuscated in pairs:
        res = verify_pair(original, obfuscated)
        if res.ok and args.quiet:
            continue
        status = "PASS" if res.ok else "FAIL"
        print(f"[{status}] {obfuscated.name}")
        if not args.quiet:
            for n in res.notes:
                print(f"    - {n}")
        for w in res.warnings:
            print(f"    ! {w}")
        for f in res.failures:
            print(f"    X {f}")
        if not res.ok:
            failed += 1

    print(f"\n{len(pairs)} pair(s) checked, {failed} failing.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

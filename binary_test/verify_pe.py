#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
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
import bisect
import re
import struct
import sys
from concurrent.futures import ProcessPoolExecutor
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
        # section_of() matches the VIRTUAL span, which may exceed SizeOfRawData (.textbss has vsize 0x10000 and rsize 0 in every MSVC debug build). Converting such an RVA with PointerToRawData silently returns the NEXT section's bytes, so every read past the raw data must fail instead.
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

    # A zero slot is only harmless where RtlLookupFunctionEntry's binary search can never be steered wrong by it: before the first live entry (0 <= any key, so the search always moves right). A zero run in the middle or at the tail breaks the ascending invariant, and an obfuscator that nulls the entry of a function it moved produces exactly that -- which the old blanket "table is zero-padded" skip reported as clean padding.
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


def look_up(table: list, rva: int):
    """The entry the unwinder finds for `rva`, by the search RtlLookupFunctionEntry makes."""
    low, high = 0, len(table) - 1
    while low <= high:
        middle = (low + high) // 2
        begin, end, _unwind = table[middle]
        if rva < begin:
            high = middle - 1
        elif rva >= end:
            low = middle + 1
        else:
            return table[middle]
    return None


def check_unwind_lookups(orig: PE, obf: PE, res: Result) -> None:
    """Every address the old exception table had an answer for must have the same answer in the new one.

    The code at the old addresses is still there, and still unwound: the functions that were not moved, and the jump at the top of the ones that were. Where entries overlap the search returns whichever it meets first, and which that is depends on how many entries there are. A table that keeps every old entry and only adds to them can still change what is found.
    """
    before, after = orig.runtime_functions(), obf.runtime_functions()
    edges = sorted({rva for begin, end, _u in before for rva in (begin, end)})
    bad = []
    for rva in edges:
        was = look_up(before, rva)
        now = look_up(after, rva)
        if was is not None and now != was:
            bad.append((rva, was, now))
    res.note(f"addresses looked up in the old exception table and the new: {len(edges)}")
    for rva, was, now in bad[:10]:
        res.fail(f"the unwinder used to find the entry {was[0]:#x}-{was[1]:#x} (unwind info {was[2]:#x}) for RVA "
                 f"{rva:#x} and now finds " + (f"{now[0]:#x}-{now[1]:#x} (unwind info {now[2]:#x})" if now else "none"))
    if len(bad) > 10:
        res.fail(f"... and {len(bad) - 10} more addresses the unwinder finds another entry for")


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

    Junk mode overwrites the original entry with `E9 rel32` to the relocated copy.
    A target counts when it lands inside a relocated section AND is either that
    section's base or the Begin of a RUNTIME_FUNCTION. Requiring one of those,
    plus a 1:1 match, keeps a stray 0xE9 inside junk from inventing a mapping.

    Both alternatives are needed, and neither alone is enough. "Section base"
    alone assumes one function per section, and every copy but the first in a
    section would be invisible here. "RUNTIME_FUNCTION Begin" alone misses a
    relocated leaf, which correctly has no entry at all.
    """
    bases = {s["va"] for s in new_code}
    if not bases:
        return {}

    def in_new_code(rva: int) -> bool:
        return any(s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"])
                   for s in new_code)

    entry_begins = {b for b, _e, _u in entries}

    def plausible(target: int) -> bool:
        return target in bases or (target in entry_begins and in_new_code(target))

    claims: dict[int, list[int]] = {}
    for begin, end, _unwind in entries:
        # Scan this function and NOTHING ELSE. A fixed 59-byte window reads past the end of any function shorter than that and can pick up the next one's trampoline: a 0x11-byte function was credited with the jump that belonged to its neighbour 0x20 bytes later, and then reported as relocated-without-an-entry. A jmp rel32 needs five bytes, so the last offset worth testing is span - 5.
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
            if plausible(target):
                claims.setdefault(target, []).append(begin)
                break

    return {owners[0]: target for target, owners in claims.items() if len(owners) == 1}


def check_unwind_coverage(orig: PE, obf: PE, entries, res: Result) -> None:
    """Every function body that moved needs its own RUNTIME_FUNCTION entry."""
    new_code = relocated_sections(orig, obf)
    if not new_code:
        # NOT a reason to stop: a body can be damaged in place without any new section at all, and returning here skipped the unwind-damage check entirely for that case. (Caught by selftest case 7.)
        res.note("no new executable sections")

    by_begin = {b: (b, e, u) for b, e, u in entries}

    # Per-function check. Counting entries per SECTION is not an oracle: CFF puts every relocated body into a single .0Cff, so one entry anywhere inside it made the whole section look covered while dozens of frames were still bare.
    moves = recover_moves(orig, obf, entries, new_code) if new_code else {}
    orig_class = {b: classify_unwind(orig, u) for b, _e, u in orig.runtime_functions()}

    missing = []
    wrong_size = []
    rewritten = 0
    for old_rva, new_rva in sorted(moves.items()):
        if new_rva not in by_begin:
            # A function that needed no unwind data at its old address needs none at its new one: for a leaf, the ABSENCE of an entry is the correct description of the frame. Demanding one for every relocated function flagged correctly relocated leaves.
            if orig_class.get(old_rva) in ("none", "trivial"):
                continue
            missing.append((old_rva, new_rva))
            continue
        old_b, old_e, _ = by_begin[old_rva] if old_rva in by_begin else (0, 0, 0)
        new_b, new_e, _ = by_begin[new_rva]
        if old_e > old_b:
            got, want = new_e - new_b, old_e - old_b
            # A VERBATIM copy must be exactly as long as what it copied. A REWRITTEN one cannot be: flattening emits more code than it was given, and an entry sized from the original would stop in the middle of the copy -- a leaf frame inside a function, which is the very thing this check exists to prevent. So the invariant that holds for both is that the entry may not be SHORTER, and a longer one is reported as a rewrite rather than as a defect.
            if got < want:
                wrong_size.append((new_rva, got, want))
            elif got > want:
                rewritten += 1

    if moves:
        res.note(f"relocated functions recovered from trampolines: {len(moves)}, "
                 f"with a matching RUNTIME_FUNCTION: {len(moves) - len(missing)}")
    if rewritten:
        res.note(f"relocated bodies whose entry is LONGER than the original, i.e. "
                 f"rewritten rather than copied: {rewritten}")

    for old_rva, new_rva in missing[:10]:
        res.fail(f"function moved from RVA {old_rva:#x} to {new_rva:#x} has no "
                 f"RUNTIME_FUNCTION entry; an exception or stack walk through it "
                 f"unwinds a frame the OS believes is a leaf")
    if len(missing) > 10:
        res.fail(f"... and {len(missing) - 10} more relocated functions with no unwind entry")

    for new_rva, got, want in wrong_size[:10]:
        res.fail(f"RUNTIME_FUNCTION at {new_rva:#x} covers only {got:#x} bytes of a "
                 f"body that was {want:#x}; the tail of the copy is outside any "
                 f"entry, which the unwinder reads as a leaf frame mid-function")

    # The real invariant, and the one that does not need to know where anything went: a function carrying NON-TRIVIAL unwind data must not have been touched. Its UNWIND_INFO describes one specific instruction stream -- flattening rewrites that stream in place, and no mode can rewrite prolog codes -- so the only safe outcomes are "left alone" or "moved with a new entry covering the copy", which is the junk-mode case handled above.
    #
    # This replaces a blanket "any new executable section with zero entries fails" rule, which was wrong: CFF's gate deliberately restricts flattening to functions that need no unwind data, and for a true leaf the ABSENCE of an entry is the correct description. That rule failed every correctly gated CFF binary. Identify a relocated copy by its ENTRY, not by finding its trampoline. pdata_builder emits exactly {new_rva, new_rva + size, original UnwindInfoAddress}, so an entry that is absent from the original table but carries this function's UnwindInfoAddress and its exact length IS the copy. recover_moves() only sees functions whose trampoline target is a section base, which under-counted by 10 of 68 on the first real junk output and reported all ten as damaged.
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
            # A relocated function whose original body had NO RUNTIME_FUNCTION -- an import thunk or any other leaf stub -- still gets a jmp rel32 at its old entry, and that IS the correct redirect. Skipping only targets that appear as a .pdata Begin missed exactly those, and reported three valid trampolines per binary as branches into junk.
            tramp = obf.read_rva(rva, 5)
            if tramp is not None:
                rel = struct.unpack_from("<i", tramp, 1)[0]
                if in_relocated(rva + 5 + rel):
                    return None
        if a is None:
            # Not backed by raw data in the OBFUSCATED image at all: the branch points into nothing. Previously this returned "fine".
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
    # detail=True is what makes conditional branches visible. Matching on mnemonic in ("jmp","call") plus bytes[0] in (0xE8,0xE9) discarded every jcc -- including the jcc rel32 that binary_test/shared_tail was written to emit.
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

    moves = entry_trampoline_moves(orig, obf)
    if not moves:
        return

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def decode(pe: PE, rva: int, length: int):
        buf = pe.read_rva(rva, length)
        return list(md.disasm(buf, pe.image_base + rva)) if buf else []

    sizes = {b: e - b for b, e, _u in orig.runtime_functions()}
    checked = 0
    transformed = 0
    bad = []
    for old_rva, new_rva in sorted(moves.items()):
        length = sizes.get(old_rva, 0)
        if not length:
            continue
        before = decode(orig, old_rva, length)
        after = decode(obf, new_rva, length)
        # This check can only speak about a body that was relocated verbatim, where instruction i
        # of the copy is instruction i of the original at a new address. A body the engine also
        # rewrote -- the flattener grows the frame to spill rax and the flags, so `sub rsp, 0x50`
        # becomes `sub rsp, 0x60` and two instructions appear that were not there -- breaks that
        # correspondence, and comparing by position then pairs unrelated instructions.
        #
        # Equal instruction counts do not establish the correspondence, which is what this used to
        # rest on: decoding the same number of bytes from a rewritten body can land on the same
        # count by coincidence. Nor does a per-pair check of mnemonic and size, because the pairs
        # that matter here are indirect calls, and any two `call [rip + d]` agree on both. That is
        # how a correct python312.dll was once failed: the original's call to 0x280710 was compared
        # against the copy's call to 0x280700, two adjacent import slots, and the 0x10 between them
        # was reported as a displacement left unadjusted.
        #
        # So require the whole instruction stream to correspond before trusting any one position.
        if len(before) != len(after) or any(a.mnemonic != c.mnemonic or a.size != c.size
                                            for a, c in zip(before, after)):
            transformed += 1
            continue
        for a, c in zip(before, after):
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
    if transformed:
        # Said out loud rather than skipped quietly: a reader has to be able to tell how much of
        # the relocated code this check actually covered.
        res.note(f"bodies the engine rewrote as well as moved, which this check cannot judge: {transformed}")
    for old_rva, new_rva, src, mn, want, got in bad[:10]:
        res.fail(f"function {old_rva:#x} moved to {new_rva:#x}: `{mn}` at original RVA "
                 f"{src:#x} referenced {want:#x} but its copy references {got:#x} "
                 f"(off by {got - want:+#x}); the displacement was not adjusted")
    if len(bad) > 10:
        res.fail(f"... and {len(bad) - 10} more unadjusted RIP-relative displacements")


def entry_trampoline_moves(orig: PE, obf: PE) -> dict:
    """old function RVA -> new RVA, for bodies that were relocated verbatim.

    A `jmp rel32` at offset 0 of a function's original entry, landing inside a
    section that did not exist in the original image, is junk mode's signature:
    the body was copied out and the entry now redirects there.

    The landing site must be that section's base or the Begin of a
    RUNTIME_FUNCTION, which keeps a stray 0xE9 inside junk filler from inventing
    a mapping. Accepting only a base would assume one function per section --
    true only while the section budget allows it, and these checks exist
    precisely to judge what happens when it does not.

    recover_moves() answers a different question -- it scans the whole body and
    resolves competing claims between functions -- and stays separate.
    """
    new_code = relocated_sections(orig, obf)
    bases = {sec["va"] for sec in new_code}
    if not bases:
        return {}
    entry_begins = {b for b, _e, _u in obf.runtime_functions()}

    def inside(rva: int) -> bool:
        return any(sec["va"] <= rva < sec["va"] + max(sec["vsize"], sec["rsize"])
                   for sec in new_code)

    moves = {}
    for begin, _end, _u in orig.runtime_functions():
        t = obf.read_rva(begin, 5)
        if t and t[0] == 0xE9:
            target = begin + 5 + struct.unpack_from("<i", t, 1)[0]
            if target in bases or (target in entry_begins and inside(target)):
                moves[begin] = target
    return moves


def check_relocated_equivalence(orig: PE, obf: PE, res: Result) -> None:
    """A body relocated verbatim must decode to the same program.

    Two gaps meet here, and neither of the checks that leave them can be blamed:

    check_rip_targets() compares the two instruction streams only where they
    already agree. It abandons a function whose instruction COUNTS differ and
    `continue`s past any pair whose mnemonic or length differs -- precisely the
    cases where the relocation went wrong -- because its job is the displacement,
    not the stream. Nothing else was looking at them.

    check_branch_targets() asks whether a branch target is *valid*, and a target
    inside relocated code is valid by construction. So an intra-function `jcc`
    whose rel32 was copied without adjustment -- landing delta bytes from the
    instruction it meant to reach, still inside the copy -- passes it. Here the
    target must be the SAME instruction: rebased when the original target was
    inside the body, unchanged when it was outside, because an external call
    must still reach the absolute address it reached before.

    Scope: this is the contract of a VERBATIM relocation, and a copy is verbatim
    when the RUNTIME_FUNCTION describing it is the same length as the original's.
    A rewriting engine -- flattening -- emits a longer body and a longer entry,
    and demanding instruction-for-instruction equality of it would be demanding
    that it not do its job. Those are counted and named as transformed, never
    skipped silently: a verbatim copy that quietly changed length would be a
    defect, and the only way to tell the two apart is to say how many of each
    there were.

    (The previous rule was "reached by an entry trampoline to a SECTION BASE",
    which excluded flattened bodies by accident rather than on purpose -- they
    had no RUNTIME_FUNCTION at all, so nothing found them. The moment CFF
    started emitting entries for what it moves, every flattened body arrived
    here and was reported as an unfaithful copy.)
    """
    if capstone is None:
        res.warn("capstone not installed - relocated-body equivalence check skipped")
        return

    moves = entry_trampoline_moves(orig, obf)
    if not moves:
        return

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    spans = {b: (b, e) for b, e, _u in orig.runtime_functions()}
    new_spans = {b: e - b for b, e, _u in obf.runtime_functions()}
    bad = []
    bodies = insns = branches = 0
    transformed = 0

    for old_rva, new_rva in sorted(moves.items()):
        lo, hi = spans.get(old_rva, (0, 0))
        length = hi - lo
        if length <= 0:
            continue
        # A copy whose entry covers a different number of bytes is not a copy.
        new_length = new_spans.get(new_rva)
        if new_length is not None and new_length != length:
            transformed += 1
            continue
        before_bytes = orig.read_rva(lo, length)
        if before_bytes is None:
            continue
        after_bytes = obf.read_rva(new_rva, length)
        if after_bytes is None:
            bad.append((old_rva, new_rva,
                        "the copy is not backed by raw data in the obfuscated image"))
            continue

        before = list(md.disasm(before_bytes, orig.image_base + lo))
        after = list(md.disasm(after_bytes, obf.image_base + new_rva))
        if len(before) != len(after):
            bad.append((old_rva, new_rva,
                        f"the copy decodes to {len(after)} instructions, the "
                        f"original body to {len(before)}"))
            continue

        bodies += 1
        insns += len(before)
        for a, c in zip(before, after):
            if a.mnemonic != c.mnemonic or a.size != c.size:
                bad.append((old_rva, new_rva,
                            f"`{a.mnemonic} {a.op_str}` at original RVA "
                            f"{a.address - orig.image_base:#x} became "
                            f"`{c.mnemonic} {c.op_str}` in the copy"))
                break
            if not (capstone.CS_GRP_JUMP in a.groups or capstone.CS_GRP_CALL in a.groups):
                continue
            ops = a.operands
            if len(ops) != 1 or ops[0].type != capstone.CS_OP_IMM:
                continue  # indirect: not statically resolvable
            branches += 1
            told = ops[0].imm - orig.image_base
            tnew = c.operands[0].imm - obf.image_base
            inside = lo <= told < hi
            want = new_rva + (told - lo) if inside else told
            if tnew != want:
                kind = "an internal" if inside else "an external"
                bad.append((old_rva, new_rva,
                            f"{kind} `{a.mnemonic}` at original RVA "
                            f"{a.address - orig.image_base:#x} reached {told:#x}; "
                            f"its copy reaches {tnew:#x} instead of {want:#x} "
                            f"(off by {tnew - want:+#x})"))
                break

    if transformed:
        res.note(f"bodies relocated and rewritten (not verbatim, so not compared "
                 f"instruction for instruction): {transformed}")
    res.note(f"verbatim-relocated bodies compared instruction for instruction: "
             f"{bodies} ({insns} instructions, {branches} direct branches)")
    for old_rva, new_rva, why in bad[:10]:
        res.fail(f"body moved from RVA {old_rva:#x} to {new_rva:#x} is not a faithful "
                 f"copy: {why}")
    if len(bad) > 10:
        res.fail(f"... and {len(bad) - 10} more relocated bodies that differ from "
                 f"their originals")


IMAGE_REL_BASED_ABSOLUTE = 0


def references(pe: PE, begin: int, end: int):
    """Every place in the image the code in [begin, end) names: (from, to, whether it is a branch). Up to the first byte that is not an instruction."""
    code = pe.read_rva(begin, end - begin)
    if not code:
        return
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for insn in md.disasm(code, begin):
        branch = insn.group(capstone.CS_GRP_JUMP) or insn.group(capstone.CS_GRP_CALL)
        for op in insn.operands:
            if op.type == capstone.CS_OP_IMM and branch:
                yield insn.address, op.imm, True
            elif op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                yield insn.address, insn.address + insn.size + op.mem.disp, False


def switch_tables(pe: PE) -> list:
    """Where the switch tables are, in RVA order.

    MSVC keeps them in .text, at the end of the function that reads them or of a part of it with an exception entry of its own, and names them by RVA: `mov ecx, [rdx + rax*4 + 0x87404]`. The entries are offsets, and four of them in a row decode as whatever they decode as -- which can be a branch into a body that moved. Reading them as code is how a verifier invents a reference that the processor will never follow.
    """
    out = set()
    if capstone is None:
        return []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = [(s["va"], s["va"] + (s["vsize"] or s["rsize"])) for s in pe.code_sections()]
    for begin, end, _u in pe.runtime_functions():
        if end <= begin:
            continue
        blob = pe.read_rva(begin, end - begin)
        if not blob:
            continue
        for insn in md.disasm(blob, begin):
            for op in insn.operands:
                if op.type == capstone.CS_OP_MEM and op.mem.scale == 4 and \
                        op.mem.index != 0 and any(lo <= op.mem.disp < hi for lo, hi in code):
                    out.add(op.mem.disp)
    return sorted(out)


def check_references_into_moved(orig: PE, obf: PE, res: Result) -> None:
    """Nothing may still refer to the middle of a body that was moved away.

    What is left at the old address is a jump at the top and filler under it. check_branch_targets asks this of the branches in the new code. This asks it of the code that stayed, which is where a branch the engine never saw is: in a function it did not read, because a list said it was not to be moved. A branch in a body that moved is the other check's business. An operand is not, wherever it is, because both engines keep it on the address it had.
    """
    if capstone is None:
        res.warn("capstone not installed - references into moved bodies not checked")
        return
    ends = {b: e for b, e, _u in orig.runtime_functions()}
    moved = sorted((old, ends[old]) for old in entry_trampoline_moves(orig, obf) if old in ends)
    if not moved:
        return
    begins = [b for b, _e in moved]
    gone = set(begins)
    tables = switch_tables(orig)
    checked = 0
    bad = []
    for begin, end in sorted(ends.items()):
        # Stop at the body's own switch table. Everything past it is data that happens to decode.
        i = bisect.bisect_left(tables, begin)
        if i < len(tables) and tables[i] < end:
            end = tables[i]
        for source, target, branch in references(orig, begin, end):
            if branch and begin in gone:
                continue
            checked += 1
            at = bisect.bisect_left(begins, target) - 1     # the last one that starts before it
            if at >= 0 and target < moved[at][1]:
                bad.append((source, target, moved[at][0], branch))
    res.note(f"references checked against the bodies that were moved: {checked}")
    for source, target, body, branch in bad[:10]:
        res.fail(f"the {'branch' if branch else 'operand'} at RVA {source:#x} goes to {target:#x}, in the "
                 f"middle of the function at {body:#x}, which was moved and its old body overwritten")
    if len(bad) > 10:
        res.fail(f"... and {len(bad) - 10} more references into bodies that were moved")


def base_relocations(pe: PE):
    """[(type, rva)] from the BASERELOC directory, or None if it is unreadable.

    Padding entries (type 0) are dropped: they exist only to pad a block to a
    4-byte boundary and relocate nothing.
    """
    va, size = pe.dirs.get("BASERELOC", (0, 0))
    if not va or not size:
        return []
    out = []
    off = 0
    while off + 8 <= size:
        head = pe.read_rva(va + off, 8)
        if head is None:
            return None
        page, block = struct.unpack("<II", head)
        if block < 8 or off + block > size:
            return None
        body = pe.read_rva(va + off + 8, block - 8)
        if body is None:
            return None
        for i in range(0, len(body) - 1, 2):
            (word,) = struct.unpack_from("<H", body, i)
            kind = word >> 12
            if kind != IMAGE_REL_BASED_ABSOLUTE:
                out.append((kind, page + (word & 0xFFF)))
        off += block
    return out


def check_base_relocations(orig: PE, obf: PE, res: Result) -> None:
    """Base relocations must survive the move, or the move must not happen.

    ObfuGuard does not clone `.reloc` entries. Its relocation gate is what keeps
    that safe: a function holding an absolute address that the loader has to fix
    up is supposed to be refused, never copied. Nothing checked that it was.

    An uncloned entry is silent on a binary that loads at its preferred base and
    fatal on one that does not, which is every ASLR build on a machine that
    rebases it -- the hardest class of bug to catch by running the program, and
    one no other check here can see. So: no byte inside a relocated copy may
    need a fixup the copy does not have, and the original table may not lose
    entries.
    """
    before = base_relocations(orig)
    after = base_relocations(obf)
    if before is None:
        res.note("original has no readable .reloc table (nothing to compare)")
        return
    if after is None:
        res.fail("the obfuscated image's base relocation table no longer parses; "
                 "the loader walks this table before any code runs")
        return

    (_dll,) = struct.unpack_from("<H", obf.data, obf.nt + 24 + 70)
    aslr = bool(_dll & 0x0040)

    missing = sorted(set(before) - set(after))
    if missing:
        res.fail(f"{len(missing)} base relocation(s) present in the original are gone "
                 f"from the obfuscated image, the first at RVA {missing[0][1]:#x}; "
                 f"the loader will leave that address pointing at the preferred base")

    unmapped = [r for _k, r in after if obf.section_of(r) is None]
    if unmapped:
        res.fail(f"{len(unmapped)} base relocation(s) point outside every section, "
                 f"the first at RVA {unmapped[0]:#x}")

    moves = entry_trampoline_moves(orig, obf)
    spans = {b: (b, e) for b, e, _u in orig.runtime_functions()}
    have = set(after)
    uncloned = []
    carried = 0
    for old_rva, new_rva in sorted(moves.items()):
        lo, hi = spans.get(old_rva, (0, 0))
        if hi <= lo:
            continue
        for kind, rva in before:
            if not (lo <= rva < hi):
                continue
            carried += 1
            if (kind, new_rva + (rva - lo)) not in have:
                uncloned.append((old_rva, new_rva, rva, kind))

    res.note(f"base relocations: {len(before)} original, {len(after)} obfuscated, "
             f"{carried} inside a relocated body, ASLR={'on' if aslr else 'off'}")

    for old_rva, new_rva, rva, kind in uncloned[:10]:
        res.fail(f"function at RVA {old_rva:#x} was copied to {new_rva:#x} but its "
                 f"type-{kind} base relocation at {rva:#x} was not cloned to "
                 f"{new_rva + (rva - old_rva):#x}; the copy keeps a preferred-base "
                 f"address the loader never fixes up")
    if len(uncloned) > 10:
        res.fail(f"... and {len(uncloned) - 10} more uncloned base relocations")


def check_data_directories(pe: PE, res: Result) -> None:
    """Every directory the loader reads must still be inside the image.

    The loader parses imports, relocations, exceptions and TLS before a single
    instruction of the program runs, so a directory left pointing past the image
    is a load-time failure -- the process never starts, and no amount of running
    the obfuscated binary on a path that works tells you about it.

    SECURITY (index 4) is deliberately exempt: alone among the sixteen it holds
    a FILE OFFSET, not an RVA, and validating it as one reports a false failure
    on every signed binary.
    """
    (num_dirs,) = struct.unpack_from("<I", pe.data, pe.nt + 24 + 108)
    if num_dirs > 16:
        res.fail(f"NumberOfRvaAndSizes is {num_dirs}, more than the 16 slots the "
                 f"optional header has room for")

    for name, (va, size) in pe.dirs.items():
        if not va:
            continue
        if name == "SECURITY":
            if va + size > len(pe.data):
                res.fail(f"SECURITY directory (a file offset) runs past the end of "
                         f"the file: {va:#x}+{size:#x} > {len(pe.data):#x}")
            continue
        if va + size > pe.size_of_image:
            res.fail(f"{name} directory {va:#x}+{size:#x} runs past SizeOfImage "
                     f"{pe.size_of_image:#x}; the loader reads this before the "
                     f"entry point")
            continue
        if pe.section_of(va) is None:
            res.fail(f"{name} directory starts at RVA {va:#x}, which is outside "
                     f"every section")

    (entry,) = struct.unpack_from("<I", pe.data, pe.nt + 24 + 16)
    if entry:
        s = pe.section_of(entry)
        if s is None:
            res.fail(f"AddressOfEntryPoint {entry:#x} is outside every section")
        elif not s["chars"] & IMAGE_SCN_MEM_EXECUTE:
            res.fail(f"AddressOfEntryPoint {entry:#x} is in non-executable section "
                     f"{s['name']}")

    check_debug_directory(pe, res)


def check_debug_directory(pe: PE, res: Result) -> None:
    """A debug record must stay inside the section it starts in.

    This is the direct form of the failure check_untouched_sections() caught by
    its consequences: a rewritten CodeView record built from a longer PDB path
    ran 771 bytes past the old one and over live .rdata. That check sees the
    damage only when the victim section's bytes change; this one sees the record
    itself claiming space that is not its own, which is true even when the
    overrun lands in padding today and on live data after the next build.
    """
    va, size = pe.dirs.get("DEBUG", (0, 0))
    if not va or size < 28:
        return
    for i in range(size // 28):
        raw = pe.read_rva(va + i * 28, 28)
        if raw is None:
            res.fail(f"DEBUG directory entry {i} is not backed by raw data")
            return
        data_size, addr_raw, ptr_raw = struct.unpack_from("<III", raw, 16)
        if not data_size:
            continue
        if ptr_raw and ptr_raw + data_size > len(pe.data):
            res.fail(f"debug record {i} claims {data_size:#x} bytes at file offset "
                     f"{ptr_raw:#x}, past the end of the file")
        if not addr_raw:
            continue
        s = pe.section_of(addr_raw)
        if s is None:
            res.fail(f"debug record {i} starts at RVA {addr_raw:#x}, outside every "
                     f"section")
            continue
        end = s["va"] + max(s["vsize"], s["rsize"])
        if addr_raw + data_size > end:
            res.fail(f"debug record {i} spans {addr_raw:#x}..{addr_raw + data_size:#x}, "
                     f"running {addr_raw + data_size - end:#x} bytes past the end of "
                     f"section {s['name']} and into whatever follows it")


UNWIND_FLAG_CHAININFO_MASK = 0x4


def chained_functions(pe: PE):
    """{primary Begin RVA: [(begin, end) of each continuation]}.

    A RUNTIME_FUNCTION is a range, not a function. MSVC describes one function
    with several when its code is not contiguous: a primary entry for the first
    range, and an entry per further range whose UNWIND_INFO carries
    UNW_FLAG_CHAININFO and, after its unwind codes, the RUNTIME_FUNCTION it
    continues. Chains may nest, so the walk follows them to the primary.
    """
    out: dict = {}
    for begin, end, unwind in pe.runtime_functions():
        header = pe.read_rva(unwind, 4)
        if header is None or not (header[0] >> 3) & UNWIND_FLAG_CHAININFO_MASK:
            continue
        primary = None
        cursor = unwind
        for _ in range(8):                      # bounded: a cyclic table must not spin
            head = pe.read_rva(cursor, 4)
            if head is None:
                break
            if not (head[0] >> 3) & UNWIND_FLAG_CHAININFO_MASK:
                break
            padded = (head[2] + 1) & ~1
            record = pe.read_rva(cursor + 4 + 2 * padded, 12)
            if record is None:
                break
            pb, _pe_end, pu = struct.unpack("<III", record)
            primary, cursor = pb, pu
        if primary is not None:
            out.setdefault(primary, []).append((begin, end))
    return out


def check_chained_functions(orig: PE, obf: PE, res: Result) -> None:
    """A function split across chained ranges must be left entirely alone.

    It cannot be relocated: the ranges are not contiguous in general, and the
    obfuscator moves one contiguous block. Moving the primary alone copies the
    first range, fills the original with junk, and leaves every path that
    re-enters the body past that range pointing into filler.

    Nothing else here can see it. The copy is a faithful copy of what was
    copied, its branches resolve, the rebuilt .pdata covers it, and the
    continuation ranges left behind are untouched and still correct. The first
    time this was measured, six of the 63 corpus programs hung or fell silent
    on Windows while passing every other check in this file.
    """
    chains = chained_functions(orig)
    if not chains:
        res.note("no functions split across chained .pdata ranges")
        return

    spans = {b: (b, e) for b, e, _u in orig.runtime_functions()}
    damaged = []
    checked = 0
    for primary, continuations in sorted(chains.items()):
        ranges = list(continuations)
        if primary in spans:
            ranges.append(spans[primary])
        for begin, end in ranges:
            length = max(end - begin, 0)
            if length <= 0:
                continue
            before = orig.read_rva(begin, length)
            after = obf.read_rva(begin, length)
            if before is None or after is None:
                continue
            checked += 1
            if before != after:
                first = next(i for i in range(length) if before[i] != after[i])
                role = "primary" if (begin, end) == spans.get(primary) else "continuation"
                damaged.append((primary, begin, role, begin + first))

    res.note(f"functions split across chained .pdata ranges: {len(chains)} "
             f"({checked} ranges compared, all required to be untouched)")

    for primary, begin, role, at in damaged[:10]:
        res.fail(f"the {role} range at RVA {begin:#x} of the function at "
                 f"{primary:#x} was modified, first at {at:#x}. That function is "
                 f"described by several RUNTIME_FUNCTIONs and cannot move as one "
                 f"block; relocating part of it leaves every path back into the "
                 f"rest pointing at junk")
    if len(damaged) > 10:
        res.fail(f"... and {len(damaged) - 10} more modified ranges of functions "
                 f"split across chained unwind entries")


# .text is where trampolines and overwritten bodies go, so it is expected to differ. Nothing else is: ObfuGuard adds sections and patches code, it never edits data.
WRITABLE_SECTIONS = {".text"}


def unwind_operations(codes: bytes, count: int, version: int):
    """[(op, info, payload)] for the `count` slots of an UNWIND_INFO, or None if they cannot be read.

    An operation takes one, two or three slots. Stepping over one by the wrong number reads its payload as further operations, and a payload is an arbitrary number: it can spell any opcode there is. Mirrors common/unwind_codes.h.
    """
    slots_of = {0: 1, 2: 1, 3: 1, 4: 2, 5: 3, 6: 2 if version == 1 else 1, 7: 3, 8: 2, 9: 3, 10: 1}
    out = []
    at = 0
    while at < count:
        packed = codes[at * 2 + 1]
        op, info = packed & 0xF, packed >> 4
        slots = {0: 2, 1: 3}.get(info) if op == 1 else slots_of.get(op)
        if slots is None or at + slots > count:
            return None
        out.append((op, info, codes[at * 2 + 2:(at + slots) * 2]))
        at += slots
    return out


def check_frame_allocation(obf: PE, res: Result) -> None:
    """The prologue's `sub rsp, N` and its UWOP_ALLOC_SMALL must agree.

    UNWIND_INFO is a description of an instruction stream, and the one thing a
    description must do is match. An engine that widens the allocation to make
    room for itself -- as flattening does, to keep its dispatcher state off the
    stack top -- has to widen the unwind code with it, or every frame it
    touches is described 16 bytes from where it is.

    Nothing here caught that. The copy verified clean: its entry existed, its
    length was right, its branches landed, its RIP operands resolved. It took
    running the binaries on Windows, where one program out of 74 hung, to find
    that the unwinder was being lied to. This is the check that would have said
    so in a second, and it is cheap: decode the prologue, read the code, compare
    two numbers.
    """
    UWOP_ALLOC_SMALL, UWOP_SET_FPREG = 2, 3
    checked = 0
    bad = []
    for begin, end, unwind in obf.runtime_functions():
        hdr = obf.read_rva(unwind, 4)
        if not hdr:
            continue
        flags, prolog, count, frame = hdr[0] >> 3, hdr[1], hdr[2], hdr[3] & 0x0F
        if flags & 0x4 or count == 0 or frame != 0 or prolog == 0:
            continue
        codes = obf.read_rva(unwind + 4, count * 2)
        if not codes:
            continue
        operations = unwind_operations(codes, count, hdr[0] & 0x07)
        if operations is None or any(op == UWOP_SET_FPREG for op, _i, _p in operations):
            continue
        # More than one allocation is not our shape.
        allocs = [(info + 1) * 8 for op, info, _p in operations if op == UWOP_ALLOC_SMALL]
        alloc = allocs[0] if len(allocs) == 1 else None
        if alloc is None:
            continue

        body = obf.read_rva(begin, min(prolog, 64))
        if not body:
            continue
        # `sub rsp, imm8` is 48 83 EC NN; imm32 form is 48 81 EC NN NN NN NN.
        found = None
        off = 0
        while off + 4 <= len(body):
            if body[off:off + 3] == b"\x48\x83\xec":
                found = body[off + 3]
                break
            if body[off:off + 3] == b"\x48\x81\xec" and off + 7 <= len(body):
                found = struct.unpack_from("<I", body, off + 3)[0]
                break
            off += 1
        if found is None:
            continue
        checked += 1
        if found != alloc:
            bad.append((begin, found, alloc))

    if checked:
        res.note(f"prologue allocations checked against their unwind codes: {checked}")
    for begin, found, alloc in bad[:10]:
        res.fail(f"function at RVA {begin:#x} allocates {found:#x} bytes but its "
                 f"UWOP_ALLOC_SMALL describes {alloc:#x}; the unwinder would rebuild "
                 f"every frame in it {found - alloc:+#x} bytes from where it is")
    if len(bad) > 10:
        res.fail(f"... and {len(bad) - 10} more functions whose allocation and unwind "
                 f"code disagree")


def frame_steps(pe: PE, begin: int, end: int, prolog: int):
    """(what the prologue takes from rsp, [what each `add rsp, imm` gives back]), or None if the prologue takes nothing."""
    body = pe.read_rva(begin, max(end - begin, 0))
    if not body:
        return None
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    taken, given = None, []
    for insn in md.disasm(body, begin):
        if insn.mnemonic not in ("sub", "add") or len(insn.operands) != 2 or \
                insn.operands[0].type != capstone.x86.X86_OP_REG or \
                insn.operands[0].reg != capstone.x86.X86_REG_RSP or \
                insn.operands[1].type != capstone.x86.X86_OP_IMM:
            continue
        amount = insn.operands[1].imm * (1 if insn.mnemonic == "sub" else -1)
        if insn.address < begin + prolog and amount > 0:
            taken = (taken or 0) + amount
        elif amount < 0:
            given.append(-amount)
    return None if taken is None else (taken, given)


def check_frame_release(orig: PE, obf: PE, res: Result) -> None:
    """Every way out of a relocated function must give back the frame its prologue took.

    check_frame_allocation compares the prologue with its description. It says nothing about the other end, and a copy whose `add rsp` grew while its `sub rsp` did not has a perfect description of a frame that is released sixteen bytes too far: the function returns to whatever is there. What each `add rsp` leaves over is compared with what it left over in the original, so a function that does something unusual with its stack is held to its own habits and not to a rule.
    """
    if capstone is None:
        res.warn("capstone not installed - frame-release check skipped")
        return
    moves = entry_trampoline_moves(orig, obf)
    before = {b: (e, u) for b, e, u in orig.runtime_functions()}
    after = {b: (e, u) for b, e, u in obf.runtime_functions()}
    checked = 0
    bad = []
    for old, new in sorted(moves.items()):
        if new not in after:
            continue
        steps = []
        for pe, begin, (end, unwind) in ((orig, old, before[old]), (obf, new, after[new])):
            hdr = pe.read_rva(unwind, 4)
            steps.append(frame_steps(pe, begin, end, hdr[1]) if hdr else None)
        if steps[0] is None:
            continue
        if steps[1] is None:
            bad.append((new, f"takes no frame, and the original took {steps[0][0]:#x} bytes"))
            continue
        checked += len(steps[1][1])
        (took, gave), (takes, gives) = steps
        left = sorted(took - g for g in gave)
        leaves = sorted(takes - g for g in gives)
        if left != leaves:
            bad.append((new, f"takes {takes:#x} bytes and gives back "
                             f"{', '.join(hex(g) for g in gives) or 'nothing'}, and the original took "
                             f"{took:#x} and gave back {', '.join(hex(g) for g in gave) or 'nothing'}"))

    if checked:
        res.note(f"ways out of a relocated frame checked against the way in: {checked}")
    for begin, what in bad[:10]:
        res.fail(f"function at RVA {begin:#x} {what}; it would return to the wrong address")
    if len(bad) > 10:
        res.fail(f"... and {len(bad) - 10} more functions that do not give back the frame they took")


def prologue_offsets(pe: PE, begin: int, unwind: int):
    """(where the prologue's pushes and `sub rsp` end, where its unwind codes say they do), as offsets into it, or None."""
    hdr = pe.read_rva(unwind, 4)
    if not hdr or hdr[0] >> 3 or not hdr[2]:
        return None
    codes = pe.read_rva(unwind + 4, hdr[2] * 2)
    prologue = pe.read_rva(begin, hdr[1])
    if not codes or not prologue or unwind_operations(codes, hdr[2], hdr[0] & 0x07) is None:
        return None
    said, at = [], 0
    for op, _info, payload in unwind_operations(codes, hdr[2], hdr[0] & 0x07):
        if op in (0, 1, 2):                        # a push, or an allocation of either size
            said.append(codes[at * 2])
        at += 1 + len(payload) // 2
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    done = [insn.address + insn.size - begin for insn in md.disasm(prologue, begin)
            if insn.mnemonic == "push" or (insn.mnemonic == "sub" and insn.op_str.startswith("rsp,"))]
    return sorted(done), sorted(said)


def check_prologue_offsets(orig: PE, obf: PE, res: Result) -> None:
    """Every push and allocation must be over by the byte its unwind code names, and not before.

    That offset is how the unwinder knows, for a thread stopped inside a prologue, which of its instructions have run. It is a count of bytes, so an engine that makes any instruction of the prologue longer has to move every code after it. MSVC puts a branch in front of the first push when a function can return before it needs a frame, and a branch is the instruction that gets longer.
    """
    if capstone is None:
        res.warn("capstone not installed - prologue-offset check skipped")
        return
    described = {b: u for b, _e, u in orig.runtime_functions()}
    new_unwind = {b: u for b, _e, u in obf.runtime_functions()}
    checked = 0
    bad = []
    for old, new in sorted(entry_trampoline_moves(orig, obf).items()):
        before = prologue_offsets(orig, old, described[old])
        if before is None or before[0] != before[1] or new not in new_unwind:
            continue
        checked += 1
        after = prologue_offsets(obf, new, new_unwind[new])
        if after is None or after[0] != after[1]:
            bad.append((new, after))
    if checked:
        res.note(f"relocated prologues whose unwind offsets were checked: {checked}")
    for begin, after in bad[:10]:
        res.fail(f"function at RVA {begin:#x} has a prologue whose pushes and allocation end at "
                 f"{after[0] if after else '?'} and unwind codes that say {after[1] if after else '?'}")
    if len(bad) > 10:
        res.fail(f"... and {len(bad) - 10} more prologues that do not match their unwind codes")


_NONVOLATILE = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")


def misplaced_saves(pe: PE, begin: int, unwind: int):
    """(saves that could be compared, [(register, where the prologue put it, where the unwinder will look)]).

    Both addresses are relative to rsp at the function's entry. Only a frame rsp describes by itself: with a frame register, or a chained or handled function, the offsets are counted from somewhere else or belong to another entry.
    """
    hdr = pe.read_rva(unwind, 4)
    if not hdr or hdr[0] >> 3 or hdr[3] & 0x0F or not hdr[2]:
        return 0, []
    codes = pe.read_rva(unwind + 4, hdr[2] * 2)
    operations = unwind_operations(codes, hdr[2], hdr[0] & 0x07) if codes else None
    prologue = pe.read_rva(begin, hdr[1])
    if not operations or not prologue:
        return 0, []

    x86 = capstone.x86
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    level = 0                  # rsp, less what it was at the entry
    known = {"rsp": 0}         # registers holding an address in this frame
    stored = {}                # register -> where the prologue put it
    for insn in md.disasm(prologue, begin):
        ops = insn.operands
        if insn.mnemonic == "push":
            level -= 8
        elif insn.mnemonic == "sub" and insn.op_str.startswith("rsp,") and ops[1].type == x86.X86_OP_IMM:
            level -= ops[1].imm
        elif insn.mnemonic.startswith("mov") and len(ops) == 2 and ops[1].type == x86.X86_OP_REG:
            source = insn.reg_name(ops[1].reg)
            if ops[0].type == x86.X86_OP_REG and source == "rsp":
                known[insn.reg_name(ops[0].reg)] = level
            elif ops[0].type == x86.X86_OP_MEM and not ops[0].mem.index:
                base = insn.reg_name(ops[0].mem.base) if ops[0].mem.base else ""
                if base in known:
                    stored.setdefault(source, known[base] + ops[0].mem.disp)
        known["rsp"] = level

    compared, wrong = 0, []
    for op, info, payload in operations:
        if op in (4, 8):
            offset = struct.unpack("<H", payload)[0] * (8 if op == 4 else 16)
        elif op in (5, 9):
            offset = struct.unpack("<I", payload)[0]
        else:
            continue
        register = _NONVOLATILE[info] if op in (4, 5) else f"xmm{info}"
        if register not in stored:
            continue
        compared += 1
        if stored[register] != level + offset:
            wrong.append((register, stored[register], level + offset))
    return compared, wrong


def check_saved_registers(orig: PE, obf: PE, res: Result) -> None:
    """Every register the copy's prologue stores must be where its unwind data says it is.

    A frame that grows takes the caller's side of it further from rsp, and that is where MSVC keeps up to four registers: in the 32 bytes the caller leaves for the function it calls. Their unwind codes count from rsp like everything else. With the allocation widened and those codes left alone, a stack walk still finds every return address, so nothing looks wrong, and hands the caller's handler an rbx read from sixteen bytes below where rbx was put.
    """
    if capstone is None:
        res.warn("capstone not installed - saved-register check skipped")
        return
    old_of = {new: old for old, new in entry_trampoline_moves(orig, obf).items()}
    described = {b: u for b, _e, u in orig.runtime_functions()}
    checked = 0
    bad = []
    for begin, _end, unwind in obf.runtime_functions():
        old = old_of.get(begin)
        if old is None:
            continue
        compared, wrong = misplaced_saves(obf, begin, unwind)
        checked += compared
        # What was already so in the input is the compiler's business.
        before = {r for r, _put, _said in misplaced_saves(orig, old, described[old])[1]}
        bad += [(begin, *w) for w in wrong if w[0] not in before]

    if checked:
        res.note(f"registers saved by a relocated prologue, checked against their unwind codes: {checked}")
    for begin, register, put, said in bad[:10]:
        res.fail(f"function at RVA {begin:#x} stores {register} at entry rsp{put:+#x} and its "
                 f"unwind code says entry rsp{said:+#x}; an exception through it would restore "
                 f"the wrong value")
    if len(bad) > 10:
        res.fail(f"... and {len(bad) - 10} more registers described where they are not")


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


JUMP_SIZE = 5                                   # jmp rel32



def installed_jumps(orig: PE, obf: PE):
    """What was written over the original code: ([(rva, end)] for each jump, [(first, last)] for each run of changed bytes that belongs to none).

    `end` is where the change is allowed to stop: right after the jump, or at the end of the range for an engine named above.

    The jumps are read from the bytes that changed and not from the unwind table, because a function the PDB describes and .pdata does not is given one too.
    """
    added = [(s["va"], s["va"] + max(s["vsize"], s["rsize"]), s["name"])
             for s in relocated_sections(orig, obf)]
    ends = {b: e for b, e, _u in orig.runtime_functions()}
    begins = sorted(ends)

    def leads_to(rva: int):
        """The name of the added section a `jmp rel32` at `rva` reaches, or None."""
        raw = obf.read_rva(rva, JUMP_SIZE)
        if raw is None or raw[0] != 0xE9:
            return None
        target = rva + JUMP_SIZE + struct.unpack_from("<i", raw, 1)[0]
        return next((name for lo, hi, name in added if lo <= target < hi), None)

    jumps, stray = [], []
    for s in orig.code_sections():
        # Past the virtual size there is only file padding, which the PE writer is free to clear.
        n = min(s["rsize"], s["vsize"] or s["rsize"])
        before, after = orig.read_rva(s["va"], n), obf.read_rva(s["va"], n)
        if not n or before == after:
            continue
        if before is None or after is None:
            stray.append((s["va"], s["va"] + n - 1))
            continue
        covered = 0
        for i in (k for block in range(0, n, 256) if before[block:block + 256] != after[block:block + 256]
                  for k in range(block, min(block + 256, n))):
            if i < covered or before[i] == after[i]:
                continue
            # It begins at the first byte that differs or up to four before it: an entry that was a `jmp` already keeps its opcode. The start of a described function is the likelier of two candidates.
            starts = [s["va"] + k for k in range(i, max(covered, i - JUMP_SIZE + 1) - 1, -1)]
            starts.sort(key=lambda rva: rva not in ends)
            at = next((rva for rva in starts if leads_to(rva)), None)
            if at is None:
                if stray and stray[-1][1] == s["va"] + i - 1:
                    stray[-1] = (stray[-1][0], s["va"] + i)
                else:
                    stray.append((s["va"] + i, s["va"] + i))
                continue
            end = at + JUMP_SIZE
            jumps.append((at, end))
            covered = end - s["va"]
    return jumps, stray


def check_code_outside_jumps(orig: PE, obf: PE, res: Result) -> None:
    """Moving a body may cost the original code the five bytes of the jump, and nothing else.

    A RUNTIME_FUNCTION's extent is not a promise that it holds one function, any more than an FDE's is. A second one can sit in the same range with no entry of its own, reached only through a pointer, and no scan for branches finds it. The junk engine used to fill the range after its jump with filler and erased whatever was there, with every other check here passing. So the rule is about bytes: any that changed must be part of a jump into a section the engine added.

    And the jump has to stay a jump. The loader applies base relocations to the original addresses whatever has been written over them, so one that touches the five bytes sends every caller somewhere else, but only when the image is not given its preferred base.
    """
    jumps, stray = installed_jumps(orig, obf)
    changed = sum(last - first + 1 for first, last in stray)
    res.note(f"jumps written over original code: {len(jumps)}, bytes changed that belong to none: {changed}")
    for first, last in stray[:10]:
        res.fail(f"original code at RVA {first:#x}..{last + 1:#x} was changed and no jump occupies it; the range "
                 f"an unwind entry describes is no promise that nothing else lives there")
    if len(stray) > 10:
        res.fail(f"... and {len(stray) - 10} more runs of changed code outside any jump")

    sites = sorted(rva for _k, rva in base_relocations(obf) or [])
    hit = []
    for at, _end in jumps:
        i = bisect.bisect_left(sites, at - 7)       # DIR64 writes eight bytes
        if i < len(sites) and sites[i] < at + JUMP_SIZE:
            hit.append((at, sites[i]))
    for at, site in hit[:10]:
        res.fail(f"the jump at RVA {at:#x} is under a base relocation at {site:#x}; the loader will write over it "
                 f"on any machine that moves the image")
    if len(hit) > 10:
        res.fail(f"... and {len(hit) - 10} more jumps under a base relocation")


# Every name the tool gives a section: junk bodies, flattened bodies, the custom entry point, and the exception directory it rebuilds. `.0Reloc` is where a cloned relocation table would go; no engine writes one yet, and check_base_relocations() is ready for one that does.
TOOL_SECTIONS = re.compile(r"\.og\d+|\.0Cff|\.0Dev|\.\d(Pdata|Reloc)")


def check_section_names(orig: PE, obf: PE, res: Result) -> None:
    """A section the tool adds must be named after nothing, and must not share its name with another.

    The section table is the first thing a reader looks at. Junk mode used to name a section after each function it moved, `.Decr12`, and with a PDB beside the input that told whoever has the output which bodies were worth moving. So the names come from a fixed list and any other fails, whatever it was derived from.

    Two sections of one name are legal and the loader does not mind. Whoever looks a section up by name does, the tool included: it once wrote the relocated bodies into the input's own section.
    """
    had = {s["va"] for s in orig.sections}
    taken = [s["name"] for s in orig.sections]
    for s in obf.sections:
        if s["va"] in had:
            continue
        if not TOOL_SECTIONS.fullmatch(s["name"]):
            res.fail(f"the added section {s['name']!r} at RVA {s['va']:#x} has a name that is not one of the tool's fixed ones; "
                     f"a name taken from the input says what was moved")
        if s["name"] in taken:
            res.fail(f"the added section at RVA {s['va']:#x} is called {s['name']!r}, and so is another one")
        taken.append(s["name"])


def named_code(orig: PE):
    """[(rva, how)] for every place in the original code that the image itself names, other than by falling into it: pointers the loader relocates, exports, the entry point, and branches from one described function into the middle of another."""
    code = [(s["va"], s["va"] + (s["vsize"] or s["rsize"])) for s in orig.code_sections()]

    def in_code(rva: int) -> bool:
        return any(lo <= rva < hi for lo, hi in code)

    out = []
    for _kind, site in base_relocations(orig) or []:
        raw = orig.read_rva(site, 8)
        if raw is not None:
            out.append((struct.unpack("<Q", raw)[0] - orig.image_base, f"the pointer at {site:#x}"))
    va, size = orig.dirs.get("EXPORT", (0, 0))
    head = orig.read_rva(va, 40) if size >= 40 else None
    if head is not None:
        (count,), (table,) = struct.unpack_from("<I", head, 20), struct.unpack_from("<I", head, 28)
        for i in range(min(count, 0x10000)):
            raw = orig.read_rva(table + 4 * i, 4)
            if raw is None:
                break
            out.append((struct.unpack("<I", raw)[0], f"export {i}"))
    out.append((struct.unpack_from("<I", orig.data, orig.nt + 24 + 16)[0], "the entry point"))

    if capstone is not None:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        bodies = sorted({(b, e) for b, e, _u in orig.runtime_functions() if e > b})
        starts = [b for b, _e in bodies]
        branches, tables = [], set()
        for begin, end in bodies:
            blob = orig.read_rva(begin, end - begin)
            if blob is None:
                continue
            for at, _n, mnemonic, operand in md.disasm_lite(blob, begin):
                table = re.search(r"\*4 \+ (0x[0-9a-f]+)\]", operand)
                if table:
                    tables.add(int(table[1], 16))
                if mnemonic[0] != "j" and mnemonic != "call" and not mnemonic.startswith("loop"):
                    continue
                try:
                    target = int(operand, 0)
                except ValueError:
                    continue                        # through a register or memory
                i = bisect.bisect_right(starts, target) - 1
                if begin <= target < end or i < 0 or not bodies[i][0] < target < bodies[i][1]:
                    continue
                branches.append((begin, at, target))
        # MSVC puts a switch's tables in .text, at the end of the function that uses them or of a part of it that has an entry of its own, and names them by RVA: `mov ecx, [rdx + rax*4 + 0x87404]`. Read as code they give branches to anywhere, so a body is code only up to the first table in it.
        tables = sorted(tables)
        for begin, at, target in branches:
            i = bisect.bisect_left(tables, begin)
            if i == len(tables) or at < tables[i]:
                out.append((target, f"the branch at {at:#x}"))
    return [(rva, how) for rva, how in out if in_code(rva)]


def check_named_code_survives(orig: PE, obf: PE, res: Result) -> None:
    """Whatever the image points at must still be there: the byte it had, or the first byte of a jump.

    This is the question check_code_outside_jumps() cannot ask of an engine that is allowed to pad, and it asks one more of every engine: an address inside the five bytes of a jump is a change that check allows, and a place nothing may enter.
    """
    jumps, _stray = installed_jumps(orig, obf)
    starts = sorted(at for at, _end in jumps)
    taken = set(starts)
    begins = sorted(set(starts) | {b for b, _e, _u in orig.runtime_functions()})
    lost, seen = [], set()
    for rva, how in named_code(orig):
        if rva in seen or rva in taken:
            continue
        seen.add(rva)
        i = bisect.bisect_right(begins, rva)
        n = min(8, begins[i] - rva) if i < len(begins) else 1
        before = orig.read_rva(rva, n)
        if before is not None and before != obf.read_rva(rva, n):
            lost.append((rva, how))
    res.note(f"places in the original code the image names, checked for being overwritten: {len(seen)}")
    for rva, how in lost[:10]:
        res.fail(f"{how} leads to RVA {rva:#x}, and what was there has been overwritten")
    if len(lost) > 10:
        res.fail(f"... and {len(lost) - 10} more named places that were overwritten")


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
    check_unwind_lookups(orig, obf, res)
    check_branch_targets(orig, obf, entries, res)
    check_rip_targets(orig, obf, entries, res)
    check_relocated_equivalence(orig, obf, res)
    check_references_into_moved(orig, obf, res)
    check_chained_functions(orig, obf, res)
    check_base_relocations(orig, obf, res)
    check_data_directories(obf, res)
    check_frame_allocation(obf, res)
    check_frame_release(orig, obf, res)
    check_saved_registers(orig, obf, res)
    check_prologue_offsets(orig, obf, res)
    check_untouched_sections(orig, obf, res)
    check_code_outside_jumps(orig, obf, res)
    check_named_code_survives(orig, obf, res)
    check_section_names(orig, obf, res)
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


def _verify_one(pair: tuple) -> "Result":
    """Picklable entry point for the pool: a bound method or a lambda would not cross a process."""
    return verify_pair(pair[0], pair[1])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pair", nargs="*", help="original.exe obfuscated.exe")
    ap.add_argument("--jobs", type=int, default=1,
                    help="verify this many pairs at once (default 1). Output order does not change.")
    ap.add_argument("--suite", action="store_true",
                    help="verify every original/variant pair under binary_test/")
    ap.add_argument("--quiet", action="store_true", help="only print failures")
    ap.add_argument("--allow-empty", action="store_true",
                    help="with --suite, succeed when no pairs are discovered")
    ap.add_argument("--corpus", default="",
                    help="directory of <name>/<name>.exe to scan instead of binary_test/ "
                         "(the generated corpus lives in binary_test/generated)")
    ap.add_argument("--with-source", action="store_true", help="only test folders holding <name>/<name>.cpp, i.e. the ones build_tests.ps1 can rebuild. Use this in CI so the gate never runs against committed artifacts from an older build.")
    args = ap.parse_args()

    if args.suite:
        root = Path(args.corpus).resolve() if args.corpus else Path(__file__).resolve().parent
        pairs = list(discover_suite(root, args.with_source))
        if not pairs:
            # A gate that passes having checked nothing is worse than no gate: a run where obfuscation silently produced no output would go green.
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
    # Each pair is read and disassembled on its own and shares nothing with the others, so the
    # work divides cleanly. It stays sequential unless asked: a verifier that behaves differently
    # by default depending on how many cores are free is not one whose verdict can be compared
    # between runs. Results are consumed in the order the pairs were discovered, whichever
    # worker finished first, so the log reads the same either way -- a failure has to be
    # reproducible from what the log says, not from which core happened to be idle.
    if args.jobs > 1 and len(pairs) > 1:
        with ProcessPoolExecutor(max_workers=args.jobs) as pool:
            results = list(pool.map(_verify_one, pairs))
    else:
        results = [verify_pair(original, obfuscated) for original, obfuscated in pairs]

    for (original, obfuscated), res in zip(pairs, results):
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

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Pathological but VALID PEs, built to order, run through both engines.

The corpus is 63 programs a compiler produced, so every one of them is the
same shape: a few dozen functions, none tiny, none enormous, six sections, a
comfortable header. The limits in the tool are never approached, and a limit
that is never approached is a limit nobody has checked.

These images are legal PE32+ -- a loader would map every one of them -- and
each sits on a boundary the real corpus cannot reach: one function, none at
all, twenty thousand, a function too short to hold the five-byte trampoline,
one that is a megabyte long, a header with no room for another section header,
and an image already at PE_MAX_SECTIONS.

Each case records what the tool does today and why. Two outcomes are
acceptable and the third is not:

  output    the tool produced a file, and it passes the full structural gate
  refused   the tool declined, wrote nothing, and said why

Crashing, hanging, exceeding the section cap, or -- worst -- emitting a file
that does not pass the gate, are failures. The last one is the reason this
file exists: `one_function_no_slack` is a PE where junk mode used to get all
the way to the end and then could not fit the rebuilt exception directory. The
right answer was to throw the output away rather than ship relocated code with
no unwind data; now it makes the room first.

Run:  python3 stress_synthetic_pe.py [path/to/ObfuGuard]
"""
from __future__ import annotations

import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
TIMEOUT = 600

sys.path.insert(0, str(HERE))

from crafted_pe import (IMAGE_SCN_CODE, IMAGE_SCN_RDATA, SECTION_ALIGNMENT,  # noqa: E402
                        align, header_size, write_image)


def max_sections() -> int:
    """PE_MAX_SECTIONS, read from the header that defines it.

    Hard-coding 96 here would let the test and the tool drift apart silently,
    and the drift would show up as the test passing while the tool emits an
    image Windows refuses to load.
    """
    src = (REPO / "ObfuGuard" / "constants.h").read_text()
    m = re.search(r"PE_MAX_SECTIONS\s*=\s*(\d+)", src)
    if not m:
        sys.exit("could not read PE_MAX_SECTIONS from ObfuGuard/constants.h")
    return int(m.group(1))


def tool_path() -> Path:
    # Always absolute. A case that runs the tool from another working directory -- path_relative does, to test a "./t.exe" input -- turns a relative tool path into a FileNotFoundError, and CI invokes these scripts as `./build/ObfuGuard`. Resolving here keeps that from depending on which case happens to run first.
    def resolved(value) -> Path:
        return Path(value).expanduser().resolve()

    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        return resolved(sys.argv[1])
    env = os.environ.get("OBFUGUARD_EXE")
    if env:
        return resolved(env)
    for c in (REPO / "build" / "ObfuGuard", REPO / "build" / "Release" / "ObfuGuard.exe"):
        if c.exists():
            return c.resolve()
    sys.exit("ObfuGuard not found; pass its path or set OBFUGUARD_EXE")


def build_pe(fn_sizes, path: Path, *, filler_sections: int = 0,
             header_slack: int = 0, chained: tuple = ()) -> Path:
    """A PE32+ with one function per entry in `fn_sizes`, all `xor rax,rax; ret`.

    `.pdata` gets one RUNTIME_FUNCTION per function, all pointing at a single
    trivial UNWIND_INFO -- a leaf frame, which is what these bodies are.

    `header_slack` pads SizeOfHeaders so the tool has room to append section
    headers. Without it an image with few sections has barely a header's worth
    of space left, which is itself one of the cases.

    `chained` names function indices to split the way MSVC splits a function
    across non-adjacent ranges: the primary entry covers the first half and a
    second entry covers the rest, carrying UNW_FLAG_CHAININFO and pointing back
    at the primary. Such a function is one function described by two entries,
    and a tool that reads the table an entry at a time sees two functions, the
    first of them half its real length.
    """
    count = 3 + filler_sections
    headers = header_size(count, header_slack)
    # A section may not begin inside the headers, so .text starts after them.
    text_rva = align(max(headers, SECTION_ALIGNMENT), SECTION_ALIGNMENT)

    body = b""
    spans = []
    for size in fn_sizes:
        spans.append((text_rva + len(body), text_rva + len(body) + size))
        body += (b"\x48\x31\xC0\xC3" + b"\x90" * max(0, size - 4))[:size]

    xdata_rva = align(text_rva + max(len(body), 1), SECTION_ALIGNMENT)
    unwind = bytes([0x01, 0x00, 0x00, 0x00])        # version 1, no codes, no handler
    pdata_rva = align(xdata_rva + len(unwind) + 16, SECTION_ALIGNMENT)

    entries = []
    chained_primaries = []
    for i, (begin, end) in enumerate(spans):
        if i in chained and end - begin >= 2:
            middle = begin + (end - begin) // 2
            entries.append((begin, middle, xdata_rva))
            # The continuation's UNWIND_INFO: version 1, UNW_FLAG_CHAININFO in the flag nibble, no unwind codes, then the RUNTIME_FUNCTION of the range it continues.
            entries.append((middle, end, xdata_rva + len(unwind)))
            chained_primaries.append((begin, middle, xdata_rva))
        else:
            entries.append((begin, end, xdata_rva))

    chain_block = b""
    if chained_primaries:
        primary = chained_primaries[0]
        chain_block = bytes([0x01 | (0x4 << 3), 0x00, 0x00, 0x00]) + \
            struct.pack("<III", *primary)
    unwind = unwind + chain_block
    table = b"".join(struct.pack("<III", b, e, u) for b, e, u in entries)

    secs = [(".text", text_rva, body, IMAGE_SCN_CODE),
            (".xdata", xdata_rva, unwind, IMAGE_SCN_RDATA),
            (".pdata", pdata_rva, table, IMAGE_SCN_RDATA)]
    nxt = align(pdata_rva + max(len(table), 1), SECTION_ALIGNMENT)
    for i in range(filler_sections):
        secs.append((f".f{i:03d}", nxt, b"\0" * 16, IMAGE_SCN_RDATA))
        nxt += SECTION_ALIGNMENT

    return write_image(path, secs, (pdata_rva, len(table)), text_rva, header_slack)


SLACK = {"header_slack": 4096}

# (name, function sizes, build kwargs, {mode: expectation}, why)
#
# "either" is reserved for an outcome that depends on a tunable size estimate rather than a structural limit: raising the flattened-code budget would flip it, and that is a policy change, not a regression. Everything else is an invariant and is stated exactly.
CASES = [
    ("one_function_no_slack", [16], {}, {1: "output", 2: "output"},
     "the header has room for one more section, and junk mode adds two: the "
     "relocated code and the rebuilt exception directory"),
    ("twenty_functions_no_slack", [16] * 20, {}, {1: "output", 2: "output"},
     "the same header; room for the second section used to be a side effect of "
     "adding one for every function"),
    ("one_function", [16], SLACK, {1: "output", 2: "output"},
     "the smallest input either engine can actually do something with"),
    ("no_functions", [], SLACK, {1: "refused", 2: "refused"},
     "an empty .pdata is not an error in the image; there is simply nothing to do"),
    ("two_thousand_functions", [16] * 2000, SLACK, {1: "output", 2: "output"},
     "junk mode must put them all in one section: one each would be past the cap"),
    ("twenty_thousand_functions", [16] * 20000, SLACK, {1: "either", 2: "output"},
     "ten times as many; CFF declines on its flattened-size estimate"),
    ("one_byte_functions", [1] * 200, SLACK, {1: "refused", 2: "refused"},
     "a one-byte body cannot hold a five-byte jmp rel32"),
    ("four_byte_functions", [4] * 200, SLACK, {1: "refused", 2: "refused"},
     "one byte short of a trampoline: the boundary itself"),
    ("five_byte_functions", [5] * 200, SLACK, {1: "output", 2: "output"},
     "exactly a trampoline and nothing else; the first size that works"),
    ("one_megabyte_function", [1 << 20] + [16] * 8, SLACK, {1: "either", 2: "output"},
     "junk mode relocates the small ones and leaves the giant; CFF declines on "
     "its flattened-size estimate"),
    ("ninety_three_sections", [16] * 20, {"filler_sections": 90, **SLACK},
     {1: "output", 2: "refused"},
     "three below PE_MAX_SECTIONS: CFF fits; junk mode leaves sixteen sections "
     "free below the cap and declines"),
    ("at_max_sections", [16] * 20, {"filler_sections": 93, **SLACK},
     {1: "refused", 2: "refused"},
     "exactly PE_MAX_SECTIONS; neither engine may add anything"),
    ("adjacent_functions_no_padding", [7] * 300, SLACK, {1: "output", 2: "output"},
     "every function ends where the next begins, so an off-by-one in a body "
     "boundary lands in a real neighbour instead of alignment padding"),
    ("function_fills_whole_section", [0x1000], SLACK, {1: "output", 2: "output"},
     "the body ends exactly on the section boundary, so any read past its end "
     "leaves the section"),
    ("function_split_by_chained_unwind", [0x40] * 40, {"chained": (3,), **SLACK},
     {1: "output", 2: "output"},
     "one function described by two RUNTIME_FUNCTIONs, the second chained to "
     "the first: neither range may be relocated, because the function cannot "
     "move as one block and moving half of it hangs the program. "
     "verify_pe.check_chained_functions is the check that fails here"),
]


def check(tool: Path, name, sizes, kwargs, expect, why, workroot: Path, cap: int):
    problems = []
    import verify_pe
    for mode, flag, suffix in ((1, "--cff", ".cff.exe"), (2, "--junk", ".junk.exe")):
        d = workroot / f"{name}_m{mode}"
        d.mkdir(parents=True)
        source = build_pe(sizes, d / "t.exe", **kwargs)
        # Only the junk engine still asks anything about a PE: take every eligible function. The flattener reads nothing.
        stdin = b"1\n" if mode == 2 else b""
        try:
            r = subprocess.run([str(tool), flag, str(source)], input=stdin,
                               capture_output=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            problems.append(f"{name} mode{mode}: hung >{TIMEOUT}s")
            continue

        out = (r.stdout + r.stderr).decode("utf-8", "replace")
        if r.returncode < 0:
            problems.append(f"{name} mode{mode}: died on signal {-r.returncode}")
            continue
        if "AddressSanitizer" in out or "runtime error:" in out:
            key = next((l for l in out.splitlines()
                        if "runtime error:" in l or "AddressSanitizer" in l), "")
            problems.append(f"{name} mode{mode}: sanitizer :: {key.strip()[:120]}")
            continue

        produced = d / f"t{suffix}"
        want = expect[mode]
        if not produced.exists():
            if want == "output":
                problems.append(f"{name} mode{mode}: produced nothing, but this "
                                f"case is expected to work -- {why}")
            continue

        if want == "refused":
            problems.append(f"{name} mode{mode}: wrote {produced.name}, but this "
                            f"case must be refused -- {why}")
            # Still judged below: an output that should not exist had better at least be sound, and saying both is more useful than saying one.

        try:
            pe = verify_pe.PE(produced)
        except verify_pe.PEError as e:
            problems.append(f"{name} mode{mode}: output does not parse: {e}")
            continue
        if pe.num_sections > cap:
            problems.append(f"{name} mode{mode}: output has {pe.num_sections} "
                            f"sections, past the PE_MAX_SECTIONS cap of {cap}")
        res = verify_pe.verify_pair(source, produced)
        for f in res.failures[:3]:
            problems.append(f"{name} mode{mode}: output fails the structural "
                            f"gate: {f}")
    return problems


def main() -> int:
    tool = tool_path()
    cap = max_sections()
    failures = []
    workroot = Path(tempfile.mkdtemp(prefix="obfuguard-synthetic-"))
    try:
        for name, sizes, kwargs, expect, why in CASES:
            problems = check(tool, name, sizes, kwargs, expect, why, workroot, cap)
            if problems:
                failures.extend(problems)
                print(f"  FAIL {name}")
            else:
                print(f"  ok   {name}  (cff={expect[1]}, junk={expect[2]})")
    finally:
        import shutil
        shutil.rmtree(workroot, ignore_errors=True)

    print(f"\n{len(CASES)} synthetic image(s) x 2 engines, section cap {cap}")
    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  {f}")
        return 1
    print("every boundary image was either obfuscated soundly or refused cleanly")
    return 0


if __name__ == "__main__":
    sys.exit(main())

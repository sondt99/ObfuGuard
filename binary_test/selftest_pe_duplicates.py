#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""An exception table that says two things about one address, and an answer that does not depend on who sorted it.

The table is searched by address, and two entries may have the same one. The tool used to sort by that address alone. A sort is free to leave equal elements in any order, the C++ libraries of Linux and Windows leave them in different ones, and the tool then believed whichever came first. After that it refused to write the file at all, because the table it had made had two equal addresses in it, as the table it was given had.

Each image here has such a pair, in both of the orders it can have in the file. What is moved has to be the same for the two, the function described twice has to be left alone with a reason in the report, and the rest of the file has to be done. And for every address the old table had an answer for, the new one has to give the same answer when it is searched the way Windows searches it.

The bytes have to be the same on Linux and on Windows too, and one machine cannot show that. --write makes one of the images, for a run on each to be compared.

Usage:
    python3 selftest_pe_duplicates.py /path/to/ObfuGuard
    python3 selftest_pe_duplicates.py --write image.exe
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from crafted_pe import (ALLOC_SMALL, CFF, JUNK, LEAF, Function, build, can_run, code,  # noqa: E402
                        judge, moved, obfuscate, tool_path, unwind_info, work)

HANDLER = unwind_info(4, [code(4, ALLOC_SMALL, 4)], flags=1)
TWICE = "skipped: described more than once by the exception directory"
UNWIND = "skipped: unwind data cannot be honored at the new address"


def as_built(entries: list) -> list:
    return entries


def pair_swapped(entries: list) -> list:
    """The two that share an address change places."""
    out = list(entries)
    for i in range(len(out) - 1):
        if out[i][0] == out[i + 1][0]:
            out[i], out[i + 1] = out[i + 1], out[i]
            return out
    raise ValueError("no two entries share an address")


def ordinary(count: int = 7) -> list:
    return [work(f"f{n}", k=n) for n in range(1, count + 1)]


def two_lengths(others: int = 7) -> list:
    return [work("odd", entries=[("odd", 16, LEAF), ("odd", "odd.3", LEAF)]), *ordinary(others)]


def no_table_would_do(tool: Path, where: Path) -> list:
    """Among three others, Windows finds the short entry of a pair for the start of the function and the long one for the rest. In any longer table it finds the long one for both. There is nothing right to write, so nothing must be written, and the report has to say why."""
    image = build(where / "both.exe", two_lengths(3))
    problems = []
    for engine, mode in (("flattener", CFF), ("junk engine", JUNK)):
        run = obfuscate(tool, image.path, mode)
        if run.code != 1 or run.produced:
            problems.append(f"{engine}: exit code {run.code}, output {run.produced}")
        if "has overlapping entries at RVA" not in run.log:
            problems.append(f"{engine}: the report does not say why")
    return problems


def cases():
    """(name, functions, those that have to stay, what the report has to say)."""
    yield "two entries of different lengths", two_lengths(), {"odd"}, TWICE

    yield ("two entries of one length, one with a handler",
           [work("odd", entries=[("odd", "odd.3", LEAF), ("odd", "odd.3", HANDLER)]), *ordinary()],
           {"odd"}, TWICE)

    # Which of a pair Windows arrives at depends on how many entries there are, and there are more afterwards.
    for count in (2, 3, 4, 5, 6):
        yield (f"the same among {count} others",
               [work("odd", entries=[("odd", "odd.3", LEAF), ("odd", "odd.3", HANDLER)]), *ordinary(count)],
               {"odd"}, TWICE)

    # Nothing to choose between.
    yield ("the same entry twice",
           [work("odd", entries=[("odd", "odd.end", LEAF)] * 2), *ordinary()], set(), "")

    # `outer` says it goes on to the end of `last`, and a short one lies between the two.
    outer = Function("outer", [b"\x31\xC0\x83\xC0\x01\xC3"], entries=[("outer", "last.3", LEAF)])
    yield ("a function inside another one's entry, behind a third",
           [outer, work("short"), work("last"), *ordinary()], {"outer", "short", "last"}, UNWIND)


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--write":
        build(Path(sys.argv[2]), two_lengths())
        return 0

    tool = tool_path(sys.argv)
    failures = []
    if not can_run():
        print("  this machine does not run x86-64 code, so nothing is called, only read")
    with tempfile.TemporaryDirectory() as td:
        for i, (name, functions, staying, says) in enumerate(cases()):
            for fn in functions:
                fn.items.append(f"{fn.name}.end:")
            problems = []
            taken = []
            for order in (as_built, pair_swapped):
                if order is pair_swapped and "outer" in staying:
                    continue
                image = build(Path(td) / f"case{i}_{order.__name__}.exe", functions, table_order=order)
                for engine, mode in (("flattener", CFF), ("junk engine", JUNK)):
                    run = obfuscate(tool, image.path, mode)
                    problems += [f"{engine}, {order.__name__.replace('_', ' ')}: {p}"
                                 for p in judge(run, image, set(image.sizes) - staying, says)]
                    taken.append((mode, frozenset(moved(run, image))))
            if len(set(taken)) != 2:
                problems.append("the order of the pair in the file decides what is moved")
            print(f"  {'FAIL' if problems else 'ok  '} {name}")
            failures += [f"{name}: {p}" for p in problems]

        name = "two entries that no longer table has room for"
        problems = no_table_would_do(tool, Path(td))
        print(f"  {'FAIL' if problems else 'ok  '} {name}  (nothing written)")
        failures += [f"{name}: {p}" for p in problems]

    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  {f}")
        return 1
    print("two entries for one address cost the function they describe and nothing else")
    return 0


if __name__ == "__main__":
    sys.exit(main())

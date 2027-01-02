#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Per-function complexity, one row per function of the original image.

The rest of the suite reports one number per binary. That number answers "how
much did the image change" and cannot answer "what happened to this function",
which is the question an analyst actually has: a library is not read whole, it
is read one function at a time, and a technique that triples the complexity of
four hundred functions and leaves nine thousand untouched is a different thing
from one that adds a little to every one of them. A whole-binary mean hides
which of those two you are holding.

With angr, functions are matched **by address**. Every engine leaves the original bytes where they were and writes the new code after them, so a function's old address is still its entry in the variant, and a stripped image can be measured like any other. What is at that address afterwards is one jump, and **the jump is followed**: the shape measured for the variant is the shape of what it leads to. An earlier version matched by name and measured what the name pointed at, which for every function an engine had taken was the jump itself -- one block, four or five bytes. It reported 84.7% to 97.2% of the changed functions as having defeated recovery, and 99% of those were the jump.

With `--ghidra`, functions are matched by name, because that is what Ghidra's record carries.

## Which tool the complexity number comes from

The default source is angr: the control-flow graph CFGFast recovers, and its cyclomatic complexity, edges less nodes plus two. `--ghidra` reads what Ghidra's decompiler produced instead, where the number is over the decompiled code and comes with the lines of C a person would have to read. They measure different things and agree on direction.

An earlier version of this file said angr could not show a flattened function getting more complex, because CFGFast stops at the dispatcher, and gave that as the reason its numbers fell by two thirds. CFGFast does not stop there. The numbers fell because the jump left at the function's old address was measured in place of the function.

## What a falling number means

A body can still come back with fewer blocks than it went in with, when the analysis loses its way in it: a jump table it followed in the original and not in the moved copy, for one. Its complexity has then fallen because the analysis failed, and averaging it with the rest would count a failure as a simplification.

So every row carries `recovery`, and it is the first column to read:

  untouched  nothing at the function's address leads into code the original did
             not have, so the engine did not take this body -- too small, an
             exception handler, a branch out of the prologue. It says nothing
             whatever about the technique and is counted, not averaged.
  intact     the engine moved the body and at least as many blocks can be reached
             from its entry as before. Its complexity number means what it says.
  degraded   the engine moved the body and meaningfully fewer blocks can be
             reached. The complexity number is a property of the analysis giving
             up, not of the code. Counting these is the finding; averaging their
             complexity with the intact rows is not.

`--summary` prints the three populations separately and never pools them. The
first version of this script had only the last two, and a run over eleven
functions of which the flattener took three reported a median change of zero
for the eight it had not touched -- next to a -67% for the three it had.
Neither number was the answer on its own.
"""
from __future__ import annotations

import argparse
import bisect
import csv
import os
import statistics
import sys
import time
from dataclasses import dataclass

import benchlib



def _angr():
    """Imported when it is needed, not when the file is read.

    --self-test is arithmetic over dictionaries and has no business requiring a
    binary analysis framework; a module-level import made it exit 2 on any
    machine that had never installed one, which is exactly where a cheap check
    like that is worth running.
    """
    try:
        import angr
    except ImportError:
        print("angr is not installed. pip install -r requirements.txt", file=sys.stderr)
        raise SystemExit(2)
    import logging
    for name in ("angr", "cle", "pyvex"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    return angr

DEFAULT_ROOT = os.path.join("..", "binary_test")
DEFAULT_OUTPUT_CSV = "benchmark_functions.csv"

# A variant that recovers fewer than this share of the original's blocks is reported as degraded. Not zero: block counts move by one or two for reasons that are not a failure -- a tail call resolved one way rather than the other, a padding block absorbed. Four fifths is well clear of that and nowhere near the collapse a defeated dispatcher produces, which is typically under a tenth.
INTACT_BLOCK_RATIO = 0.8

# The longest single jump any of the engines writes: five bytes on x86, four on arm64, eight for the 32-bit ARM load-and-branch.
JUMP_ALONE = 8

ANGR_FIELDS = [
    "Original", "Variant", "Type", "Format", "Arch", "Function", "recovery",
    "cyclomatic_orig", "cyclomatic_variant", "cyclomatic_diff(%)",
    "blocks_orig", "blocks_variant", "edges_orig", "edges_variant",
    "size_orig", "size_variant", "unresolved_orig", "unresolved_variant",
]

# No blocks, edges or size: Ghidra's record carries none of them, and a column that is always empty invites the reader to think the measurement failed rather than that it was never made.
GHIDRA_FIELDS = [
    "Original", "Variant", "Type", "Format", "Arch", "Function", "recovery",
    "cyclomatic_orig", "cyclomatic_variant", "cyclomatic_diff(%)",
    "c_lines_orig", "c_lines_variant", "c_lines_diff(%)",
]


def parse_args():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=DEFAULT_ROOT,
                    help=f"directory to walk (default: {DEFAULT_ROOT})")
    ap.add_argument("--out", default=DEFAULT_OUTPUT_CSV,
                    help=f"CSV to write (default: {DEFAULT_OUTPUT_CSV})")
    ap.add_argument("--max-mb", type=float, default=32.0,
                    help="skip an image larger than this, naming it (default: 32). "
                         "CFGFast on a 60 MB library takes tens of minutes and this "
                         "script loads two of them per pair")
    ap.add_argument("--limit", type=int, default=0,
                    help="stop after this many pairs (0 = all)")
    ap.add_argument("--ghidra", default=None, metavar="DIR",
                    help="take the per-function numbers from Ghidra's output in DIR "
                         "(what binary_test/ghidra/measure_difficulty.py caches) instead of "
                         "from angr. This is the source to use for a complexity claim; see "
                         "the module docstring for why angr cannot make one")
    ap.add_argument("--summary", action="store_true",
                    help="also print the per-technique table, the populations apart")
    ap.add_argument("--self-test", action="store_true",
                    help="check the classification rules; needs no binary, no corpus and no angr")
    return ap.parse_args()


def _tag_for(path: str) -> str:
    """Ghidra's name for one file's output, taken from the script that writes it.

    Imported rather than copied: a second spelling of this rule would drift, and
    the failure when it did would be an empty result rather than an error.
    """
    import importlib.util
    here = os.path.dirname(os.path.abspath(__file__))
    target = os.path.join(here, "..", "binary_test", "ghidra", "measure_difficulty.py")
    spec = importlib.util.spec_from_file_location("og_measure_difficulty", target)
    if spec is None or spec.loader is None:
        raise SystemExit(f"Cannot read {target}, which is where the naming rule lives.")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.tag_for(path)


def functions_of_ghidra(path: str, outdir: str) -> tuple[dict[str, dict], str]:
    """Name -> shape, from a Ghidra run that has already happened.

    Ghidra is the source of record for a complexity claim because it does not
    give up: handed a flattened body it emits the dispatcher loop as C, so the
    decompiled function gets longer and its p-code CFG gets more complex --
    which is the direction the change actually goes. `c_lines` is what a person
    has to read; `cyclomatic` is over the decompiled graph, dispatcher included.
    """
    doc_path = os.path.join(outdir, _tag_for(path) + ".json")
    if not os.path.isfile(doc_path):
        raise FileNotFoundError(
            f"{doc_path} is not there. Run binary_test/ghidra/measure_difficulty.py over this "
            f"corpus first; this script does not start Ghidra, it reads what Ghidra left.")
    import json
    with open(doc_path, encoding="utf-8") as fh:
        doc = json.load(fh)
    out: dict[str, dict] = {}
    for f in doc["functions"]:
        # Thunks, externals and the one-jump stubs the engines leave at an old address carry no body of their own. A stub is present in the variant and absent from the original, so counting them would pair a real function against a jump.
        if f.get("thunk") or f.get("external") or f.get("jump_stub") or not f.get("ok"):
            continue
        name = f.get("name")
        if not name or name.startswith(("FUN_", "thunk_")):
            continue
        cc = f.get("cyclomatic", -1)
        out[name] = {
            "blocks": 0, "edges": 0, "size": 0,
            "cyclomatic": cc if cc >= 0 else 1,
            "c_lines": f.get("c_lines", 0),
        }
    return out, doc.get("language", "?")


@dataclass
class Image:
    """One image as angr sees it: its functions by address relative to the load address, and where its code is."""
    arch: str
    functions: dict[int, dict]
    boundaries: set[int]
    code: list[tuple[int, int]]
    never_return: set


def reach(start: int, successors: dict[int, list[int]], sizes: dict[int, int], boundaries: set[int]) -> dict:
    """The shape of everything reachable from `start` without a call and without entering another function.

    `successors` leaves calls and returns out and writes a jump the analysis could not follow as None. The start is not itself a boundary: a loop back to it is an edge of this function, and so is the jump that led here.
    """
    seen, stack, edges, unresolved = {start}, [start], 0, 0
    while stack:
        for to in successors.get(stack.pop(), ()):
            if to is None:
                unresolved += 1
            elif to == start or to not in boundaries:
                edges += 1
                if to not in seen:
                    seen.add(to)
                    stack.append(to)
    return {"blocks": len(seen), "edges": edges, "cyclomatic": edges - len(seen) + 2,
            "size": sum(sizes.get(a, 0) for a in seen), "unresolved": unresolved}


def come_back(successors: dict, sizes: dict, calls: dict, after_call: dict, never: set) -> None:
    """Add the edge from each call to what follows it, unless what it calls is known never to return.

    The known set comes from the original for both images. Left to itself the analysis decides per image, and a callee that has become a jump to somewhere else is one it can change its mind about, in either direction.
    """
    for at in calls.keys() | after_call.keys():
        if not never & set(calls.get(at, ())):
            successors[at].extend(to for to in after_call.get(at, [at + sizes[at]]) if to in sizes)


# What compilers put between functions: int3, nop in its one-byte and long forms, zeros. A return is in neither list, which is what matters.
X86_PADDING = set(bytes.fromhex("cc90000f1f662e84404480"))
A64_PADDING = {b"\x1f\x20\x03\xd5", b"\0\0\0\0"}


def padding(gap: bytes, arch: str) -> bool:
    """Whether the bytes between two functions are only filler, so that whatever came before them never returns."""
    if arch in ("x86-64", "i386"):
        return set(gap) <= X86_PADDING
    return all(gap[i:i + 4] in A64_PADDING for i in range(0, len(gap), 4))


def functions_of(path: str, original: Image | None = None) -> Image:
    """Every function of an original image; or, given the original, what each of those functions became in this one."""
    project = _angr().Project(path, auto_load_libs=False)
    cfg = project.analyses.CFGFast(normalize=True, resolve_indirect_jumps=True)
    main = project.loader.main_object
    base = main.mapped_base
    arch = benchlib.arch_name(project)
    code = [(s.vaddr - base, s.vaddr - base + s.memsize) for s in main.segments if s.is_executable]

    successors: dict[int, list[int]] = {}
    sizes: dict[int, int] = {}
    called: set[int] = set()
    calls: dict[int, list] = {}
    after_call: dict[int, list[int]] = {}
    for node in cfg.graph.nodes():
        if node.is_simprocedure:
            continue
        at = node.addr - base
        sizes[at] = node.size or 0
        successors[at] = []
        for _node, to, data in cfg.graph.out_edges(node, data=True):
            kind = data.get("jumpkind")
            if kind == "Ijk_Call":
                called.add(to.addr - base)
                calls.setdefault(at, []).append(to.name if to.is_simprocedure else to.addr - base)
            elif kind == "Ijk_FakeRet":
                after_call.setdefault(at, []).append(to.addr - base)
            elif kind == "Ijk_Boring":
                if not to.is_simprocedure:
                    successors[at].append(to.addr - base)
                elif to.simprocedure_name == "UnresolvableJumpTarget":
                    successors[at].append(None)

    if original is None:
        names, imported = {}, set()
        for func in cfg.kb.functions.values():
            if func.is_plt or func.is_simprocedure or func.is_alignment or not benchlib.is_code_function(project, func):
                imported.add(func.addr - base)
            elif not func.is_default_name:
                names[func.addr - base] = func.name
        # Where a function begins is taken from what says so -- a symbol, an unwind table, a call -- and not from angr's guesses, some of which are the middle of a body.
        told = {h.addr - base for h in main.function_hints} | {s.rebased_addr - base for s in main.symbols if s.is_function and not s.is_import}
        entries = ((told | called) & successors.keys()) - imported
        boundaries = entries | imported
        # A call with nothing of its own function after it is a call that does not come back. angr does not always know, and carries on into whatever follows: another function in the original, where the boundary stops it, and a piece of some unrelated body in a variant, where nothing would.
        # And where angr does know, by name or by having read the callee, it has to go on knowing in the variant, where the callee is a jump to somewhere else.
        never = {t for at, to in calls.items() if at not in after_call for t in to} - {t for at in after_call for t in calls.get(at, ())}
        order = sorted(boundaries)
        for at, to in calls.items():
            end = (at & ~1 if arch == "arm32" else at) + sizes[at]
            i = bisect.bisect_left(order, end)
            if i < len(order) and order[i] - end < 16 and padding(project.loader.memory.load(base + end, order[i] - end) if order[i] > end else b"", arch):
                never.update(to)
        come_back(successors, sizes, calls, after_call, never)
        functions = {at: {**reach(at, successors, sizes, boundaries), "name": names.get(at, f"sub_{at:x}"), "moved": False} for at in entries}
        return Image(arch, functions, boundaries, code, never)

    def new(at: int | None) -> bool:
        return at is not None and not any(a <= at < b for a, b in original.code)

    moved_to: dict[int, int] = {}
    for at in original.functions:
        onward = successors.get(at, [])
        if len(onward) == 1 and new(onward[0]):
            to = onward[0]
            # With both engines over one image the first jump leads to a second: the flattened body was itself moved.
            while len(successors.get(to, [])) == 1 and sizes.get(to, 99) <= JUMP_ALONE and new(successors[to][0]) and successors[to][0] != to:
                to = successors[to][0]
            moved_to[at] = to
    was = {to: at for at, to in moved_to.items()}
    come_back(successors, sizes, {at: [was.get(t, t) for t in to] for at, to in calls.items()}, after_call, original.never_return)
    boundaries = original.boundaries | set(moved_to.values())
    functions = {at: {**reach(moved_to.get(at, at), successors, sizes, boundaries), "name": f["name"], "moved": at in moved_to}
                 for at, f in original.functions.items() if at in successors}
    return Image(arch, functions, boundaries, code, original.never_return)


def percent(new: float, old: float) -> float:
    return 0.0 if old == 0 else ((new - old) / old) * 100.0


def classify(before: dict, after: dict, ghidra: bool) -> str:
    """Which population one function belongs to.

    Ghidra decompiles what it is given, so there is no population there whose
    number means the analysis failed: a body is either the same as it went in
    or it is not, and when it is not the two numbers are the answer rather
    than a warning about them.

    With angr there are three, and keeping them apart is the whole point:
    `untouched` is a body the engine passed over, and pooling those with the
    rest is how a technique that collapses every body it takes comes out at a
    median of zero.
    """
    if ghidra:
        same = (after["cyclomatic"], after["c_lines"]) == (before["cyclomatic"], before["c_lines"])
        return "untouched" if same else "changed"
    if not after["moved"]:
        return "untouched"
    if after["blocks"] >= before["blocks"] * INTACT_BLOCK_RATIO:
        return "intact"
    return "degraded"


def _self_test() -> int:
    """The classification and the percentage, against answers worked out by hand.

    A wrong rule here prints a table rather than raising, and the table is
    wrong in a way the table cannot show: a body the engine never touched,
    filed as one it touched and left no harder, reads exactly like a technique
    that did nothing.
    """
    failures: list[str] = []

    def check(what, got, want):
        if got != want:
            failures.append(f"{what}: got {got!r}, want {want!r}")

    def shape(blocks, edges, size, cc=0, lines=0):
        return {"blocks": blocks, "edges": edges, "size": size,
                "cyclomatic": cc, "c_lines": lines, "moved": True}

    same = shape(10, 12, 400)
    check("a body that did not move", classify(same, {**shape(10, 12, 400), "moved": False}, False), "untouched")
    # A moved body that came back with the very shape it had is still a moved body.
    check("a moved body of the same shape", classify(same, shape(10, 12, 400), False), "intact")

    # One function at 0: a diamond with a loop back to its entry, a call-free jump to another function at 90, and a jump nothing resolved.
    flow = {0: [10, 20], 10: [30], 20: [30], 30: [0, 90, None], 90: [91], 91: []}
    got = reach(0, flow, {a: 4 for a in flow}, {0, 90})
    check("the shape reached from an entry", got, {"blocks": 4, "edges": 5, "cyclomatic": 3, "size": 16, "unresolved": 1})
    check("nops and int3 between functions", padding(bytes.fromhex("cc90660f1f440000"), "x86-64"), True)
    check("a return is not padding", padding(bytes.fromhex("c3cccc"), "x86-64"), False)
    check("an arm64 return is not padding", padding(bytes.fromhex("c0035fd6"), "aarch64"), False)
    edges = {1: [], 2: [], 20: []}
    come_back(edges, {1: 4, 2: 4, 5: 4, 6: 4, 20: 4, 24: 4}, {1: ["abort"], 2: ["puts"], 20: ["puts"]}, {1: [5], 2: [6]}, {"abort"})
    check("only a call that returns is followed past, whether or not the analysis saw it return", edges, {1: [], 2: [6], 20: [24]})
    check("a boundary that is not one", reach(0, flow, {}, {0})["blocks"], 6)
    # One block fewer out of ten is not a collapse: a tail call resolved one way rather than the other moves a count by one, and calling that a defeated dispatcher would put noise in the headline.
    check("nine blocks of ten", classify(same, shape(9, 11, 420), False), "intact")
    check("more blocks than before", classify(same, shape(30, 44, 900), False), "intact")
    # Eight of ten is the floor itself and counts as intact; seven does not.
    check("exactly at the floor", classify(same, shape(8, 9, 420), False), "intact")
    check("below the floor", classify(same, shape(7, 9, 420), False), "degraded")
    # The shape a defeated dispatcher leaves: angr stops at the indirect jump and the function looks like almost nothing.
    check("a collapsed graph", classify(same, shape(3, 2, 420), False), "degraded")
    # A body whose size changed but whose graph did not is still a body the engine touched.
    check("same graph, different size", classify(same, shape(10, 12, 900), False), "intact")

    g = shape(0, 0, 0, cc=4, lines=30)
    check("Ghidra, unchanged", classify(g, shape(0, 0, 0, cc=4, lines=30), True), "untouched")
    check("Ghidra, longer", classify(g, shape(0, 0, 0, cc=19, lines=210), True), "changed")
    # No "degraded" exists in Ghidra mode, because Ghidra does not give up. A rule that produced one would mean the classification had been copied from the angr side.
    check("Ghidra never degrades",
          {classify(g, shape(0, 0, 0, cc=c, lines=l), True) for c, l in
           ((1, 2), (4, 30), (99, 900))}, {"changed", "untouched"})

    check("a doubling", round(percent(20, 10), 2), 100.0)
    check("a collapse", round(percent(1, 3), 2), -66.67)
    # Dividing by an original of zero would raise; a function with no measured complexity has no percentage, and 0.0 is how that is written in the CSV.
    check("no original to compare against", percent(5, 0), 0.0)

    for line in failures:
        print(f"  FAIL  {line}")
    if failures:
        print(f"\nbenchmark_functions self-test: {len(failures)} failure(s)")
        return 1
    print("benchmark_functions self-test: the three populations and the percentage hold")
    return 0


def summarise(rows: list[dict], ghidra: bool) -> None:
    """One block per technique, the populations never pooled."""
    lines_too = ghidra and "c_lines_orig" in rows[0]
    print("\nPer-function complexity, " + ("decompiled by Ghidra" if ghidra
          else "over the CFG angr recovered"))
    head = (f"{'technique':<10} {'arch':<12} {'population':<10} {'functions':>9} "
            f"{'median cc orig':>15} {'median cc var':>14} {'median diff %':>14}")
    if lines_too:
        head += f" {'median C lines':>15} {'lines diff %':>13}"
    print(head)
    keys = sorted({(r["Type"], r["Arch"], r["recovery"]) for r in rows})
    for kind, arch, recovery in keys:
        group = [r for r in rows
                 if r["Type"] == kind and r["Arch"] == arch and r["recovery"] == recovery]
        orig = statistics.median(float(r["cyclomatic_orig"]) for r in group)
        var = statistics.median(float(r["cyclomatic_variant"]) for r in group)
        diff = statistics.median(float(r["cyclomatic_diff(%)"]) for r in group)
        line = (f"{kind:<10} {arch:<12} {recovery:<10} {len(group):>9} "
                f"{orig:>15.1f} {var:>14.1f} {diff:>+14.1f}")
        if lines_too:
            cl = statistics.median(float(r["c_lines_variant"]) for r in group)
            cd = statistics.median(float(r["c_lines_diff(%)"]) for r in group)
            line += f" {cl:>15.1f} {cd:>+13.1f}"
        print(line)
    if ghidra:
        changed = [r for r in rows if r["recovery"] == "changed"]
        if changed:
            print(f"\n{len(changed)} of {len(rows)} matched functions came out different. These "
                  f"numbers rise with the work, because the decompiler produced a function for "
                  f"every one of them: there is no population here whose complexity fell because "
                  f"the analysis gave up, which is what the angr source cannot avoid.")
            # The median over `changed` reads as nothing happening and that is a
            # presentation fault, not a result. `changed` pools two different
            # things: a body the junk engine rewrote, which gains instructions
            # and no branches, and a body the flattener took apart, which gains
            # a great many. On one measured pair nine of sixteen moved zero
            # percent and the other seven moved between 16 and 289, so the
            # median of the pool was +0.0% sitting next to medians of 16 and 22
            # -- two true numbers that together say the wrong thing. They are
            # reported apart.
            rose = [r for r in changed if float(r["cyclomatic_diff(%)"]) > 0]
            flat = len(changed) - len(rose)
            if rose:
                each = sorted(float(r["cyclomatic_diff(%)"]) for r in rose)
                print(f"  {len(rose)} of the {len(changed)} gained branches: median "
                      f"{statistics.median(each):+.1f}%, largest {each[-1]:+.1f}%.")
            if flat:
                print(f"  {flat} kept the same cyclomatic complexity: a body with more "
                      f"instructions and no more branches, which is what junk injection "
                      f"is. Pooling the two halves hides both.")
        return
    degraded = [r for r in rows if r["recovery"] == "degraded"]
    touched = [r for r in rows if r["recovery"] != "untouched"]
    print(f"\n{len(touched)} of {len(rows)} matched functions were changed at all; the rest the "
          f"engines passed over, for the reasons they state when they run. A median taken across "
          f"all {len(rows)} would be a median of mostly untouched code.")
    if degraded:
        print(f"{len(degraded)} of those {len(touched)} came back with fewer blocks than they went "
              f"in with. Their complexity fell because the recovery failed, which is a result "
              f"about the analyst's tool and not about the code; it is on its own line above and "
              f"is never averaged with the rest.")


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        return _self_test()
    args = parse_args()
    pairs = benchlib.require_pairs(args.root)
    if args.limit:
        pairs = pairs[:args.limit]
    print(f"{len(pairs)} pair(s) under {os.path.abspath(args.root)}")

    fields = GHIDRA_FIELDS if args.ghidra else ANGR_FIELDS
    source = "Ghidra" if args.ghidra else "angr"
    print(f"per-function numbers from {source}")
    rows: list[dict] = []
    unmatched_total = 0
    originals: dict[str, Image] = {}
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        csv.DictWriter(fh, fieldnames=fields).writeheader()

    for i, pair in enumerate(pairs, 1):
        big = max(os.path.getsize(pair.original), os.path.getsize(pair.variant)) / 1e6
        if big > args.max_mb:
            print(f"[{i}/{len(pairs)}] {os.path.basename(pair.original)} -- skipped, "
                  f"{big:.0f} MB is over --max-mb {args.max_mb:.0f}")
            continue
        started = time.monotonic()
        try:
            if args.ghidra:
                before, arch = functions_of_ghidra(pair.original, args.ghidra)
                after, _ = functions_of_ghidra(pair.variant, args.ghidra)
            else:
                # One original has up to three variants, and reading it is half the work.
                if pair.original not in originals:
                    originals = {pair.original: functions_of(pair.original)}
                was = originals[pair.original]
                before, arch = was.functions, was.arch
                after = functions_of(pair.variant, was).functions
        except Exception as exc:
            print(f"[{i}/{len(pairs)}] {os.path.basename(pair.original)} -- could not read: {exc}")
            continue

        shared = sorted(set(before) & set(after))
        unmatched = len(set(before) ^ set(after))
        unmatched_total += unmatched
        made: list[dict] = []
        for name in shared:
            b, a = before[name], after[name]
            row = {
                "Original": pair.original, "Variant": pair.variant,
                "Type": pair.kind, "Format": pair.fmt, "Arch": arch,
                "Function": b.get("name", name),
                "cyclomatic_orig": b["cyclomatic"], "cyclomatic_variant": a["cyclomatic"],
                "cyclomatic_diff(%)": round(percent(a["cyclomatic"], b["cyclomatic"]), 2),
            }
            row["recovery"] = classify(b, a, bool(args.ghidra))
            if args.ghidra:
                row["c_lines_orig"] = b["c_lines"]
                row["c_lines_variant"] = a["c_lines"]
                row["c_lines_diff(%)"] = round(percent(a["c_lines"], b["c_lines"]), 2)
            else:
                row.update({
                    "blocks_orig": b["blocks"], "blocks_variant": a["blocks"],
                    "edges_orig": b["edges"], "edges_variant": a["edges"],
                    "size_orig": b["size"], "size_variant": a["size"],
                    "unresolved_orig": b["unresolved"], "unresolved_variant": a["unresolved"],
                })
            made.append(row)
        with open(args.out, "a", newline="", encoding="utf-8") as fh:
            csv.DictWriter(fh, fieldnames=fields).writerows(made)
        rows.extend(made)
        degraded = sum(1 for r in made if r["recovery"] == "degraded")
        touched = sum(1 for r in made if r["recovery"] != "untouched")
        print(f"[{i}/{len(pairs)}] {os.path.basename(pair.variant)} -- {len(made)} matched, "
              f"{touched} changed of which {degraded} degraded, "
              f"{unmatched} on one side only, {time.monotonic() - started:.1f}s")

    if not rows:
        benchlib.discard_empty(args.out)
        print("No function was named in both images of any pair, so there is nothing to compare.\n"
              "  A stripped library names almost nothing. Measure one built with symbols, or use\n"
              "  benchmark.py, which needs none.")
        return 1

    print(f"\n{len(rows)} function(s) compared, written to {args.out}")
    if unmatched_total > len(rows):
        print(f"  {unmatched_total} name(s) appeared on one side only, more than were matched. "
              f"Read the rows with that in mind: the matching is working poorly on this corpus, "
              f"which usually means the images are stripped.")
    if args.summary:
        summarise(rows, bool(args.ghidra))
    return 0


if __name__ == "__main__":
    sys.exit(main())

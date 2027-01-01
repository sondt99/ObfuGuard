#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Per-function complexity, one row per function that both images name.

The rest of the suite reports one number per binary. That number answers "how
much did the image change" and cannot answer "what happened to this function",
which is the question an analyst actually has: a library is not read whole, it
is read one function at a time, and a technique that triples the complexity of
four hundred functions and leaves nine thousand untouched is a different thing
from one that adds a little to every one of them. A whole-binary mean hides
which of those two you are holding.

Functions are matched **by name**, not by address, because every address moves.
A name present in both images is the same function by construction: the engines
never rename anything, and a flattened or relocated body keeps the symbol that
pointed at its entry. Names present in only one side are counted and reported
rather than dropped quietly, because a large count there means the matching
itself is not working and no row below it can be trusted.

## Which tool the complexity number comes from, and why it matters

There are two sources here and they are not interchangeable.

`--ghidra` reads what Ghidra's decompiler produced, and **it is the source to
use for any claim that reversing got harder**. Ghidra does not give up: handed
a flattened body it emits the dispatcher loop as C, so the function a person
has to read gets longer and the p-code CFG behind it gets more complex. Both
numbers move in the direction the change actually went, and a reader can quote
them without a paragraph of explanation attached.

The default source is angr, and angr **cannot** produce a rising complexity for
a flattened function, no matter how much harder that function became. Its
CFGFast stops at the unresolved indirect jump, so the recovered graph is three
blocks and the complexity it reports falls. That number is still worth having,
but it is not a complexity measurement and is not labelled as one: it is a
measurement of how often an automated CFG recovery is defeated, which is a
different claim and a useful one. Do not put it in a table under the word
complexity.

## The trap this script exists to avoid

Flattening can make a function's measured complexity go **down**, and reporting
that as a win for the reader would be exactly backwards. The dispatcher is an
indirect jump through a state variable; when angr cannot resolve it, the
recovered graph stops at the first switch and the function looks like three
blocks and one edge. Complexity fell because the analysis failed, which is the
opposite of what the number appears to say.

So every row carries `recovery`, and it is the first column to read:

  untouched  the variant has the same shape and size as the original, so the
             engine did not take this body -- too small, an exception handler,
             a branch out of the prologue. It says nothing whatever about the
             technique and is counted, not averaged. Most functions in a real
             library land here, and pooling them is how a technique that
             collapses every body it takes comes out at a median of zero.
  intact     the engine changed the body and the variant still recovered at
             least as many blocks. Its complexity number means what it says.
  degraded   the variant recovered meaningfully fewer blocks than the original.
             The complexity number is a property of the analysis giving up, not
             of the code. Counting these is the finding; averaging their
             complexity with the intact rows is not.

`--summary` prints the three populations separately and never pools them. The
first version of this script had only the last two, and a run over eleven
functions of which the flattener took three reported a median change of zero
for the eight it had not touched -- next to a -67% for the three it had, which
is the collapse above. Neither number was the answer on its own.
"""
from __future__ import annotations

import argparse
import csv
import os
import statistics
import sys
import time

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

ANGR_FIELDS = [
    "Original", "Variant", "Type", "Format", "Arch", "Function", "recovery",
    "cyclomatic_orig", "cyclomatic_variant", "cyclomatic_diff(%)",
    "blocks_orig", "blocks_variant", "edges_orig", "edges_variant",
    "size_orig", "size_variant",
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


def functions_of(path: str) -> tuple[dict[str, dict], str]:
    """Name -> shape, for every recovered function that holds code.

    The graph used is the function's own transition graph, so the complexity is
    the function's and not the image's: E - N + 2, the single-procedure form of
    E - N + 2P.
    """
    project = _angr().Project(path, auto_load_libs=False)
    cfg = project.analyses.CFGFast(normalize=True, resolve_indirect_jumps=True)
    out: dict[str, dict] = {}
    for func in cfg.kb.functions.values():
        if func.is_plt or func.is_simprocedure or func.is_alignment:
            continue
        if not benchlib.is_code_function(project, func):
            continue
        name = func.name
        # A function angr could not name is called sub_<addr>, and the address is exactly what moves between the two images, so such a name matches nothing -- and on the rare occasion two unrelated bodies landed at the same address in both, it would match the wrong thing. angr answers this itself rather than being asked with a string comparison, which would also have to know every prefix it uses.
        if not name or func.is_default_name:
            continue
        # The function's own graph, not transition_graph: the latter carries an edge to every callee and the callee's node with it, so a leaf function that calls three others would be counted as having four blocks. Complexity here is meant to be the function's, and a call is not a branch within it.
        graph = func.graph
        nodes = graph.number_of_nodes()
        edges = graph.number_of_edges()
        out[name] = {
            "blocks": nodes,
            "edges": edges,
            # A function with one block and no edge has complexity 1, which is what E - N + 2 gives: 0 - 1 + 2.
            "cyclomatic": edges - nodes + 2,
            "size": func.size or 0,
        }
    return out, benchlib.arch_name(project)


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
    # Same blocks, same edges, same size: the engine passed over this body. A proxy rather than a byte comparison, but an engine that moves or rewrites a body changes at least one of the three, and a rewrite that changed none of them would not be visible to any metric in this suite anyway.
    if ((after["blocks"], after["edges"], after["size"])
            == (before["blocks"], before["edges"], before["size"])):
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
                "cyclomatic": cc, "c_lines": lines}

    same = shape(10, 12, 400)
    check("an untouched body", classify(same, shape(10, 12, 400), False), "untouched")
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
                before, arch = functions_of(pair.original)
                after, _ = functions_of(pair.variant)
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
                "Function": name,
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
                })
            made.append(row)
        with open(args.out, "a", newline="", encoding="utf-8") as fh:
            csv.DictWriter(fh, fieldnames=fields).writerows(made)
        rows.extend(made)
        degraded = sum(1 for r in made if r["recovery"] == "degraded")
        touched = sum(1 for r in made if r["recovery"] != "untouched")
        print(f"[{i}/{len(pairs)}] {os.path.basename(pair.variant)} -- {len(made)} matched, "
              f"{touched} changed of which {degraded} degraded, "
              f"{unmatched} named on one side only, {time.monotonic() - started:.1f}s")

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

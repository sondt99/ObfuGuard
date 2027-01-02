#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""The suite's CSVs, as one table a paper can carry.

The measurement scripts write a row per binary, which is what you want for a
plot and not what you want in a table: nobody prints five hundred rows. This
collapses them to one row per (format, architecture, technique), which is the
finest grouping the rest of the suite allows -- `benchlib.restrict_to_arch`
refuses to draw one box over two machines, and a table is a box with the shape
taken out, so it refuses here too.

## Median and IQR, not mean and standard deviation

Every quantity here is a ratio of two sizes or two times, over a corpus whose
members differ by three orders of magnitude. Those distributions are skewed and
have real outliers that are not errors: a library where the flattener takes
four bodies out of nine thousand sits next to one where it takes half. A mean
over that is dragged by whichever extreme the corpus happened to include, and a
standard deviation implies a symmetry that is not there. The median and the
interquartile range say what the middle of the corpus did and how wide the
middle is, and neither moves when one library is unusual.

`n` is printed on every row for the same reason: a median of three is a number,
not a result, and the reader is entitled to see which they are being given.

## What this script will not do

It will not pool architectures, it will not pool formats, and it will not put
`obf` in the same row as `cff` and `junk` -- those are three different images,
and `obf` is not the sum of the other two, because running the flattener first
costs the junk engine bodies it would otherwise have moved.

It will not print `benchmark.py`'s whole-image cyclomatic number either. Every engine leaves the original bytes where they were, and a CFG recovered over the whole file counts that dead copy beside the live one, so the number rises by about as much for code that was only moved as for code that was flattened. The complexity columns come from `benchmark_functions.py`, which starts at each function's entry and counts what can be reached.

It will also not invent a column. If a CSV does not carry runtime, the runtime
columns are absent rather than empty: a table with a blank column invites the
reader to assume the measurement was zero or failed, when in fact it was never
asked for.

Usage:
    python paper_table.py --static benchmark_comparison_all.csv \\
                          --runtime benchmark_runtime_summary.csv \\
                          --functions benchmark_functions.csv \\
                          --format md
"""
from __future__ import annotations

import argparse
import csv
import os
import statistics
import sys
from collections import defaultdict

# Printed as the table's own caption, so the number a reader quotes arrives with the one sentence that says what it is.
CAPTION = ("Median (interquartile range) over the corpus, by container, machine and technique. "
           "obf is both engines over one image, flattened first and then injected; it is the "
           "output of the tool's one menu option and is not the sum of the cff and junk rows. "
           "Complexity is cyclomatic complexity of what can be reached from a function's entry: over the functions the technique changed, and over every function of the image.")


def parse_args():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--static", default="benchmark_comparison_all.csv",
                    help="CSV from benchmark.py")
    ap.add_argument("--runtime", default=None,
                    help="the summary CSV from benchmark_runtime.py (not the detailed one, which carries no Format or Arch and so cannot be grouped)")
    ap.add_argument("--functions", default=None,
                    help="CSV from benchmark_functions.py, for the recovery column")
    ap.add_argument("--format", choices=("md", "latex", "csv"), default="md")
    ap.add_argument("--out", default=None, help="write here instead of standard output")
    ap.add_argument("--self-test", action="store_true",
                    help="check the grouping and the summary statistic; needs no CSV")
    return ap.parse_args()


def read(path: str) -> list[dict]:
    if not os.path.isfile(path):
        raise SystemExit(f"No such CSV: {path}\n"
                         f"  Run the measurement script that writes it first; this one only "
                         f"reshapes what they produce and has nothing to measure on its own.")
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    if not rows:
        raise SystemExit(f"{path} has a header and no rows, which is not a measurement.")
    return rows


def num(row: dict, key: str):
    """A value, or None when the column is absent or the cell could not be measured."""
    v = row.get(key)
    if v is None or v == "":
        return None
    try:
        return float(v)
    except ValueError:
        return None


def med_iqr(values: list[float]) -> str:
    """Median and interquartile range, or a dash when there is nothing to say."""
    clean = [v for v in values if v is not None]
    if not clean:
        return "--"
    m = statistics.median(clean)
    if len(clean) < 4:
        # Quartiles of three points are an interpolation between two of them. Printing a range there would dress up a guess as a spread.
        return f"{m:+.1f}"
    q = statistics.quantiles(clean, n=4, method="inclusive")
    return f"{m:+.1f} ({q[0]:+.1f}..{q[2]:+.1f})"


def whole_image(fn: list[dict]) -> list[float]:
    """For each variant, the change in summed complexity over all its functions, in percent. A function whose graph came back short is left out of both sides, because its number describes the analysis."""
    sums: dict[str, list[float]] = defaultdict(lambda: [0.0, 0.0])
    for r in fn:
        before, after = num(r, "cyclomatic_orig"), num(r, "cyclomatic_variant")
        if r.get("recovery") != "degraded" and before is not None and after is not None:
            sums[r.get("Variant", "?")][0] += before
            sums[r.get("Variant", "?")][1] += after
    return [100.0 * (after - before) / before for before, after in sums.values() if before]


def group_key(row: dict) -> tuple[str, str, str]:
    return (row.get("Format", "?"), row.get("Arch", "?"), row.get("Type", "?"))


def build(args) -> tuple[list[str], list[list[str]]]:
    static = read(args.static)
    groups: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for row in static:
        groups[group_key(row)].append(row)

    runtime: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    if args.runtime:
        for row in read(args.runtime):
            runtime[group_key(row)].append(row)

    recovery: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    if args.functions:
        for row in read(args.functions):
            recovery[group_key(row)].append(row)

    header = ["format", "arch", "technique", "n",
              "size %", "instructions %", "branch density %"]
    if args.runtime:
        header.append("runtime %")
    if args.functions:
        header += ["bodies changed", "complexity of a changed body %", "complexity of the image %", "recovery lost"]

    body: list[list[str]] = []
    for key in sorted(groups):
        fmt, arch, kind = key
        rows = groups[key]
        line = [fmt, arch, kind, str(len(rows)),
                med_iqr([num(r, "file_size_diff(%)") for r in rows]),
                med_iqr([num(r, "instructions_diff(%)") for r in rows]),
                med_iqr([num(r, "branch_density_diff(%)") for r in rows])]
        if args.runtime:
            rt = runtime.get(key, [])
            line.append(med_iqr([num(r, "runtime_diff(%)") for r in rt]))
        if args.functions:
            fn = recovery.get(key, [])
            touched = [r for r in fn if r.get("recovery") != "untouched"]
            lost = [r for r in touched if r.get("recovery") == "degraded"]
            # The effect, over the bodies the engine changed and nothing else: a median that counts the ones it passed over is a median of untouched code. A body whose graph came back short has a complexity that describes the analysis, so it is left out of the median and counted in the last column instead.
            line.append(f"{len(touched)} of {len(fn)} ({100.0 * len(touched) / len(fn):.0f}%)" if fn else "--")
            line.append(med_iqr([num(r, "cyclomatic_diff(%)") for r in touched if r.get("recovery") != "degraded"]))
            line.append(med_iqr(whole_image(fn)))
            line.append(f"{100.0 * len(lost) / len(touched):.1f}%" if touched else "--")
        body.append(line)
    return header, body


def render_md(header: list[str], body: list[list[str]]) -> str:
    out = ["| " + " | ".join(header) + " |",
           "|" + "|".join("---" for _ in header) + "|"]
    out += ["| " + " | ".join(row) + " |" for row in body]
    return "\n".join(out) + f"\n\n{CAPTION}\n"


def render_latex(header: list[str], body: list[list[str]]) -> str:
    def esc(cell: str) -> str:
        return cell.replace("%", r"\%").replace("_", r"\_").replace("..", r"--")
    out = [r"\begin{table}[t]", r"\centering",
           r"\begin{tabular}{" + "l" * 3 + "r" * (len(header) - 3) + "}", r"\hline",
           " & ".join(esc(h) for h in header) + r" \\", r"\hline"]
    out += [" & ".join(esc(c) for c in row) + r" \\" for row in body]
    out += [r"\hline", r"\end{tabular}",
            r"\caption{" + esc(CAPTION) + "}", r"\end{table}"]
    return "\n".join(out) + "\n"


def render_csv(header: list[str], body: list[list[str]]) -> str:
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows(body)
    return buf.getvalue()


def _self_test() -> int:
    """The grouping and the summary statistic, against answers worked out by hand.

    A wrong rule here does not raise. It prints a table, and the table is wrong
    in a way nobody can see from the table: two architectures averaged into one
    row look exactly like one architecture. So the rules are checked against
    cases whose answers are known, and the check needs no CSV and no corpus.
    """
    failures: list[str] = []

    def check(what, got, want):
        if got != want:
            failures.append(f"{what}\n    got  {got}\n    want {want}")

    # Median alone under four points: quartiles of three are an interpolation between two of them, and printing a range there dresses up a guess as a spread.
    check("median of three", med_iqr([10.0, 20.0, 30.0]), "+20.0")
    # 2.75 and 6.25, not 2.5 and 6.5. statistics.quantiles offers two definitions and they do not agree: "exclusive" treats the data as a sample drawn from a larger population and interpolates outside it, "inclusive" treats it as the whole population. The corpus IS the population -- every binary measured is in the table -- so inclusive is the right one, and this line is here because the first version of this test asserted the other answer from arithmetic done by hand.
    check("median and range of eight",
          med_iqr([1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0]), "+4.5 (+2.8..+6.2)")
    check("nothing measured", med_iqr([]), "--")
    check("every cell unmeasured", med_iqr([None, None]), "--")
    # A negative median must keep its sign, because a technique that shrinks something is a different claim from one that grows it.
    check("a negative median", med_iqr([-8.0, -4.0, -2.0]), "-4.0")

    # num() must tell "not measured" from "measured as zero". A column that is absent and a column holding 0.0 are different findings and one must not become the other.
    check("an absent column", num({}, "x"), None)
    check("an empty cell", num({"x": ""}, "x"), None)
    check("a cell that is not a number", num({"x": "n/a"}, "x"), None)
    check("a measured zero", num({"x": "0"}, "x"), 0.0)

    # Grouping: one row per format, arch and technique, and never fewer.
    rows = [
        {"Format": "elf", "Arch": "x86-64", "Type": "cff"},
        {"Format": "elf", "Arch": "aarch64", "Type": "cff"},
        {"Format": "elf", "Arch": "x86-64", "Type": "obf"},
        {"Format": "pe", "Arch": "x86-64", "Type": "cff"},
        {"Format": "elf", "Arch": "x86-64", "Type": "cff"},
    ]
    check("two machines are never one row", len({group_key(r) for r in rows}), 4)
    check("two containers are never one row",
          group_key(rows[0]) != group_key(rows[3]), True)
    check("obf is never pooled with cff", group_key(rows[0]) != group_key(rows[2]), True)

    # Two images, one of them with a body whose graph came back short: 10 to 15 is half as much again, and 4 to 4 is nothing.
    fn = [{"Variant": "a", "recovery": "untouched", "cyclomatic_orig": "5", "cyclomatic_variant": "5"},
          {"Variant": "a", "recovery": "intact", "cyclomatic_orig": "5", "cyclomatic_variant": "10"},
          {"Variant": "a", "recovery": "degraded", "cyclomatic_orig": "90", "cyclomatic_variant": "1"},
          {"Variant": "b", "recovery": "intact", "cyclomatic_orig": "4", "cyclomatic_variant": "4"}]
    check("complexity summed over an image", sorted(whole_image(fn)), [0.0, 50.0])

    for line in failures:
        print(f"  FAIL  {line}")
    if failures:
        print(f"\npaper_table self-test: {len(failures)} failure(s)")
        return 1
    print("paper_table self-test: the summary statistic and the grouping rules hold")
    return 0


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        return _self_test()
    args = parse_args()
    header, body = build(args)
    if not body:
        raise SystemExit("Nothing to tabulate: the CSV had rows but none carried Format, Arch "
                         "and Type, which are what the grouping is made of.")
    text = {"md": render_md, "latex": render_latex, "csv": render_csv}[args.format](header, body)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"{len(body)} row(s) written to {args.out}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

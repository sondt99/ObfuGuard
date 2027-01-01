#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Run IDA Pro over before/after pairs and report what the obfuscation cost a reader.

The Ghidra driver beside this one answers the same question with the other
decompiler. Everything after the analysis is shared rather than copied: this
imports `tag_for`, `split_c_dump`, `is_dispatcher` and `summarise` from
measure_difficulty.py by path, so the two tools cannot drift into measuring
slightly different things and then be put in one table as though they had not.
What is IDA-specific is only how a file gets analysed, which is this file.

Three things about driving IDA headless that cost an afternoon, written down so
they do not cost another one:

  * IDAPython does not load by itself. `idat64` reports `undefined symbol:
    PyExc_ValueError` and then carries on to exit 0 with no measurement, which
    reads exactly like a successful run that found nothing. Running
    `idapyswitch` is not enough; libpython has to be in the link namespace, so
    --libpython is preloaded.
  * `-L` truncates the log only when IDA gets far enough to open it. A run that
    dies earlier leaves the previous run's log in place, so a stale success line
    can be read as a fresh one. Every run here deletes its log first and refuses
    to report a result it did not see written this time.
  * IDA asks a Hex-Rays server about the functions it is looking at. Nothing
    measured here is anyone's business but this machine's, and the setting that
    would turn it off is not a keyword IDA 9 accepts, so instead the log is
    checked afterwards and a run that actually reached Lumina is failed rather
    than quietly reported.

Usage mirrors the Ghidra driver:

    measure_ida.py --ida /path/to/idat64 --libpython /path/to/libpython3.so \\
        --pair label /path/before /path/after [--pair ...]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
MEASURE_SCRIPT = os.path.join(SCRIPT_DIR, "OgMeasureIda.py")
GHIDRA_DRIVER = os.path.join(os.path.dirname(SCRIPT_DIR), "ghidra", "measure_difficulty.py")

# Imported by path rather than restated: the naming rule and the aggregation are
# the contract between the two tools, and a copy of either would be a second
# place to fix.
_spec = importlib.util.spec_from_file_location("og_measure_difficulty", GHIDRA_DRIVER)
_gh = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gh)
tag_for, summarise, ratio = _gh.tag_for, _gh.summarise, _gh.ratio

# Lines IDA prints when it reached the server rather than failed to resolve it.
LUMINA_REACHED = ("lumina: connected", "lumina: ok", "names pulled", "metadata pulled")


def analyse(binary: str, outdir: str, ida: str, libpython: str, func_timeout: int,
            timeout: int, limited: str | None, wait: int) -> str:
    """Analyse one file with IDA. Returns its tag; raises if it did not measure."""
    tag = tag_for(binary)
    produced = os.path.join(outdir, tag + ".json")
    logdir = os.path.join(outdir, "log")
    os.makedirs(logdir, exist_ok=True)
    os.makedirs(outdir, exist_ok=True)
    log = os.path.join(logdir, tag + ".log")

    # IDA writes its database beside the input. The corpus directories hold
    # downloaded files and are not ours to litter, so the file is copied into a
    # working directory of ours and analysed there.
    work = os.path.join(outdir, "work", tag)
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    local = os.path.join(work, os.path.basename(binary))
    shutil.copy2(binary, local)

    for stale in (log, produced):
        if os.path.exists(stale):
            os.remove(stale)

    env = dict(os.environ)
    env["LD_PRELOAD"] = libpython
    env["OG_IDA_OUT"] = outdir
    env["OG_IDA_TAG"] = tag
    env["OG_IDA_FUNC_TIMEOUT"] = str(func_timeout)
    cmd = [ida, "-A", f"-S{MEASURE_SCRIPT}", f"-L{log}", local]
    if limited:
        env["OG_TIME"] = str(timeout)
        env["OG_MEM"] = env.get("OG_MEM", "8G")
        cmd = [limited] + cmd

    started = time.time()
    proc = subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=timeout + wait)
    wall = time.time() - started

    text = ""
    if os.path.exists(log):
        with open(log, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    if "undefined symbol" in text and "idapython" in text.lower():
        raise SystemExit(f"IDAPython did not load for {binary}: --libpython {libpython} is not the "
                         f"library IDA was built against. See {log}.")
    for needle in LUMINA_REACHED:
        if needle in text.lower():
            raise SystemExit(f"IDA reached the Lumina server while analysing {binary}. Nothing "
                             f"measured here should leave this machine; stopping. See {log}.")
    if not os.path.exists(produced):
        raise SystemExit(f"IDA exited {proc.returncode} after {wall:.0f}s without writing "
                         f"{produced}. See {log}.")
    print(f"      {tag}: {wall:.1f}s wall")
    shutil.rmtree(work, ignore_errors=True)
    return tag


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(SCRIPT_DIR, "results"))
    ap.add_argument("--pair", nargs=3, action="append", metavar=("LABEL", "ORIG", "OBF"))
    ap.add_argument("--ida", default="/home/sondt23/Documents/IDA_Pro_9/idapro-9.0/idat64")
    ap.add_argument("--libpython", default="/usr/lib/x86_64-linux-gnu/libpython3.14.so.1.0",
                    help="preloaded so IDAPython can resolve its symbols; without it IDA exits 0 having measured nothing")
    ap.add_argument("--limited", help="wrapper that caps cpu and memory, e.g. light.sh")
    ap.add_argument("--func-timeout", type=int, default=120)
    ap.add_argument("--timeout", type=int, default=1800, help="per file, seconds")
    ap.add_argument("--wait", type=int, default=1800, help="extra grace while the wrapper queues")
    ap.add_argument("--reaggregate", action="store_true", help="skip IDA, re-read the cached JSON and C dumps")
    ap.add_argument("--csv", help="write one row per pair")
    args = ap.parse_args()

    if not args.pair:
        print("nothing to do: pass --pair LABEL ORIG OBF", file=sys.stderr)
        return 2
    if not args.reaggregate:
        if not os.path.exists(args.ida):
            print(f"skipped: no IDA at {args.ida}", file=sys.stderr)
            return 2
        if not os.path.exists(args.libpython):
            print(f"skipped: no libpython at {args.libpython}", file=sys.stderr)
            return 2
    if any(part.startswith(".") for part in os.path.abspath(args.out).split(os.sep) if part):
        print(f"skipped: {args.out} has a path element starting with a dot, which IDA and Ghidra "
              f"both refuse for a project directory", file=sys.stderr)
        return 2

    os.makedirs(args.out, exist_ok=True)
    done: dict[str, str] = {}
    todo = []
    for label, orig, obf in args.pair:
        for path in (orig, obf):
            if not os.path.exists(path):
                print(f"skipped: {path} is missing", file=sys.stderr)
                return 2
            if path not in done:
                done[path] = tag_for(path)
                todo.append(path)

    if not args.reaggregate:
        for i, path in enumerate(todo, 1):
            print(f"[{i}/{len(todo)}] analysing {path}")
            analyse(path, args.out, args.ida, args.libpython, args.func_timeout,
                    args.timeout, args.limited, args.wait)

    rows = []
    for label, orig, obf in args.pair:
        a, b = summarise(args.out, done[orig]), summarise(args.out, done[obf])
        rows.append({"label": label, "tool": "ida", "before": a, "after": b})
        print(f"\n  {label}")
        for field, name in (("functions_found", "functions IDA found"),
                            ("real_functions", "real functions"),
                            ("decompiled_ok", "decompiled"),
                            ("median_c_lines", "median C lines"),
                            ("median_cyclomatic", "median cyclomatic"),
                            ("max_cyclomatic", "max cyclomatic"),
                            ("total_c_lines", "total C lines"),
                            ("dispatcher_functions", "dispatcher loops"),
                            ("decompile_seconds", "decompile seconds")):
            before, after = a[field], b[field]
            print(f"    {name:<22} {before:>12} -> {after:>12}   {ratio(before, after)}")

    out = os.path.join(args.out, "summary.json")
    with open(out, "w") as fh:
        json.dump({"tool": "ida", "pairs": rows}, fh, indent=1)
    print(f"\n    wrote {out}")

    if args.csv:
        import csv as _csv
        with open(args.csv, "w", newline="") as fh:
            w = _csv.writer(fh)
            w.writerow(["label", "tool", "side", "functions_found", "real_functions", "decompiled_ok",
                        "median_c_lines", "median_cyclomatic", "max_cyclomatic", "total_c_lines",
                        "dispatcher_functions", "decompile_seconds"])
            for row in rows:
                for side in ("before", "after"):
                    s = row[side]
                    w.writerow([row["label"], "ida", side, s["functions_found"], s["real_functions"],
                                s["decompiled_ok"], s["median_c_lines"], s["median_cyclomatic"],
                                s["max_cyclomatic"], s["total_c_lines"], s["dispatcher_functions"],
                                s["decompile_seconds"]])
        print(f"    wrote {args.csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

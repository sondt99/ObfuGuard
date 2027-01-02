#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Chain both engines over the whole corpus, and keep what comes out.

stress_chained.py proves a chained pass is *structurally* sound, over one
binary, pairwise: each stage judged against the file it was handed. What has
never happened is running the result. A binary that survives cff and then junk
has had its code moved twice, its exception directory rebuilt twice and its
section table filled twice, and whether it still behaves like the program the
compiler produced is a different question from whether each step was sound.

This produces that evidence over a whole corpus, in both working orders:

    cff -> junk     <name>.cff.exe, then junk over it -> <name>.cff.junk.exe
    junk -> cff     <name>.junk.exe, then cff over it -> <name>.junk.cff.exe

Each stage is verified against its own input, as stress_chained.py does. The
tree is then laid out as a corpus of its own -- <name>/<name>.exe beside the
chained result, named for the engine that ran last -- so match_check.ps1 or
match_check.py can run it on a Windows host without knowing any of this.

    python3 chain_corpus.py --tool ./build/ObfuGuard --corpus corpus --out /tmp/chains
"""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from verify_pe import verify_pair  # noqa: E402

TIMEOUT = 300

# (engine, suffix the tool appends, the option that asks for it, what is left for it to read)
CFF = ("cff", ".cff.exe", "--cff", b"")
JUNK = ("junk", ".junk.exe", "--junk", b"1\n")
ORDERS = {"cff-junk": (CFF, JUNK), "junk-cff": (JUNK, CFF)}


def run_engine(tool: Path, target: Path, engine, seed: str):
    """One pass. Returns (produced_path | None, detail)."""
    name, suffix, option, answer = engine
    env = dict(os.environ)
    if seed:
        env["OBFUGUARD_SEED"] = seed
    try:
        proc = subprocess.run(
            [str(tool), option, str(target)], input=answer,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=TIMEOUT, cwd=str(tool.parent), env=env)
    except subprocess.TimeoutExpired:
        return None, f"{name}: timed out"
    except OSError as e:
        return None, f"{name}: {e}"
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout).decode(errors="ignore").strip().splitlines()
        return None, f"{name}: exit {proc.returncode}: {tail[-1] if tail else '(silent)'}"
    produced = target.with_name(target.stem + suffix)
    if not produced.is_file():
        return None, f"{name}: reported success but wrote no file"
    return produced, ""


def chain_one(tool: Path, name: str, original: Path, pdb, out_root: Path,
              order: str, seed: str):
    first, second = ORDERS[order]
    work = out_root / order / name
    work.mkdir(parents=True, exist_ok=True)
    target = work / f"{name}.exe"
    shutil.copy2(original, target)
    if pdb:
        shutil.copy2(pdb, work / f"{name}.pdb")

    stage1, detail = run_engine(tool, target, first, seed)
    if not stage1:
        return "refused-1", detail
    res = verify_pair(target, stage1)
    if not res.ok:
        return "fail", f"stage 1 ({first[0]}): " + "; ".join(res.failures[:2])

    stage2, detail = run_engine(tool, stage1, second, seed)
    if not stage2:
        # A refusal is a documented outcome for some shapes, not a failure.
        return "refused-2", detail
    res = verify_pair(stage1, stage2)
    if not res.ok:
        return "fail", f"stage 2 ({second[0]}): " + "; ".join(res.failures[:2])

    # Lay the result out as a corpus: the original, and the chained binary under the name of the engine that ran last, so an ordinary behavioural oracle can pick it up with no knowledge of chaining.
    final = work / f"{name}{second[1]}"
    if stage2 != final:
        shutil.move(str(stage2), str(final))
    for leftover in (stage1, work / f"{name}.pdb"):
        if leftover.exists() and leftover != final:
            leftover.unlink()
    return "ok", str(final)


def from_files(paths):
    """Explicit files, for hosts where the corpus directory holds no binaries."""
    for raw in paths:
        exe = Path(raw).resolve()
        if not exe.is_file():
            print(f"input not found: {exe}")
            continue
        pdb = exe.with_suffix(".pdb")
        yield exe.stem, exe, (pdb if pdb.is_file() else None)


def discover(corpus: Path, only, with_source: bool):
    for folder in sorted(p for p in corpus.iterdir() if p.is_dir()):
        if only and folder.name not in only:
            continue
        if with_source and not (folder / f"{folder.name}.cpp").is_file():
            continue
        exe = folder / f"{folder.name}.exe"
        if not exe.is_file():
            continue
        pdb = folder / f"{folder.name}.pdb"
        yield folder.name, exe, (pdb if pdb.is_file() else None)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus", default=str(SCRIPT_DIR))
    ap.add_argument("--inputs", nargs="+", metavar="EXE", default=[],
                    help="chain these PE files instead of a corpus directory")
    ap.add_argument("--tool", default=os.environ.get("OBFUGUARD_EXE", ""))
    ap.add_argument("--out", required=True, help="where the chained corpus is written")
    ap.add_argument("--orders", nargs="+", default=list(ORDERS), choices=list(ORDERS))
    ap.add_argument("--only", nargs="+", metavar="NAME", default=[])
    ap.add_argument("--with-source", action="store_true")
    ap.add_argument("--seed", default="", help="pin OBFUGUARD_SEED for both passes")
    args = ap.parse_args()

    # resolve(): the tool runs with cwd set to its own directory, so a relative path would be resolved against that directory instead of the caller's.
    tool = (Path(args.tool) if args.tool
            else SCRIPT_DIR.parent / "build" / "Release" / "ObfuGuard.exe").resolve()
    if not tool.is_file():
        print(f"Obfuscator not found: {tool}")
        return 2
    corpus = Path(args.corpus).resolve()
    out_root = Path(args.out).resolve()
    programs = (list(from_files(args.inputs)) if args.inputs
                else list(discover(corpus, set(args.only), args.with_source)))
    if not programs:
        where = "the given inputs" if args.inputs else f"<name>/<name>.exe under {corpus}"
        print(f"Nothing to chain: no {where}")
        return 1

    failures = []
    for order in args.orders:
        counts = {"ok": 0, "refused-1": 0, "refused-2": 0, "fail": 0}
        for name, exe, pdb in programs:
            status, detail = chain_one(tool, name, exe, pdb, out_root, order, args.seed)
            counts[status] += 1
            if status == "fail":
                failures.append((order, name, detail))
                print(f"  X {order} {name}: {detail}")
            elif status.startswith("refused"):
                print(f"  - {order} {name}: {detail}")
        print(f"{order:10} chained {counts['ok']:3}   refused at pass 1 "
              f"{counts['refused-1']:3}   refused at pass 2 {counts['refused-2']:3}   "
              f"unsound {counts['fail']:3}")

    print(f"\nchained corpus written to {out_root}")
    if failures:
        print(f"{len(failures)} chain(s) produced output that does not verify.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

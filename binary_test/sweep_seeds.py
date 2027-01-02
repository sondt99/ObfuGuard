#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Run the gates again under many different OBFUGUARD_SEED values.

Every other gate here judges one run of the obfuscator, and that run used one
seed. A user who does not set OBFUGUARD_SEED gets a random 64-bit one, so "the
tool works" is a claim about the seed space, not about the seed CI happened to
draw. A shuffle that is wrong one time in thirty passes thirty runs out of
thirty-one and breaks a user's binary the first time they try it.

So: re-run the structural verifier -- and, where the binaries can execute, the
behavioural oracle -- over the whole corpus once per seed.

The sweep also sees a property no single-seed run can. Each output's digest is
recorded per seed, and an engine whose digests never move is an engine that
ignores the seed: it emits the same pattern for every user, which is the one
thing an obfuscator must not do. That failure is invisible to a gate that only
ever looks at one run, however many checks that gate makes.

Seeds come from splitmix64 over the index, so `--seeds 16` means the same
sixteen 64-bit values on every host and a failure reproduces from its index
alone; --seed-list pins explicit values when reproducing one.

    python sweep_seeds.py --corpus /path/to/built/corpus --seeds 16
    python sweep_seeds.py --seed-list 11400714819323198485 --only game_tetris
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from verify_pe import verify_pair  # noqa: E402

OBFUSCATE_TIMEOUT = 180

# The option each engine is asked for by name, and what is left for it to read: on PE the junk engine still asks which functions to take, and "auto" is what auto_test.py drives in CI.
ENGINES = (
    ("cff", ".cff.exe", "--cff", b""),
    ("junk", ".junk.exe", "--junk", b"1\n"),
)

MASK64 = (1 << 64) - 1


def seed_at(index: int) -> int:
    """splitmix64 of the index: reproducible, and spread over the 64-bit range.

    Feeding 0,1,2,... straight in would be reproducible too, but every seed
    would sit in the bottom few bits of a space users draw from uniformly, and
    a bug that only shows for high words would never be sampled.
    """
    z = (index + 0x9E3779B97F4A7C15) & MASK64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    return z ^ (z >> 31)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def link_or_copy(src: Path, dst: Path) -> None:
    """Hardlink when the filesystem allows it; the PDBs alone are 400 MB."""
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def from_files(paths):
    """Treat explicit files as a corpus of one program each.

    Needed because the only PE committed to this repository is
    binary_exeption/test_no_pdb.exe: binary_test/ holds 180 .exe files on a
    developer's disk and none at all in a fresh checkout, so a CI step pointed
    at that directory sweeps nothing and says so.
    """
    found = []
    for raw in paths:
        exe = Path(raw).resolve()
        if not exe.is_file():
            print(f"input not found: {exe}")
            continue
        pdb = exe.with_suffix(".pdb")
        found.append((exe.stem, exe, pdb if pdb.is_file() else None))
    return found


def discover(corpus: Path, only, with_source: bool = False):
    """Yield (name, original_exe, pdb_or_None) for each program in the corpus."""
    found = []
    for folder in sorted(p for p in corpus.iterdir() if p.is_dir()):
        if only and folder.name not in only:
            continue
        if with_source and not (folder / f"{folder.name}.cpp").is_file():
            continue
        exe = folder / f"{folder.name}.exe"
        if not exe.is_file():
            continue
        pdb = folder / f"{folder.name}.pdb"
        found.append((folder.name, exe, pdb if pdb.is_file() else None))
    return found


def obfuscate(tool: Path, target: Path, option: str, answer: bytes, seed: int):
    """Drive one engine over one binary. Returns (ok, detail)."""
    env = dict(os.environ)
    env["OBFUGUARD_SEED"] = str(seed)
    try:
        proc = subprocess.run(
            [str(tool), option, str(target)],
            input=answer,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=OBFUSCATE_TIMEOUT,
            cwd=str(tool.parent),
            env=env,
        )
    except subprocess.TimeoutExpired:
        return False, f"timed out after {OBFUSCATE_TIMEOUT}s"
    except OSError as e:
        return False, f"could not run the tool: {e}"

    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout).decode(errors="ignore").strip()
        return False, f"exit {proc.returncode}: {tail.splitlines()[-1] if tail else '(no output)'}"

    out = proc.stdout.decode(errors="ignore")
    # The seed the tool announces must be the seed we asked for. Without this the sweep would happily "cover" 16 seeds while the tool used one.
    if f"[seed] {seed} (from OBFUGUARD_SEED)" not in out:
        return False, f"tool did not report seed {seed}"
    return True, ""


def sweep_one(job):
    """One (seed, program): obfuscate with both engines, verify both results.

    Top-level and plain-data in/out because this runs in a worker process.
    """
    seed, name, src_exe, src_pdb, src_folder, tool, work_root, behaviour = job
    work = Path(work_root) / name
    work.mkdir(parents=True, exist_ok=True)
    target = work / f"{name}.exe"
    link_or_copy(Path(src_exe), target)
    if src_pdb:
        link_or_copy(Path(src_pdb), work / f"{name}.pdb")

    record = {"seed": seed, "program": name, "engines": {}}
    for engine, suffix, option, answer in ENGINES:
        entry = {"status": "fail", "detail": "", "digest": None}
        ok, detail = obfuscate(Path(tool), target, option, answer, seed)
        if not ok:
            entry["detail"] = detail
            record["engines"][engine] = entry
            continue

        produced = work / f"{name}{suffix}"
        if not produced.is_file():
            entry["detail"] = "the tool reported success but wrote no file"
            record["engines"][engine] = entry
            continue

        entry["digest"] = digest(produced)
        res = verify_pair(target, produced)
        if not res.ok:
            entry["detail"] = "; ".join(res.failures[:3])
            record["engines"][engine] = entry
            continue

        if behaviour:
            ok, detail = behavioural_match(target, produced, name, Path(src_folder))
            if not ok:
                entry["status"] = "behaviour"
                entry["detail"] = detail
                record["engines"][engine] = entry
                continue

        entry["status"] = "ok"
        record["engines"][engine] = entry
    return record


def behavioural_match(original: Path, variant: Path, name: str, src_folder: Path):
    """Exit code, stdout and stderr, over every input the program defines.

    The inputs live beside the source, not beside the copy being obfuscated, so
    the corpus folder is passed in: resolving them from the work directory
    would silently fall back to the shared input and narrow the oracle to one
    case per program without saying so.
    """
    from match_check import NONDETERMINISTIC, inputs_for, is_crash, run_binary

    for label, data in inputs_for(src_folder):
        base = run_binary(original, data)
        if not base.ok:
            return False, f"the original would not run [{label}]: {base.tag}"
        if is_crash(base.code):
            return False, f"the original crashed [{label}]: {base.code:#x}"
        got = run_binary(variant, data)
        if not got.ok:
            return False, f"[{label}] {got.tag}"
        if got.code != base.code:
            return False, f"[{label}] exit {got.code} != original {base.code}"
        if name in NONDETERMINISTIC:
            continue
        if got.stdout != base.stdout:
            return False, f"[{label}] stdout differs"
        if got.stderr != base.stderr:
            return False, f"[{label}] stderr differs"
    return True, ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus", default=str(SCRIPT_DIR),
                    help="directory of <name>/<name>.exe (default: binary_test/)")
    ap.add_argument("--inputs", nargs="+", metavar="EXE", default=[],
                    help="sweep these PE files instead of a corpus directory")
    ap.add_argument("--tool", default=os.environ.get("OBFUGUARD_EXE", ""),
                    help="the obfuscator (default: $OBFUGUARD_EXE)")
    ap.add_argument("--seeds", type=int, default=8, help="how many seeds to sweep")
    ap.add_argument("--seed-list", default="",
                    help="comma-separated explicit seeds, instead of --seeds")
    ap.add_argument("--only", nargs="+", metavar="NAME", default=[])
    ap.add_argument("--with-source", action="store_true",
                    help="only folders holding <name>/<name>.cpp, i.e. the ones "
                         "build_tests.ps1 can rebuild. Use this where the corpus "
                         "was just built, so the sweep cannot judge output grown "
                         "from a committed binary of unknown age.")
    ap.add_argument("--jobs", type=int, default=0, help="worker processes (default: cpu count)")
    ap.add_argument("--behaviour", choices=("auto", "on", "off"), default="auto",
                    help="also run each binary and compare (default: on Windows)")
    ap.add_argument("--work", default="", help="keep the obfuscated output here")
    ap.add_argument("--report", default="", help="write a JSON report to this path")
    args = ap.parse_args()

    # resolve(), because the tool is run with cwd set to its own directory so that it finds the libraries beside it -- and a relative path like ./build/ObfuGuard then resolves against THAT directory and is not found. CI passes a relative path; every local run here passed an absolute one, which is why this only ever failed on a runner.
    tool = (Path(args.tool) if args.tool
            else SCRIPT_DIR.parent / "build" / "Release" / "ObfuGuard.exe").resolve()
    if not tool.is_file():
        print(f"Obfuscator not found: {tool}\n    pass --tool or set OBFUGUARD_EXE")
        return 2

    if args.inputs:
        corpus = Path(args.inputs[0]).resolve().parent
        programs = from_files(args.inputs)
        if not programs:
            print("none of the given inputs exist")
            return 1
    else:
        corpus = Path(args.corpus).resolve()
        programs = discover(corpus, set(args.only), args.with_source)
        if not programs:
            print(f"No <name>/<name>.exe found under {corpus}")
            return 1

    if args.seed_list:
        seeds = [int(s, 0) for s in args.seed_list.split(",") if s.strip()]
    else:
        seeds = [seed_at(i) for i in range(args.seeds)]

    behaviour = args.behaviour == "on" or (args.behaviour == "auto" and os.name == "nt")

    work_root = Path(args.work).resolve() if args.work else Path(tempfile.mkdtemp(prefix="obfu-sweep-"))
    keep = bool(args.work)

    print(f"corpus   {corpus}  ({len(programs)} programs)")
    print(f"tool     {tool}")
    print(f"seeds    {len(seeds)}" + ("" if args.seed_list else f"  (splitmix64 of 0..{len(seeds) - 1})"))
    print(f"oracle   structural" + (" + behavioural" if behaviour else ""))
    print(f"work     {work_root}" + ("" if keep else "  (removed on exit)"))
    print()

    jobs = args.jobs or (os.cpu_count() or 4)
    records = []
    try:
        for index, seed in enumerate(seeds):
            seed_root = work_root / f"seed_{index:02d}"
            batch = [(seed, name, str(exe), str(pdb) if pdb else None,
                      str(exe.parent), str(tool), str(seed_root), behaviour)
                     for name, exe, pdb in programs]
            with ProcessPoolExecutor(max_workers=jobs) as pool:
                got = list(pool.map(sweep_one, batch))
            records.extend(got)

            bad = [r for r in got
                   if any(e["status"] != "ok" for e in r["engines"].values())]
            label = f"[{index:2d}] seed {seed:<20}"
            if bad:
                print(f"{label} {len(programs) - len(bad):3d} ok, {len(bad)} FAILING")
                for r in bad:
                    for engine, e in r["engines"].items():
                        if e["status"] != "ok":
                            print(f"         X {r['program']}.{engine}: {e['detail']}")
            else:
                print(f"{label} {len(programs):3d} ok")
            if not keep:
                shutil.rmtree(seed_root, ignore_errors=True)
    finally:
        if not keep:
            shutil.rmtree(work_root, ignore_errors=True)

    return report(records, programs, seeds, args.report)


def report(records, programs, seeds, report_path) -> int:
    failures = [(r["program"], engine, r["seed"], e["detail"])
                for r in records
                for engine, e in r["engines"].items() if e["status"] != "ok"]

    # Per engine: how many programs moved at all as the seed changed.
    print()
    print("=" * 62)
    varied_totals = {}
    for engine, _, _, _ in ENGINES:
        per_program = {}
        for r in records:
            e = r["engines"].get(engine)
            if e and e["digest"]:
                per_program.setdefault(r["program"], set()).add(e["digest"])
        varied = sum(1 for digests in per_program.values() if len(digests) > 1)
        varied_totals[engine] = (varied, len(per_program))
        print(f"{engine.upper():5} {len(seeds)} seeds x {len(programs)} programs"
              f"   seed-varying output: {varied}/{len(per_program)}")

    print(f"{'':5} {len(records) * len(ENGINES)} obfuscations, {len(failures)} failing")
    print("=" * 62)

    if report_path:
        Path(report_path).write_text(json.dumps(
            {"seeds": seeds, "records": records}, indent=1), encoding="utf-8")
        print(f"report written to {report_path}")

    if failures:
        print(f"\n{len(failures)} failure(s); reproduce one with:")
        program, engine, seed, _ = failures[0]
        print(f"    python sweep_seeds.py --seed-list {seed} --only {program}")
        return 1

    # Only a global zero is a defect: a program with nothing worth transforming is legitimately seed-invariant, but a whole engine that never moves is an engine the seed is not wired to.
    for engine, (varied, total) in varied_totals.items():
        if total and varied == 0 and len(seeds) > 1:
            print(f"\n{engine}: identical bytes for all {len(seeds)} seeds on all "
                  f"{total} programs -- the seed reaches this engine not at all.")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""What obfuscation costs a program that is actually doing something.

benchmark_runtime.py starts each binary with no arguments and times that. For a
program that prints its usage and exits, almost all of what it measures is the
cost of starting a process: mapping the image, the dynamic linker, relocation.
That number is worth having, and it is not the number "how much slower does it
run" asks for. An obfuscated body costs time when it is executed, and a usage
message executes almost none of them.

So this gives each program a real piece of work -- compressing tens of megabytes,
sorting a large file, hashing it -- and times that. It also times a trivial run of
the same program, which is as close to pure startup as this can get, and reports
the two apart. A figure that mixes them reads as a small slowdown on a program
that starts slowly and a large one on a program that starts quickly, while saying
nothing about the code.

Every run's output is compared against the original's. A faster wrong answer is
not a measurement, and an obfuscator that changes what a program prints has a
worse problem than its speed.

Usage:
    benchmark_workload.py --root DIR [--out CSV] [--runs N]
"""
from __future__ import annotations

import argparse
import hashlib
import pathlib
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Callable, Optional

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from benchlib import VARIANT_SUFFIXES  # noqa: E402

# benchlib keys its suffixes by format. Only the ELF ones matter here: this runs the
# binary, and a PE does not run on the host doing the measuring.
ELF_SUFFIXES = VARIANT_SUFFIXES["elf"]


# Each entry: how to invoke the program on a prepared input, and what a trivial
# run of the same program looks like. The trivial run has to exercise the same
# startup path -- same image, same libraries -- and as little else as possible.
WORKLOADS: dict[str, dict] = {
    "gzip":      {"work": ["-c", "{big}"],              "trivial": ["--version"]},
    "bzip2":     {"work": ["-c", "{big}"],              "trivial": ["--help"]},
    "xz":        {"work": ["-c", "-T1", "-2", "{big}"], "trivial": ["--version"]},
    "sort":      {"work": ["{lines}"],                  "trivial": ["--version"]},
    "wc":        {"work": ["-lwc", "{big}"],            "trivial": ["--version"]},
    "sha256sum": {"work": ["{big}"],                    "trivial": ["--version"]},
    "base64":    {"work": ["{big}"],                    "trivial": ["--version"]},
    "tr":        {"work": ["a-z", "A-Z"],               "trivial": ["--version"], "stdin": "{big}"},
    "cut":       {"work": ["-d,", "-f2,4", "{lines}"],  "trivial": ["--version"]},
    "head":      {"work": ["-n", "1200000", "{lines}"], "trivial": ["--version"]},
    "tail":      {"work": ["-n", "1200000", "{lines}"], "trivial": ["--version"]},
    "uniq":      {"work": ["{sorted}"],                 "trivial": ["--version"]},
    "du":        {"work": ["-s", "{tree}"],             "trivial": ["--version"]},
    "sed":       {"work": ["s/[aeiou]/_/g", "{lines}"], "trivial": ["--version"]},
}


def build_inputs(d: pathlib.Path) -> dict[str, str]:
    """Inputs big enough that the work outweighs the startup, and the same every run."""
    big = d / "big.bin"
    chunk = bytes(range(256)) * 64          # compressible, but not trivially so
    with big.open("wb") as fh:
        for i in range(4200):               # about 70 MB
            fh.write(chunk)
            fh.write(f"line {i} padding text for the line-oriented tools\n".encode())

    lines = d / "lines.csv"
    with lines.open("w") as fh:
        for i in range(1_400_000):
            fh.write(f"{(i * 7919) % 100000},alpha{i % 977},{i},beta{i % 113}\n")

    srt = d / "sorted.txt"
    with srt.open("w") as fh:
        for i in range(1_200_000):
            fh.write(f"{i // 3}\n")         # runs of three, so uniq has work

    tree = d / "tree"
    for i in range(40):
        sub = tree / f"d{i}"
        sub.mkdir(parents=True)
        for j in range(25):
            (sub / f"f{j}").write_bytes(b"x" * (512 + j))

    return {"big": str(big), "lines": str(lines), "sorted": str(srt), "tree": str(tree)}


def under_its_own_name(exe: pathlib.Path, program: str, where: pathlib.Path) -> pathlib.Path:
    """A copy of `exe` called `program`, because some binaries read their own name.

    uutils coreutils is one multi-call image that dispatches on argv[0], so the same
    bytes invoked as x64_wc_cff answer "unknown program 'x64_wc_cff'" and exit 1
    without running anything. Comparing that against the original is comparing two
    filenames. Every variant is measured under the name the original had, in a
    directory of its own so the names cannot collide.
    """
    where.mkdir(parents=True, exist_ok=True)
    dst = where / program
    shutil.copy2(exe, dst)
    dst.chmod(0o755)
    return dst


def run_once(exe: pathlib.Path, args: list[str], stdin_path: Optional[str]) -> tuple[float, int, str]:
    stdin = open(stdin_path, "rb") if stdin_path else subprocess.DEVNULL
    try:
        t = time.perf_counter()
        p = subprocess.run([str(exe)] + args, stdin=stdin,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=600)
        el = time.perf_counter() - t
    finally:
        if stdin_path:
            stdin.close()
    return el, p.returncode, hashlib.sha256(p.stdout).hexdigest()


def _summarise(times: list[float]) -> tuple[float, float]:
    times = sorted(times)
    if len(times) >= 4:
        q = statistics.quantiles(times, n=4, method="inclusive")
        return statistics.median(times), q[2] - q[0]
    return statistics.median(times), times[-1] - times[0]


def measure_together(exes: list[tuple[str, pathlib.Path]], args: list[str],
                     stdin_path: Optional[str], runs: int) -> dict:
    """Time several binaries on the same work, interleaved, one round at a time.

    Measuring all the runs of one binary and then all the runs of the next lets
    anything that drifts over a few seconds -- another process waking, the CPU
    changing frequency, the page cache warming -- land entirely on one side and
    read as a difference between them. Interleaving spreads that over all of them.

    It matters more than it sounds. Measured in blocks, this reported the junk
    engine making sed twenty percent faster and sha256sum five percent faster,
    which inserting trampolines cannot do. Those were the drift.
    """
    for _, exe in exes:                      # warm the cache for all of them first
        try:
            run_once(exe, args, stdin_path)
        except Exception:
            return {}
    times: dict[str, list[float]] = {k: [] for k, _ in exes}
    answer: dict[str, tuple[int, str]] = {}
    for _ in range(runs):
        for key, exe in exes:
            try:
                el, rc, h = run_once(exe, args, stdin_path)
            except Exception:
                return {}
            if key not in answer:
                answer[key] = (rc, h)
            elif answer[key] != (rc, h):
                return {}                    # not reproducible: not a measurement
            times[key].append(el)
    return {k: (*_summarise(v), *answer[k]) for k, v in times.items()}


def variant_of(name: str) -> Optional[tuple[str, str]]:
    for suffix, kind in ELF_SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)], kind
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", required=True, help="directory of originals and variants")
    ap.add_argument("--out", default="benchmark_workload.csv")
    ap.add_argument("--runs", type=int, default=7)
    args = ap.parse_args()

    root = pathlib.Path(args.root)
    rows = []
    with tempfile.TemporaryDirectory(prefix="ogwork-") as tmp:
        paths = build_inputs(pathlib.Path(tmp))
        print(f"inputs built in {tmp}")

        for orig in sorted(root.iterdir()):
            if not orig.is_file() or variant_of(orig.name):
                continue
            base = orig.name.split("_", 1)[-1] if "_" in orig.name else orig.name
            spec = WORKLOADS.get(base)
            if spec is None:
                continue
            variants = [(p, variant_of(p.name)[1]) for p in sorted(root.iterdir())
                        if p.is_file() and variant_of(p.name)
                        and variant_of(p.name)[0] == orig.name]
            if not variants:
                continue

            def shape(a):
                return [x.format(**paths) for x in a]
            work = shape(spec["work"])
            triv = shape(spec["trivial"])
            sin = spec.get("stdin", "").format(**paths) or None

            stage = pathlib.Path(tmp) / "stage"
            # The control is a second copy of the original, measured exactly as a
            # variant is. Whatever difference it shows is this host's noise floor for
            # this workload, and any variant inside that margin is not distinguishable
            # from the original however the percentage reads.
            entries = [("orig", under_its_own_name(orig, base, stage / "orig")),
                       ("control", under_its_own_name(orig, base, stage / "control"))]
            for path, kind in variants:
                entries.append((kind, under_its_own_name(path, base, stage / kind)))

            w = measure_together(entries, work, sin, args.runs)
            t = measure_together(entries, triv, None, args.runs)
            if not w or not t:
                print(f"  {base:<10} could not be measured; skipped")
                continue

            ow_med, ow_iqr, ow_rc, ow_h = w["orig"]
            ot_med = t["orig"][0]
            floor = abs(w["control"][0] / ow_med - 1) * 100
            print(f"  {base:<10} original {ow_med*1000:8.1f} ms "
                  f"(IQR {ow_iqr*1000:.1f}), start {ot_med*1000:5.1f} ms, "
                  f"noise floor {floor:.1f}%")

            for kind, _exe in entries:
                if kind in ("orig", "control"):
                    continue
                vw_med, vw_iqr, vw_rc, vw_h = w[kind]
                vt_med = t[kind][0]
                if (vw_rc, vw_h) != (ow_rc, ow_h):
                    print(f"     {kind:<4} WRONG ANSWER")
                    rows.append([orig.name, f"{orig.name}_{kind}", kind,
                                 "", "", "", "", "", "", f"{floor:.1f}", "wrong"])
                    continue
                total = (vw_med / ow_med - 1) * 100
                ob = max(ow_med - ot_med, 1e-9)
                vb = max(vw_med - vt_med, 1e-9)
                alone = (vb / ob - 1) * 100
                verdict = "under the noise floor" if abs(total) <= floor else "measured"
                rows.append([orig.name, f"{orig.name}_{kind}", kind,
                             f"{ow_med*1000:.2f}", f"{vw_med*1000:.2f}", f"{total:.1f}",
                             f"{ot_med*1000:.2f}", f"{vt_med*1000:.2f}", f"{alone:.1f}",
                             f"{floor:.1f}", verdict])
                mark = "" if abs(total) > floor else "  (under the noise floor)"
                print(f"     {kind:<4} {vw_med*1000:8.1f} ms  total {total:+7.1f}%   "
                      f"work alone {alone:+8.1f}%{mark}")

    out = pathlib.Path(args.out)
    with out.open("w") as fh:
        # Format and Arch are fixed: this runs the binary, so it only ever sees native
        # ELF on the measuring host. They are on the row because paper_table.py groups
        # by them and would otherwise put every measurement under "?".
        #
        # runtime_diff(%) is work_diff(%) under the name paper_table.py reads, for every row and not only those that cleared the noise floor. Leaving the quiet ones out was tried and is wrong: a median over the programs that slowed down measurably says how much those slowed down, not what obfuscation costs, and it read +106.5% for flattening where all twelve give +57.4%.
        fh.write("Original,Variant,Type,Format,Arch,work_orig_ms,work_variant_ms,"
                 "work_diff(%),runtime_diff(%),start_orig_ms,start_variant_ms,"
                 "work_minus_start_diff(%),noise_floor(%),verdict\n")
        for r in rows:
            fh.write(",".join(r[:3] + ["elf", "x86-64"] + r[3:6]
                              + [r[5]] + r[6:]) + "\n")
    print(f"\n{len(rows)} comparison(s) -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

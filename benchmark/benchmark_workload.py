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
    "head":      {"work": ["-n", "200000", "{lines}"],  "trivial": ["--version"]},
    "tail":      {"work": ["-n", "200000", "{lines}"],  "trivial": ["--version"]},
    "uniq":      {"work": ["{sorted}"],                 "trivial": ["--version"]},
    "du":        {"work": ["-s", "{tree}"],             "trivial": ["--version"]},
    "sed":       {"work": ["s/[aeiou]/_/g", "{lines}"], "trivial": ["--version"]},
}


def build_inputs(d: pathlib.Path) -> dict[str, str]:
    """Inputs big enough that the work outweighs the startup, and the same every run."""
    big = d / "big.bin"
    chunk = bytes(range(256)) * 64          # compressible, but not trivially so
    with big.open("wb") as fh:
        for i in range(1200):               # about 20 MB
            fh.write(chunk)
            fh.write(f"line {i} padding text for the line-oriented tools\n".encode())

    lines = d / "lines.csv"
    with lines.open("w") as fh:
        for i in range(400_000):
            fh.write(f"{(i * 7919) % 100000},alpha{i % 977},{i},beta{i % 113}\n")

    srt = d / "sorted.txt"
    with srt.open("w") as fh:
        for i in range(300_000):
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


def measure(exe: pathlib.Path, args: list[str], stdin_path: Optional[str],
            runs: int) -> Optional[tuple[float, float, int, str]]:
    """Median and interquartile spread over `runs`, after one untimed warm-up."""
    try:
        run_once(exe, args, stdin_path)
    except Exception:
        return None
    times, rc, digest = [], None, None
    for _ in range(runs):
        try:
            el, r, h = run_once(exe, args, stdin_path)
        except Exception:
            return None
        if rc is None:
            rc, digest = r, h
        elif r != rc or h != digest:
            return None                      # not reproducible: not a measurement
        times.append(el)
    times.sort()
    if len(times) >= 4:
        q = statistics.quantiles(times, n=4, method="inclusive")
        spread = q[2] - q[0]
    else:
        spread = times[-1] - times[0]
    return statistics.median(times), spread, rc, digest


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
            o_exe = under_its_own_name(orig, base, stage / "orig")
            ow = measure(o_exe, work, sin, args.runs)
            ot = measure(o_exe, triv, None, args.runs)
            if ow is None or ot is None:
                print(f"  {base:<10} the original could not be measured; skipped")
                continue
            print(f"  {base:<10} original {ow[0]*1000:8.1f} ms of work, "
                  f"{ot[0]*1000:6.1f} ms to start")

            for path, kind in variants:
                v_exe = under_its_own_name(path, base, stage / kind)
                vw = measure(v_exe, work, sin, args.runs)
                vt = measure(v_exe, triv, None, args.runs)
                if vw is None or vt is None:
                    print(f"     {kind:<4} did not reproduce the original's output")
                    rows.append([orig.name, path.name, kind, "", "", "", "", "", "", "differs"])
                    continue
                if vw[3] != ow[3] or vw[2] != ow[2]:
                    print(f"     {kind:<4} WRONG ANSWER")
                    rows.append([orig.name, path.name, kind, "", "", "", "", "", "", "wrong"])
                    continue
                # Startup is in both numbers, so the cost of the code itself is what is
                # left when it is taken out of each side.
                ob = max(ow[0] - ot[0], 1e-9)
                vb = max(vw[0] - vt[0], 1e-9)
                rows.append([orig.name, path.name, kind,
                             f"{ow[0]*1000:.2f}", f"{vw[0]*1000:.2f}",
                             f"{(vw[0]/ow[0]-1)*100:.1f}",
                             f"{ot[0]*1000:.2f}", f"{vt[0]*1000:.2f}",
                             f"{(vb/ob-1)*100:.1f}", "same"])
                print(f"     {kind:<4} {vw[0]*1000:8.1f} ms  "
                      f"total {(vw[0]/ow[0]-1)*100:+6.1f}%   "
                      f"work alone {(vb/ob-1)*100:+7.1f}%")

    out = pathlib.Path(args.out)
    with out.open("w") as fh:
        fh.write("Original,Variant,Type,work_orig_ms,work_variant_ms,work_diff(%),"
                 "start_orig_ms,start_variant_ms,work_minus_start_diff(%),answer\n")
        for r in rows:
            fh.write(",".join(r) + "\n")
    print(f"\n{len(rows)} comparison(s) -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

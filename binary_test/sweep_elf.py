#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""Run the ELF engine over a corpus and check the result two ways.

Structural verification and behavioural verification answer different
questions, and the ELF work has already produced defects only one of them
could see: a mis-sized displacement that every structural check passed and the
processor rejected, and a cold fragment that ran fine until something jumped
into the middle of it. So each binary is both re-run and re-read.

Behaviour is compared with the two copies under the SAME basename in different
directories, because a program that prints argv[0] -- grep does -- otherwise
reports a difference that is only its own name.

    python3 sweep_elf.py --tool ./ObfuGuard <binaries...>
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def obfuscate(tool: Path, src: Path, workdir: Path, engine: str) -> tuple[Path | None, str]:
    staged = workdir / src.name
    shutil.copy2(src, staged)
    staged.chmod(0o755)
    menu = "2" if engine == "junk" else "1"
    proc = subprocess.run([str(tool)], input=f"{menu}\n{staged}\n",
                          capture_output=True, text=True, timeout=600,
                          cwd=str(tool.parent))
    out = staged.with_name(staged.stem + f"_{engine}" + staged.suffix)
    if not out.is_file():
        line = next((l for l in proc.stdout.splitlines() + proc.stderr.splitlines()
                     if "failed" in l.lower() or "error" in l.lower()), "no output written")
        return None, line.strip()
    # The prompt is written without a newline, so the count shares a line
    # with it rather than starting one.
    word = "Relocated" if engine == "junk" else "Flattened"
    moved = next((l[l.index(word):] for l in proc.stdout.splitlines()
                  if word in l), "")
    return out, moved.strip()


def behaves_the_same(original: Path, obfuscated: Path, timeout: int) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        pa, pb = Path(a) / original.name, Path(b) / original.name
        shutil.copy2(original, pa); pa.chmod(0o755)
        shutil.copy2(obfuscated, pb); pb.chmod(0o755)

        def run(p: Path):
            try:
                r = subprocess.run([f"./{p.name}"], cwd=str(p.parent), stdin=subprocess.DEVNULL,
                                   capture_output=True, timeout=timeout)
                return r.returncode, r.stdout, r.stderr
            except subprocess.TimeoutExpired:
                return "timeout", b"", b""

        ra = run(pa)
        rb = run(pb)
    if ra[0] != rb[0]:
        return False, f"exit {ra[0]} -> {rb[0]}"
    if ra[1] != rb[1]:
        return False, "stdout differs"
    if ra[2] != rb[2]:
        return False, "stderr differs"
    return True, f"exit {ra[0]}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binaries", nargs="+")
    ap.add_argument("--tool", required=True)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--keep", default="")
    ap.add_argument("--engine", choices=("junk", "cff"), default="junk")
    args = ap.parse_args()

    tool = Path(args.tool).resolve()
    if not tool.is_file():
        print(f"no tool at {tool}")
        return 2
    verifier = HERE / "verify_elf.py"

    inputs = [Path(b).resolve() for b in args.binaries]
    workroot = Path(args.keep).resolve() if args.keep else None
    if workroot:
        workroot.mkdir(parents=True, exist_ok=True)

    failures = []
    skipped = 0
    print(f"{'binary':<22} {'moved':>7}  {'behaviour':<16} structural")
    with tempfile.TemporaryDirectory() as tmp:
        for src in inputs:
            workdir = workroot / src.name if workroot else Path(tmp) / src.name
            workdir.mkdir(parents=True, exist_ok=True)
            out, note = obfuscate(tool, src, workdir, args.engine)
            if out is None:
                skipped += 1
                print(f"{src.name:<22} {'-':>7}  {note[:40]}")
                continue
            moved = note.split()[1] if note[:9] in ("Relocated", "Flattened") else "?"

            ok_run, how = behaves_the_same(workdir / src.name, out, args.timeout)
            v = subprocess.run([sys.executable, str(verifier), str(workdir / src.name),
                                str(out), "--quiet"], capture_output=True, text=True)
            ok_struct = v.returncode == 0
            struct = "clean" if ok_struct else v.stdout.strip().splitlines()[-1]
            print(f"{src.name:<22} {moved:>7}  {('same' if ok_run else how):<16} {struct}")
            if not ok_run or not ok_struct:
                failures.append((src.name, how if not ok_run else struct))

    print(f"\n{len(inputs)} binaries, {skipped} with nothing eligible, {len(failures)} failing.")
    for name, why in failures[:20]:
        print(f"  {name}: {why}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

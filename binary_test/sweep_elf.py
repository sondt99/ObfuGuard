#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Run the ELF engine over a corpus and check the result two ways.

Structural verification and behavioural verification answer different
questions, and the ELF work has already produced defects only one of them
could see: a mis-sized displacement that every structural check passed and the
processor rejected, and a cold fragment that ran fine until something jumped
into the middle of it. So each binary is both re-run and re-read.

Behaviour is compared with the two copies under the SAME basename in different
directories, because a program that prints argv[0] -- grep does -- otherwise
reports a difference that is only its own name.

    python3 sweep_elf.py --tool ./ObfuGuard --engine both --jobs 4 <binaries...>
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent

# How much a program may print before the sweep stops listening to it. devnag, a Devanagari preprocessor for TeX, prompts "input file: " forever when its standard input is already at end of file: two and a half gigabytes in five seconds on this machine. Captured into memory, as subprocess.run captures by default, that is what killed two sweeps at the same program, taking everything measured so far with it. No program here prints a sixteenth of this much when it is run with no arguments.
FLOOD = 16 << 20


def obfuscate(tool: Path, src: Path, workdir: Path, engine: str) -> tuple[Path | None, str]:
    staged = workdir / src.name
    shutil.copy2(src, staged)
    staged.chmod(0o755)
    option = "--junk" if engine == "junk" else "--cff"
    proc = subprocess.run([str(tool), option, str(staged)], input="",
                          capture_output=True, text=True, timeout=600,
                          cwd=str(tool.parent))
    out = staged.with_name(staged.stem + f"_{engine}" + staged.suffix)
    if not out.is_file():
        line = next((l for l in proc.stdout.splitlines() + proc.stderr.splitlines()
                     if "failed" in l.lower() or "error" in l.lower()), "no output written")
        return None, line.strip()
    # The prompt is written without a newline, so the count shares a line with it rather than starting one.
    word = "Relocated" if engine == "junk" else "Flattened"
    moved = next((l[l.index(word):] for l in proc.stdout.splitlines()
                  if word in l), "")
    return out, moved.strip()


def behaves_the_same(original: Path, obfuscated: Path, timeout: int) -> tuple[bool | None, str]:
    """Run both and say whether they agree, or None when the question cannot be asked.

    The original is run twice first, and a program that does not agree with itself is not evidence either way. Over 350 programs out of this machine's /usr/bin, fourteen are like that: mcookie prints a random number, lsclocks prints a clock, free prints how much memory is in use, and sensors, pidstat, coresched, lshw, filan, alsabat, faked-tcp, speech-dispatcher and gnome-shell each report whatever the machine is doing at the time. Without this they are fourteen failures in a sweep where nothing is wrong, and a real one would be lost among them.

    The second of those two runs is of a copy padded out to the obfuscated file's length, because growing the file is the one difference the engine cannot avoid making, and a program that reads its own size or its directory's -- gnudu is the one here, a disk usage tool -- would otherwise be reported as broken by it.
    """
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b, \
            tempfile.TemporaryDirectory() as c:
        pa, pb = Path(a) / original.name, Path(b) / original.name
        padded = Path(c) / original.name
        shutil.copy2(original, pa); pa.chmod(0o755)
        shutil.copy2(obfuscated, pb); pb.chmod(0o755)
        shutil.copy2(original, padded); padded.chmod(0o755)
        grew = obfuscated.stat().st_size - original.stat().st_size
        if grew > 0:
            with padded.open("ab") as fh:
                fh.write(b"\0" * grew)

        def run(p: Path):
            """Run it, keeping what it prints on disk and giving up on one that will not stop printing."""
            with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
                proc = subprocess.Popen([f"./{p.name}"], cwd=str(p.parent),
                                        stdin=subprocess.DEVNULL, stdout=out, stderr=err)
                deadline = time.monotonic() + timeout
                while proc.poll() is None:
                    time.sleep(0.02)
                    said = os.fstat(out.fileno()).st_size + os.fstat(err.fileno()).st_size
                    if said > FLOOD or time.monotonic() > deadline:
                        why = "floods" if said > FLOOD else "timeout"
                        proc.kill()
                        proc.wait()
                        return why, b"", b""
                out.seek(0)
                err.seek(0)
                return proc.returncode, out.read(), err.read()

        ra = run(pa)
        if ra[0] == "timeout":
            return None, "the original times out"
        if ra[0] == "floods":
            return None, "the original never stops printing"
        if ra != run(padded):
            return None, "the original varies"
        rb = run(pb)
        if ra != rb and any(ra != run(pa) for _ in range(3)):
            # Two runs that agree are not proof that a third will. fastfetch prints how long the machine has been up, lshw what it is doing, gnudf how much room is left on the disk: each of those stays put for a second or two and then moves, so the two reference runs above can agree and the run after them disagree with both. Before an output is called wrong the original is asked three more times, after it rather than before it, and the first disagreement is enough.
            return None, "the original varies"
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
    ap.add_argument("--engine", choices=("junk", "cff", "both"), default="junk", help="both: each on its own, not one after the other")
    ap.add_argument("--jobs", type=int, default=1, help="how many to have in hand at a time")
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
    skipped = unstable = 0
    engines = ("junk", "cff") if args.engine == "both" else (args.engine,)
    work = [(src, engine) for src in inputs for engine in engines]

    def one(src: Path, engine: str, root: Path):
        """The line to print about one binary, and what to count it as."""
        workdir = root / f"{src.name}-{engine}"
        workdir.mkdir(parents=True, exist_ok=True)
        out, note = obfuscate(tool, src, workdir, engine)
        if out is None:
            return f"{src.name:<22} {engine:<6} {'-':>7}  {note[:40]}", "skipped", ""
        moved = note.split()[1] if note[:9] in ("Relocated", "Flattened") else "?"
        ok_run, how = behaves_the_same(workdir / src.name, out, args.timeout)
        v = subprocess.run([sys.executable, str(verifier), str(workdir / src.name), str(out), "--quiet"], capture_output=True, text=True)
        struct = "clean" if v.returncode == 0 else v.stdout.strip().splitlines()[-1]
        line = f"{src.name:<22} {engine:<6} {moved:>7}  {'same' if ok_run else how:<16} {struct}"
        if ok_run is False or v.returncode:
            return line, "failing", how if ok_run is False else struct
        return line, "unstable" if ok_run is None else "", ""

    print(f"{'binary':<22} {'engine':<6} {'taken':>7}  {'behaviour':<16} structural")
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(args.jobs) as pool:
        for (src, engine), (line, kind, why) in zip(work, pool.map(lambda w: one(*w, workroot or Path(tmp)), work)):
            print(line, flush=True)
            skipped += kind == "skipped"
            unstable += kind == "unstable"
            if kind == "failing":
                failures.append((f"{src.name} {engine}", why))

    varies = f", {unstable} the question cannot be asked of" if unstable else ""
    print(f"\n{len(inputs)} binaries through {' and '.join(engines)}, {skipped} with nothing eligible{varies}, "
          f"{len(failures)} failing.")
    for name, why in failures[:20]:
        print(f"  {name}: {why}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

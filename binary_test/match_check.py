#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""Differential check: original vs CFF vs junk obfuscated binary.

Oracle: exit code + stdout + stderr, over *every* input in the program's
`inputs/` directory (falling back to the shared `input.txt`). Missing variants
are SKIPPED, not failed.

A single canned input only proves the one path it happens to walk. Obfuscation
bugs concentrate in code a smoke test never reaches -- exception unwinding,
error branches, rarely-taken switch arms -- so running several inputs and
watching stderr and the exit code materially widens the oracle.

Windows crash codes (access violation, stack buffer overrun, ...) are reported
by name, because a crashed variant and a variant that merely printed something
different are very different failures.
"""

import argparse
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
SHARED_INPUT = SCRIPT_DIR / "input.txt"

# Programs whose stdout legitimately varies between runs.
NONDETERMINISTIC = {
    "flip_coin",
    "roll_dice",
    "random_color",
}

# NTSTATUS values surfaced as process exit codes on Windows.
CRASH_CODES = {
    0xC0000005: "ACCESS_VIOLATION",
    0xC0000006: "IN_PAGE_ERROR",
    0xC000001D: "ILLEGAL_INSTRUCTION",
    0xC0000025: "NONCONTINUABLE_EXCEPTION",
    0xC0000026: "INVALID_DISPOSITION",
    0xC000008C: "ARRAY_BOUNDS_EXCEEDED",
    0xC0000094: "INTEGER_DIVIDE_BY_ZERO",
    0xC0000096: "PRIVILEGED_INSTRUCTION",
    0xC00000FD: "STACK_OVERFLOW",
    0xC0000374: "HEAP_CORRUPTION",
    0xC0000409: "STACK_BUFFER_OVERRUN",
    0xC0000417: "INVALID_CRT_PARAMETER",
}

TIMEOUT_SECONDS = 10


def describe_exit(code: int) -> str:
    """Render an exit code, naming it when it is a known Windows crash."""
    unsigned = code & 0xFFFFFFFF
    name = CRASH_CODES.get(unsigned)
    if name:
        return f"{code} (0x{unsigned:08X} {name})"
    return str(code)


def is_crash(code: int) -> bool:
    return (code & 0xFFFFFFFF) in CRASH_CODES


class RunResult:
    __slots__ = ("ok", "code", "stdout", "stderr", "tag")

    def __init__(self, ok, code=-1, stdout="", stderr="", tag=""):
        self.ok = ok
        self.code = code
        self.stdout = stdout
        self.stderr = stderr
        self.tag = tag


def run_binary(exe_path: Path, stdin_data: bytes) -> RunResult:
    try:
        proc = subprocess.run(
            [str(exe_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=TIMEOUT_SECONDS,
            input=stdin_data,
        )
    except subprocess.TimeoutExpired:
        return RunResult(False, tag="TIMEOUT")
    except OSError as e:
        return RunResult(False, tag=f"ERROR:{e}")

    return RunResult(
        True,
        code=proc.returncode,
        stdout=proc.stdout.decode(errors="ignore").strip(),
        stderr=proc.stderr.decode(errors="ignore").strip(),
    )


def inputs_for(folder: Path):
    """Yield (label, bytes) for every input this program should be run with."""
    input_dir = folder / "inputs"
    if input_dir.is_dir():
        files = sorted(input_dir.glob("*.txt"))
        if files:
            for f in files:
                yield f.name, f.read_bytes()
            return
    if SHARED_INPUT.is_file():
        yield SHARED_INPUT.name, SHARED_INPUT.read_bytes()
    else:
        yield "<empty>", b""


def compare_variant(label, variant_path, cases, stem, verbose):
    """Returns 'ok' | 'nd' | 'fail' | 'skip' for one obfuscated variant."""
    if not variant_path.is_file():
        print(f"  [-] {label}: missing (skip)")
        return "skip"

    nondeterministic = stem in NONDETERMINISTIC

    for input_label, data, base in cases:
        got = run_binary(variant_path, data)
        if not got.ok:
            print(f"  [!] {label} [{input_label}]: {got.tag}")
            return "fail"

        if got.code != base.code:
            detail = ""
            if is_crash(got.code):
                detail = "  <-- crashed"
            print(f"  [!] {label} [{input_label}]: exit {describe_exit(got.code)} "
                  f"!= original {describe_exit(base.code)}{detail}")
            return "fail"

        if nondeterministic:
            continue

        if got.stdout != base.stdout:
            print(f"  [!] {label} [{input_label}]: stdout mismatch")
            if verbose:
                print(f"        original: {base.stdout[:200]!r}")
                print(f"        variant : {got.stdout[:200]!r}")
            return "fail"

        if got.stderr != base.stderr:
            print(f"  [!] {label} [{input_label}]: stderr mismatch")
            if verbose:
                print(f"        original: {base.stderr[:200]!r}")
                print(f"        variant : {got.stderr[:200]!r}")
            return "fail"

    if nondeterministic:
        print(f"  [~] {label}: nondeterministic — exit codes match on {len(cases)} input(s)")
        return "nd"

    print(f"  [OK] {label}: exit+stdout+stderr match on {len(cases)} input(s)")
    return "ok"


def check_program(original: Path, cff: Path, junk: Path, verbose: bool):
    stem = original.stem
    print(f"\n[+] Checking: {original.name}")

    # Establish the baseline for every input first.
    cases = []
    for input_label, data in inputs_for(original.parent):
        base = run_binary(original, data)
        if not base.ok:
            print(f"  [!] original [{input_label}] failed: {base.tag}")
            return "fail"
        if is_crash(base.code):
            print(f"  [!] original [{input_label}] crashed: {describe_exit(base.code)}")
            return "fail"
        cases.append((input_label, data, base))

    results = [compare_variant(label, path, cases, stem, verbose)
               for label, path in (("cff", cff), ("junk", junk))]

    if all(r == "skip" for r in results):
        return "skip"
    if any(r == "fail" for r in results):
        return "fail"
    if any(r == "nd" for r in results):
        return "nd"
    return "ok"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="show the differing output on a mismatch")
    ap.add_argument("--corpus", default="",
                    help="directory of <name>/<name>.exe to scan instead of binary_test/")
    ap.add_argument("--with-source", action="store_true", help="only test folders holding <name>/<name>.cpp, i.e. the ones build_tests.ps1 can rebuild. Use this in CI so the gate never runs against committed artifacts from an older build.")
    args = ap.parse_args()

    root = Path(args.corpus).resolve() if args.corpus else SCRIPT_DIR
    print(f"Test root: {root}")
    print(f"Shared input: {SHARED_INPUT} "
          f"({'found' if SHARED_INPUT.is_file() else 'missing'})")

    same, diff, skipped, nd_ok = [], [], [], []

    for folder in sorted(p for p in root.iterdir() if p.is_dir()):
        if args.with_source and not (folder / f"{folder.name}.cpp").is_file():
            continue
        candidates = [
            p for p in folder.glob("*.exe")
            if not p.name.endswith((".cff.exe", ".junk.exe"))
        ]
        if not candidates:
            continue

        preferred = folder / f"{folder.name}.exe"
        original = preferred if preferred.is_file() else candidates[0]
        stem = original.stem
        cff = folder / f"{stem}.cff.exe"
        junk = folder / f"{stem}.junk.exe"

        if not cff.is_file() and not junk.is_file():
            skipped.append(original.name)
            continue

        verdict = check_program(original, cff, junk, args.verbose)
        if verdict == "fail":
            diff.append(original.name)
        elif verdict == "skip":
            skipped.append(original.name)
        else:
            same.append(original.name)
            if verdict == "nd":
                nd_ok.append(original.name)

    if not (same or diff or skipped):
        print("\n[!] No test folder matched the selection; nothing was compared.")
        return 1

    print("\n========== SUMMARY ==========")
    print(f"[+] Match    : {len(same)}")
    print(f"[!] Mismatch : {len(diff)}")
    print(f"[-] Skipped  : {len(skipped)} (no obfuscated variants)")
    if nd_ok:
        print(f"[~] Nondet OK: {len(nd_ok)}")
    if diff:
        print("Mismatched files:")
        for name in diff:
            print(f"  - {name}")

    return 0 if not diff else 1


if __name__ == "__main__":
    sys.exit(main())

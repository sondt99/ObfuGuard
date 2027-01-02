#!/usr/bin/env python3
"""Automated ObfuGuard runner for all binaries under binary_test/."""

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

# Resolve repo-relative paths (override with OBFUGUARD_EXE env var)
SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_EXE = REPO_ROOT / "build" / "Release" / "ObfuGuard.exe"
obfuguard_path = Path(os.environ.get("OBFUGUARD_EXE", str(DEFAULT_EXE)))
root_dir = SCRIPT_DIR

success_count = 0
fail_count = 0
failed_files = []


def run_obfuscation(option: str, target: Path, answer: str = ""):
    try:
        if not obfuguard_path.is_file():
            raise FileNotFoundError(f"ObfuGuard executable not found: {obfuguard_path}")

        process = subprocess.run(
            [str(obfuguard_path), option, str(target)],
            input=answer.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
            cwd=str(obfuguard_path.parent),
        )
        output = process.stdout.decode(errors="ignore")
        if process.returncode != 0:
            err = process.stderr.decode(errors="ignore")
            raise RuntimeError(f"Process returned non-zero exit code: {err or output}")

        # Surface the safety-gate report. auto_test.py captured the tool's stdout and printed only the output path, so "Safety gates (junk): N of M function(s) remain" and every per-function skip reason were discarded -- which is exactly the information needed when the gates let something through and the result crashes.
        for line in output.splitlines():
            stripped = line.strip()
            if (stripped.startswith("Safety gates")
                    or stripped.startswith("- ")
                    or stripped.startswith("note:")
                    or stripped.startswith("skip ")
                    or "Skipped " in stripped):
                print(f"    | {stripped}")

        match = re.search(r"Output saved to:\s*(.*\.exe)", output)
        return match.group(1) if match else "[!] Output path not found."

    except Exception as e:
        return f"[!] Error: {str(e)}"


def process_binary(binary_path: Path):
    global success_count, fail_count, failed_files

    print(f"\n[+] Processing: {binary_path.name}")

    # Control Flow Flattening
    cff_output = run_obfuscation("--cff", binary_path)
    if "Error" in cff_output or cff_output.startswith("[!]"):
        print(f"  [-] CFF Failed: {cff_output}")
        fail_count += 1
        failed_files.append(binary_path.name)
        return

    print(f"  [CFF] Output: {cff_output}")

    # Junk Code Injection (auto mode)
    junk_output = run_obfuscation("--junk", binary_path, "1\n")
    if "Error" in junk_output or junk_output.startswith("[!]"):
        print(f"  [-] Junk Code Injection Failed: {junk_output}")
        fail_count += 1
        failed_files.append(binary_path.name)
        return

    print(f"  [JUNK] Output: {junk_output}")
    success_count += 1


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--only", nargs="+", metavar="NAME",
                    help="obfuscate only these test folders")
    ap.add_argument("--corpus", default="",
                    help="directory of <name>/<name>.exe to drive instead of binary_test/")
    ap.add_argument("--with-source", action="store_true",
                    help="obfuscate only folders holding <name>/<name>.cpp, i.e. the "
                         "ones build_tests.ps1 can rebuild. Use this in CI so the "
                         "gates never run against committed artifacts from an older "
                         "build, which they cannot reproduce and which always fail.")
    args = ap.parse_args()

    print(f"ObfuGuard: {obfuguard_path}")
    global root_dir
    if args.corpus:
        root_dir = Path(args.corpus).resolve()
    print(f"Test root: {root_dir}")

    if not obfuguard_path.is_file():
        print(f"[!] ObfuGuard executable not found: {obfuguard_path}")
        print("    Set OBFUGUARD_EXE or build build/Release/ObfuGuard.exe")
        return 1

    selected = 0
    for folder in sorted(root_dir.iterdir()):
        if not folder.is_dir():
            continue
        if args.only and folder.name not in args.only:
            continue
        if args.with_source and not (folder / f"{folder.name}.cpp").is_file():
            continue
        selected += 1

        pdb_files = list(folder.glob("*.pdb"))
        if not pdb_files:
            print(f"[!] No .pdb file found in {folder.name}, skipping.")
            continue

        for pdb_file in pdb_files:
            exe_name = pdb_file.stem + ".exe"
            exe_path = folder / exe_name
            if exe_path.exists():
                process_binary(exe_path)
            else:
                print(f"[!] .exe not found for {pdb_file.name} in {folder.name}, skipping.")

    if selected == 0:
        print("\n[!] No test folder matched the selection; nothing was obfuscated.")
        return 1

    print("\n========== SUMMARY ==========")
    print(f"[+] Success count : {success_count}")
    print(f"[+] Failed count  : {fail_count}")
    if failed_files:
        print("[!] Failed files :")
        for file in failed_files:
            print(f"    - {file}")

    return 0 if fail_count == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

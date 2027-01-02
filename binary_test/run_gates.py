#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Run every gate in binary_test, and refuse to run only some of them.

This exists because of a commit that broke the Windows build. A gate said exactly what was wrong -- "elf/elf_arm32_cff.cpp is built by CMake and not by MSVC: it will link on Linux and fail on Windows" -- and had said so for two days, having been added the first time that mistake was made. The commit went out anyway, because thirteen gates were run by hand and that was not one of them. Five red CI runs followed, all of them the same unresolved external. That particular gate is gone now, along with the second source list it compared against, but the lesson it was bought with is the reason nothing here is run by hand.

So the list is not typed here. Every selftest_*.py and sweep_*.py in this directory is discovered, and a file that is not in HOW_TO_RUN below stops the run rather than being skipped quietly: adding a gate forces a line here, and that line is the only place its arguments live.

A gate that cannot run on this machine -- no cross-compiler, no qemu -- says so and does not count as a failure, the same way each gate does when run alone. What counts as a failure is a gate that ran and said no.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent


def how_to_run(tool: pathlib.Path, args: argparse.Namespace) -> dict[str, list[str]]:
    """Every gate, and the arguments it takes. A gate missing from this map stops the run."""
    # The two long ones are told how many things to do at once. Four is what a hosted runner has.
    hands = min(4, os.cpu_count() or 1)
    cross: list[str] = []
    if args.arm32_compiler:
        cross = ["--compiler", args.arm32_compiler, "--sysroot", args.arm32_sysroot]
    # One clang does for both: it is told what to build for.
    clang = ["--clang", args.arm64_clang] if args.arm64_clang else []
    # An unpacked Android system and the NDK's clang, neither of which a gate can download for itself: without them the bionic gate says so and does not run. docs/testing.md has the steps.
    android: list[str] = []
    if args.android_root:
        android = ["--root", args.android_root]
        if args.android_cc:
            android += ["--cc", args.android_cc]
    a64: list[str] = []
    if args.arm64_sysroot:
        a64 = ["--sysroot", args.arm64_sysroot]
        if args.arm64_linker:
            a64 += ["--linker", args.arm64_linker]
        if args.arm64_cxx_include:
            a64 += ["--cxx-include", args.arm64_cxx_include]
        # The one compiler in this map that was not configurable. Its gate needs clang because gcc cannot emit an sdata8 handler pointer at any optimisation level, and a host with clang only under a version suffix, or unpacked somewhere rather than installed, was a host where this gate skipped while the other five ran.
        if args.arm64_clang:
            a64 += ["--clang", args.arm64_clang]
    # A 32-bit C++ toolchain with exceptions, which is a different thing from the 32-bit assembler the other two i386 gates need and which far fewer hosts have. The gate reads them out of the environment itself, so these only have to be put there.
    if args.i686_cxx:
        os.environ["OBFUGUARD_I686_CXX"] = args.i686_cxx
    if args.i686_sysroot:
        os.environ["OBFUGUARD_I686_SYSROOT"] = args.i686_sysroot
    if args.mipsel_cxx:
        os.environ["OBFUGUARD_MIPSEL_CXX"] = args.mipsel_cxx
    if args.mipsel_sysroot:
        os.environ["OBFUGUARD_MIPSEL_SYSROOT"] = args.mipsel_sysroot

    return {
        # The tool as a positional argument.
        "selftest_arm32_constants.py": [str(tool)],
        "selftest_arm32_run.py": [str(tool)],
        "selftest_arm32_synthetic.py": [str(tool)],
        "selftest_cff_prologue_call.py": [str(tool)],
        "selftest_determinism.py": [str(tool)],
        "selftest_elf_reject.py": [str(tool)],
        "selftest_elf_unwind.py": [str(tool)],
        "selftest_i386_cff.py": [str(tool)],
        "selftest_i386_pic.py": [str(tool)],
        "selftest_mips_cff.py": [str(tool)],
        "selftest_mips_synthetic.py": [str(tool)],
        "selftest_pe_branches.py": [str(tool)],
        "selftest_pe_duplicates.py": [str(tool)],
        "selftest_pe_frame.py": [str(tool)],
        "selftest_pe_inbound.py": [str(tool)],
        "selftest_pe_junk_body.py": [str(tool)],
        "selftest_pe_junk_names.py": [str(tool)],
        "selftest_pe_reject.py": [str(tool)],
        # The tool behind --tool.
        "selftest_arm32_calls.py": ["--tool", str(tool),
                                    "--verifier-python", args.python] + cross,
        "selftest_arm32_cold_entry.py": ["--tool", str(tool),
                                         "--verifier-python", args.python] + cross,
        # The same for both 32-bit ARM engines, with every shape in both instruction sets.
        "selftest_arm32_shapes.py": ["--tool", str(tool)] + cross,
        "selftest_arm32_neighbours.py": ["--tool", str(tool),
                                         "--verifier-python", args.python] + cross,
        "selftest_arm64_sdata8.py": ["--tool", str(tool),
                                     "--verifier-python", args.python] + a64,
        "selftest_android_bionic.py": ["--tool", str(tool)] + android,
        "selftest_elf_aarch64.py": ["--tool", str(tool)],
        # The shapes a compiler only writes now and then, each of which has to be taken apart and still run, and the damage its reader has to notice.
        "selftest_arm64_cff.py": ["--tool", str(tool)],
        "selftest_elf_chained.py": ["--tool", str(tool), "--verifier-python", args.python],
        "selftest_elf_jumptable.py": ["--tool", str(tool)],
        "selftest_elf_opaque_state.py": ["--tool", str(tool)],
        "selftest_obfuscate_both.py": ["--tool", str(tool)],
        # Skips itself unless OG_VM_VMX, OG_VM_USER and OG_VM_PASS name a Windows guest: the two shapes it covers, a program whose work is in its DLLs and a program with a window, cannot be checked by comparing console output and cannot be checked under Wine either.
        "selftest_windows_cases.py": ["--tool", str(tool)],
        "selftest_elf_scan.py": ["--tool", str(tool), "--verifier-python", args.python],
        "selftest_elf_redzone.py": ["--tool", str(tool), "--verifier-python", args.python],
        "selftest_elf_shared.py": ["--tool", str(tool)],
        "sweep_aarch64.py": ["--tool", str(tool), "--count", str(args.sweep_count)],
        "sweep_arm32.py": ["--tool", str(tool), "--count", str(args.sweep_count), "--jobs", str(hands), "--verifier-python", args.python] + cross + clang,
        # These two take binaries rather than a count. sweep_seeds.py gets the same PE sample CI gives it: it re-runs the obfuscator under many seeds, and the point is the seed space, not the breadth of the corpus.
        "sweep_elf.py": ["--tool", str(tool), "--jobs", str(hands), "--engine", "both"] + args.elf_corpus,
        # Libraries rather than programs, because a library is loaded and called instead of run, and until this gate existed nothing checked that an obfuscated one still answers.
        "sweep_libraries.py": ["--tool", str(tool)] + args.library_corpus,
        "sweep_seeds.py": ["--tool", str(tool), "--seeds", str(args.seed_count),
                           "--inputs"] + args.seed_inputs,
        # No tool: these read the repository, or build what they need themselves.
        "selftest_workflow_yaml.py": [],
        # Reads no image and builds nothing: it emits DWARF CFI for compact unwind encodings and has pyelftools read it back, so it needs neither the tool nor a Mach-O corpus.
        "selftest_macho_cfi.py": [],
        # Builds the Mach-O it works on, so like the one above it needs no image and no corpus.
        "selftest_macho_segment.py": [],
        # Builds an aarch64 program and runs it under qemu, so it says so and skips where there is no cross compiler.
        "selftest_macho_dynamic.py": [],
        # Needs llvm-objdump and a Mach-O, so it skips everywhere but the macOS job, which passes it images.
        "selftest_macho_objdump.py": [],
        # Builds an arm64 image, puts it through the Mach-O engine, checks every relocated
        # instruction, and then breaks the result four ways to confirm the check fails when it
        # should. No image and no corpus, so unlike the gate above it runs on all three hosts.
        "selftest_macho_junk.py": ["--self-test"],
        # The flattener's gate, built the same way and on the same image: it flattens two
        # bodies, checks every block against the original through the disassembler, and then
        # breaks the dispatcher three ways to confirm the check notices.
        "selftest_macho_cff.py": ["--self-test"],
        # Both engines over one image, checked by each engine's own checker in turn.
        "selftest_macho_obf.py": ["--self-test"],
        # The unwind table both engines write, looked up the way libunwind does.
        "selftest_macho_unwind.py": ["--self-test"],
        # Applies both Mach-O engines to an aarch64 Linux program and runs it under qemu, so it skips where there is no cross compiler or no qemu.
        "selftest_macho_engines_run.py": [],
        "selftest_verify_pe.py": [],
        "selftest_terminal_games.py": ["--build"],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("tool", help="the built ObfuGuard binary")
    ap.add_argument("--python", default=sys.executable,
                    help="an interpreter with pyelftools, capstone and keystone")
    ap.add_argument("--sweep-count", type=int, default=40)
    ap.add_argument("--seed-count", type=int, default=8)
    ap.add_argument("--arm32-compiler", default=os.environ.get("OBFUGUARD_ARM32_CXX", ""),
                    help="arm-*-g++, if one is not on PATH under its usual name")
    ap.add_argument("--arm32-sysroot", default=os.environ.get("OBFUGUARD_ARM32_SYSROOT", ""),
                    help="the sysroot that goes with it, for qemu-arm")
    ap.add_argument("--arm64-sysroot", default=os.environ.get("OBFUGUARD_ARM64_SYSROOT", ""),
                    help="aarch64 sysroot, for the clang-built unwinding gate")
    ap.add_argument("--arm64-linker", default=os.environ.get("OBFUGUARD_ARM64_LD", ""),
                    help="the aarch64 g++ that links what clang compiles")
    ap.add_argument("--i686-cxx", default=os.environ.get("OBFUGUARD_I686_CXX", ""),
                    help="a C++ compiler that can build a 32-bit image with exceptions, for the "
                         "gate that throws one through a flattened body")
    ap.add_argument("--i686-sysroot", default=os.environ.get("OBFUGUARD_I686_SYSROOT", ""),
                    help="the sysroot that compiler's output needs to run")
    ap.add_argument("--mipsel-cxx", default=os.environ.get("OBFUGUARD_MIPSEL_CXX", ""),
                    help="a C++ compiler for little-endian MIPS, for the same gate; its output "
                         "runs under qemu-mipsel")
    ap.add_argument("--mipsel-sysroot", default=os.environ.get("OBFUGUARD_MIPSEL_SYSROOT", ""),
                    help="the sysroot that compiler's output needs to run")
    ap.add_argument("--arm64-clang", default=os.environ.get("OBFUGUARD_ARM64_CLANG", ""),
                    help="the clang that compiles the sdata8 gate's program and most of the 32-bit ARM sweep")
    ap.add_argument("--arm64-cxx-include", default=os.environ.get("OBFUGUARD_ARM64_INC", ""),
                    help="libstdc++ headers for that sysroot, if clang cannot find them")
    ap.add_argument("--android-root", default=os.environ.get("OBFUGUARD_ANDROID_ROOT", ""),
                    help="an unpacked Android system, for loading with bionic itself")
    ap.add_argument("--android-cc", default=os.environ.get("OBFUGUARD_ANDROID_CC", ""),
                    help="the NDK's aarch64 clang, if it is not on PATH")
    ap.add_argument("--elf-corpus", nargs="*", default=None,
                    help="ELF binaries for sweep_elf.py (default: a few from /usr/bin)")
    ap.add_argument("--library-corpus", nargs="*", default=None,
                    help="shared libraries for sweep_libraries.py (default: a few from the system)")
    ap.add_argument("--seed-inputs", nargs="*", default=None,
                    help="binaries for sweep_seeds.py (default: the PE sample CI uses)")
    ap.add_argument("--only", default="", help="substring: run just the gates matching it")
    # On a developer machine a gate that finds no cross compiler says so and that is the honest answer. On a machine built to have every toolchain it is not an answer at all, it is the gate quietly not running, which is how a green CI can mean less than it looks. The steps this replaced each carried their own shell guard turning that skip into an error; this is the same guard, once.
    ap.add_argument("--require-all", action="store_true",
                    help="a gate that could not run here is a failure, except those named by --may-skip")
    ap.add_argument("--may-skip", nargs="*", default=[],
                    help="gate file names allowed to say they cannot run under --require-all")
    args = ap.parse_args()

    if args.elf_corpus is None:
        # Told apart by what they are and not by what they are called: where coreutils is one program under a hundred names, echo, head, wc and sort are the same eleven megabytes four times, and that was seven minutes of CI.
        files = {(q.stat().st_dev, q.stat().st_ino): str(q) for q in map(pathlib.Path, ("/usr/bin/sort", "/usr/bin/true", "/usr/bin/grep", "/usr/bin/sed", "/usr/bin/find", "/usr/bin/diff", "/usr/bin/tar")) if q.is_file()}
        args.elf_corpus = list(files.values())
    if args.library_corpus is None:
        # Small, present on any Linux, and between them a compressor, another compressor and a parser. Globbed because the soname carries a version, and resolved because the versioned name and the one beside it are usually the same file, which would otherwise be swept twice.
        seen: dict[str, str] = {}
        for pattern in ("libz.so.1*", "libbz2.so.1*", "libexpat.so.1*"):
            for q in sorted(pathlib.Path("/usr/lib/x86_64-linux-gnu").glob(pattern)):
                if q.is_file():
                    seen.setdefault(str(q.resolve()), str(q))
        args.library_corpus = list(seen.values())
    if args.seed_inputs is None:
        args.seed_inputs = [str(ROOT / "binary_exeption" / "test_no_pdb.exe")]

    tool = pathlib.Path(args.tool).resolve()
    if not tool.is_file():
        print(f"no such tool: {tool}")
        return 1
    if args.arm32_compiler and not args.arm32_sysroot:
        print("--arm32-compiler needs --arm32-sysroot, or qemu-arm cannot run what it builds")
        return 1

    known = how_to_run(tool, args)
    found = sorted(p.name for p in HERE.glob("selftest_*.py")) + \
        sorted(p.name for p in HERE.glob("sweep_*.py"))

    missing = [n for n in found if n not in known]
    if missing:
        print("these gates are in binary_test and not in run_gates.py, so this run would "
              "have been a subset:")
        for n in missing:
            print(f"  {n}")
        print("add each one to HOW_TO_RUN with the arguments it takes")
        return 1

    names = [n for n in found if args.only in n]
    if not names:
        print(f"nothing matches --only {args.only!r}")
        return 1

    failed: list[str] = []
    skipped: list[str] = []
    for name in names:
        print(f"  {name:<34} ", end="", flush=True)
        began = time.monotonic()
        got = subprocess.run([args.python, "-I", str(HERE / name)] + known[name],
                             capture_output=True, text=True, cwd=str(ROOT))
        took = time.monotonic() - began
        out = (got.stdout + got.stderr).strip()
        if got.returncode == 0:
            # A gate that found no toolchain reports it and passes; that is not evidence, and it is counted apart from the ones that are.
            if "skipped:" in out:
                skipped.append(name)
                print(f"skipped  {out.splitlines()[-1][:60]}")
            else:
                print(f"ok       {took:5.1f}s")
        elif got.returncode == 2:
            # The other way a gate says it could not run. Several say it this way rather than with the word, and counting that as a failure turns a missing keystone or a missing qemu into a red suite that reports nothing about the code.
            skipped.append(name)
            print(f"skipped  {(out.splitlines() or [''])[-1][:60]}")
        else:
            failed.append(name)
            print(f"FAILED   {took:5.1f}s")
            for line in out.splitlines()[-6:]:
                print(f"      {line[:150]}")

    print(f"\n  {len(names) - len(failed) - len(skipped)} ran and passed, "
          f"{len(skipped)} could not run here, {len(failed)} failed")
    if skipped:
        print(f"  not run: {', '.join(skipped)}")
    if args.require_all:
        unexpected = [n for n in skipped if n not in args.may_skip]
        if unexpected:
            print("\n  --require-all: this machine was given what these need, so a skip is a fault rather than an answer:")
            for n in unexpected:
                print(f"    {n}")
            return 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

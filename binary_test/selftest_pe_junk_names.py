#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""The section the junk engine adds must be named after nothing, and after nothing that is already there.

Each relocated body used to get a section named after it: the first four characters of the function and a number, so `DecryptPayload` left `.Decr12` in the section table of the one mode whose purpose is to make a body harder to find. The number made the names unique among themselves and not within the image. The engine then looked its section up by name, so an input that already had one of that name was handed the bodies instead of the new section, over whatever it held.

  names       come from a fixed list, for any program
  a taken name   is stepped over, and the section that has it keeps its bytes
  a second pass  over the tool's own output gets a name of its own, and what comes out still answers
  symbols     change nothing: the same binary with its PDB and without it gets the same section table

The last needs a PDB, and only the Windows build reads one. Give it the corpus: every binary_test/<name>/<name>.exe that has its .pdb beside it is used, or the ones named with --with-pdb. On Linux that question is answered with a note.

Run:  python3 selftest_pe_junk_names.py [path/to/ObfuGuard] [--with-pdb a.exe b.exe ...]
"""
from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import verify_pe  # noqa: E402
from selftest_pe_junk_body import (  # noqa: E402
    CAN_RUN, CODE, DATA, FRAMED, TEXT, TIMEOUT, Image, align, answer, call, call_through, jumped, obfuscate, tool_path)

# What the engine names its own section, and what pdata_builder names the table it rebuilds.
FIXED = ("og", "Pdata")


def added(before: Path, after: Path) -> list[str]:
    """Names of the sections `after` has and `before` does not, in table order."""
    old = {(s["va"], s["name"]) for s in verify_pe.PE(before).sections}
    return [s["name"] for s in verify_pe.PE(after).sections if (s["va"], s["name"]) not in old]


def is_fixed(name: str) -> bool:
    return name.startswith(".") and name[1:].strip("0123456789") in FIXED


def program(path: Path, pad: int = 0, extra_sections=()) -> tuple[Path, Image, dict[int, str]]:
    """Six small functions and a caller. `pad` moves them all, which gives every one another name when there is no PDB."""
    im = Image()
    if pad:
        im.text = b"\xCC" * pad
    for k in range(6):
        im.add(f"f{k}", answer(100 + k))
    slot = im.pointer(im.at["f3"])
    im.at["entry"] = align(TEXT + len(im.text), 16)
    im.add("entry", call_through(slot, im.at["entry"]), unwind=FRAMED)
    im.write(path, im.at["entry"], extra_sections)
    answers = {im.at[f"f{k}"]: str(100 + k) for k in range(6)}
    answers[im.at["entry"]] = "103"
    return path, im, answers


def check_answers(label: str, image: Path, answers: dict[int, str]) -> list[str]:
    if not CAN_RUN:
        return []
    return [f"{label}: calling {rva:#x} gave {got}, not {want}"
            for rva, want in answers.items() if (got := call(image, rva)) != want]


def ask_names(tool: Path, work: Path) -> list[str]:
    problems, seen = [], []
    for pad in (0, 0x230):
        source, _im, answers = program(work / f"layout_{pad:x}.exe", pad)
        out, log = obfuscate(tool, source)
        if out is None:
            problems.append(f"names: no output\n{log[-600:]}")
            continue
        names = added(source, out)
        seen.append(names)
        problems += [f"names: {n!r} is not one of the fixed names" for n in names if not is_fixed(n)]
        problems += check_answers("names", out, answers)
        problems += [f"names: verify_pe.py: {f}" for f in verify_pe.verify_pair(source, out).failures]
    if len(seen) == 2 and seen[0] != seen[1]:
        problems.append(f"names: the same functions at other addresses, and so under other names, gave {seen[0]} and then {seen[1]}")
    return problems


def ask_taken(tool: Path, work: Path) -> list[str]:
    problems = []
    # The names the engine would pick first, now and before. Eight bytes with no terminator is the longest a section name gets.
    for taken in ((".og0",), (".og0", ".og1", ".og2"), (".sub_1",), (".og0long",)):
        label = f"input already has {', '.join(taken)}"
        held = {n: bytes([0x40 + i]) * 0x80 for i, n in enumerate(taken)}
        source, im, answers = program(work / f"taken_{len(taken)}_{taken[0][1:]}.exe",
                                      extra_sections=[(n, b, DATA if i else CODE) for i, (n, b) in enumerate(held.items())])
        out, log = obfuscate(tool, source)
        if out is None:
            problems.append(f"{label}: no output\n{log[-600:]}")
            continue
        pe = verify_pe.PE(out)
        names = [s["name"] for s in pe.sections]
        for n in sorted({n for n in names if names.count(n) > 1}):
            problems.append(f"{label}: {names.count(n)} sections in the output are called {n!r}")
        for s in verify_pe.PE(source).sections:
            if s["name"] in held and pe.read_rva(s["va"], 0x80) != held[s["name"]]:
                problems.append(f"{label}: the input's own {s['name']} was written over")
        problems += [f"{label}: `{n}` was not moved" for n in im.at if not jumped(out, im.at[n])]
        problems += check_answers(label, out, answers)
        problems += [f"{label}: verify_pe.py: {f}" for f in verify_pe.verify_pair(source, out).failures]
    return problems


def ask_second_pass(tool: Path, work: Path) -> list[str]:
    source, im, answers = program(work / "twice.exe")
    # Manual mode, two of the seven, so that there is something left for the second pass to do.
    r = subprocess.run([str(tool), "--junk", str(source)], input="2\n1,2\n".encode(), capture_output=True, timeout=TIMEOUT)
    first = source.with_name("twice.junk.exe")
    if not first.exists():
        return [f"second pass: the first one produced nothing\n{(r.stdout + r.stderr).decode('utf-8', 'replace')[-600:]}"]
    out, log = obfuscate(tool, first)
    if out is None:
        return [f"second pass: refused, with five functions left to move\n{log[-600:]}"]
    problems = []
    names = [s["name"] for s in verify_pe.PE(out).sections]
    if len(set(names)) != len(names):
        problems.append(f"second pass: two sections share a name: {names}")
    problems += [f"second pass: {n!r} is not one of the fixed names" for n in added(source, out) if not is_fixed(n)]
    problems += [f"second pass: `{n}` was not moved by either" for n in im.at if not jumped(out, im.at[n])]
    problems += check_answers("second pass", out, answers)
    problems += [f"second pass: verify_pe.py: {f}" for f in verify_pe.verify_pair(first, out).failures]
    return problems


def without_pdb(data: bytes) -> bytes:
    """The same image with nowhere to look for its PDB: the path in the CodeView record is blanked, and nothing else."""
    out = bytearray(data)
    at = data.find(b"RSDS")
    while at >= 0:
        end = data.find(b"\0", at + 24)
        if data[max(at, end - 4):end].lower() == b".pdb":
            out[at + 24:end] = b"?" * (end - at - 24)
        at = data.find(b"RSDS", at + 4)
    return bytes(out)


def ask_symbols(tool: Path, work: Path, images: list[Path]) -> tuple[list[str], int]:
    problems, compared = [], 0
    for exe in images:
        tables, sources = [], []
        for kind in ("pdb", "bare"):
            d = work / f"{exe.stem}_{kind}"
            d.mkdir()
            target = d / exe.name
            data = exe.read_bytes()
            target.write_bytes(data if kind == "pdb" else without_pdb(data))
            if kind == "pdb":
                shutil.copy(exe.with_suffix(".pdb"), d / f"{exe.stem}.pdb")
            out, log = obfuscate(tool, target)
            if out is None:
                break
            sources.append("from the PDB." in log)
            tables.append([(s["name"], s["chars"]) for s in verify_pe.PE(out).sections])
        if len(tables) != 2:
            continue                    # refused one way or the other: no table to compare
        if sources != [True, False]:
            problems.append(f"{exe.name}: the two runs were meant to read the PDB and then not to, and did {sources}")
            continue
        compared += 1
        if tables[0] != tables[1]:
            problems.append(f"{exe.name}: with its PDB the sections are {[n for n, _c in tables[0]]}, without it {[n for n, _c in tables[1]]}")
    return problems, compared


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tool", nargs="?")
    ap.add_argument("--with-pdb", nargs="*", type=Path, default=None)
    args = ap.parse_args()
    tool = tool_path()
    images = args.with_pdb
    if images is None:
        images = [d / f"{d.name}.exe" for d in sorted(p for p in HERE.iterdir() if p.is_dir())]
    images = [p.resolve() for p in images if p.is_file() and p.with_suffix(".pdb").is_file()]

    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="obfuguard-pe-names-") as td:
        work = Path(td)
        for name, ask in (("names derive from nothing", ask_names), ("a name that is taken", ask_taken),
                          ("a second pass", ask_second_pass)):
            got = ask(tool, work)
            print(f"  {'FAIL' if got else 'ok  '} {name}")
            failures += got
        if os.name != "nt":
            print("  note: with and without a PDB was not compared, only the Windows build reads one")
        elif not images:
            print("  note: with and without a PDB was not compared, no .exe with its .pdb beside it was found")
        else:
            got, compared = ask_symbols(tool, work, images)
            if not compared and not got:
                got = [f"none of the {len(images)} image(s) with a PDB gave an output both ways, so nothing was compared"]
            print(f"  {'FAIL' if got else 'ok  '} with and without the PDB, {compared} image(s) compared")
            failures += got
    if not CAN_RUN:
        print("  note: the images were not run, this host is not x86-64 Linux; only their bytes were checked")
    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  {f}")
        return 1
    print("the section table says nothing about the functions that were moved")
    return 0


if __name__ == "__main__":
    sys.exit(main())

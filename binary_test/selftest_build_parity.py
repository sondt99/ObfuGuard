#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""The two build systems must list the same sources.

ObfuGuard builds with CMake on Linux and with an MSVC project on Windows, and each keeps its own list of files. Adding a source to one and not the other does not fail the build you are looking at. It fails the other one, at link time, with an unresolved external naming a function whose definition is sitting right there in the tree.

That is not hypothetical. The 32-bit ARM engine was added to `CMakeLists.txt`, built clean on Linux, ran against three dozen libraries, and broke the Windows build with `LNK2001: unresolved external symbol ... elf_arm32_inject_junk`. This runs in seconds and needs no compiler.

It checks both directions, because either one is a real failure, and it checks that every file named actually exists, because a typo in a path is the same bug one step earlier.

Usage:
    python3 selftest_build_parity.py [repo root]
"""
from __future__ import annotations

import pathlib
import re
import sys
import xml.etree.ElementTree as ET

MSBUILD = "http://schemas.microsoft.com/developer/msbuild/2003"


def main() -> int:
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1
                        else pathlib.Path(__file__).resolve().parent.parent)
    cmakelists = root / "CMakeLists.txt"
    vcxproj = root / "ObfuGuard" / "ObfuGuard.vcxproj"
    for f in (cmakelists, vcxproj):
        if not f.is_file():
            print(f"{f} is not there", file=sys.stderr)
            return 2

    tree = ET.parse(vcxproj)
    ns = {"m": MSBUILD}
    msvc_sources, msvc_all = set(), []
    for tag in ("ClCompile", "ClInclude"):
        for el in tree.getroot().iterfind(f".//m:{tag}", ns):
            inc = el.get("Include")
            if not inc:
                continue
            rel = inc.replace("\\", "/")
            msvc_all.append(rel)
            if tag == "ClCompile":
                msvc_sources.add(rel)

    # CMake names its sources from the repository root, the project file from
    # its own directory, so one of the two has to be rebased before they can
    # be compared at all.
    text = cmakelists.read_text()
    cmake_sources = set(re.findall(r"ObfuGuard/([\w./-]+\.cpp)", text))

    bad = []
    for rel in sorted(msvc_all):
        if not (vcxproj.parent / rel).is_file():
            bad.append(f"{vcxproj.name} names {rel}, which is not in the tree")

    for rel in sorted(cmake_sources - msvc_sources):
        bad.append(f"{rel} is built by CMake and not by MSVC: it will link on "
                   "Linux and fail on Windows with an unresolved external")
    for rel in sorted(msvc_sources - cmake_sources):
        bad.append(f"{rel} is built by MSVC and not by CMake: it will link on "
                   "Windows and fail on Linux")

    if bad:
        print(f"The two build systems disagree ({len(bad)}):", file=sys.stderr)
        for line in bad:
            print(f"  {line}", file=sys.stderr)
        return 1

    print(f"{len(cmake_sources)} source(s) in both build systems, "
          f"{len(msvc_all)} file(s) named by the project and all present")
    return 0


if __name__ == "__main__":
    sys.exit(main())

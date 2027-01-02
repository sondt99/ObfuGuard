#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Write THIRD-PARTY-NOTICES.txt for a build: what is in it, under which licence, where its source is, and the licence itself.

    python3 packaging/notices.py vcpkg/installed/x64-linux > THIRD-PARTY-NOTICES.txt

Read from what vcpkg installed, so a library that is added or updated is in the file without anybody writing it there.
"""
import json
import pathlib
import sys

# Scripts that take part in the build and leave nothing in it.
NOT_IN_THE_BUILD = {"vcpkg-cmake", "vcpkg-cmake-config"}
# Where the licence is a choice, the one that was chosen.
CHOSEN = {"mbedtls": "Apache-2.0"}
# Licences a library comes with that vcpkg does not install with it: licenses/<library>-<file>.
MORE = pathlib.Path(__file__).resolve().parent / "licenses"


def main() -> int:
    share = pathlib.Path(sys.argv[1]) / "share"
    found = []
    for spdx in sorted(share.glob("*/vcpkg.spdx.json")):
        told = {p["SPDXID"]: p for p in json.loads(spdx.read_text(encoding="utf-8"))["packages"]}
        port = told["SPDXRef-port"]
        if port["name"] in NOT_IN_THE_BUILD:
            continue
        source = [p["downloadLocation"] for i, p in told.items() if i.startswith("SPDXRef-resource") and p["downloadLocation"].startswith("git+")]
        name, licence = port["name"], port["licenseConcluded"]
        if name in CHOSEN:
            licence = f"{licence}, used here under {CHOSEN[name]}"
        text = [p.read_text(encoding="utf-8").strip() for p in [spdx.parent / "copyright", *sorted(MORE.glob(f"{name}-*"))]]
        found.append((name, port["versionInfo"].split("#")[0], licence, source[0].removeprefix("git+"), "\n\n".join(text)))
    if not found:
        print(f"{share}: nothing is installed here", file=sys.stderr)
        return 1
    print("ObfuGuard is under the MIT licence, in LICENSE. This file is about the libraries that are built into it or shipped beside it. None of them was changed beyond the patches vcpkg applies to build them.\n")
    for name, version, licence, source, _ in found:
        print(f"{name} {version}, {licence}\n    {source}")
    if share.parent.name.endswith("-windows"):
        print("\nmsvcp140.dll, vcruntime140.dll and vcruntime140_1.dll are Microsoft's C++ runtime, unchanged, shipped as the distributable code of Visual Studio under its licence terms:\n    https://learn.microsoft.com/visualstudio/releases/2022/redistribution")
    for name, version, _, _, text in found:
        print(f"\n{'=' * 78}\n{name} {version}\n{'=' * 78}\n\n{text}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

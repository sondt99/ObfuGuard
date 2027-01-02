#!/bin/bash
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
# pack.sh <build directory> <what vcpkg installed> <output directory>: the Linux archive, out of a finished build
set -euo pipefail
cd "$(dirname "$0")/.."
name="ObfuGuard-$("$1/ObfuGuard" --version | cut -d' ' -f2)-linux-x86_64"
mkdir -p "$3/$name"
strip -o "$3/$name/ObfuGuard" "$1/ObfuGuard"
cp ObfuGuard/blacklist_default.txt LICENSE README.md SECURITY.md "$3/$name"
python3 packaging/notices.py "$2" > "$3/$name/THIRD-PARTY-NOTICES.txt"
tar -C "$3" --sort=name --owner=0 --group=0 -czf "$3/$name.tar.gz" "$name"
find "$3/$name" -delete
echo "$3/$name.tar.gz"

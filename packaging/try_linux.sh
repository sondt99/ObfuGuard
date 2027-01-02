#!/bin/bash
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
# try_linux.sh <directory with the archives and SHA256SUMS.txt> <a PE>: what somebody who has just downloaded the Linux archive does, on a machine with nothing else on it
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
files=$(cd "$1" && pwd); pe=$(realpath "$2")
(cd "$files" && sha256sum -c SHA256SUMS.txt)
work=$(mktemp -d); cd "$work"
tar xzf "$files"/ObfuGuard-*-linux-x86_64.tar.gz
tool=$(echo "$work"/ObfuGuard-*/ObfuGuard)
"$tool" --version
for need in LICENSE THIRD-PARTY-NOTICES.txt README.md blacklist_default.txt; do [ -s "$(dirname "$tool")/$need" ] || { echo "$need is not in the archive"; exit 1; }; done

# A program that is on every Linux, and does enough to go wrong.
cp "$(command -v gzip)" gz
head -c 3000000 "$tool" > data
./gz -9 -n -c data > before.gz
for mode in cff junk obfuscate; do
    "$tool" --$mode "$work/gz" > log 2>&1
    out=gz_${mode/obfuscate/obf}
    echo "--$mode: $(grep -oE '(Flattened|Relocated) [0-9]+ of [0-9]+' log | tr '\n' ' ')"
    if cmp -s gz "$out"; then echo "--$mode left the program as it was"; exit 1; fi
    ./$out -9 -n -c data > after.gz
    cmp before.gz after.gz
    ./$out -d -c before.gz | cmp - data
done
# A PE cannot run here. That one comes out of it, the same one for the same seed, is what can be seen.
cp "$pe" t.exe
OBFUGUARD_SEED=5 "$tool" --obfuscate "$work/t.exe" > log 2>&1
grep -oE 'Successfully .*' log
sha256sum t.obf.exe

# The tool is the largest program at hand. What comes out when it is put through itself has to do the same work.
cp "$tool" self
OBFUGUARD_SEED=5 "$tool" --obfuscate "$work/self" > log 2>&1
grep -oE '(Flattened|Relocated) [0-9]+ of [0-9]+' log
sha256sum self_obf
mv t.obf.exe want.exe
OBFUGUARD_SEED=5 ./self_obf --obfuscate "$work/t.exe" > log 2>&1
cmp want.exe t.obf.exe
echo "every output does what the original does"

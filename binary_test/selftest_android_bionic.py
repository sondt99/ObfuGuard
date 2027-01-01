#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Load an obfuscated Android library with Android's own dynamic linker.

Every other ELF gate uses glibc or musl, and neither of them loads a library the way bionic does. Where bionic differs is exactly where the engine had to be careful: when there is no PT_NOTE to spend, the program header table is moved into the appended region, and bionic is the loader that will not take that on trust. Given no PT_PHDR it works the table's address out itself, from the first PT_LOAD whose file offset is zero plus e_phoff, then checks that the answer lands inside a loaded segment -- and refuses the library when it does not, which a moved table makes certain. The PT_PHDR the engine writes is what it reads instead.

So the gate asserts both directions. A library whose table has moved loads and runs identically; the same library with its PT_PHDR blanked is refused, with the message bionic gives. Without the second half the first proves only that nothing broke, not that the entry is what saved it.

The linker and the libraries beside it come out of an Android system image, with no device and no emulator: unpack the image, point qemu at the directory, and run the linker on an NDK-built program. Nothing here boots. See docs/testing.md for how the directory is made.

    python3 selftest_android_bionic.py --tool ./ObfuGuard --root /path/to/android-root
"""

from __future__ import annotations

import argparse
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

# What makes a shape worth building: the ones Android ships that other toolchains do not, and the ones that decide which way the engine has to place its new program header.
SHAPES = [
    ("O2", ["-O2"]),
    ("O0", ["-O0"]),
    ("Os", ["-Os"]),
    ("O2-16k", ["-O2", "-Wl,-z,max-page-size=16384"]),
    ("O2-relr", ["-O2", "-Wl,--pack-dyn-relocs=relr"]),
]

PT_NOTE, PT_PHDR = 4, 6

DRIVER = r"""
#include <dlfcn.h>
#include <stdio.h>
#include <stdint.h>
int main(int argc, char** argv) {
    if (argc < 2) return 2;
    void* h = dlopen(argv[1], RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 3; }
    int (*op)(int,int,int) = (int(*)(int,int,int))dlsym(h, "og_opcode");
    uint32_t (*crc)(const unsigned char*, unsigned long) =
        (uint32_t(*)(const unsigned char*, unsigned long))dlsym(h, "og_crc32");
    int (*run)(int,int) = (int(*)(int,int))dlsym(h, "og_run");
    const char* (*nm)(int) = (const char*(*)(int))dlsym(h, "og_name");
    int (*ck)(const char*) = (int(*)(const char*))dlsym(h, "og_check_key");
    int (*pc)(int) = (int(*)(int))dlsym(h, "og_prologue_call");
    int (*pt)(int) = (int(*)(int))dlsym(h, "og_prologue_call_tight");
    int (*ol)(void) = (int(*)(void))dlsym(h, "og_JNI_OnLoad_impl");
    if (!op||!crc||!run||!nm||!ck||!pc||!pt||!ol) { fprintf(stderr, "dlsym failed\n"); return 4; }
    printf("onload %08x\n", ol());
    for (int n = -4; n <= 60; ++n) printf("pc %d = %d, pt %d = %d\n", n, pc(n), n, pt(n));
    for (int o = -2; o <= 28; ++o)
        for (int a = -3; a <= 9; ++a)
            for (int b = -3; b <= 9; ++b) printf("op %d %d %d = %d\n", o, a, b, op(o, a, b));
    const char* keys[] = {"", "short", "0123456789abcdef", "ObfuGuardKey1234", 0};
    for (int i = 0; keys[i]; ++i) printf("key %s = %d\n", keys[i], ck(keys[i]));
    for (int s = -5; s <= 5; ++s)
        for (int r = 0; r <= 60; ++r) printf("run %d %d = %d\n", s, r, run(s, r));
    unsigned char buf[256];
    for (int i = 0; i < 256; ++i) buf[i] = (unsigned char)(i * 7 + 3);
    for (unsigned long n = 0; n <= 256; ++n) printf("crc %lu = %08x\n", n, crc(buf, n));
    for (int i = -2; i <= 7; ++i) printf("name %d = %s\n", i, nm(i));
    dlclose(h);
    return 0;
}
"""


def library_source() -> str:
    text = (HERE / "selftest_elf_shared.py").read_text()
    m = re.search(r'LIBRARY = r"""(.*?)"""', text, re.S)
    if not m:
        raise SystemExit("selftest_elf_shared.py no longer holds the library source")
    return m.group(1)


def blank(src: Path, dst: Path, kinds: set[int]) -> int:
    """Turn chosen program header entries into PT_NULL, which every loader ignores.

    The NDK always writes a .note.android.ident and a PT_NOTE over it, so the shape that forces the table to move -- no note segment at all, which is what musl and the BSD toolchains produce -- cannot be asked for with a compiler flag. Blanking the entry gives exactly that shape and moves nothing else.
    """
    b = bytearray(src.read_bytes())
    wide = b[4] == 2
    phoff, = struct.unpack_from("<Q" if wide else "<I", b, 0x20 if wide else 0x1C)
    entsize, num = struct.unpack_from("<HH", b, 0x36 if wide else 0x2A)
    hit = 0
    for i in range(num):
        at = phoff + i * entsize
        kind, = struct.unpack_from("<I", b, at)
        if kind in kinds:
            struct.pack_into("<I", b, at, 0)
            hit += 1
    dst.write_bytes(bytes(b))
    dst.chmod(0o755)
    return hit


def phoff_of(path: Path) -> int:
    b = path.read_bytes()
    wide = b[4] == 2
    return struct.unpack_from("<Q" if wide else "<I", b, 0x20 if wide else 0x1C)[0]


def obfuscate(tool: Path, target: Path, engine: str) -> tuple[Path | None, str]:
    option = "--junk" if engine == "junk" else "--cff"
    p = subprocess.run([str(tool), option, str(target)], input="", capture_output=True, text=True,
                       timeout=1800, cwd=str(tool.parent))
    out = target.with_name(f"{target.stem}_{engine}{target.suffix}")
    return (out if out.is_file() else None), p.stdout + p.stderr


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path)
    ap.add_argument("--root", type=Path,
                    help="an unpacked Android system, holding system/bin/linker64")
    ap.add_argument("--cc", help="the NDK clang for arm64, if it is not on PATH")
    ap.add_argument("--qemu", default="qemu-aarch64")
    ap.add_argument("--python", default=sys.executable)
    args = ap.parse_args()

    if not args.root:
        print("skipped: no Android system given, so there is no bionic to load with")
        return 0
    linker = args.root.resolve() / "system" / "bin" / "linker64"
    if not linker.is_file():
        print(f"skipped: {linker} is not there")
        return 0
    cc = args.cc or "aarch64-linux-android21-clang"
    if subprocess.run([cc, "--version"], capture_output=True).returncode != 0:
        print(f"skipped: {cc} would not run")
        return 0
    if subprocess.run([args.qemu, "-version"], capture_output=True).returncode != 0:
        print(f"skipped: {args.qemu} is not installed")
        return 0

    tool = args.tool.resolve()
    root = args.root.resolve()
    failures = 0
    checked = 0

    def drive(prog: Path, lib: Path) -> tuple[int, str]:
        r = subprocess.run([args.qemu, "-L", str(root), str(linker), str(prog), str(lib)],
                           capture_output=True, text=True, timeout=900)
        return r.returncode, r.stdout + r.stderr

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "lib.c").write_text(library_source())
        (d / "drv.c").write_text(DRIVER)
        drv = d / "drv"
        built = subprocess.run([cc, "-O2", "-o", str(drv), str(d / "drv.c")],
                               capture_output=True, text=True)
        if built.returncode != 0:
            print(f"skipped: the driver would not build\n{built.stderr.strip()[:600]}")
            return 0

        for label, flags in SHAPES:
            plain = d / f"{label.replace('-', '_')}.so"
            if subprocess.run([cc, "-fPIC", "-shared", *flags, "-o", str(plain),
                               str(d / "lib.c")], capture_output=True).returncode != 0:
                print(f"  {label:<10} skipped, this toolchain would not build it")
                continue
            # Three shapes of the same library: as the NDK wrote it, with no note segment to spend, and with neither a note segment nor a PT_PHDR of its own.
            variants = [("as built", plain)]
            for name, kinds in (("no note", {PT_NOTE}), ("no note or phdr", {PT_NOTE, PT_PHDR})):
                cut = plain.with_name(f"{plain.stem}_{name.replace(' ', '_')}.so")
                blank(plain, cut, kinds)
                variants.append((name, cut))

            for name, lib in variants:
                want_rc, want = drive(drv, lib)
                if want_rc != 0:
                    last = want.strip().splitlines()[-1][:110] if want.strip() else ""
                    print(f"  {label}/{name}: FAIL, bionic will not load it before "
                          f"obfuscation ({want_rc}) {last}")
                    failures += 1
                    continue
                for engine in ("junk", "cff"):
                    obf, log = obfuscate(tool, lib, engine)
                    if obf is None:
                        said = log.strip().splitlines()[-1].strip()[-70:] if log.strip() else ""
                        print(f"  {label}/{name}/{engine}: refused, {said}")
                        continue
                    checked += 1
                    got_rc, got = drive(drv, obf)
                    if got_rc != 0 or got != want:
                        first = next((i for i, (x, y) in enumerate(
                            zip(want.splitlines(), got.splitlines())) if x != y), None)
                        where = f", first difference on line {first + 1}" if first is not None \
                            else ""
                        print(f"  {label}/{name}/{engine}: FAIL, ran {want_rc} -> "
                              f"{got_rc}{where}")
                        if got_rc != 0 and got.strip():
                            print(f"      {got.strip().splitlines()[0][:110]}")
                        failures += 1
                        continue
                    moved = phoff_of(obf) != phoff_of(lib)
                    if name != "as built" and not moved:
                        print(f"  {label}/{name}/{engine}: FAIL, the table should have moved "
                              f"and did not")
                        failures += 1
                        continue
                    # The other direction, and the only thing that shows the added entry is what carried it: take the PT_PHDR away and bionic must say no.
                    note = ""
                    if moved:
                        without = obf.with_name(f"{obf.stem}_nophdr.so")
                        blank(obf, without, {PT_PHDR})
                        rc, said = drive(drv, without)
                        if rc == 0:
                            print(f"  {label}/{name}/{engine}: FAIL, bionic took the moved "
                                  f"table with no PT_PHDR, so the entry proves nothing")
                            failures += 1
                            continue
                        if "not in loadable segment" not in said:
                            print(f"  {label}/{name}/{engine}: FAIL, refused for some other "
                                  f"reason: {said.strip().splitlines()[-1][:90]}")
                            failures += 1
                            continue
                        without.unlink(missing_ok=True)
                        note = "; without its PT_PHDR bionic refuses it"
                    print(f"  {label}/{name}/{engine}: ran identically under bionic{note}")
                    obf.unlink(missing_ok=True)

    print(f"\n{checked} library/engine pair(s) loaded by Android's own linker, {failures} failing.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

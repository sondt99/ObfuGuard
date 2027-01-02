#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""An exception raised inside a flattened shared library, and caught outside it, on four machines.

This is the only gate that reads the rules the engine writes, because it is the only one that makes something read them. Every other check looks at the unwind table as structure -- an FDE of the right length, naming the right address, over a range the blocks fill -- and a table can be all of that and still describe the wrong frame at every byte. The way to find out is to raise an exception underneath a moved body and see whether the runtime can walk out through it.

It matters because neither x86 engine copies the rules it was given any more. A body whose last rule sits deep -- on a frame-pointer function, the single `def_cfa esp+4` of the epilogue at nearly the final byte -- used to be refused outright. Both engines now keep the prologue, deal the rest of the blocks out in a new order, and write a fresh rule program for where they landed. Over 31 Android x86 libraries that is the difference between 1,161 bodies flattened and 9,350; over the tool's own x86-64 binary, between 624 and 2,373. Every one of those is described by rules an engine composed rather than copied, and nothing but running them proves they are right.

What a wrong program looks like: `_Unwind_RaiseException` cannot find a frame it believes in, calls `std::terminate`, and the process dies without printing the catch. A CFA off by four unwinds into the middle of the caller's frame and usually dies the same way; a saved-register rule pointing at the wrong slot restores rubbish into a callee-saved register and the caller computes the wrong answer with it. The three shapes below throw from three depths through three differently shaped bodies, so a rule that is wrong in only one of them still shows.

The gate refuses to pass vacuously. The tool must report at least one body taken *because* its rules were written again -- on aarch64 that is every body it takes, so there is no such count and taking one is enough -- and the function the exception is thrown through must have a trampoline where it used to start -- otherwise nothing was flattened on the path the exception takes and the run proves nothing.

The shape is a shared library flattened whole, called by a program that was not: that is where a native library on a phone lives, and it is the unwinder of a runtime built separately that has to walk out through the moved bodies. Building an executable instead would also have hidden the MIPS half, whose branches do not reach an appended section from a non-PIE program's `.text`.

x86-64 needs only a working C++ compiler, so it runs wherever the suite does. The other three need a cross toolchain with exceptions and, for two of them, qemu: `OBFUGUARD_I686_CXX`/`OBFUGUARD_I686_SYSROOT`, `OBFUGUARD_MIPSEL_CXX`/`OBFUGUARD_MIPSEL_SYSROOT`, and for aarch64 the `OBFUGUARD_ARM64_LD`/`OBFUGUARD_ARM64_SYSROOT` pair the aarch64 gates beside it already take. A machine whose toolchain is not there says so and the rest still run; only if none can be built does the gate report that it did not run.

Usage:
    python3 selftest_elf_unwind.py /path/to/ObfuGuard
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

# The library the exception is raised inside. Nothing here holds an object with a destructor, so no landing pad travels with any of these bodies and the engines are willing to move them. Each is shaped to clear their floors: well over 48 bytes, more than three blocks, and a register dead wherever a block begins.
SOURCE = r"""
#include <cstdio>

__attribute__((noinline)) int bottom(int n) {
    if (n > 100) throw n;
    return n * 3;
}

__attribute__((noinline)) int ring(int n) {
    int acc = 0;
    for (int i = 0; i < n; ++i) {
        if (i % 3 == 0) acc += bottom(i);
        else if (i % 3 == 1) acc -= i * 2;
        else acc ^= i;
        if (acc > 1000) acc >>= 1;
        if (acc < -1000) acc = -acc;
    }
    return acc + bottom(n + 200);
}

__attribute__((noinline)) int braid(int n) {
    int a = n, b = n * 2, c = 0;
    while (a > 0) {
        if (a & 1) { c += b; b -= 3; }
        else { c -= b; b += 5; }
        if (c > 500) c -= 500;
        a -= 1;
        if (b == 0) break;
    }
    return c + ring(n);
}

__attribute__((noinline)) int ladder(int n) {
    int t = 0;
    for (int i = n; i > 0; --i) {
        switch (i % 4) {
        case 0: t += i; break;
        case 1: t -= i; break;
        case 2: t ^= i * 3; break;
        default: t += i / 2; break;
        }
        if (t < 0) t = -t;
    }
    return t + braid(n);
}

extern "C" int drive(int n) { return ladder(n); }
"""

# And the program that calls into it and catches what comes back out. Keeping the catch on this side of the library boundary is the shape that matters: a mobile native library is unwound through by a runtime that was not built with it.
DRIVER = r"""
#include <cstdio>
extern "C" int drive(int n);

int main() {
    for (int k = 1; k <= 21; k += 10) {
        try { std::printf("k=%d gave %d\n", k, drive(k)); }
        catch (int e) { std::printf("k=%d caught %d\n", k, e); }
    }
    try { std::printf("direct %d\n", drive(0)); }
    catch (int e) { std::printf("direct caught %d\n", e); }
    std::printf("walked out of every one of them\n");
    return 0;
}
"""


# The frame the exception is guaranteed to cross: `ring` is what calls the function that throws, so if it moved then the unwinder walked out through rules an engine composed, and that is the whole claim. It is required.
REQUIRED = "ring"
# The other two are the same claim through differently shaped bodies, and are reported rather than required. Whether a compiler gives `ladder` a jump table, which some engines refuse, is the compiler's business and not a bug in these rules -- a gate that goes red over it costs more attention than it earns.
ALSO = ("braid", "ladder")


class Target(NamedTuple):
    """One machine to build for, and how to run what comes out.

    `flags` is what the compiler needs beyond the defaults; `loader` is the dynamic linker inside the sysroot, which a cross toolchain's output has to be pointed at by hand because the path baked in belongs to the host it will never run on; `runner` is what to put in front of the binary, empty where the machine is the one running this.
    """
    name: str
    cxx_env: str
    sysroot_env: str
    flags: tuple[str, ...]
    loader: str
    runner: tuple[str, ...]
    native: bool


TARGETS = (
    # The 64-bit host needs nothing configured, so this half runs wherever the suite does.
    Target("x86-64", "", "", ("-m64",), "", (), True),
    Target("i386", "OBFUGUARD_I686_CXX", "OBFUGUARD_I686_SYSROOT", ("-m32",),
           "lib/ld-linux.so.2", (), True),
    # Reusing the pair the aarch64 gates already take, because a host that set them has exactly what this needs.
    Target("aarch64", "OBFUGUARD_ARM64_LD", "OBFUGUARD_ARM64_SYSROOT", (),
           "lib/ld-linux-aarch64.so.1", ("qemu-aarch64",), False),
    Target("mipsel", "OBFUGUARD_MIPSEL_CXX", "OBFUGUARD_MIPSEL_SYSROOT", (),
           "lib/ld.so.1", ("qemu-mipsel",), False),
)


def symbols(path: Path) -> dict[str, int]:
    """Name -> virtual address, for every defined function in .symtab, at either width.

    Read here rather than with a tool so the gate needs no binutils: it is a handful of struct formats, and the engine's own test images are written the same way.
    """
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return {}
    wide = data[4] == 2
    if wide:
        e_shoff, = struct.unpack_from("<Q", data, 0x28)
        e_shentsize, e_shnum = struct.unpack_from("<HH", data, 0x3A)
    else:
        e_shoff, = struct.unpack_from("<I", data, 0x20)
        e_shentsize, e_shnum = struct.unpack_from("<HH", data, 0x2E)
    out: dict[str, int] = {}
    for i in range(e_shnum):
        at = e_shoff + i * e_shentsize
        if at + e_shentsize > len(data):
            return out
        sh_type, = struct.unpack_from("<I", data, at + 4)
        if sh_type != 2:                                   # SHT_SYMTAB
            continue
        if wide:
            sh_offset, sh_size = struct.unpack_from("<QQ", data, at + 24)
            sh_link, = struct.unpack_from("<I", data, at + 40)
            sh_entsize, = struct.unpack_from("<Q", data, at + 56)
        else:
            sh_offset, sh_size, sh_link = struct.unpack_from("<III", data, at + 16)
            sh_entsize, = struct.unpack_from("<I", data, at + 36)
        strat = e_shoff + sh_link * e_shentsize
        if strat + e_shentsize > len(data):
            return out
        if wide:
            str_off, str_size = struct.unpack_from("<QQ", data, strat + 24)
        else:
            str_off, str_size = struct.unpack_from("<II", data, strat + 16)
        least = 24 if wide else 16
        if sh_entsize < least or str_off + str_size > len(data):
            return out
        for k in range(sh_size // sh_entsize):
            at_sym = sh_offset + k * sh_entsize
            if at_sym + least > len(data):
                break
            if wide:
                st_name, st_info, _, st_shndx, st_value = struct.unpack_from("<IBBHQ", data, at_sym)
            else:
                st_name, st_value, _, st_info, _, st_shndx = struct.unpack_from("<IIIBBH", data, at_sym)
            if (st_info & 0xF) != 2 or st_shndx == 0:      # STT_FUNC, defined
                continue
            end = data.find(b"\0", str_off + st_name, str_off + str_size)
            if end < 0:
                continue
            out[data[str_off + st_name:end].decode("utf-8", "replace")] = st_value
    return out


def byte_at(path: Path, vaddr: int) -> int | None:
    """The first byte the image maps at an address, which is where a trampoline would be."""
    data = path.read_bytes()
    wide = data[4] == 2
    if wide:
        e_phoff, = struct.unpack_from("<Q", data, 0x20)
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    else:
        e_phoff, = struct.unpack_from("<I", data, 0x1C)
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x2A)
    for i in range(e_phnum):
        at = e_phoff + i * e_phentsize
        if at + e_phentsize > len(data):
            return None
        p_type, = struct.unpack_from("<I", data, at)
        if wide:
            p_offset, p_vaddr = struct.unpack_from("<QQ", data, at + 8)
            p_filesz, = struct.unpack_from("<Q", data, at + 32)
        else:
            p_offset, p_vaddr = struct.unpack_from("<II", data, at + 4)
            p_filesz, = struct.unpack_from("<I", data, at + 16)
        if p_type == 1 and p_vaddr <= vaddr < p_vaddr + p_filesz:
            off = p_offset + (vaddr - p_vaddr)
            return data[off] if off < len(data) else None
    return None


def run(cmd: list[str], timeout: int = 300) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(cmd, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def build(d: Path, t: Target) -> tuple[Path, Path, str] | None:
    """A library for one machine and the program that calls it, built and run, or None where this host cannot make a pair that runs.

    The library is what gets flattened and the program is what catches, so the exception crosses the boundary the way it does in a real native library: unwound through by a runtime that was not built with it.
    """
    lib_src, drv_src = d / f"lib_{t.name}.cpp", d / f"drv_{t.name}.cpp"
    lib_src.write_text(SOURCE)
    drv_src.write_text(DRIVER)
    lib, exe = d / f"libog_{t.name}.so", d / f"drv_{t.name}"
    sysroot = os.environ.get(t.sysroot_env, "") if t.sysroot_env else ""
    tries: list[str] = []
    if t.cxx_env and os.environ.get(t.cxx_env):
        tries.append(os.environ[t.cxx_env])
    if t.native:
        tries += [found for found in (shutil.which("g++"), shutil.which("c++")) if found]
    if not t.native and (not tries or not shutil.which(t.runner[0])):
        return None
    for cc in tries:
        # -fno-omit-frame-pointer is not here to make an engine's job easier. It is what the Android x86 ABI asks for, and it is the shape the measurement that justified this work was taken over; every target gets it so every target tests the same kind of body.
        common = ["-O2", *t.flags, "-fno-omit-frame-pointer", "-fno-stack-protector"]
        if subprocess.run([cc, *common, "-fPIC", "-shared", str(lib_src), "-o", str(lib)],
                          capture_output=True).returncode != 0 or not lib.is_file():
            continue
        link = [cc, *common, str(drv_src), "-o", str(exe), f"-L{d}", f"-log_{t.name}",
                f"-Wl,-rpath,{d}"]
        if sysroot and t.loader:
            link += [f"-Wl,--dynamic-linker={sysroot}/{t.loader}",
                     f"-Wl,-rpath,{sysroot}/lib", f"-Wl,-rpath,{sysroot}/usr/lib"]
        if subprocess.run(link, capture_output=True).returncode != 0 or not exe.is_file():
            continue
        done = run([*t.runner, *(["-L", sysroot] if t.runner and sysroot else []), str(exe)], 180)
        if done is not None and done.returncode == 0 and b"walked out" in done.stdout:
            return lib, exe, done.stdout.decode()
    return None


def one(tool: Path, t: Target, lib: Path, exe: Path, expected: str) -> list[str]:
    """Flatten the library, put it back where the program looks for it, and make it unwind."""
    sysroot = os.environ.get(t.sysroot_env, "") if t.sysroot_env else ""
    launch = [*t.runner, *(["-L", sysroot] if t.runner and sysroot else []), str(exe)]
    done = subprocess.run([str(tool), "--cff", str(lib)], input="", capture_output=True,
                          text=True, timeout=900)
    report = done.stdout + done.stderr
    out = lib.with_name(lib.stem + "_cff.so")
    if not out.is_file():
        return ["the tool wrote no output\n" + report]

    bad: list[str] = []
    if "only because their unwind rules were written again" not in report and not (t.name == "aarch64" and re.search(r"Flattened [1-9]", report)):
        bad.append("no body was taken because its rules were written again, so this run says "
                   "nothing about rules an engine composed")

    before = symbols(lib)
    at_of = lambda nm: before.get(nm) or before.get(f"_Z{len(nm)}{nm}i")
    moved = []
    for name in (REQUIRED,) + ALSO:
        at = at_of(name)
        if at is None:
            if name == REQUIRED:
                bad.append(f"{name} is not in the symbol table, so the gate cannot tell whether it moved")
            continue
        # What a trampoline is encoded as differs on every machine here; what it is written over does not. A body that moved no longer begins with the bytes it began with, and comparing reads the same on all four.
        was, now = byte_at(lib, at), byte_at(out, at)
        if was is not None and now is not None and was != now:
            moved.append(name)
        elif name == REQUIRED:
            bad.append(f"{name} at {at:#x} still begins with the bytes it began with, so no "
                       f"trampoline was written there, the exception never crosses a moved body "
                       f"and this run proves nothing")

    # The program finds its library by soname in the directory both were built in, so the flattened one takes that name and the original is kept beside it under another.
    lib.replace(lib.with_name(lib.stem + "_orig.so"))
    out.replace(lib)
    got = run(launch)
    if got is None:
        return bad + ["the flattened library would not load or would not run"]
    if got.returncode != 0:
        bad.append(f"the program exited {got.returncode} with the flattened library in place, "
                   f"which is what an unwinder that cannot believe a frame does")
    if got.stdout.decode() != expected:
        bad.append("the program printed something else with the flattened library in place:\n"
                   f"  wanted {expected!r}\n  got    {got.stdout.decode()!r}")
    if not bad:
        print(f"  ok   {t.name}: an exception raised three frames inside a flattened library was "
              f"caught outside it, through {len(moved)} moved bod(ies) ({', '.join(moved)}), "
              f"and all four cases printed what they did before")
    return bad


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    tool = Path(sys.argv[1]).resolve()
    if not tool.is_file():
        print(f"{tool} is not there")
        return 2

    bad: list[str] = []
    ran = 0
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        for t in TARGETS:
            built = build(d, t)
            if built is None:
                print(f"  --   {t.name}: no toolchain here whose output runs - that one did not run")
                continue
            ran += 1
            bad += [f"{t.name}: {line}" for line in one(tool, t, *built)]

    if ran == 0:
        print("no C++ toolchain whose output runs here - the test did not run")
        return 2
    for line in bad:
        print(f"  X    {line}")
    if bad:
        print(f"{len(bad)} check(s) failed")
        return 1
    print(f"{ran} machine(s) checked, 0 failing")
    return 0


if __name__ == "__main__":
    sys.exit(main())

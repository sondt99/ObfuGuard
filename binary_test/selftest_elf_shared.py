#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""A shared library must still load and answer the same after obfuscation.

A .so is not an executable with a different extension. It has no entry point
-- e_entry is 0 in every one measured, including all four ABIs the Android
NDK emits -- it is reached through dlopen and a symbol lookup rather than by
being run, and it is mapped next to a host process that is already there.

Each of those broke something. The engines found .text by asking which
section contained the entry point, so with no entry point every function in
every library was refused: not one body was ever moved in a .so. The appended
segment was aligned to 4 KB, which a device with 16 KB pages will not map.

So this builds libraries rather than programs, loads them the way a program
would, and calls every export over its whole input range. A library that was
damaged in a way the loader tolerates still dlopens and still answers most
calls correctly; it is the exhaustive call that catches it.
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

# Shaped like a library an app would ship: a dense switch, a key check, a checksum, a table of names, and JNI entry points over the top of them.
LIBRARY = r"""
#include <stdint.h>
#include <string.h>

int og_opcode(int op, int a, int b) {
    switch (op) {
    case 0:  return a + b;
    case 1:  return a - b;
    case 2:  return a * b;
    case 3:  return b ? a / b : -1;
    case 4:  return b ? a % b : -1;
    case 5:  return a & b;
    case 6:  return a | b;
    case 7:  return a ^ b;
    case 8:  return a << (b & 31);
    case 9:  return a >> (b & 31);
    case 10: return a < b;
    case 11: return a > b;
    case 12: return a == b;
    case 13: return -a;
    case 14: return a ? b : -b;
    case 15: return (a + b) * (a - b);
    case 16: return a * a + b * b;
    case 17: return (a > b) ? a : b;
    case 18: return (a < b) ? a : b;
    case 19: return a + 2 * b;
    case 20: return 3 * a - b;
    case 21: return (a ^ b) + (a & b);
    case 22: return (a | b) - (a ^ b);
    case 23: return a / 2 + b / 2;
    case 24: return (a % 7) * (b % 5);
    case 25: return a + b + 42;
    default: return 0;
    }
}

int og_check_key(const char* key) {
    if (!key) return 0;
    size_t n = strlen(key);
    if (n != 16) return 0;
    uint32_t h = 0x811c9dc5u;
    for (size_t i = 0; i < n; ++i) { h ^= (uint8_t)key[i]; h *= 0x01000193u; }
    return (h & 0xffff) == 0x2f1d;
}

int og_run(int seed, int rounds) {
    int acc = seed;
    for (int i = 0; i < rounds; ++i)
        acc = og_opcode(i % 26, acc, i + 1) & 0x7fffffff;
    return acc;
}

uint32_t og_crc32(const unsigned char* p, size_t n) {
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i];
        for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xedb88320u & (-(int32_t)(c & 1)));
    }
    return ~c;
}

static const char* const kNames[] = { "alpha", "beta", "gamma", "delta", "epsilon" };
const char* og_name(int i) { return (i >= 0 && i < 5) ? kNames[i] : "none"; }

/* A big frame and a call early, for the junk engine. gcc puts a CFI rule in the epilogue as well, which makes these too CFI-deep for the flattening engine to accept, so neither of them reaches it -- the prologue-call shape that broke librealm-jni is clang's, and selftest_cff_prologue_call.py builds it by hand because no gcc here will. What these two do cover is a frame large enough to need `sub rsp, imm32` and a call reached before any branch. */
int og_prologue_call(int n) {
    volatile int pad[320];
    int acc = og_opcode(n % 26, n, n + 1);
    for (int i = 0; i < 320; ++i) pad[i] = acc + i;
    for (int i = 0; i < 320; i += 7) acc = (acc * 31 + pad[i]) & 0x7fffffff;
    return acc;
}

/* The same with nothing between the frame setup and the call: the argument is already in the register the callee wants, so without the stack-protector load gcc emits `endbr64; sub rsp, imm32; call`. One build shape below turns the protector off to get that. */
int og_sink(int x);
int og_prologue_call_tight(int n) {
    volatile int pad[320];
    int acc = og_sink(n);
    for (int i = 0; i < 320; ++i) pad[i] = acc + i;
    for (int i = 0; i < 320; i += 7) acc = (acc * 31 + pad[i]) & 0x7fffffff;
    return acc;
}
int og_sink(int x) { return x * 3 + 1; }

/* The JNI surface, declared by hand so no jni.h is needed to build this. */
int og_JNI_OnLoad_impl(void) { return 0x00010006; }

int Java_com_example_obfuguard_Native_opcode(void* env, void* cls, int op, int a, int b) {
    (void)env; (void)cls; return og_opcode(op, a, b);
}
int Java_com_example_obfuguard_Native_checkKey(void* env, void* cls, const char* k) {
    (void)env; (void)cls; return og_check_key(k);
}
int Java_com_example_obfuguard_Native_run(void* env, void* cls, int s, int r) {
    (void)env; (void)cls; return og_run(s, r);
}
"""

# Loads one library by path and calls everything in it. dladdr is asked where the symbol came from because dlopen matches an already-loaded SONAME before it looks at the path: without that check a damaged library could be scored against the output of a healthy one still mapped in this process.
DRIVER = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    void* h = dlopen(argv[1], RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 3; }
    int (*opcode)(int,int,int)                    = dlsym(h, "og_opcode");
    int (*check)(const char*)                     = dlsym(h, "og_check_key");
    int (*run)(int,int)                           = dlsym(h, "og_run");
    uint32_t (*crc)(const unsigned char*, size_t) = dlsym(h, "og_crc32");
    const char* (*name)(int)                      = dlsym(h, "og_name");
    int (*onload)(void)                           = dlsym(h, "og_JNI_OnLoad_impl");
    int (*prologue_call)(int)                     = dlsym(h, "og_prologue_call");
    int (*prologue_tight)(int)                    = dlsym(h, "og_prologue_call_tight");
    int (*jni_op)(void*,void*,int,int,int)        = dlsym(h, "Java_com_example_obfuguard_Native_opcode");
    int (*jni_key)(void*,void*,const char*)       = dlsym(h, "Java_com_example_obfuguard_Native_checkKey");
    int (*jni_run)(void*,void*,int,int)           = dlsym(h, "Java_com_example_obfuguard_Native_run");
    if (!opcode || !check || !run || !crc || !name || !onload || !prologue_call || !prologue_tight ||
        !jni_op || !jni_key || !jni_run) { fprintf(stderr, "dlsym failed\n"); return 4; }

    Dl_info di;
    if (!dladdr((void*)opcode, &di) || !di.dli_fname || !strstr(di.dli_fname, argv[1])) {
        fprintf(stderr, "loaded %s, not %s\n", di.dli_fname ? di.dli_fname : "?", argv[1]);
        return 5;
    }

    printf("onload %08x\n", onload());
    for (int n = -4; n <= 60; ++n)
        printf("prologue_call %d = %d\n", n, prologue_call(n));
    for (int n = -4; n <= 60; ++n)
        printf("prologue_tight %d = %d\n", n, prologue_tight(n));
    for (int op = -2; op <= 28; ++op)
        for (int a = -3; a <= 9; ++a)
            for (int b = -3; b <= 9; ++b)
                printf("op %d %d %d = %d\n", op, a, b, opcode(op, a, b));
    const char* keys[] = { "", "short", "0123456789abcdef", "ABCDEFGHIJKLMNOP",
                           "aaaaaaaaaaaaaaaa", "ObfuGuardKey1234", NULL };
    for (int i = 0; keys[i]; ++i)
        printf("key %s = %d %d\n", keys[i], check(keys[i]), jni_key(NULL, NULL, keys[i]));
    printf("key NULL = %d\n", check(NULL));
    for (int s = -5; s <= 5; ++s)
        for (int r = 0; r <= 60; ++r)
            printf("run %d %d = %d\n", s, r, run(s, r));
    unsigned char buf[256];
    for (int i = 0; i < 256; ++i) buf[i] = (unsigned char)(i * 7 + 3);
    for (size_t n = 0; n <= 256; ++n) printf("crc %zu = %08x\n", n, crc(buf, n));
    for (int i = -2; i <= 7; ++i) printf("name %d = %s\n", i, name(i));
    for (int op = 0; op < 26; ++op)
        printf("jni %d = %d %d\n", op, jni_op(NULL, NULL, op, 11, 4), jni_run(NULL, NULL, op, 33));
    dlclose(h);
    return 0;
}
"""


def load_segments(path: Path) -> tuple[int, list[tuple[int, int, int, int]]]:
    """(e_entry, [(type, offset, vaddr, align)]) straight out of the headers.

    Both widths, because reading one as the other does not fail. An ELF32
    library read with the 64-bit offsets reported an entry point of
    0x3400000000 and the test declared five perfectly good libraries broken
    for having one.
    """
    b = path.read_bytes()
    is64 = b[4] == 2
    if is64:
        entry, phoff = struct.unpack_from("<QQ", b, 0x18)
        phentsize, phnum = struct.unpack_from("<HH", b, 0x36)
    else:
        entry, phoff = struct.unpack_from("<II", b, 0x18)
        phentsize, phnum = struct.unpack_from("<HH", b, 0x2A)
    out = []
    for i in range(phnum):
        o = phoff + i * phentsize
        p_type, = struct.unpack_from("<I", b, o)
        if is64:
            p_offset, p_vaddr = struct.unpack_from("<QQ", b, o + 0x08)
            p_align, = struct.unpack_from("<Q", b, o + 0x30)
        else:
            p_offset, p_vaddr = struct.unpack_from("<II", b, o + 0x04)
            p_align, = struct.unpack_from("<I", b, o + 0x1C)
        out.append((p_type, p_offset, p_vaddr, p_align))
    return entry, out


def phoff(path: Path) -> int:
    """Where the program header table is, which the engine moves only when it must."""
    b = path.read_bytes()
    return struct.unpack_from("<Q" if b[4] == 2 else "<I", b, 0x20 if b[4] == 2 else 0x1C)[0]


def mapping_fault(before: Path, after: Path) -> str:
    """Why the loader would refuse the output, or "" if it would not.

    A segment is mappable when its file offset and its address agree modulo
    the page size. Android builds every segment to 16 KB and a device with
    16 KB pages will not load a library that is only 4 KB congruent, so the
    output has to be at least as strict as the input it came from.
    """
    _, old = load_segments(before)
    _, new = load_segments(after)
    want = max((a for t, _, _, a in old if t == 1 and a), default=0x1000)
    for t, off, va, align in new:
        if t != 1:
            continue
        if align < want:
            return f"a LOAD segment asks for {align:#x} where the input asked for {want:#x}"
        if (off - va) % want:
            return (f"a LOAD segment at offset {off:#x} address {va:#x} is not "
                    f"congruent modulo {want:#x}")
    return ""


def obfuscate(tool: Path, target: Path, engine: str) -> tuple[Path | None, str]:
    flag = "--junk" if engine == "junk" else "--cff"
    # The junk engine's one question is asked about a PE and these are libraries, so neither engine reads anything.
    proc = subprocess.run([str(tool), flag, str(target)], input="", capture_output=True,
                          text=True, timeout=600, cwd=str(tool.parent))
    out = target.with_name(f"{target.stem}_{engine}{target.suffix}")
    return (out if out.is_file() else None), proc.stdout + proc.stderr


def drive(driver: Path, lib: Path) -> tuple[int, str]:
    r = subprocess.run([str(driver), str(lib)], capture_output=True, text=True, timeout=300)
    return r.returncode, r.stdout + r.stderr


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path, help="the built ObfuGuard")
    ap.add_argument("--compiler", default="cc")
    # So the same exhaustive call test can be pointed at a width other than the host's. `--cflags -m32` builds i386 libraries and an i386 driver, which run natively on an x86-64 kernel -- no emulator, the real loader. Writing a second synthetic builder for 32-bit would have tested the builder, not the engine.
    ap.add_argument("--cflags", default="", help="extra flags for every compile, e.g. -m32")
    args = ap.parse_args()
    extra = args.cflags.split()
    # The tool runs with its own directory as the working directory, so a relative path would be resolved against that one and not against here.
    args.tool = args.tool.resolve()

    shapes = [
        ("O2", ["-O2"]),
        ("O1", ["-O1"]),
        ("O3", ["-O3"]),
        ("Os", ["-Os"]),
        # What the NDK emits, and what a 16 KB-page device requires.
        ("O2-16k", ["-O2", "-Wl,-z,max-page-size=16384"]),
        # Without the stack-protector load a call lands directly after the frame setup, which is different code for the junk engine to relocate: ten bodies here rather than six.
        ("O1-nossp", ["-O1", "-fno-stack-protector"]),
        # No PT_NOTE, which is what musl's toolchain and the BSD ones emit and what 17 runs over the measured corpus were refused for. With no note segment to spend, the engine has to move the program header table into the appended region to have somewhere to write the new PT_LOAD, and a library whose table has moved is one every loader has to still find. That is what dlopen is being asked here.
        ("O2-nonote", ["-O2", "-Wl,--build-id=none", "-fcf-protection=none"]),
    ]
    # The shapes above that only prove something if the compiler really left the segment out.
    needs_no_note = {"O2-nonote"}

    failures = checked = 0
    moved_any = False
    # Per engine, so a pass cannot rest on the other one having done the work.
    moved_by = {"junk": False, "cff": False}
    refused = {"junk": 0, "cff": 0}
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "lib.c").write_text(LIBRARY)
        (d / "drv.c").write_text(DRIVER)
        driver = d / "drv"
        if subprocess.run([args.compiler, "-O1", *extra, "-o", str(driver),
                           str(d / "drv.c"), "-ldl"],
                          capture_output=True).returncode != 0:
            print("the driver would not build - the test did not run")
            return 2

        for label, flags in shapes:
            lib = d / f"lib{label.replace('-', '_')}.so"
            if subprocess.run([args.compiler, "-fPIC", "-shared", *extra, *flags,
                               "-o", str(lib), str(d / "lib.c")],
                              capture_output=True).returncode != 0:
                print(f"  {label:<16} skip  this compiler would not build it")
                continue

            entry, segments = load_segments(lib)
            if label in needs_no_note and any(t == 4 for t, _, _, _ in segments):
                # Said rather than skipped quietly: this shape passing while the note segment is still there would mean the ordinary path had been run twice under two names.
                print(f"  {label:<16} skip  this compiler keeps a PT_NOTE, so the shape "
                      f"this is for cannot be built here")
                continue
            if entry != 0:
                print(f"  {label:<16} FAIL  a shared library with an entry point "
                      f"({entry:#x}) - this test is not testing what it claims")
                failures += 1
                continue

            want_code, want_out = drive(driver, lib)
            if want_code != 0:
                print(f"  {label:<16} FAIL  the library does not work before "
                      f"obfuscation (exit {want_code})")
                failures += 1
                continue

            for engine in ("junk", "cff"):
                name = f"{label}/{engine}"
                obf, log = obfuscate(args.tool, lib, engine)
                if obf is None:
                    said = next((l.strip() for l in log.splitlines()
                                 if "No function could be flattened" in l), "")
                    # Finding nothing eligible is an answer rather than a failure, and at 32 bits it is the true one for every shape here: System V on i386 writes an unwind rule for each argument pushed before each call, so gcc leaves the last rule near the end of these bodies, and the engine keeps the bytes up to it verbatim. Which is not the same as letting any silence pass -- the tool has to say so itself, and at 64 bits, where these same shapes do flatten, it is still a failure.
                    if engine == "cff" and "-m32" in extra and "no body was eligible" in log:
                        print(f"  {name:<16} ok    nothing eligible: "
                              f"{said.split(': ', 1)[-1][:60]}")
                        checked += 1
                        refused[engine] += 1
                        continue
                    last = log.strip().splitlines()[-1].strip() if log.strip() else ""
                    print(f"  {name:<16} FAIL  the tool wrote nothing: "
                          f"{said or last or 'no output'}")
                    failures += 1
                    continue
                checked += 1
                # Searched for within the line rather than matched at its start: the count is not always the first thing on the line that carries it.
                m = next((re.search(r"(Relocated|Flattened) .*", l) for l in log.splitlines()
                          if "Relocated " in l or "Flattened " in l), None)
                moved = m.group(0).strip() if m else ""
                if moved:
                    moved_any = True
                    moved_by[engine] = True

                fault = mapping_fault(lib, obf)
                if fault:
                    print(f"  {name:<16} FAIL  {fault}")
                    failures += 1
                    continue

                # With no PT_NOTE to rewrite there is only one way the output can describe the memory it added, and this is the shape that was built to take it.
                if label in needs_no_note and moved and phoff(obf) == phoff(lib):
                    print(f"  {name:<16} FAIL  the program header table did not move, so "
                          f"the output has no segment mapping what the engine appended")
                    failures += 1
                    continue

                got_code, got_out = drive(driver, obf)
                if got_code != want_code or got_out != want_out:
                    first = next((i for i, (x, y) in enumerate(
                        zip(want_out.splitlines(), got_out.splitlines())) if x != y), None)
                    where = f", first difference on line {first + 1}" if first is not None else ""
                    print(f"  {name:<16} FAIL  exit {want_code} -> {got_code}{where}")
                    if got_out.strip() and got_code != 0:
                        print(f"  {'':<16}       {got_out.strip().splitlines()[0][:120]}")
                    failures += 1
                    continue

                verify = subprocess.run(
                    [sys.executable, str(HERE / "verify_elf.py"), str(lib), str(obf)],
                    capture_output=True, text=True, timeout=600)
                if verify.returncode != 0:
                    why = [l.strip() for l in verify.stdout.splitlines()
                           if l.strip().startswith("X ")]
                    print(f"  {name:<16} FAIL  structure: "
                          f"{why[0][2:] if why else verify.stdout.strip()[-200:]}")
                    for more in why[1:3]:
                        print(f"  {'':<16}       {more[2:]}")
                    failures += 1
                    continue
                print(f"  {name:<16} ok    {moved or 'nothing eligible'}")

    if not checked:
        print("nothing could be built - the test did not run")
        return 2
    if not moved_any:
        print("\nno library had a single body moved - this proves nothing")
        return 1
    for engine in ("junk", "cff"):
        if moved_by[engine] or refused[engine]:
            continue
        print(f"\nthe {engine} engine moved nothing in any shape and never said "
              f"why - this proves nothing about it")
        return 1
    print(f"\n{checked} library/engine pair(s) checked, {failures} failing.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

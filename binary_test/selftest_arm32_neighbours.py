#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Two functions under one .ARM.exidx entry, the first too short to hold a jump.

The linker folds neighbours whose unwinding is identical into one entry, so an entry's extent is not one function. When the first is an empty function, two bytes of `bx lr`, a four-byte jump over it takes the opening instruction of the function after it. No branch in the image says anyone enters there: the caller is another library holding the symbol, or code that computed the address. libc++ is full of this shape, because a destructor that does nothing sits beside the deleting destructor that does.

Both ARM32 engines cut such functions until this was written, 81 exported ones across eleven of 23 shipping libraries for the junk engine and 3 for the flattener, and every structural check passed on the result. So this one builds the shape, calls everything, and compares what is printed.

It also holds the engines to what they should still take, because refusing everything would pass the run: the functions that begin two bytes in, which the symbol names, a function whose address is in a pointer table, which used to be refused because the Thumb bit made the pointer look like one into its middle, and a loop entered by a branch over its own body.

And the pointers themselves come in three encodings. A library links them as REL, RELR or Android's packed stream, and an engine that reads one of the three sees a label table in one build of a library and not in the next.
"""
from __future__ import annotations

import argparse
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

R_ARM_RELATIVE = 23


def fn(name: str, body: str, unwind: str = ".cantunwind", export: bool = True) -> str:
    return (f".align 2\n" + open_fn(name, export) + f".fnstart\n{unwind}\n{body}\n.fnend\n")


def open_fn(name: str, export: bool = True) -> str:
    return ((f".global {name}\n" if export else "") +
            f".type {name}, %function\n.thumb_func\n{name}:\n")


# Straight-line work that changes nothing, because the flattener leaves anything under 48 bytes alone.
FILL = "\n".join(["adds r0, #1", "subs r0, #1"] * 8)


# Several blocks, no call, no pc: something the flattener takes as readily as the junk engine.
def branchy(add: int) -> str:
    return (f"cmp r0, #10\nble 1f\nadds r0, #{add}\nb 2f\n1: adds r0, #{add + 1}\n{FILL}\n"
            f"2: cmp r0, #50\nble 3f\nsubs r0, #1\n{FILL}\n3: bx lr")


# Between groups, a function whose unwinding differs, so the linker cannot fold across it.
def wall(n: int) -> str:
    return fn(f"wall{n}", "push {r4, lr}\nmov r4, r0\nadds r0, r4, #1\npop {r4, pc}",
              ".save {r4, lr}")


LIBRARY = (
    ".syntax unified\n.thumb\n.text\n"
    # Far enough from the startup code that nothing there, read in the wrong instruction set, seems to branch in here.
    ".align 2\n.type pad, %function\npad:\n.fnstart\n.save {r4, lr}\n.rept 6000\nnop\n.endr\nbx lr\n.fnend\n"
    + wall(0)
    # An empty function and the exported one straight after it, both under one entry.
    + fn("quiet", "bx lr") + open_fn("after_quiet") + ".fnstart\n.cantunwind\n" + branchy(3) + "\n.fnend\n"
    + wall(1)
    # The same with the neighbour's symbol gone, which stripping does to every local function.
    + fn("hush", "bx lr") + open_fn("hidden", False) + ".fnstart\n.cantunwind\n" + branchy(5) + "\n.fnend\n"
    + wall(2)
    # Its address taken, through a pointer table that names no symbol.
    + fn("pointed", branchy(7)) + ".type pointed_local, %function\n.thumb_set pointed_local, pointed\n"
    + wall(3)
    # A loop whose test is at the bottom, so its first instruction leaves for good and the next is reached from below.
    + fn("bottom_test", "b 2f\n1: subs r0, #2\n2: cmp r0, #3\nbgt 1b\nbx lr")
    + wall(4)
    # A pointer into its middle: a label table, which has to be refused.
    + fn("labelled", f"cmp r0, #4\nble 1f\nadds r0, #2\n{FILL}\nb 2f\n1: adds r0, #9\nmiddle: nop\n{FILL}\n2: bx lr")
    + wall(5)
    # Two ways in, two bytes apart, the first falling through into the second. Nothing branches to the second and nothing leaves before it, so its symbol is the only thing that says it is there.
    + fn("two_doors", "adds r0, #6\n" + open_fn("second_door") + branchy(4))
    + wall(6)
    # Entered well past its top by a branch out of another function. What the jump does not cover still runs where it was, so this is a body to take.
    + fn("joined", branchy(8) + "\nadds r0, #1\njoin: adds r0, #12\nbx lr")
    + wall(7)
    + fn("joins", "adds r0, #40\nb.w join", ".save {r4, r6, lr}")
    + wall(8)
    + fn("hidden_address", "ldr r0, 1f\n2: add r0, pc\norr r0, r0, #1\nbx lr\n.align 2\n"
                           "1: .word hidden - (2b + 4)", ".save {r4, r5, lr}")
    + ".section .data.rel.ro, \"aw\", %progbits\n.align 2\n.global table\n.type table, %object\n"
      "table:\n.word pointed_local\n.word middle\n.word pointed_local\n.word pointed_local\n"
      ".size table, 16\n"
)

PROGRAM = r'''
#include <cstdio>
typedef int (*fn)(int);
extern "C" {
void quiet(int); int after_quiet(int); void hush(int); int pointed(int); int bottom_test(int);
int labelled(int); fn hidden_address(void); extern fn table[4]; int wall0(int);
int two_doors(int); int second_door(int); int joined(int); int joins(int);
}
int main() {
    long total = 0;
    for (int x = 0; x < 64; x += 7) {
        quiet(x); hush(x);
        const int got[] = { after_quiet(x), hidden_address()(x), pointed(x), table[0](x),
                            bottom_test(x), labelled(x), wall0(x), two_doors(x), second_door(x),
                            joined(x), joins(x) };
        for (int v : got) { std::printf("%d ", v); total += v; }
        std::printf("\n");
    }
    return (int)(total & 7);
}
'''


def heads(path: Path, names: dict[str, int]) -> dict[str, bytes]:
    with open(path, "rb") as fh:
        text = ELFFile(fh).get_section_by_name(".text")
        base, blob = text["sh_addr"], text.data()
    # Two bytes, which is all there is of the shortest.
    return {n: blob[a - base:a - base + 2] for n, a in names.items()}


def exported(path: Path) -> dict[str, int]:
    with open(path, "rb") as fh:
        return {s.name: s["st_value"] & ~1
                for s in ELFFile(fh).get_section_by_name(".dynsym").iter_symbols()
                if s["st_info"]["type"] == "STT_FUNC" and s["st_value"]}


def sleb(v: int) -> bytes:
    out = bytearray()
    while True:
        byte, v = v & 0x7F, v >> 7
        done = (v == 0 and not byte & 0x40) or (v == -1 and byte & 0x40)
        out.append(byte if done else byte | 0x80)
        if done:
            return bytes(out)


def reencode(src: Path, dst: Path, how: str) -> int:
    """The same image with its relative relocations written as RELR or as Android's packed stream. Only ever read by the tool: nothing loads it."""
    blob = bytearray(src.read_bytes())
    with open(src, "rb") as fh:
        elf = ELFFile(fh)
        index, sec = next((i, s) for i, s in enumerate(elf.iter_sections())
                          if s.name == ".rel.dyn")
        header = elf["e_shoff"] + index * elf["e_shentsize"]
        offset, size = sec["sh_offset"], sec["sh_size"]
        relocs = [struct.unpack_from("<II", sec.data(), i) for i in range(0, size, 8)]
    where = sorted(o for o, info in relocs if info & 0xFF == R_ARM_RELATIVE)
    if how == "RELR":
        words, i = [], 0
        while i < len(where):
            words.append(where[i])
            base, i = where[i] + 4, i + 1
            while True:
                bits = 0
                while i < len(where) and where[i] < base + 31 * 4 and (where[i] - base) % 4 == 0:
                    bits |= 1 << ((where[i] - base) // 4 + 1)
                    i += 1
                if not bits:
                    break
                words.append(bits | 1)
                base += 31 * 4
        kind, entry, packed = 19, 4, b"".join(struct.pack("<I", w) for w in words)
    else:
        # One group that shares its info and one that shares nothing, so both ways of reading an entry are walked.
        half = len(where) // 2
        packed = b"APS2" + sleb(len(where)) + sleb(0)
        packed += sleb(half) + sleb(1) + sleb(R_ARM_RELATIVE)
        last = 0
        for o in where[:half]:
            packed += sleb(o - last)
            last = o
        packed += sleb(len(where) - half) + sleb(0)
        for o in where[half:]:
            packed += sleb(o - last) + sleb(R_ARM_RELATIVE)
            last = o
        kind, entry = 0x60000001, 1
    if len(packed) > size:
        raise ValueError(f"{len(packed)} bytes of {how} will not fit where {size} were")
    blob[offset:offset + size] = packed.ljust(size, b"\0")
    struct.pack_into("<I", blob, header + 4, kind)
    struct.pack_into("<I", blob, header + 20, len(packed))
    struct.pack_into("<I", blob, header + 36, entry)
    dst.write_bytes(bytes(blob))
    return len(where)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tool", type=Path, required=True)
    ap.add_argument("--compiler", default="arm-linux-gnueabihf-g++")
    ap.add_argument("--qemu", default="qemu-arm")
    ap.add_argument("--sysroot", default="/usr/arm-linux-gnueabihf")
    ap.add_argument("--verifier-python", default=sys.executable)
    args = ap.parse_args()
    # The tool is run with its own directory as the working directory, so a relative --tool would be looked for inside itself.
    args.tool = args.tool.resolve()

    cc, qemu = shutil.which(args.compiler), shutil.which(args.qemu)
    if not cc or not qemu:
        missing = ", ".join(n for n, p in ((args.compiler, cc), (args.qemu, qemu)) if not p)
        print(f"skipped: {missing} not installed")
        return 0

    here = Path(__file__).resolve().parent
    bad: list[str] = []
    said: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "lib.s").write_text(LIBRARY)
        (d / "main.cpp").write_text(PROGRAM)
        lib, prog = d / "libnear.so", d / "prog"
        for cmd in ([cc, "-shared", "-s", "-Wl,--build-id", "-o", str(lib), str(d / "lib.s")],
                    [cc, "-O1", "-o", str(prog), str(d / "main.cpp"), str(lib)]):
            built = subprocess.run(cmd, capture_output=True, text=True)
            if built.returncode != 0:
                print(f"skipped: this toolchain would not build it\n{built.stderr.strip()[:600]}")
                return 0
        original = lib.read_bytes()
        names = exported(lib)
        was = heads(lib, names)

        def run() -> tuple[int, str]:
            r = subprocess.run([qemu, "-L", args.sysroot, "-E", f"LD_LIBRARY_PATH={d}",
                                str(prog)], capture_output=True, text=True, timeout=120)
            return r.returncode, r.stdout

        flags = {1: "--cff", 2: "--junk"}

        def obfuscate(choice: int, image: Path, suffix: str) -> Path:
            out = image.with_name(image.stem + suffix + image.suffix)
            out.unlink(missing_ok=True)
            got = subprocess.run([str(args.tool), flags[choice], str(image)], input="", text=True,
                                 capture_output=True, timeout=300, cwd=str(args.tool.parent))
            if not out.is_file():
                raise RuntimeError(f"no output for {image.name}:\n{got.stdout}\n{got.stderr}")
            return out

        before = run()
        if len(before[1].splitlines()) != 10:
            print(f"the program does not work before obfuscation: {before!r}")
            return 1

        for choice, suffix, verifier, takes in (
                (2, "_junk", "verify_arm32.py", ("pointed", "bottom_test", "joined", "after_quiet", "second_door")),
                (1, "_cff", "verify_arm32_cff.py", ("pointed", "joined", "after_quiet", "second_door", "labelled"))):
            image = d / "image.so"
            image.write_bytes(original)
            out = obfuscate(choice, image, suffix)
            now = heads(out, names)
            moved = sorted(n for n in names if now[n] != was[n])
            for n in ("quiet", "hush", "two_doors"):
                if n in moved:
                    bad.append(f"{suffix[1:]}: a jump was written over {n}, and another "
                               f"function begins two bytes into it")
            # Taken apart, a function keeps a way back in at each of its blocks. Moved whole it does not.
            if "labelled" in moved and choice == 2:
                bad.append(f"{suffix[1:]}: labelled moved, and a pointer into its middle did not")
            for n in takes:
                if n not in moved:
                    bad.append(f"{suffix[1:]}: {n} was left alone, and nothing about it says "
                               f"it has to be")

            lib.write_bytes(out.read_bytes())
            after = run()
            lib.write_bytes(original)
            if after != before:
                bad.append(f"{suffix[1:]}: the program behaves differently: rc {before[0]} -> "
                           f"{after[0]}, {len(after[1].splitlines())} of 10 lines printed")
            check = subprocess.run([args.verifier_python, str(here / verifier), str(image),
                                    str(out)], capture_output=True, text=True)
            if check.returncode != 0:
                bad.append(f"{suffix[1:]}: {verifier} said "
                           + " / ".join((check.stdout + check.stderr).strip().splitlines()[:3]))

            for how in ("RELR", "APS2"):
                other = d / f"{how}.so"
                count = reencode(image, other, how)
                again = heads(obfuscate(choice, other, suffix), names)
                differs = sorted(n for n in names if (again[n] != was[n]) != (n in moved))
                if differs:
                    bad.append(f"{suffix[1:]}: with its {count} relative relocations written as "
                               f"{how} the engine decides differently about {', '.join(differs)}")
            said.append(f"{suffix[1:]} moved {len(moved)} of {len(names)}")

    if bad:
        for line in bad:
            print(line)
        return 1
    print(f"functions beginning inside a jump over another: {', '.join(said)}, all three "
          f"such bodies refused, the same decisions under REL, RELR and APS2, and the program "
          f"prints what it printed before")
    return 0


if __name__ == "__main__":
    sys.exit(main())

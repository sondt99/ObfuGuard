#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""A 32-bit ARM shared object, obfuscated and then run under qemu.

selftest_arm32_synthetic.py asserts the engine's verdicts and hands the output to verify_arm32.py. Both read the image. Neither runs it, and the gap between structure and behaviour on this engine has now been a segfault twice: once a BL copied with a stale displacement, and once a trampoline holding the address the linker chose rather than the one the loader would use.

The image here is ET_DYN and position-independent in the way a shared library is: every speaker finds its message through a PC-relative ADR and every call is a PC-relative BL, so the program itself does not care where it is mapped. qemu-arm maps an ET_DYN image at a bias, which is the whole point -- a trampoline carrying a link-time address runs perfectly in an ET_EXEC and jumps into nothing here.

Usage:
    python3 selftest_arm32_run.py /path/to/ObfuGuard
"""
from __future__ import annotations

import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

EM_ARM = 40
PT_LOAD, PT_NOTE, PT_ARM_EXIDX = 1, 4, 0x70000001
SHT_PROGBITS, SHT_NOTE, SHT_STRTAB, SHT_DYNSYM = 1, 7, 3, 11
SHF_ALLOC, SHF_EXECINSTR = 0x2, 0x4
STT_FUNC, STB_GLOBAL = 2, 1
EXIDX_CANTUNWIND = 1

MESSAGES = ["arm: one\n", "arm: two\n", "arm: three\n",
            "arm: four\n", "arm: five\n", "arm: six\n"]


def hw(*halfwords: int) -> bytes:
    return b"".join(struct.pack("<H", h) for h in halfwords)


def thumb_bl(at: int, target: int) -> bytes:
    """BL, PC-relative, written out here because its immediate is split across two halfwords with two bits inverted against a sign that is in neither of them."""
    off = target - (at + 4)
    s = (off >> 24) & 1
    i1, i2 = (off >> 23) & 1, (off >> 22) & 1
    j1, j2 = (~i1 ^ s) & 1, (~i2 ^ s) & 1
    imm10, imm11 = (off >> 12) & 0x3FF, (off >> 1) & 0x7FF
    return struct.pack("<HH", 0xF000 | (s << 10) | imm10,
                       0xD000 | (j1 << 13) | (j2 << 11) | imm11)


def adr(at: int, target: int) -> int:
    """ADR r1, target. The program counter an ADR reads is its own address plus four, rounded down to a word, and the immediate it carries is a count of words from there."""
    base = (at + 4) & ~3
    off = target - base
    if off < 0 or off % 4 or off > 1020:
        raise SystemExit(f"a message ended up {off} bytes from the ADR that names it")
    return 0xA100 | (off // 4)


def build(path: Path, lean_index: bool = False, personality: bool = False) -> int:
    """Write the image. With lean_index, .ARM.exidx names only _start.

    That is what a C library built without exceptions looks like: the linker emits one terminating entry near the end of .text and nothing else, so the index describes none of the code. Six of the forty 32-bit ARM libraries in the pinned corpus are shaped that way, libwebp-imageio.so for armv7 reaching 0.6% of its own .text while its symbol table sizes 981 functions.

    The engine finds those functions by splitting the undescribed region on sized symbols, which only happens above a four-kilobyte floor -- one entry covering less than that is a function, not a statement about a region. So each speaker is padded out here: six of them have to exceed the floor between them before the split is even attempted.
    """
    ehdr_size, phdr_size, shdr_size, nphdr = 52, 32, 40, 3
    cursor = (ehdr_size + nphdr * phdr_size + 3) & ~3

    note_off = cursor
    note = struct.pack("<III", 4, 0, 1) + b"ARM\0" + struct.pack("<I", 0)
    cursor = (note_off + len(note) + 3) & ~3

    text_off = cursor
    # Every speaker is the same size however long its message is, so one pass settles the layout and the second only fills in addresses that were already reserved. In lean_index mode they are padded past the split's four-kilobyte floor; the padding is nops, which decode, because a body that does not decode end to end is refused for that reason instead.
    body_size = 1024 if lean_index else 16
    starts = [text_off + i * body_size for i in range(len(MESSAGES))]
    start_at = text_off + len(MESSAGES) * body_size
    start_size = len(MESSAGES) * 4 + 6

    # Where each message goes. A Thumb ADR reaches 1020 bytes, so with a padded body the message cannot sit in a pool past the end of every speaker; it goes inside the speaker that names it, right after the sixteen bytes of code, which is also the literal-pool shape a real compiler emits.
    if lean_index:
        msg_at = [a + 16 for a in starts]
        msg_base = None
    else:
        msg_base = (start_at + start_size + 3) & ~3
        msg_at, off = [], msg_base
        for m in MESSAGES:
            msg_at.append(off)
            off += (len(m) + 3) & ~3
    msgs = b"".join(m.encode().ljust((len(m) + 3) & ~3, b"\0") for m in MESSAGES)

    text = bytearray()
    for i, m in enumerate(MESSAGES):
        a = starts[i]
        text += hw(0xB500,                      # push {lr}
                   0x2001,                      # movs r0, #1     (stdout)
                   adr(a + 4, msg_at[i]),       # adr  r1, msg
                   0x2200 | len(m),             # movs r2, #len
                   0x2704,                      # movs r7, #4     (write)
                   0xDF00,                      # svc  #0
                   0xBD00,                      # pop  {pc}
                   0xBF00)                      # nop, to a word boundary
        if lean_index:
            blob = m.encode().ljust((len(m) + 3) & ~3, b"\0")
            text += blob
            text += hw(*([0xBF00] * ((body_size - 16 - len(blob)) // 2)))
    for i, a in enumerate(starts):
        text += thumb_bl(start_at + i * 4, a)
    text += hw(0x2000, 0x2701, 0xDF00)          # movs r0,#0 / movs r7,#1 / svc #0
    if not lean_index:
        # An ADR reads words, so the messages start on one; the gap is whatever rounding the exit sequence left.
        text += b"\0" * (msg_base - (text_off + len(text)))
        text += msgs
        if text_off + len(text) != msg_base + len(msgs):
            raise SystemExit("the generated image did not land where it was laid out")
    cursor = text_off + len(text)

    # Only the speakers get an index entry, so only the speakers are what the engine sees as functions. _start is not one, and must not move: nothing would be left to enter the program at.
    #
    # With lean_index the index names _start alone, and the speakers are reachable only through the symbol table. _start still must not move, and it does not: it has no sized symbol either.
    exidx_off = cursor
    entries = bytearray()
    described = [start_at] if lean_index else list(starts)
    extab_off = exidx_off + len(described) * 8 if personality else None
    for i, a in enumerate(described):
        here = exidx_off + i * 8
        # With personality, the one real entry points at an .ARM.extab word whose top bit is clear, which is how an image names an unwind routine of its own. The engine refuses a body described that way, because the pointer travels with the entry and not with the body. What it must not do is let that refusal spread to the entries it synthesizes for the region before this one, which say EXIDX_CANTUNWIND and name nothing.
        word1 = (((extab_off - (here + 4)) & 0x7FFFFFFF) if personality
                 else EXIDX_CANTUNWIND)
        entries += struct.pack("<II", (a - here) & 0x7FFFFFFF, word1)
    cursor = exidx_off + len(entries)
    extab = struct.pack("<I", 0) if personality else b""
    cursor += len(extab)

    dynstr, str_off = bytearray(b"\0"), []
    for i in range(len(MESSAGES)):
        str_off.append(len(dynstr))
        dynstr += f"speak_{i}".encode() + b"\0"
    dynstr_off = cursor
    cursor = (cursor + len(dynstr) + 3) & ~3

    dynsym_off = cursor
    syms = bytearray(struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0))
    for i, a in enumerate(starts):
        # The low bit says Thumb, which is how a stripped library records it.
        syms += struct.pack("<IIIBBH", str_off[i], a | 1, body_size,
                            (STB_GLOBAL << 4) | STT_FUNC, 0, 1)
    cursor = dynsym_off + len(syms)

    names = ["", ".text", ".ARM.exidx", ".note.arm", ".dynsym", ".dynstr", ".shstrtab"]
    if personality:
        names.insert(3, ".ARM.extab")
    shstr, name_off = bytearray(), {}
    for n in names:
        name_off[n] = len(shstr)
        shstr += n.encode() + b"\0"
    shstr_off = cursor
    cursor = (cursor + len(shstr) + 3) & ~3
    shoff = cursor

    def shdr(name, typ, flags, off_, size, align, entsize=0, link=0, info=0):
        return struct.pack("<10I", name_off[name], typ, flags, off_, off_, size,
                           link, info, align, entsize)

    sections = b"".join((
        shdr("", 0, 0, 0, 0, 0),
        shdr(".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_off, len(text), 4),
        shdr(".ARM.exidx", SHT_PROGBITS, SHF_ALLOC, exidx_off, len(entries), 4, 8),
        *((shdr(".ARM.extab", SHT_PROGBITS, SHF_ALLOC, extab_off, len(extab), 4),)
          if personality else ()),
        shdr(".note.arm", SHT_NOTE, SHF_ALLOC, note_off, len(note), 4),
        shdr(".dynsym", SHT_DYNSYM, SHF_ALLOC, dynsym_off, len(syms), 4, 16, link=5, info=1),
        shdr(".dynstr", SHT_STRTAB, SHF_ALLOC, dynstr_off, len(dynstr), 1),
        shdr(".shstrtab", SHT_STRTAB, 0, shstr_off, len(shstr), 1),
    ))

    load_end = dynsym_off + len(syms)
    phdrs = b"".join((
        struct.pack("<8I", PT_LOAD, 0, 0, 0, load_end, load_end, 5, 0x1000),
        struct.pack("<8I", PT_NOTE, note_off, note_off, note_off, len(note), len(note), 4, 4),
        struct.pack("<8I", PT_ARM_EXIDX, exidx_off, exidx_off, exidx_off,
                    len(entries), len(entries), 4, 4),
    ))
    ehdr = (b"\x7fELF" + bytes((1, 1, 1, 0)) + b"\0" * 8
            + struct.pack("<HHIIIIIHHHHHH", 3, EM_ARM, 1, start_at | 1, ehdr_size,
                          shoff, 0x5000200, ehdr_size, phdr_size, nphdr, shdr_size,
                          len(names), names.index(".shstrtab")))

    out = bytearray(ehdr + phdrs)

    def put(o, blob):
        if len(out) < o:
            out.extend(b"\0" * (o - len(out)))
        out[o:o + len(blob)] = blob

    put(note_off, note)
    put(text_off, bytes(text))
    put(exidx_off, bytes(entries))
    if personality:
        put(extab_off, extab)
    put(dynstr_off, bytes(dynstr))
    put(dynsym_off, bytes(syms))
    put(shstr_off, bytes(shstr))
    put(shoff, sections)
    path.write_bytes(bytes(out))
    path.chmod(0o755)
    # In lean_index mode the index names _start, so the engine can move that too: seven describable bodies, not six. It still enters at the original address, where a trampoline now is. With personality that one entry is refused, which leaves the six speakers the split found.
    if personality:
        return len(starts)
    return len(starts) + (1 if lean_index else 0)


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    tool = Path(sys.argv[1]).resolve()
    if not tool.is_file():
        print(f"{tool} is not there")
        return 2
    qemu = shutil.which("qemu-arm")
    if not qemu:
        print("qemu-arm is not installed - the test did not run")
        return 2

    want = "".join(MESSAGES)
    results = []
    shapes = ((False, False, "an index that names every function"),
              (True, False, "an index that names none of them"),
              (True, True, "an index that names none of them and unwinds through a routine of its own"))
    for lean, personality, label in shapes:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "arm32"
            count = build(exe, lean_index=lean, personality=personality)

            before = subprocess.run([qemu, str(exe)], capture_output=True, text=True)
            if before.returncode != 0 or before.stdout != want:
                print(f"with {label}, the program does not work before obfuscation: "
                      f"rc={before.returncode} out={before.stdout!r}")
                return 1

            got = subprocess.run([str(tool)], input=f"2\n{exe}\n",
                                 capture_output=True, text=True)
            out = exe.parent / f"{exe.name}_junk"
            if not out.is_file():
                print(f"with {label}, the tool wrote no output:\n"
                      f"{got.stdout}\n{got.stderr}")
                return 1
            m = re.search(r"Relocated (\d+) of", got.stdout)
            moved = int(m.group(1)) if m else 0
            # Every body in this image is movable by construction, so the count is exact and not a floor. "More than zero" is what this used to ask, and it passes with one body moved out of seven -- which is what removing the split that finds functions in an undescribed region looks like.
            if moved != count:
                print(f"with {label}, {moved} of {count} body/bodies moved; "
                      f"every one of them should have:\n{got.stdout}")
                return 1
            out.chmod(0o755)

            after = subprocess.run([qemu, str(out)], capture_output=True, text=True)
            if after.returncode != before.returncode or after.stdout != before.stdout:
                print(f"with {label}, the obfuscated program behaves differently\n"
                      f"  before: rc={before.returncode} {before.stdout!r}\n"
                      f"  after:  rc={after.returncode} {after.stdout!r}\n"
                      f"  {moved} of {count} body/bodies were relocated")
                return 1
            results.append((label, moved, count, after.returncode))

    for label, moved, count, rc in results:
        print(f"32-bit ARM ET_DYN image with {label}: {moved} of {count} "
              f"body/bodies relocated, output identical before and after, exit code {rc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

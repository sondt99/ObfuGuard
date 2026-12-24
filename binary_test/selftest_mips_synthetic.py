#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""A 32-bit MIPS program, obfuscated and then run under qemu.

The structural check in verify_mips.py reads the output. This runs it, which is the only thing that can catch a trampoline that assembles cleanly and jumps somewhere useless, or a branch whose re-encoded offset is off by one word.

The image is built here rather than compiled, because no MIPS cross-compiler is needed for that and none is installed: keystone assembles the instructions, and the ELF around them -- one PT_LOAD, a PT_NOTE for the engine to convert into the load it appends, .eh_frame and the PT_GNU_EH_FRAME that makes the engine willing to look at it -- is forty lines of struct.pack.

Each function writes its own message with a raw write(2) and returns. A trampoline that lands wrong writes nothing, or writes it twice, or dies; all three fail the comparison.

Usage:
    python3 selftest_mips_synthetic.py /path/to/ObfuGuard
"""
from __future__ import annotations

import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    import keystone
except ImportError:
    print("keystone is not installed - the test did not run")
    sys.exit(2)

BASE = 0x00400000
PT_LOAD, PT_NOTE, PT_GNU_EH_FRAME = 1, 4, 0x6474E550
EM_MIPS = 8

# Each speaker is a real function: it sets up a frame, branches over something so there is a PC-relative branch to preserve, writes its message with a raw write(2), and returns.
#
# Two things about keystone shape this. It fills delay slots itself, so no nop is ever written here -- writing one puts two in. And `jal label` is expanded into the position-independent call sequence, which needs a $gp this program never sets up; so calls go through `lui/ori/jalr $t9` instead, which is also exactly the convention the engine relies on, with $t9 holding the address the callee was entered at.
#
# Every instruction below is a fixed size whatever its operands, which is what lets the addresses be computed in one pass: `li` of a value over 16 bits would quietly become two instructions and move everything after it.
SPEAKER = """
    addiu $sp, $sp, -32
    sw    $ra, 28($sp)
    li    $t0, {tag}
    li    $t1, {tag}
    beq   $t0, $t1, same_{n}
    li    $a0, 2
    b     done_{n}
same_{n}:
    li    $a0, 1
    lui   $a1, {msg_hi}
    ori   $a1, $a1, {msg_lo}
    addu  $a1, $a1, $s0
    li    $a2, {length}
    li    $v0, 4004
    syscall
done_{n}:
    nop
"""

# Every speaker ends by branching out of itself to this, which no FDE covers and which therefore never moves. That is the point of it: a branch whose target stays put while the branch itself moves is the one thing the engine has to re-encode, and a body whose branches all stay inside it would never exercise that at all. All six keep the same frame, so one epilogue serves them.
EPILOGUE = """
    lw    $ra, 28($sp)
    addiu $sp, $sp, 32
    jr    $ra
"""

MESSAGES = ["mips: one\n", "mips: two\n", "mips: three\n",
            "mips: four\n", "mips: five\n", "mips: six\n"]


def leave_body(at: int, target: int, absolute: bool) -> bytes:
    """A jump out of the body and its delay slot, encoded here because keystone will not take an absolute address for a branch and its labels cannot cross calls.

    Half the speakers leave through `j`, which carries the address and is right wherever it sits as long as the top four bits of the program counter do not change, and half through `beq $zero, $zero`, which carries a distance and has to be re-encoded. The two are the engine's two separate paths and a test that used one would say nothing about the other.
    """
    if absolute:
        return struct.pack("<II", (2 << 26) | ((target >> 2) & 0x03FFFFFF), 0)
    off = (target - (at + 4)) // 4
    if not -0x8000 <= off < 0x8000:
        raise SystemExit("the epilogue ended up out of branch reach")
    return struct.pack("<II", (4 << 26) | (off & 0xFFFF), 0)


def assemble(text: str, at: int) -> bytes:
    ks = keystone.Ks(keystone.KS_ARCH_MIPS,
                     keystone.KS_MODE_MIPS32 + keystone.KS_MODE_LITTLE_ENDIAN)
    enc, _ = ks.asm(text, at)
    return bytes(enc)


def uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def sleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        done = (v == 0 and not (b & 0x40)) or (v == -1 and (b & 0x40))
        out.append(b | (0 if done else 0x80))
        if done:
            return bytes(out)


def pad4(b: bytes, fill: bytes = b"\x00") -> bytes:
    return b + fill * ((-len(b)) % 4)


def build(path: Path, pie: bool = False) -> dict:
    """One PT_LOAD holding code, messages, .eh_frame and .eh_frame_hdr."""
    code_at = BASE + 0x1000

    def speaker(i: int, msg_at: int, at: int, epilogue_at: int) -> bytes:
        head = assemble(SPEAKER.format(n=i, tag=0x1234 + i,
                                       msg_hi=(msg_at >> 16) & 0xFFFF,
                                       msg_lo=msg_at & 0xFFFF,
                                       length=len(MESSAGES[i])), at)
        # In a relocatable image `j` is simply wrong: it carries an absolute address that nothing fixes up at load time, which is why the real MIPS library has none. There the exit is always the relative form.
        return head + leave_body(at + len(head), epilogue_at,
                                 not pie and i % 2 == 1)

    # Sizes do not depend on the operands, so one measuring pass with a placeholder address settles the whole layout.
    cursor, starts, sizes = code_at, [], []
    for i in range(len(MESSAGES)):
        starts.append(cursor)
        n = len(speaker(i, 0x40000000, cursor, cursor + 0x100))
        sizes.append(n)
        cursor += n
    epilogue_at = cursor
    epilogue = assemble(EPILOGUE, epilogue_at)
    cursor += len(epilogue)
    start_at = cursor
    if pie:
        # $s0 is the load bias, which the program has to work out for itself: `bal` leaves the runtime address of the next instruction in $ra, and what that address was at link time is known here.
        after_bal = start_at + 8
        prologue = (f"bal pc_here\npc_here:\nlui $s0, {(after_bal >> 16) & 0xFFFF}\n"
                    f"ori $s0, $s0, {after_bal & 0xFFFF}\nsubu $s0, $ra, $s0\n")
        call = "addu $t9, $t9, $s0\njalr $t9\n"
    else:
        prologue = "li $s0, 0\n"
        call = "jalr $t9\n"
    start_src = prologue + "".join(
        f"lui $t9, {(a >> 16) & 0xFFFF}\nori $t9, $t9, {a & 0xFFFF}\n{call}"
        for a in starts) + "li $a0, 0\nli $v0, 4001\nsyscall\n"
    start_body = assemble(start_src, start_at)
    msg_base = (start_at + len(start_body) + 3) & ~3
    msg_addr, off = [], msg_base
    for m in MESSAGES:
        msg_addr.append(off)
        off += len(m)

    bodies = [speaker(i, msg_addr[i], starts[i], epilogue_at)
              for i in range(len(MESSAGES))]
    for b, n in zip(bodies, sizes):
        if len(b) != n:
            raise SystemExit("a speaker changed size once its operands were real")
    msgs = b"".join(m.encode() for m in MESSAGES)
    code = b"".join(bodies) + epilogue + start_body
    code_blob = code + b"\x00" * (msg_base - (code_at + len(code))) + msgs
    blob_end = msg_base + len(msgs)

    # .eh_frame: one CIE saying FDE pointers are pcrel|sdata4, then one FDE per speaker. That encoding is the only one the engine rewrites, and the CIE must carry no personality routine.
    cie_body = (b"\x01" + b"zR\x00" + uleb(1) + sleb(-4) + uleb(31) +
                uleb(1) + b"\x1b" + b"\x0c" + uleb(29) + uleb(0))
    cie = pad4(struct.pack("<II", 0, 0) + cie_body)
    cie = struct.pack("<I", len(cie) - 4) + cie[4:]

    eh_at = (blob_end + 3) & ~3
    frame = bytearray(cie)
    fde_at = []
    for s, n in zip(starts, sizes):
        here = eh_at + len(frame)
        fde_at.append(here)
        body = pad4(struct.pack("<ii", s - (here + 8), n) + uleb(0))
        frame += struct.pack("<II", len(body) + 4, here + 4 - eh_at) + body
    frame += struct.pack("<I", 0)            # terminator
    frame = bytes(frame)

    hdr_at = eh_at + len(frame)
    hdr = bytearray(struct.pack("<BBBB", 1, 0x1B, 0x03, 0x3B))
    hdr += struct.pack("<i", eh_at - (hdr_at + 4))
    hdr += struct.pack("<I", len(starts))
    for s, f in zip(starts, fde_at):
        hdr += struct.pack("<ii", s - hdr_at, f - hdr_at)
    hdr = bytes(hdr)

    # The spare program header the engine converts into the load it appends.
    note = struct.pack("<III", 4, 4, 3) + b"GNU\x00" + struct.pack("<I", 0x5EED)

    ehdr_len, phdr_len, nph = 52, 32, 3
    note_off = ehdr_len + phdr_len * nph
    data = bytearray(b"\x00" * (code_at - BASE))
    data[note_off:note_off + len(note)] = note
    data[code_at - BASE:code_at - BASE + len(code_blob)] = code_blob
    data = bytearray(data.ljust(eh_at - BASE, b"\x00")) + frame + hdr
    # What PT_LOAD maps. The string table and the section headers come after it and are not mapped, so they are not counted here.
    total = len(data)

    # Section headers, because the engine reads .eh_frame through them: a program header table alone says where the unwind data is mapped but not which bytes are which section.
    names = [b"", b".text", b".eh_frame", b".eh_frame_hdr", b".note.gnu.build-id",
             b".shstrtab"]
    shstr = bytearray(b"\x00")
    name_off = {b"": 0}
    for n in names[1:]:
        name_off[n] = len(shstr)
        shstr += n + b"\x00"
    shstr_off = len(data)
    data += bytes(shstr)
    sh_off = (len(data) + 3) & ~3
    data = bytearray(bytes(data).ljust(sh_off, b"\x00"))

    def shdr(name, typ, flags, addr, off, size, align, entsize=0):
        return struct.pack("<10I", name_off[name], typ, flags, addr, off, size,
                           0, 0, align, entsize)

    shdrs = (shdr(b"", 0, 0, 0, 0, 0, 0) +
             shdr(b".text", 1, 0x6, code_at, code_at - BASE, len(code), 4) +
             shdr(b".eh_frame", 1, 0x2, eh_at, eh_at - BASE, len(frame), 4) +
             shdr(b".eh_frame_hdr", 1, 0x2, hdr_at, hdr_at - BASE, len(hdr), 4) +
             shdr(b".note.gnu.build-id", 7, 0x2, BASE + note_off, note_off, len(note), 4) +
             shdr(b".shstrtab", 3, 0, 0, shstr_off, len(shstr), 1))
    data += shdrs

    ehdr = struct.pack("<16sHHIIIIIHHHHHH",
                       b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8,
                       3 if pie else 2, EM_MIPS, 1, start_at, ehdr_len, sh_off, 0x1001,
                       ehdr_len, phdr_len, nph, 40, 6, 5)
    phdrs = (struct.pack("<8I", PT_LOAD, 0, BASE, BASE, total, total, 5, 0x1000) +
             struct.pack("<8I", PT_NOTE, note_off, BASE + note_off, BASE + note_off,
                         len(note), len(note), 4, 4) +
             struct.pack("<8I", PT_GNU_EH_FRAME, hdr_at - BASE, hdr_at, hdr_at,
                         len(hdr), len(hdr), 4, 4))
    data[0:len(ehdr)] = ehdr
    data[ehdr_len:ehdr_len + len(phdrs)] = phdrs
    path.write_bytes(bytes(data))
    path.chmod(0o755)
    return {"bodies": len(starts)}


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    tool = Path(sys.argv[1]).resolve()
    if not tool.is_file():
        print(f"{tool} is not there")
        return 2
    qemu = shutil.which("qemu-mipsel")
    if not qemu:
        print("qemu-mipsel is not installed - the test did not run")
        return 2

    want = "".join(MESSAGES)
    # Both kinds, because the engine writes a different trampoline for each and only one of them is right in either. The relocatable run is the one that matters: every Android library is ET_DYN, and an absolute jump in one lands wherever the loader's bias happens to point. Written as a fixed-address image first, the same program ran perfectly after obfuscation and told nothing.
    for pie in (False, True):
        kind = "ET_DYN (the loader may put it anywhere)" if pie else "ET_EXEC (fixed address)"
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            exe = d / "mips"
            build(exe, pie=pie)

            before = run([qemu, str(exe)])
            if before.returncode != 0 or before.stdout != want:
                print(f"{kind}: the program does not work before obfuscation: "
                      f"rc={before.returncode} out={before.stdout!r}")
                return 1

            got = run([str(tool)], input=f"2\n{exe}\n")
            out = exe.parent / f"{exe.name}_junk"
            if not out.is_file():
                print(f"{kind}: the tool wrote no output:\n{got.stdout}\n{got.stderr}")
                return 1
            m = re.search(r"Relocated (\d+) of (\d+) eligible", got.stdout)
            moved = int(m.group(1)) if m else 0
            if moved == 0:
                print(f"{kind}: no body was moved, so nothing was tested:\n{got.stdout}")
                return 1
            out.chmod(0o755)

            after = run([qemu, str(out)])
            if after.returncode != before.returncode or after.stdout != before.stdout:
                print(f"{kind}: the obfuscated program behaves differently\n"
                      f"  before: rc={before.returncode} {before.stdout!r}\n"
                      f"  after:  rc={after.returncode} {after.stdout!r}\n"
                      f"  {moved} body/bodies were relocated")
                return 1
            print(f"32-bit MIPS {kind}: {moved} body/bodies relocated, output identical "
                  f"before and after, exit code {after.returncode}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

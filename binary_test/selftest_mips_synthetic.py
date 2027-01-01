#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""A MIPS program, obfuscated and then run under qemu, at both widths and at the addresses where the jump left behind changes shape.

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
    {addi}  $sp, $sp, -32
    {st}    $ra, 24($sp)
    li    $t0, {tag}
    li    $t1, {tag}
    beq   $t0, $t1, same_{n}
    li    $a0, 2
    b     done_{n}
same_{n}:
    li    $a0, 1
    lui   $a1, {msg_hi}
    ori   $a1, $a1, {msg_lo}
    {add}  $a1, $a1, $s0
    li    $a2, {length}
    li    $v0, {write}
    syscall
done_{n}:
    nop
"""

# Every speaker ends by branching out of itself to this. That is the point of it: a branch whose target stays put while the branch itself moves is the one thing the engine has to re-encode, and a body whose branches all stay inside would say nothing about it. It is a function of its own, sixteen bytes long, with _start right after it. The shortest jump is sixteen bytes and every other form is longer, so it moves only where the shortest one reaches, and anywhere else the jump would run on over the first instructions of _start.
EPILOGUE = """
    {ld}    $ra, 24($sp)
    {addi}  $sp, $sp, 32
    jr    $ra
"""

# o32 and n64 differ in the register width, the syscall numbers, and nothing else this program does.
class Abi:
    def __init__(self, bits: int):
        self.bits = bits
        self.wide = bits == 64
        self.addi = "daddiu" if self.wide else "addiu"
        self.add = "daddu" if self.wide else "addu"
        self.sub = "dsubu" if self.wide else "subu"
        self.st = "sd" if self.wide else "sw"
        self.ld = "ld" if self.wide else "lw"
        self.write = 5001 if self.wide else 4004
        self.exit = 5058 if self.wide else 4001
        self.ks_mode = (keystone.KS_MODE_MIPS64 if self.wide
                        else keystone.KS_MODE_MIPS32)
        self.qemu = "qemu-mips64el" if self.wide else "qemu-mipsel"
        self.fde_enc = 0x1C if self.wide else 0x1B
        self.ehdr_len = 64 if self.wide else 52
        self.phdr_len = 56 if self.wide else 32
        self.shdr_len = 64 if self.wide else 40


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


def assemble(text: str, at: int, abi) -> bytes:
    ks = keystone.Ks(keystone.KS_ARCH_MIPS, abi.ks_mode + keystone.KS_MODE_LITTLE_ENDIAN)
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


def build(path: Path, pie: bool = False, bits: int = 32, base: int = BASE) -> int:
    """One PT_LOAD holding code, messages, .eh_frame and .eh_frame_hdr."""
    abi = Abi(bits)
    code_at = base + 0x1000
    # Every address the program itself uses is written as two sixteen-bit halves plus $s0. Where the image sits higher than two halves reach, $s0 holds the part they leave out.
    high = base - BASE if not pie else 0

    def speaker(i: int, msg_at: int, at: int, epilogue_at: int) -> bytes:
        head_ = assemble(SPEAKER.format(n=i, tag=0x1234 + i, addi=abi.addi, st=abi.st,
                                        add=abi.add, write=abi.write,
                                        msg_hi=((msg_at - high) >> 16) & 0xFFFF,
                                        msg_lo=(msg_at - high) & 0xFFFF,
                                        length=len(MESSAGES[i])), at, abi)
        # In a relocatable image `j` is simply wrong: it carries an absolute address that nothing fixes up at load time, which is why the real MIPS library has none. There the exit is always the relative form.
        return head_ + leave_body(at + len(head_), epilogue_at, not pie and i % 2 == 1)

    # Sizes do not depend on the operands, so one measuring pass with a placeholder address settles the whole layout.
    cursor, starts, sizes = code_at, [], []
    for i in range(len(MESSAGES)):
        starts.append(cursor)
        n = len(speaker(i, high + 0x40000000, cursor, cursor + 0x100))
        sizes.append(n)
        cursor += n
    epilogue_at = cursor
    epilogue = assemble(EPILOGUE.format(ld=abi.ld, addi=abi.addi), epilogue_at, abi)
    cursor += len(epilogue)

    start_at = cursor
    if pie:
        # $s0 is the load bias, which the program has to work out for itself: `bal` leaves the runtime address of the next instruction in $ra, and what that address was at link time is known here.
        after_bal = start_at + 8
        prologue = (f"bal pc_here\npc_here:\nlui $s0, {(after_bal >> 16) & 0xFFFF}\n"
                    f"ori $s0, $s0, {after_bal & 0xFFFF}\n{abi.sub} $s0, $ra, $s0\n")
        call = f"{abi.add} $t9, $t9, $s0\njalr $t9\n"
    elif high:
        prologue = (f"lui $s0, {(high >> 32) & 0xFFFF}\nori $s0, $s0, {(high >> 16) & 0xFFFF}\n"
                    f"dsll $s0, $s0, 16\nori $s0, $s0, {high & 0xFFFF}\n")
        call = f"{abi.add} $t9, $t9, $s0\njalr $t9\n"
    else:
        prologue = "li $s0, 0\n"
        call = "jalr $t9\n"
    start_src = prologue + "".join(
        f"lui $t9, {((a - high) >> 16) & 0xFFFF}\nori $t9, $t9, {(a - high) & 0xFFFF}\n{call}"
        for a in starts) + f"li $a0, 0\nli $v0, {abi.exit}\nsyscall\n"
    start_body = assemble(start_src, start_at, abi)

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

    # .eh_frame: one CIE saying how an FDE names its function, then one FDE per speaker. The CIE must carry no personality routine.
    cie_body = (b"\x01" + b"zR\x00" + uleb(1) + sleb(-8 if abi.wide else -4) + uleb(31) +
                uleb(1) + bytes((abi.fde_enc,)) + b"\x0c" + uleb(29) + uleb(0))
    cie = pad4(struct.pack("<II", 0, 0) + cie_body)
    cie = struct.pack("<I", len(cie) - 4) + cie[4:]

    eh_at = (blob_end + 3) & ~3
    frame = bytearray(cie)
    fde_at = []
    described = list(zip(starts + [epilogue_at], sizes + [len(epilogue)]))
    if len(epilogue) != 16:
        raise SystemExit(f"the epilogue is {len(epilogue)} bytes and has to be sixteen")
    for a, n in described:
        here = eh_at + len(frame)
        fde_at.append(here)
        # Eight-byte fields at n64, four at o32: the one place in the entry the width shows.
        pair = (struct.pack("<qQ", a - (here + 8), n) if abi.wide
                else struct.pack("<iI", a - (here + 8), n))
        fbody = pad4(pair + uleb(0))
        frame += struct.pack("<II", len(fbody) + 4, here + 4 - eh_at) + fbody
    frame += struct.pack("<I", 0)            # terminator
    frame = bytes(frame)

    hdr_at = eh_at + len(frame)
    hdr = bytearray(struct.pack("<BBBB", 1, 0x1B, 0x03, 0x3B))
    hdr += struct.pack("<i", eh_at - (hdr_at + 4))
    hdr += struct.pack("<I", len(described))
    for (a, _n), f in zip(described, fde_at):
        hdr += struct.pack("<ii", a - hdr_at, f - hdr_at)
    hdr = bytes(hdr)

    # The spare program header the engine converts into the load it appends.
    note = struct.pack("<III", 4, 4, 3) + b"GNU\x00" + struct.pack("<I", 0x5EED)

    nph = 3
    note_off = abi.ehdr_len + abi.phdr_len * nph
    data = bytearray(b"\x00" * (code_at - base))
    data[note_off:note_off + len(note)] = note
    data[code_at - base:code_at - base + len(code_blob)] = code_blob
    data = bytearray(data.ljust(eh_at - base, b"\x00")) + frame + hdr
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
    sh_off = (len(data) + 7) & ~7
    data = bytearray(bytes(data).ljust(sh_off, b"\x00"))

    def shdr(name, typ, flags, addr, off_, size, align, entsize=0):
        if abi.wide:
            return struct.pack("<IIQQQQIIQQ", name_off[name], typ, flags, addr, off_,
                               size, 0, 0, align, entsize)
        return struct.pack("<10I", name_off[name], typ, flags, addr, off_, size,
                           0, 0, align, entsize)

    shdrs = (shdr(b"", 0, 0, 0, 0, 0, 0) +
             shdr(b".text", 1, 0x6, code_at, code_at - base, len(code), 4) +
             shdr(b".eh_frame", 1, 0x2, eh_at, eh_at - base, len(frame), 4) +
             shdr(b".eh_frame_hdr", 1, 0x2, hdr_at, hdr_at - base, len(hdr), 4) +
             shdr(b".note.gnu.build-id", 7, 0x2, base + note_off, note_off, len(note), 4) +
             shdr(b".shstrtab", 3, 0, 0, shstr_off, len(shstr), 1))
    data += shdrs

    ident = b"\x7fELF" + bytes((2 if abi.wide else 1, 1, 1, 0)) + b"\x00" * 8
    etype = 3 if pie else 2
    if abi.wide:
        ehdr = struct.pack("<16sHHIQQQIHHHHHH", ident, etype, EM_MIPS, 1, start_at,
                           abi.ehdr_len, sh_off, 0x80000007, abi.ehdr_len,
                           abi.phdr_len, nph, abi.shdr_len, 6, 5)
        phdrs = b"".join(
            # ELF64 puts p_flags second, not second to last: the one field whose move between the widths produces a header that parses and is wrong.
            struct.pack("<IIQQQQQQ", t, fl, o, v, v, sz, sz, al)
            for t, fl, o, v, sz, al in (
                (PT_LOAD, 5, 0, base, total, 0x1000),
                (PT_NOTE, 4, note_off, base + note_off, len(note), 4),
                (PT_GNU_EH_FRAME, 4, hdr_at - base, hdr_at, len(hdr), 4)))
    else:
        ehdr = struct.pack("<16sHHIIIIIHHHHHH", ident, etype, EM_MIPS, 1, start_at,
                           abi.ehdr_len, sh_off, 0x1001, abi.ehdr_len,
                           abi.phdr_len, nph, abi.shdr_len, 6, 5)
        phdrs = b"".join(
            struct.pack("<8I", t, o, v, v, sz, sz, fl, al)
            for t, fl, o, v, sz, al in (
                (PT_LOAD, 5, 0, base, total, 0x1000),
                (PT_NOTE, 4, note_off, base + note_off, len(note), 4),
                (PT_GNU_EH_FRAME, 4, hdr_at - base, hdr_at, len(hdr), 4)))
    data[0:len(ehdr)] = ehdr
    data[abi.ehdr_len:abi.ehdr_len + len(phdrs)] = phdrs
    path.write_bytes(bytes(data))
    path.chmod(0o755)
    return len(starts)


def run(cmd, **kw):
    """The finished process. One that does not finish in time counts as having ended with 124: a jump into the wrong place is as likely to go round for ever as to crash."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30, **kw)
    except subprocess.TimeoutExpired as late:
        return subprocess.CompletedProcess(cmd, 124, (late.stdout or b"").decode("utf-8", "replace"), "still running after 30 s")


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    tool = Path(sys.argv[1]).resolve()
    if not tool.is_file():
        print(f"{tool} is not there")
        return 2

    want = "".join(MESSAGES)
    verifier = Path(__file__).resolve().with_name("verify_mips.py")
    speakers = len(MESSAGES)
    all_of_them = speakers + 1               # and the sixteen bytes they leave through
    # Two things change what the engine writes and each has a wrong answer that runs. ET_EXEC against ET_DYN decides whether the trampoline may name an address or has to compute one -- written as a fixed-address image first, the same program ran perfectly after obfuscation and told nothing. o32 against n64 decides whether the add is addu or daddu, and addu is right exactly while every address fits in 32 bits.
    #
    # A third one hid behind the address all four of those are built at. Below 2 GB, building the destination out of two sixteen-bit halves is right on both processors. From 0x80000000 a 64-bit one sign-extends the result, and from 2^32 two halves are not enough, so an n64 program is built on either side of each line. 0x120000000 is where the GNU linker puts one that asked for nothing.
    images = [(bits, pie, BASE, speakers if pie else all_of_them) for bits in (32, 64) for pie in (False, True)]
    images += [(64, False, 0x90000000, speakers), (64, False, 0x120000000, speakers), (64, False, 0x9234560000, speakers),
               # The code ends just below 0x80000000 and what is appended begins at it. That line is also the edge of a 256 MB region, so the half that leaves through `j` has to stay where it is.
               (64, False, 0x7FFFE000, speakers // 2)]
    ran = 0
    missing = set()
    for bits, pie, base, expected in images:
        abi = Abi(bits)
        qemu = shutil.which(abi.qemu)
        if not qemu:
            if bits not in missing:
                print(f"{abi.qemu} is not installed - the {bits}-bit half did not run")
            missing.add(bits)
            continue
        kind = (f"{bits}-bit " + ("ET_DYN (the loader may put it anywhere)" if pie else "ET_EXEC (fixed address)")
                + (f" at {base:#x}" if base != BASE else ""))
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "mips"
            build(exe, pie=pie, bits=bits, base=base)

            before = run([qemu, str(exe)])
            if before.returncode != 0 or before.stdout != want:
                print(f"{kind}: the program does not work before obfuscation: "
                      f"rc={before.returncode} out={before.stdout!r}")
                return 1

            got = run([str(tool), "--junk", str(exe)], input="")
            out = exe.parent / f"{exe.name}_junk"
            if not out.is_file():
                print(f"{kind}: the tool wrote no output:\n{got.stdout}\n{got.stderr}")
                return 1
            m = re.search(r"Relocated (\d+) of (\d+) eligible", got.stdout)
            moved = int(m.group(1)) if m else 0
            out.chmod(0o755)

            after = run([qemu, str(out)])
            if after.returncode != before.returncode or after.stdout != before.stdout:
                print(f"{kind}: the obfuscated program behaves differently\n"
                      f"  before: rc={before.returncode} {before.stdout!r}\n"
                      f"  after:  rc={after.returncode} {after.stdout!r}\n"
                      f"  {moved} body/bodies were relocated")
                return 1
            if moved != expected:
                print(f"{kind}: {moved} bodies were moved and {expected} should have been:\n{got.stdout}")
                return 1
            # Running says the jumps arrive. This says where: that the address each one builds is the address its body was moved to, and that the unwinder is told about the same one.
            read = run([sys.executable, str(verifier), str(exe), str(out)])
            if read.returncode != 0:
                print(f"{kind}: the program runs and verify_mips.py does not accept it:\n{read.stdout}{read.stderr}")
                return 1
            print(f"MIPS {kind}: {moved} body/bodies relocated, output identical "
                  f"before and after, exit code {after.returncode}")
            ran += 1

    # No program can be loaded here, and four pieces of sixteen bits cannot name it either. What matters is that the engine says so instead of leaving out the bits that do not fit.
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "mips"
        build(exe, bits=64, base=1 << 50)
        got = run([str(tool), "--junk", str(exe)], input="")
        reason = f"{all_of_them} at an address the jump left behind cannot carry"
        if (exe.parent / f"{exe.name}_junk").exists() or reason not in got.stdout:
            print(f"an image at 2^50 has to be refused and counted, and this is what came back:\n{got.stdout}{got.stderr}")
            return 1
        print("MIPS 64-bit ET_EXEC at 2^50: refused, every body counted")
    if not ran:
        print("no MIPS emulator is installed - the test did not run")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

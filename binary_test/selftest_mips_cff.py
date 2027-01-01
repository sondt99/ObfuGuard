#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""A MIPS program, flattened and then run under qemu, to see that a dispatcher built out of its blocks still says what the program said.

verify_mips_cff.py reads the shape the engine emits and asks whether it holds together. It cannot ask whether the blocks, run in the order the dispatcher picks for them, compute what the straight-line body computed, and that is the one question running answers: a state assigned to the wrong block, an arm whose `beqz` lands a word off, a delay slot left behind by the branch it belongs to, or a `$at` the body wanted and the chain overwrote all survive the structural reading and none of them survives a run.

The image is built here rather than compiled, for the reason selftest_mips_synthetic.py gives: no MIPS cross-compiler is needed for that and none is installed. Much of this file is that one's scaffolding -- keystone assembles the instructions and forty lines of struct.pack write the ELF around them -- with the bodies replaced by shapes the flattener will take and the `.eh_frame` carrying real CFI rules, because where the last rule sits is what decides how much of each body stays where it is.

Each speaker writes its own line with a raw write(2) and returns, and each one computes something first that the message depends on: a loop that has to run the right number of times, a conditional that has to go the right way, a counter checked against what it should have reached. A block run out of turn writes the wrong file descriptor, or writes nothing, or does not come back at all, and the comparison against the output from before the tool ran catches all three.

Only little-endian images are built. elf_mips_cff.cpp refuses a big-endian one outright -- "this engine reads little-endian words" -- so there is no big-endian form to run under qemu-mips, and a gate that built one would be testing the refusal, which selftest_elf_reject.py already does.

Usage:
    python3 selftest_mips_cff.py /path/to/ObfuGuard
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

IMAGE_BASE = 0x00400000
BASE = IMAGE_BASE
# The n64 text base. An image here puts every address above 2^32, which is what makes the trampoline take its four-instruction form -- `lui`/`ori`/`dsll`/`ori` -- instead of the two-instruction one that is only right while the value equals its own low half sign-extended. Without an image up here the wide path was reachable from the junk engine's gate and from no gate of this engine's own.
HIGH_BASE = 0x120000000
PT_LOAD, PT_NOTE, PT_GNU_EH_FRAME = 1, 4, 0x6474E550
EM_MIPS = 8

# The tail every speaker ends with: the message out through write(2), the frame torn down, and back to the caller.
#
# The address is built out of two sixteen-bit halves plus $s0, which holds whatever those two halves cannot reach -- the load bias in a relocatable image, nothing in a fixed one. Every instruction here is a fixed size whatever its operands, which is what lets one measuring pass settle the layout: `li` of a value over sixteen bits would quietly become two instructions and move everything behind it.
SEND = """
    lui   $a1, {msg_hi}
    ori   $a1, $a1, {msg_lo}
    {add}  $a1, $a1, $s0
    li    $a2, {length}
    li    $v0, {write}
    syscall
    {ld}    $ra, 24($sp)
    {addi}  $sp, $sp, 32
    jr    $ra
"""

# Each speaker is given in two pieces, and the split is the point of the file.
#
# The engine keeps the front of a body exactly where it is, because the unwind rules describe it and a rule that moved would describe the wrong instruction. How much of the front that is comes from the FDE: the head runs to the first instruction boundary past the last CFI rule, and everything behind it is cut into blocks and reordered. So the head is written here as its own piece of assembly, and the FDE built for the speaker puts its last rule on that piece's last instruction. Measuring it that way rather than counting bytes by hand is what keeps the two in step when an instruction is added to either side.
#
# keystone fills delay slots itself, so no `nop` is written below and every branch costs two instructions. That is also why the heads come out at the sizes they do.
LOOP_HEAD = """
    {addi}  $sp, $sp, -32
    {st}    $ra, 24($sp)
    li    $t0, 0
"""
# A loop, entirely inside the part that gets taken apart: the back edge is a conditional branch to a block that is no longer behind it in memory, and the dispatcher has to carry the state round every turn. $t2 ends at 1+2+3+4+5 and the message goes out only if it does, so a loop that runs four times or six is a different line of output rather than the same one.
LOOP_TAIL = """
    li    $t1, 5
    li    $t2, 0
top:
    addiu $t0, $t0, 1
    addu  $t2, $t2, $t0
    bne   $t0, $t1, top
    li    $t3, 15
    beq   $t2, $t3, ok
    li    $a0, 99
    b     send
ok:
    li    $a0, 1
send:
"""

SKIP_HEAD = """
    {addi}  $sp, $sp, -32
    {st}    $ra, 24($sp)
    li    $t0, 5
"""
# A forward conditional over a single block, which is the smallest thing the engine will take: three blocks is the floor, and this is exactly three. The skipped block sets a file descriptor nothing is open on, so taking the branch when it should not be taken writes nothing at all.
SKIP_TAIL = """
    li    $t1, 5
    beq   $t0, $t1, skip
    li    $a0, 99
skip:
    li    $a0, 1
"""

HEAD_LOOP_HEAD = """
    {addi}  $sp, $sp, -32
    {st}    $ra, 24($sp)
    li    $t0, 3
spin:
    addiu $t0, $t0, -1
    bgtz  $t0, spin
    li    $t3, 7
"""
# A conditional that branches back to an address inside the preserved head, which the engine takes because both ends of it are in the head: the head is copied whole and in order, so the branch still reaches what it reached, and it is re-pointed all the same because it has moved along with its target. The tail then checks both of the values the head left behind, so a head copied to the wrong place or re-pointed by a word shows up in the output rather than only in the disassembly.
HEAD_LOOP_TAIL = """
    li    $v1, 7
    bne   $t3, $v1, bad
    bne   $t0, $zero, bad
    li    $a0, 1
    b     good
bad:
    li    $a0, 99
good:
"""

HEAD_EDGE_HEAD = """
    {addi}  $sp, $sp, -32
    {st}    $ra, 24($sp)
    li    $t0, 0
    li    $t1, 3
again:
    addiu $t0, $t0, 1
"""
# The other way a body reaches back into its own head: an unconditional branch out of a block, which the engine reads as leaving the body and re-points at the head's new address. Landing there runs the head again and falls into the dispatcher's first state, which is the block the head fell into before -- so the loop still turns, and still stops after three, only now half of it is a block the dispatcher hands control to and half of it is not.
HEAD_EDGE_TAIL = """
    beq   $t0, $t1, done
    b     again
done:
    li    $t2, 3
    bne   $t0, $t2, bad
    li    $a0, 1
    b     good
bad:
    li    $a0, 99
good:
"""

SPEAKERS = [
    ("loop", LOOP_HEAD, LOOP_TAIL, "mips cff: loop\n"),
    ("skip", SKIP_HEAD, SKIP_TAIL, "mips cff: skip\n"),
    ("head loop", HEAD_LOOP_HEAD, HEAD_LOOP_TAIL, "mips cff: head loop\n"),
    ("head edge", HEAD_EDGE_HEAD, HEAD_EDGE_TAIL, "mips cff: head edge\n"),
]
MESSAGES = [m for _n, _h, _t, m in SPEAKERS]


# o32 and n64 differ in the register width, the syscall numbers, the width of an FDE's two address fields, and nothing else this program does.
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
        # $ra sits at CFA-8 in both, and the rule says so in units of the CIE's data alignment, which is the register width.
        self.ra_slot = 1 if self.wide else 2


def assemble(text: str, at: int, abi: Abi) -> bytes:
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


def cfi_for(head_bytes: int, abi: Abi) -> bytes:
    """The CFI instructions of one speaker's FDE, written so that the last rule in them falls on the last instruction of its head.

    Two of the three rules are the ones any MIPS prologue carries -- the frame grew by 32, $ra went into it -- and the third is there to put the last rule where the head ends. It says the same thing the first one said, which is true wherever it is placed and is the cheapest way to say anything at all at a given offset: what the engine reads out of this stream is one number, the offset of the last rule, and it reads it to decide how much of the body may not be moved.
    """
    out = bytearray()
    out += bytes((0x40 | 4,)) + b"\x0e" + uleb(32)                  # def_cfa_offset 32, at 4
    out += bytes((0x40 | 4,)) + bytes((0x80 | 31,)) + uleb(abi.ra_slot)  # $ra saved, at 8
    rest = head_bytes - 4 - 8
    if rest < 0:
        raise SystemExit("a head shorter than three instructions cannot carry these rules")
    while rest:
        step = min(rest, 0x3F)
        out += bytes((0x40 | step,))
        rest -= step
    if head_bytes - 4 > 8:
        out += b"\x0e" + uleb(32)
    return bytes(out)


def build(path: Path, pie: bool = False, bits: int = 32, base: int = BASE) -> int:
    """One PT_LOAD holding the speakers, _start, the messages, .eh_frame and .eh_frame_hdr. Returns how many bodies the engine should take."""
    abi = Abi(bits)
    BASE = base
    code_at = BASE + 0x1000
    # Every address the program itself uses is two sixteen-bit halves plus $s0, the way selftest_mips_synthetic.py writes them. Where the image sits higher than two halves reach, $s0 holds the part they leave out; below that it is zero and the halves are the whole address.
    high = base - IMAGE_BASE if not pie else 0

    def pieces(i: int, msg_at: int, at: int) -> tuple[bytes, bytes]:
        _name, head_src, tail_src, msg = SPEAKERS[i]
        fill = dict(addi=abi.addi, add=abi.add, st=abi.st, ld=abi.ld, write=abi.write,
                    msg_hi=((msg_at - high) >> 16) & 0xFFFF,
                    msg_lo=(msg_at - high) & 0xFFFF, length=len(msg))
        head = assemble(head_src.format(**fill), at, abi)
        whole = assemble((head_src + tail_src + SEND).format(**fill), at, abi)
        if whole[:len(head)] != head:
            raise SystemExit(f"speaker {i} assembles differently with its tail attached")
        return head, whole

    # Sizes do not depend on the operands, so one measuring pass with a placeholder address settles the whole layout.
    cursor, starts, heads, sizes = code_at, [], [], []
    for i in range(len(SPEAKERS)):
        starts.append(cursor)
        head, whole = pieces(i, high + 0x40000000, cursor)
        heads.append(len(head))
        sizes.append(len(whole))
        cursor += len(whole)

    start_at = cursor
    if pie:
        # $s0 is the load bias, which the program has to work out for itself: `bal` leaves the runtime address of the next instruction in $ra, and what that address was at link time is known here.
        after_bal = start_at + 8
        prologue = (f"bal pc_here\npc_here:\nlui $s0, {(after_bal >> 16) & 0xFFFF}\n"
                    f"ori $s0, $s0, {after_bal & 0xFFFF}\n{abi.sub} $s0, $ra, $s0\n")
        call = f"{abi.add} $t9, $t9, $s0\njalr $t9\n"
    elif high:
        # Four halves, because an address above 2^32 is not two. This is the program loading its own addresses; what the engine has to get right at this height is the trampoline it leaves behind, which is the point of building here at all.
        prologue = (f"lui $s0, {(high >> 32) & 0xFFFF}\nori $s0, $s0, {(high >> 16) & 0xFFFF}\n"
                    f"dsll $s0, $s0, 16\nori $s0, $s0, {high & 0xFFFF}\n")
        call = f"{abi.add} $t9, $t9, $s0\njalr $t9\n"
    else:
        prologue = "li $s0, 0\n"
        call = "jalr $t9\n"
    # Every speaker is entered through $t9 and never through a direct branch. Both matter: $t9 is what the trampoline the engine leaves behind computes from in a relocatable image, and a body a direct branch names is one the engine will not touch there.
    start_src = prologue + "".join(
        f"lui $t9, {((a - high) >> 16) & 0xFFFF}\nori $t9, $t9, {(a - high) & 0xFFFF}\n{call}"
        for a in starts) + f"li $a0, 0\nli $v0, {abi.exit}\nsyscall\n"
    start_body = assemble(start_src, start_at, abi)

    msg_base = (start_at + len(start_body) + 3) & ~3
    msg_addr, off = [], msg_base
    for m in MESSAGES:
        msg_addr.append(off)
        off += len(m)

    bodies = []
    for i in range(len(SPEAKERS)):
        head, whole = pieces(i, msg_addr[i], starts[i])
        if len(head) != heads[i] or len(whole) != sizes[i]:
            raise SystemExit("a speaker changed size once its operands were real")
        bodies.append(whole)
    msgs = b"".join(m.encode() for m in MESSAGES)
    code = b"".join(bodies) + start_body
    code_blob = code + b"\x00" * (msg_base - (code_at + len(code))) + msgs
    blob_end = msg_base + len(msgs)

    # .eh_frame: one CIE saying how an FDE names its function, then one FDE per speaker. The CIE must carry no personality routine, and the FDE encoding has to be the pc-relative one the engine accepts -- sdata4 at o32, sdata8 at n64.
    cie_body = (b"\x01" + b"zR\x00" + uleb(1) + sleb(-8 if abi.wide else -4) + uleb(31) +
                uleb(1) + bytes((abi.fde_enc,)) + b"\x0c" + uleb(29) + uleb(0))
    cie = pad4(struct.pack("<II", 0, 0) + cie_body)
    cie = struct.pack("<I", len(cie) - 4) + cie[4:]

    eh_at = (blob_end + 3) & ~3
    frame = bytearray(cie)
    fde_at = []
    described = list(zip(starts, sizes))
    for (a, n), head_bytes in zip(described, heads):
        here = eh_at + len(frame)
        fde_at.append(here)
        # Eight-byte fields at n64, four at o32: the one place in the entry the width shows.
        pair = (struct.pack("<qQ", a - (here + 8), n) if abi.wide
                else struct.pack("<iI", a - (here + 8), n))
        # The uleb after the range is the length of the augmentation data the CIE's "z" promises, and there is none; the CFI instructions begin behind it.
        fbody = pad4(pair + uleb(0) + cfi_for(head_bytes, abi))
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
    sh_off = (len(data) + 7) & ~7
    data = bytearray(bytes(data).ljust(sh_off, b"\x00"))

    def shdr(name, typ, flags, addr, off_, size, align, entsize=0):
        if abi.wide:
            return struct.pack("<IIQQQQIIQQ", name_off[name], typ, flags, addr, off_,
                               size, 0, 0, align, entsize)
        return struct.pack("<10I", name_off[name], typ, flags, addr, off_, size,
                           0, 0, align, entsize)

    shdrs = (shdr(b"", 0, 0, 0, 0, 0, 0) +
             shdr(b".text", 1, 0x6, code_at, code_at - BASE, len(code), 4) +
             shdr(b".eh_frame", 1, 0x2, eh_at, eh_at - BASE, len(frame), 4) +
             shdr(b".eh_frame_hdr", 1, 0x2, hdr_at, hdr_at - BASE, len(hdr), 4) +
             shdr(b".note.gnu.build-id", 7, 0x2, BASE + note_off, note_off, len(note), 4) +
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
                (PT_LOAD, 5, 0, BASE, total, 0x1000),
                (PT_NOTE, 4, note_off, BASE + note_off, len(note), 4),
                (PT_GNU_EH_FRAME, 4, hdr_at - BASE, hdr_at, len(hdr), 4)))
    else:
        ehdr = struct.pack("<16sHHIIIIIHHHHHH", ident, etype, EM_MIPS, 1, start_at,
                           abi.ehdr_len, sh_off, 0x1001, abi.ehdr_len,
                           abi.phdr_len, nph, abi.shdr_len, 6, 5)
        phdrs = b"".join(
            struct.pack("<8I", t, o, v, v, sz, sz, fl, al)
            for t, fl, o, v, sz, al in (
                (PT_LOAD, 5, 0, BASE, total, 0x1000),
                (PT_NOTE, 4, note_off, BASE + note_off, len(note), 4),
                (PT_GNU_EH_FRAME, 4, hdr_at - BASE, hdr_at, len(hdr), 4)))
    data[0:len(ehdr)] = ehdr
    data[abi.ehdr_len:abi.ehdr_len + len(phdrs)] = phdrs
    path.write_bytes(bytes(data))
    path.chmod(0o755)
    return len(starts)


def run(cmd, **kw):
    """The finished process. One that does not finish in time counts as having ended with 124: a dispatcher handed a state no arm tests is as likely to go round for ever as to trap."""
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
    # Both widths and both kinds of image. ET_EXEC against ET_DYN is not cosmetic here: it decides whether the trampoline left at the old entry may name an address or has to compute one from $t9, and it decides whether a body a direct branch names may be flattened at all.
    images = [(bits, pie, BASE) for bits in (32, 64) for pie in (False, True)]
    # And one more at the n64 text base, where every address is above 2^32. That is the only shape in which the trampoline's wide form is wrong if the engine writes the narrow one, and until this was added no gate of this engine's own built an image there.
    images.append((64, False, HIGH_BASE))
    ran = 0
    missing = set()
    for bits, pie, base in images:
        abi = Abi(bits)
        qemu = shutil.which(abi.qemu)
        if not qemu:
            if bits not in missing:
                print(f"{abi.qemu} is not installed - the {bits}-bit half did not run")
            missing.add(bits)
            continue
        kind = (f"{bits}-bit "
                + ("ET_DYN (the loader may put it anywhere)" if pie else "ET_EXEC (fixed address)")
                + (f" at {base:#x}" if base != BASE else ""))
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "mips"
            expected = build(exe, pie=pie, bits=bits, base=base)

            before = run([qemu, str(exe)])
            if before.returncode != 0 or before.stdout != want:
                print(f"{kind}: the program does not work before flattening: "
                      f"rc={before.returncode} out={before.stdout!r}")
                return 1

            got = run([str(tool), "--cff", str(exe)], input="")
            out = exe.parent / f"{exe.name}_cff"
            if not out.is_file():
                print(f"{kind}: the tool wrote no output:\n{got.stdout}\n{got.stderr}")
                return 1
            m = re.search(r"Flattened (\d+) of (\d+) eligible", got.stdout)
            flattened = int(m.group(1)) if m else 0
            out.chmod(0o755)

            after = run([qemu, str(out)])
            if after.returncode != before.returncode or after.stdout != before.stdout:
                print(f"{kind}: the flattened program behaves differently\n"
                      f"  before: rc={before.returncode} {before.stdout!r}\n"
                      f"  after:  rc={after.returncode} {after.stdout!r}\n"
                      f"  {flattened} body/bodies were flattened")
                return 1
            # A run that flattened nothing and then compared one unchanged program with another would pass every check above and have tested the engine not at all, which is worse than having no gate here.
            if flattened != expected:
                print(f"{kind}: {flattened} bodies were flattened and {expected} should "
                      f"have been:\n{got.stdout}{got.stderr}")
                return 1
            print(f"MIPS CFF {kind}: {flattened} body/bodies flattened, output identical "
                  f"before and after, exit code {after.returncode}")
            ran += 1

    if not ran:
        print("no MIPS emulator is installed - the test did not run")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

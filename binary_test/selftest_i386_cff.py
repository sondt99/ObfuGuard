#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""An i386 program flattened by the i386 control flow flattening engine, and then run, with what it prints compared against what the same program printed before.

Flattening is the transform with the most ways to be silently wrong. The dispatcher clobbers one general register at every block entry, the blocks are emitted in an order a seed chooses, every branch between them is re-encoded at a new address, and a conditional that leaves the body keeps its own target while the other way out becomes a write to the state register. None of that is visible in a structural check: a dispatcher that sends block three where block four should go still has a dispatcher, still has an unwind table that covers it, and still disassembles. Only running it says which block ran.

The image is built here rather than compiled, because CI has no i386 cross compiler and this needs one less thing than selftest_i386_pic.py does: keystone assembles the instructions, and the ELF around them -- one PT_LOAD, a PT_NOTE for the engine to convert into the load it appends, .eh_frame and the PT_GNU_EH_FRAME that makes the engine willing to look at it -- is sixty lines of struct.pack.

Each function has to get past the engine's filters to be worth building at all, so each one is shaped for them: an FDE encoded DW_EH_PE_pcrel_sdata4, a body over 48 bytes, a last CFI rule three bytes in so the head the engine preserves is the prologue and no more, at least three basic blocks, and at least one general register dead wherever a block begins. Between them they cover a forward conditional with both arms taken, a counted loop, a diamond with an early return, a conditional the assembler widened to its near form, bodies the engine flattens around eax and bodies it flattens around ecx, and a conditional that branches back to an address inside the preserved head -- the last one because it is the case the engine only started accepting today, and a body that re-enters its own prologue has to come out of the dispatcher at its first block or it prints the wrong thing or never stops.

Every message is distinct, so the comparison says which block went wrong and not merely that one did. A dispatcher that loses its way usually loops rather than crashes, which is why a run that does not finish counts as a failure rather than hanging the gate.

Usage:
    python3 selftest_i386_cff.py /path/to/ObfuGuard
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

BASE = 0x08048000
PT_LOAD, PT_NOTE, PT_GNU_EH_FRAME = 1, 4, 0x6474E550
EM_386 = 3
EHDR_LEN, PHDR_LEN, SHDR_LEN = 52, 32, 40
# What the engine insists an FDE is encoded as, and what the CIE below says it is.
DW_EH_PE_pcrel_sdata4 = 0x1B
SYS_WRITE, SYS_EXIT = 4, 1

# One line per message, and no two alike: the comparison then names the block that went astray rather than reporting that something did.
MESSAGES = {
    "one_yes":   "i386 cff: one, taken\n",
    "one_no":    "i386 cff: one, fallen through\n",
    "two_round": "i386 cff: two, round the loop\n",
    "two_after": "i386 cff: two, out of the loop\n",
    "three_a":   "i386 cff: three, another turn\n",
    "three_b":   "i386 cff: three, last turn\n",
    "four_a":    "i386 cff: four, first arm\n",
    "four_b":    "i386 cff: four, second arm\n",
    "four_c":    "i386 cff: four, third arm\n",
    "five_a":    "i386 cff: five, before\n",
    "five_b":    "i386 cff: five, after\n",
    "five_c":    "i386 cff: five, instead\n",
}

# What _start makes the five functions print, in order. Built from the calls below, and checked before the tool is ever invoked: an image that does not work unobfuscated says nothing about the engine.
EXPECTED = ["one_yes", "one_no",
            "two_round", "two_round", "two_after",
            "three_a", "three_b",
            "four_a", "four_b",
            "five_a", "five_b"]


def head(label: str = "") -> str:
    """The prologue the engine copies verbatim and in order, which is four bytes and three instructions long.

    How long it is is not a choice made here so much as a consequence of the FDE: the engine keeps everything up to and including the first instruction that ends past the last CFI rule, and the rules below put that rule three bytes in, which is where `mov ebp, esp` ends. The `nop` is the instruction that straddles the line, so it is the last thing in the head, and it is where speak_three branches back to.
    """
    return "push ebp\nmov ebp, esp\n" + (f"{label}:\n" if label else "") + "nop\n"


# Four bytes: a return value nobody reads, the frame pointer back, and out. `xor eax, eax` is a read as much as a write as far as capstone is concerned, so a body whose last block is nothing but this has eax live where that block begins, and a body that writes a message first does not -- which is what decides, body by body, whether the dispatcher keeps its state in eax or in ecx.
TAIL = "xor eax, eax\npop ebp\nret\n"


def say(at: dict[str, int], key: str) -> str:
    """A raw write(2) to standard output, as five instructions that no basic block boundary may fall between.

    That is the one thing the gate has to get right by construction rather than by checking. capstone does not report which registers `int 0x80` reads, so the engine's liveness walk cannot see that eax, ebx, ecx and edx are arguments here; it is free to pick any of the four as the register the dispatcher clobbers at every block entry. Keeping the four writes and the syscall in one straight line, with no branch target among them, is what makes that harmless.
    """
    return (f"mov eax, {SYS_WRITE}\n"
            "mov ebx, 1\n"
            f"mov ecx, {at[key]}\n"
            f"mov edx, {len(MESSAGES[key])}\n"
            "int 0x80\n")


# A forward conditional with both arms reached, because _start calls it twice with esi set each way. An engine that inverts a condition while re-encoding it prints the same two lines in the wrong order, which an unordered comparison would miss and this one does not.
def speak_one(at: dict[str, int]) -> str:
    return (head() +
            "cmp esi, 0\n"
            "je one_no\n" +
            say(at, "one_yes") +
            "jmp one_done\n"
            "one_no:\n" + say(at, "one_no") +
            "one_done:\n" + TAIL)


# A counted loop whose backward branch stays inside the body, and a block after it that only the loop's exit reaches.
#
# It is also the first body whose state the engine keeps in eax rather than ecx, which is worth having on purpose: the arm that tests eax is `3D id` and the one that tests any other register is `81 F8+r id`, a byte longer, and a body whose blocks were laid out for one length and emitted at the other is off by an arm for the rest of the function. What decides it is the tail. capstone reads `xor eax, eax` as reading eax as well as writing it, so a body whose last block is nothing but the epilogue has eax live where that block begins and gets ecx; one that writes a message first does not, and gets eax.
def speak_two(at: dict[str, int]) -> str:
    return (head() +
            "xor esi, esi\n"
            "two_loop:\n" + say(at, "two_round") +
            "add esi, 1\n"
            "cmp esi, 2\n"
            "jl two_loop\n" +
            say(at, "two_after") + TAIL)


# The body that branches back into its own head, which is the shape the engine only started taking today.
#
# The head is copied to the top of the flattened body and falls into the dispatcher's first write, so a branch back into it starts the body again at its first block -- exactly what the original did by running off the end of the prologue. That is correct only if the first block does not re-initialise what the loop counts with, so the count arrives in edi from _start and nothing in the body resets it. A body that re-entered its head and reset its own counter would print for ever, which is the other thing the timeout below is for.
def speak_three(at: dict[str, int]) -> str:
    return (head("three_top") +
            "cmp edi, 1\n"
            "jle three_last\n" +
            say(at, "three_a") +
            "jmp three_next\n"
            "three_last:\n" + say(at, "three_b") +
            "three_next:\n"
            "dec edi\n"
            "cmp edi, 0\n"
            "jg three_top\n" + TAIL)


# Two conditionals over one register, a block that two edges reach, and a return in the middle of the body rather than at the end of it. The instruction after a return is a block leader whatever branches at it, and a body with two returns is the cheapest way to say so.
def speak_four(at: dict[str, int]) -> str:
    return (head() +
            "cmp esi, 0\n"
            "jne four_skip\n" +
            say(at, "four_a") +
            "four_skip:\n"
            "cmp esi, 1\n"
            "je four_end\n" +
            say(at, "four_b") + TAIL +
            "four_end:\n" + say(at, "four_c") + TAIL)


# A conditional whose target is further away than the short form reaches, so the assembler widens it to `0F 85 rel32` and the engine takes its other path through the condition: it reads which condition it was out of the second byte rather than the first, and a body that read the wrong one would invert the branch silently and still run. Every other conditional here is two bytes, so without this one that path is never taken.
#
# The hundred and thirty `nop`s are what put the target out of reach. They touch no register, so the only thing they change about the body is its length.
def speak_five(at: dict[str, int]) -> str:
    return (head() +
            "cmp esi, 0\n"
            "jne five_other\n" +
            say(at, "five_a") +
            "nop\n" * 130 +
            "jmp five_end\n"
            "five_other:\n" + say(at, "five_c") +
            "five_end:\n" + say(at, "five_b") + TAIL)


SPEAKERS = [("speak_one", speak_one), ("speak_two", speak_two),
            ("speak_three", speak_three), ("speak_four", speak_four),
            ("speak_five", speak_five)]


def start_program(starts: list[int]) -> str:
    """The entry point, which is deliberately not described by any FDE: it is the one body here that the engine must leave alone, so its calls go on naming the five addresses the trampolines now sit at.

    esi is the argument speak_one, speak_four and speak_five branch on, and edi is the count speak_three works through. Both are set here rather than inside the bodies, because a loop that re-enters its own head would otherwise reset what it counts with.
    """
    one, two, three, four, five = starts
    return (f"mov esi, 1\ncall {one}\n"
            f"mov esi, 0\ncall {one}\n"
            f"call {two}\n"
            f"mov edi, 2\ncall {three}\n"
            f"mov esi, 0\ncall {four}\n"
            f"mov esi, 0\ncall {five}\n"
            f"mov eax, {SYS_EXIT}\nxor ebx, ebx\nint 0x80\n")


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


# What every FDE here says about its function, and so what decides how much of each body the engine leaves where it is.
#
# advance_loc 1, def_cfa_offset 8 and the rule that puts ebp at cfa-8 describe the push; advance_loc 2 and def_cfa_register 5 describe `mov ebp, esp`. The last rule therefore applies from offset three, which is what makes the head three instructions long and everything after it fair game. A real epilogue would add a rule back at the `pop`, several dozen bytes in, and the engine would refuse the body for it -- which is the measurement in elf_i386_cff.h and not something to reproduce here.
FDE_CFI = (b"\x41" +                       # advance_loc 1
           b"\x0e" + uleb(8) +             # def_cfa_offset 8
           b"\x85" + uleb(2) +             # offset ebp, cfa-8
           b"\x42" +                       # advance_loc 2
           b"\x0d" + uleb(5))              # def_cfa_register ebp


def build(path: Path) -> list[tuple[int, int]]:
    """Writes the image and returns where each described body starts and how long it is."""
    ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_32)

    def asm(text: str, at: int) -> bytes:
        enc, _ = ks.asm(text, at)
        if enc is None:
            raise SystemExit("keystone would not assemble the program")
        return bytes(enc)

    code_at = BASE + 0x1000
    # Only the length of each instruction matters in the first pass, and `mov r32, imm32` is five bytes whatever the immediate, so an address that is not yet known can be any address at all.
    guess = {k: code_at + 0x4000 + 16 * i for i, k in enumerate(MESSAGES)}

    cursor, starts, sizes = code_at, [], []
    for _name, body in SPEAKERS:
        starts.append(cursor)
        n = len(asm(body(guess), cursor))
        sizes.append(n)
        cursor += n
    start_at = cursor
    start_body = asm(start_program(starts), start_at)

    msg_base = start_at + len(start_body)
    at, off = {}, msg_base
    for k, text in MESSAGES.items():
        at[k] = off
        off += len(text)

    bodies = [asm(body(at), start) for (_n, body), start in zip(SPEAKERS, starts)]
    for (name, _b), got, want in zip(SPEAKERS, bodies, sizes):
        if len(got) != want:
            raise SystemExit(f"{name} changed size once its operands were real")
        # The engine's floor is 48 bytes measured from the last CFI rule, which is three bytes in. Checked here so a body that has been written too short says so where it was written, rather than as a count that is one lower than it should be much later.
        if len(got) < 51:
            raise SystemExit(f"{name} is {len(got)} bytes, and the engine wants 48 past a rule 3 bytes in")

    msgs = b"".join(t.encode() for t in MESSAGES.values())
    code = b"".join(bodies) + start_body
    rodata_end = msg_base + len(msgs)

    # .eh_frame: one CIE saying how an FDE names its function, then one FDE per speaker and none for _start. The CIE carries no personality routine, which is what keeps every entry plain CFI.
    cie_body = (b"\x01" + b"zR\x00" + uleb(1) + sleb(-4) + uleb(8) +
                uleb(1) + bytes((DW_EH_PE_pcrel_sdata4,)) +
                b"\x0c" + uleb(4) + uleb(4) +      # def_cfa esp, 4
                b"\x88" + uleb(1))                 # the return address at cfa-4
    cie = pad4(struct.pack("<II", 0, 0) + cie_body)
    cie = struct.pack("<I", len(cie) - 4) + cie[4:]

    eh_at = (rodata_end + 3) & ~3
    frame = bytearray(cie)
    fde_at = []
    described = list(zip(starts, sizes))
    for a, n in described:
        here = eh_at + len(frame)
        fde_at.append(here)
        fbody = pad4(struct.pack("<iI", a - (here + 8), n) + uleb(0) + FDE_CFI)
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

    # The spare program header the engine converts into the load it appends. Without one the writer has nowhere to map the flattened code from, and says so rather than guessing.
    note = struct.pack("<III", 4, 4, 3) + b"GNU\x00" + struct.pack("<I", 0x5EED)

    nph = 3
    note_off = EHDR_LEN + PHDR_LEN * nph
    data = bytearray(b"\x00" * (code_at - BASE))
    data[note_off:note_off + len(note)] = note
    data = bytearray(bytes(data).ljust(code_at - BASE, b"\x00")) + code
    data = bytearray(bytes(data).ljust(msg_base - BASE, b"\x00")) + msgs
    data = bytearray(bytes(data).ljust(eh_at - BASE, b"\x00")) + frame + hdr
    # What PT_LOAD maps. The string table and the section headers come after it and are not mapped, so they are not counted here.
    total = len(data)

    # Section headers, because the engine reads .eh_frame through them: a program header table alone says where the unwind data is mapped but not which bytes are which section. .text holds nothing but instructions for the same reason -- the engine disassembles the whole of it looking for branches that enter a body below its first byte, and a string decoded as code would invent one.
    names = [b"", b".text", b".rodata", b".eh_frame", b".eh_frame_hdr",
             b".note.gnu.build-id", b".shstrtab"]
    shstr = bytearray(b"\x00")
    name_off = {b"": 0}
    for n in names[1:]:
        name_off[n] = len(shstr)
        shstr += n + b"\x00"
    shstr_off = len(data)
    data += bytes(shstr)
    sh_off = (len(data) + 3) & ~3
    data = bytearray(bytes(data).ljust(sh_off, b"\x00"))

    def shdr(name, typ, flags, addr, off_, size, align):
        return struct.pack("<10I", name_off[name], typ, flags, addr, off_, size, 0, 0, align, 0)

    data += (shdr(b"", 0, 0, 0, 0, 0, 0) +
             shdr(b".text", 1, 0x6, code_at, code_at - BASE, len(code), 4) +
             shdr(b".rodata", 1, 0x2, msg_base, msg_base - BASE, len(msgs), 1) +
             shdr(b".eh_frame", 1, 0x2, eh_at, eh_at - BASE, len(frame), 4) +
             shdr(b".eh_frame_hdr", 1, 0x2, hdr_at, hdr_at - BASE, len(hdr), 4) +
             shdr(b".note.gnu.build-id", 7, 0x2, BASE + note_off, note_off, len(note), 4) +
             shdr(b".shstrtab", 3, 0, 0, shstr_off, len(shstr), 1))

    ident = b"\x7fELF" + bytes((1, 1, 1, 0)) + b"\x00" * 8
    ehdr = struct.pack("<16sHHIIIIIHHHHHH", ident, 2, EM_386, 1, start_at,
                       EHDR_LEN, sh_off, 0, EHDR_LEN, PHDR_LEN, nph, SHDR_LEN, 7, 6)
    phdrs = b"".join(
        struct.pack("<8I", t, o, v, v, sz, sz, fl, al)
        for t, fl, o, v, sz, al in (
            (PT_LOAD, 5, 0, BASE, total, 0x1000),
            (PT_NOTE, 4, note_off, BASE + note_off, len(note), 4),
            (PT_GNU_EH_FRAME, 4, hdr_at - BASE, hdr_at, len(hdr), 4)))
    data[0:len(ehdr)] = ehdr
    data[EHDR_LEN:EHDR_LEN + len(phdrs)] = phdrs
    path.write_bytes(bytes(data))
    path.chmod(0o755)
    return described


def run(cmd, **kw):
    """The finished process. One that does not finish in time counts as having ended with 124: a dispatcher that loses its way is as likely to go round for ever as to crash."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30, **kw)
    except subprocess.TimeoutExpired as late:
        return subprocess.CompletedProcess(cmd, 124, (late.stdout or b"").decode("utf-8", "replace"),
                                           "still running after 30 s")


def pick_runner(exe: Path):
    """How to run a 32-bit x86 program on this machine, having tried.

    A static i386 image making raw `int 0x80` syscalls needs no loader and no library, so an x86-64 kernel built with 32-bit emulation runs it directly and that is the first thing tried. A kernel without it refuses to exec the file at all, which arrives as an OSError and not as a program that ran and misbehaved -- the distinction matters, because the second is this gate failing and the first is this gate not having run.

    Returns the prefix to put in front of the path, how to describe it, and what it printed; or None and the reasons, when nothing here can run the image.
    """
    ways = [([], "natively")]
    qemu = shutil.which("qemu-i386")
    if qemu:
        ways.append(([qemu], "under qemu-i386"))
    else:
        ways.append((None, "under qemu-i386, which is not installed"))
    refused = []
    for prefix, how in ways:
        if prefix is None:
            refused.append(how)
            continue
        try:
            return prefix, how, run(prefix + [str(exe)]), refused
        except OSError as why:
            refused.append(f"{how}: {why}")
    return None, None, None, refused


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    tool = Path(sys.argv[1]).resolve()
    if not tool.is_file():
        print(f"{tool} is not there")
        return 2

    want = "".join(MESSAGES[k] for k in EXPECTED)
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "i386cff"
        described = build(exe)

        prefix, how, before, refused = pick_runner(exe)
        if before is None:
            print("no way to run a 32-bit x86 program here - the test did not run")
            for why in refused:
                print(f"  {why}")
            return 2
        if before.returncode != 0 or before.stdout != want:
            print(f"the program does not work before obfuscation, run {how}: "
                  f"rc={before.returncode}\n  wanted {want!r}\n  got    {before.stdout!r}\n"
                  f"  {before.stderr}")
            return 1

        got = run([str(tool), "--cff", str(exe)], input="")
        out = exe.parent / f"{exe.name}_cff"
        if not out.is_file():
            print(f"the tool wrote no output:\n{got.stdout}\n{got.stderr}")
            return 1
        # Searched for rather than matched at the start of a line. There is no prompt in front of it any more, now that the path arrives as an argument, but the line is still not the first thing printed and anchoring it would be a guess about what comes before.
        m = re.search(r"Flattened (\d+) of (\d+) eligible", got.stdout)
        moved = int(m.group(1)) if m else 0
        if moved == 0:
            print(f"no body was flattened, so nothing was tested:\n{got.stdout}\n{got.stderr}")
            return 1
        # Every one of the five was built to get past the filters, so every one of them should. Running the ones that were taken would still pass with four of them refused, and a gate that quietly tests a fifth of what it was written to test is the same failure as one that tests nothing, only harder to notice.
        if moved != len(described):
            print(f"{moved} of the {len(described)} bodies this image was built around were "
                  f"flattened, and all of them should have been:\n{got.stdout}\n{got.stderr}")
            return 1
        out.chmod(0o755)

        after = run(prefix + [str(out)])
        if after.returncode != before.returncode or after.stdout != before.stdout:
            print(f"the flattened program behaves differently, run {how}\n"
                  f"  before: rc={before.returncode} {before.stdout!r}\n"
                  f"  after:  rc={after.returncode} {after.stdout!r}\n"
                  f"  {after.stderr}\n"
                  f"  {moved} of {len(described)} body/bodies were flattened")
            return 1

        print(f"i386 flattening, run {how}: {moved} of {len(described)} body/bodies "
              f"flattened, output identical before and after, exit code {after.returncode}")
        return 0


if __name__ == "__main__":
    sys.exit(main())

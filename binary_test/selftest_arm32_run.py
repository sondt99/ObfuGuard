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


def build(path: Path, gap_caller: bool = False, lean_index: bool = False, personality: bool = False,
          pic: bool = False, branchy: bool = False, scratch_clash: bool = False,
          interior: bool = False, blind: bool = False) -> int:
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
    # A branchy speaker is shaped for the flattener instead: four blocks, no pc-relative reference, and nothing it calls, so r12 is free to carry the dispatcher's state. It ends on its return, because padding after one would put the last block's final instruction somewhere control never reaches and the engine refuses a block with no successor.
    # Every other speaker carries its message in its own last twelve bytes, which is the only place a two-byte adr may find it. They used to share a pool past _start, and the tool moved them and the program went on printing the right thing, because every speaker and the pool had been moved by the same distance: the last index entry runs to the end of the code, so _start took the pool along. selftest_arm32_constants.py is what happens when it does not.
    body_size = (44 if interior else
                 52 if branchy else (1024 if lean_index else (64 if pic else 28)))
    # A block before every index entry, which is the only place a true gap can be: an entry's extent runs to the next entry's start, and the last one runs to the end of the code, so anything after the first entry is inside one. The engine reads bytes no entry covers in both instruction sets, and nothing proved that mattered until this.
    prologue = 4 if gap_caller else 0
    starts = [text_off + prologue + i * body_size for i in range(len(MESSAGES))]
    start_at = text_off + prologue + len(MESSAGES) * body_size
    # With branchy speakers the caller holds the message: a flattenable body may not read the pc, so it cannot reach its own string. _start loads the address and the length and passes them in r1 and r2.
    start_size = len(MESSAGES) * (8 if branchy else 4) + 6

    # In pic mode a speaker reaches its message the way a compiler without adrp does: load a constant, then add the pc. Half the speakers name a message inside their own body and half name one in a pool past every speaker, because those two cases want opposite treatment. Both ends of an inside address travel together when the body moves, so the constant must be left exactly as it is; an outside address does not travel, so the constant has to come back by the distance moved. An engine that subtracts from both breaks the first kind, and this is the image that says so.
    if pic:
        msg_at = []
        pool = []
        for i, m in enumerate(MESSAGES):
            if i % 2 == 0:
                msg_at.append(starts[i] + 20)          # inside this speaker's own body
            else:
                msg_at.append(None)                    # filled in once the pool is placed
                pool.append(i)
    if lean_index:
        msg_at = [a + 16 for a in starts]
        msg_base = None
    elif not pic and not branchy:
        msg_at = [a + body_size - 12 for a in starts]
        msg_base = (start_at + start_size + 3) & ~3
    elif pic:
        msg_base = (start_at + start_size + 3) & ~3
        off = msg_base
        for i in pool:
            msg_at[i] = off
            off += (len(MESSAGES[i]) + 3) & ~3
        msgs = b"".join(MESSAGES[i].encode().ljust((len(MESSAGES[i]) + 3) & ~3, b"\0")
                        for i in pool)
    else:
        msg_base = (start_at + start_size + 3) & ~3
        msg_at, off = [], msg_base
        for m in MESSAGES:
            msg_at.append(off)
            off += (len(m) + 3) & ~3
    if not pic and not branchy:
        msgs = b""
    elif branchy:
        msgs = b"".join(m.encode().ljust((len(m) + 3) & ~3, b"\0") for m in MESSAGES)

    text = bytearray()
    if gap_caller:
        # Never reached: _start calls every speaker at its first instruction, so this changes nothing the program does. It is here to be read. The index does not describe it, so the engine sees it only if it reads the bytes between the start of the section and the first entry, and if it does not, it moves a body something branches into four bytes down.
        text += thumb_bl(text_off, starts[0] + 2)
    for i, m in enumerate(MESSAGES):
        a = starts[i]
        if branchy and scratch_clash:
            # The same shape, except that the length is carried in ip from the first block to the last. ip is what the flattener wants for its state when a body calls nothing, and a body that calls nothing is still entitled to use it: between those two blocks sits a transition, and a transition that writes ip destroys what this put there.
            #
            # Writing ip inside one block would prove nothing, because the transition at the end of that block overwrites it anyway. Carrying it across a boundary is the shape that breaks, and the engine has to refuse every body here.
            text += hw(*([0xBF00] * 14))
            text += hw(0xF04F, 0x0C00 | len(m))  # mov.w ip, #len
            text += hw(0x2301,                  # movs r3, #1
                       0x2B00,                  # cmp  r3, #0
                       0xD001,                  # beq  L2
                       0x2001,                  # movs r0, #1
                       0xE000,                  # b    L3
                       0x2001,                  # movs r0, #1     (L2)
                       0x4662,                  # mov  r2, ip     (L3, the length again)
                       0x2704,                  # movs r7, #4
                       0xDF00,                  # svc  #0
                       0x4770)                  # bx   lr
            continue
        if branchy:
            # Seventeen nops, then a conditional branch, an unconditional one and the return: leaders at a+0, a+40, a+44 and a+46, which is four blocks where the engine asks for three. r1 and r2 arrive from _start.
            text += hw(*([0xBF00] * 17))
            text += hw(0x2301,                  # movs r3, #1
                       0x2B00,                  # cmp  r3, #0
                       0xD001,                  # beq  L2
                       0x2001,                  # movs r0, #1     (stdout)
                       0xE000,                  # b    L3
                       0x2001,                  # movs r0, #1     (L2)
                       0x2704,                  # movs r7, #4     (L3, write)
                       0xDF00,                  # svc  #0
                       0x4770)                  # bx   lr
            continue
        if pic:
            # ldr r1, [pc, #8] reads from Align(a + 4 + 4, 4), which is a + 8 because every speaker starts on a word, so the constant eight bytes further on is at a + 16. add r1, pc at a + 6 reads a + 10.
            text += hw(0xB500,                  # push {lr}
                       0x2001,                  # movs r0, #1     (stdout)
                       0x4902,                  # ldr  r1, [pc, #8]
                       0x4479,                  # add  r1, pc
                       0x2200 | len(m),         # movs r2, #len
                       0x2704,                  # movs r7, #4     (write)
                       0xDF00,                  # svc  #0
                       0xBD00)                  # pop  {pc}
            text += struct.pack("<I", (msg_at[i] - (a + 10)) & 0xFFFFFFFF)
            blob = (m.encode().ljust((len(m) + 3) & ~3, b"\0") if i % 2 == 0 else b"")
            text += blob
            text += hw(*([0xBF00] * ((body_size - 20 - len(blob)) // 2)))
            continue
        if interior and i == 0:
            # The one that has to be refused, and its work sits in the bytes a trampoline would overwrite. Entered two bytes in, which is where push {lr} is: move this body and those two bytes become the second half of a branch, so what the caller lands on is not an instruction anyone wrote.
            #
            # Filling the head with nops instead would prove nothing. The caller would fall through the wreckage into the untouched code further down and the program would print the right answer with the guard removed, which is how the first version of this shape passed while testing nothing.
            text += hw(0xBF00,                  # nop
                       0xB500,                  # push {lr}       (entered here, a+2)
                       0x2001,                  # movs r0, #1
                       adr(a + 6, msg_at[i]),   # adr  r1, msg
                       0x2200 | len(m),         # movs r2, #len
                       0x2704,                  # movs r7, #4
                       0xDF00,                  # svc  #0
                       0xBD00)                  # pop  {pc}
            text += hw(*([0xBF00] * ((body_size - 28) // 2)))
            text += m.encode().ljust(12, b"\0")
            continue
        # Sixteen bytes of nothing in front, so that _start can branch past anything a trampoline could occupy and still land on a real instruction.
        head = 8 if interior else 0
        text += hw(*([0xBF00] * head))
        text += hw(0xB500,                      # push {lr}
                   0x2001,                      # movs r0, #1     (stdout)
                   adr(a + head * 2 + 4, msg_at[i]),   # adr  r1, msg
                   0x2200 | len(m),             # movs r2, #len
                   0x2704,                      # movs r7, #4     (write)
                   0xDF00,                      # svc  #0
                   0xBD00,                      # pop  {pc}
                   0xBF00)                      # nop, to a word boundary
        if lean_index:
            blob = m.encode().ljust((len(m) + 3) & ~3, b"\0")
            text += blob
            text += hw(*([0xBF00] * ((body_size - 16 - len(blob)) // 2)))
        else:
            text += m.encode().ljust(12, b"\0")
    for i, a in enumerate(starts):
        if branchy:
            at = start_at + i * 8
            text += hw(adr(at, msg_at[i]), 0x2200 | len(MESSAGES[i]))
            text += thumb_bl(at + 4, a)
            continue
        if interior:
            # Nothing is entered at its first instruction. Five are entered sixteen bytes in, past anything a trampoline could overwrite, and the engine may move those: what it leaves behind past the jump is the code that was always there, and the index entry already said EXIDX_CANTUNWIND, so moving it takes no unwind rule away. The first is entered two bytes in, inside the jump itself, and that one it must refuse however the body is described. It is the first and not the last because the last index entry runs to the end of the code, which puts _start inside it: a call from there would count as the body calling itself.
            text += thumb_bl(start_at + i * 4, a + (2 if i == 0 else 16))
            continue
        text += thumb_bl(start_at + i * 4, a)
    text += hw(0x2000, 0x2701, 0xDF00)          # movs r0,#0 / movs r7,#1 / svc #0
    if not lean_index:
        # An ADR reads words, so the messages start on one; the gap is whatever rounding the exit sequence left.
        text += b"\0" * (msg_base - (text_off + len(text)))
        text += msgs
        if text_off + len(text) != msg_base + len(msgs):
            raise SystemExit("the generated image did not land where it was laid out")
    cursor = text_off + len(text)

    # The speakers get an index entry each. With lean_index the index names _start alone, and the speakers are reachable only through the symbol table.
    exidx_off = cursor
    entries = bytearray()
    # A speaker that carries its message in its own last bytes ends there, and _start has an entry of its own. Without one the last speaker would run on over _start, message in the middle, and a body that reads bytes it names through an adr says nowhere where they end: everything after them would be data, the calls _start makes included.
    own_start = not (lean_index or pic or branchy)
    described = [start_at] if lean_index else list(starts) + [start_at] * own_start
    extab_off = exidx_off + len(described) * 8 if personality else None
    for i, a in enumerate(described):
        here = exidx_off + i * 8
        # With personality, the one real entry points at an .ARM.extab word whose top bit is clear, which is how an image names an unwind routine of its own. That word stays where it is and so does what it points at; the rebuilt index recomputes the prel31 reaching it. What the engine must not do is let a refusal spread to the entries it synthesizes for the region before this one, which say EXIDX_CANTUNWIND and name nothing.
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
        # With blind, none of the speakers is named here, which is the state most of a stripped C++ library is in: .ARM.exidx says where the bodies are and nothing says which instruction set they are in. The engine has to work that out, and getting it wrong means an ARM branch written over Thumb code.
        if blind:
            continue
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
        # The link is the index of .dynstr, worked out rather than written down: the personality shape inserts a section ahead of it and a fixed 5 then names .dynsym itself. Nothing at run time reads section headers, so qemu was happy with that and only a tool that walks the symbol table noticed.
        shdr(".dynsym", SHT_DYNSYM, SHF_ALLOC, dynsym_off, len(syms), 4, 16,
             link=names.index(".dynstr"), info=1),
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
    # In lean_index mode the index names _start, so the engine can move that too: seven describable bodies, not six. It still enters at the original address, where a trampoline now is.
    #
    # The personality shape used to expect six, because the one entry naming an unwind routine of its own was refused. It is not any more: the routine is named by a prel31 inside .ARM.extab, and .ARM.extab does not move, while the rebuilt index recomputes the word pointing at it from wherever the new table sits. So seven, the same as without it, and a count that drops back to six is that refusal returning.
    return len(starts) + (1 if lean_index or own_start else 0)


def run_flattener(tool: Path, qemu: str, want: str) -> int:
    """The 32-bit ARM flattener, on an image built to be flattenable.

    Not folded into the loop below it, because the flattener is asked a different question. The junk engine moves a body and leaves it otherwise alone, so running the result proves little on its own and the structural check carries the weight. Flattening rewrites the body: the blocks come out in an order chosen by a shuffle, joined by a dispatcher that did not exist before, and the only thing that can say whether the result still means what it meant is running it.

    It earns its place. The first version of the engine flattened all five bodies here and produced a program that died with SIGSEGV, because keystone reads the immediate after b.w as an address and the one after beq.w as a displacement, and the emitter had checked only that the encoding came out four bytes long.
    """
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "arm32"
        count = build(exe, branchy=True)
        before = subprocess.run([qemu, str(exe)], capture_output=True, text=True)
        if before.returncode != 0 or before.stdout != want:
            print(f"the flattenable image does not work before obfuscation: "
                  f"rc={before.returncode} out={before.stdout!r}")
            return 1

        got = subprocess.run([str(tool), "--cff", str(exe)], input="", capture_output=True, text=True)
        out = exe.parent / f"{exe.name}_cff"
        if not out.is_file():
            print("the flattener wrote no output:\n"
                  + "\n".join(l for l in (got.stdout + got.stderr).splitlines()
                               if "left alone" in l or "No function" in l))
            return 1
        m = re.search(r"Flattened (\d+) of", got.stdout)
        flattened = int(m.group(1)) if m else 0
        # Five, not six: the last index entry runs to the end of the code, so it covers _start as well, and _start calls and reads the pc. Asserting the number rather than "more than none" is what notices a gate that has quietly started refusing everything.
        if flattened != count - 1:
            print(f"{flattened} of {count - 1} flattenable body/bodies were flattened:\n"
                  + "\n".join(l for l in (got.stdout + got.stderr).splitlines()
                               if "left alone" in l))
            return 1
        out.chmod(0o755)

        after = subprocess.run([qemu, str(out)], capture_output=True, text=True)
        if after.returncode != before.returncode or after.stdout != before.stdout:
            print("the flattened program behaves differently\n"
                  f"  before: rc={before.returncode} {before.stdout!r}\n"
                  f"  after:  rc={after.returncode} {after.stdout!r}")
            return 1
        # Running it exercises the paths this image happens to take. The structural check reads every state the dispatcher tests and every state any block assigns, and says whether those two sets agree -- a block that assigns a state nothing tests is a jump into the trap, and it only shows up at run time on the input that takes that path.
        check = subprocess.run([sys.executable,
                                str(Path(__file__).with_name("verify_arm32_cff.py")),
                                str(exe), str(out)], capture_output=True, text=True)
        if check.returncode != 0:
            head = (check.stdout + check.stderr).strip().splitlines()
            blame = ("verify_arm32_cff.py could not run at all -- it needs capstone and "
                     "pyelftools" if "ModuleNotFoundError" in check.stderr
                     else "the flattened image runs but does not verify")
            print(f"{blame}:\n" + "\n".join("  " + l for l in head[:6]))
            return 1
        print(f"32-bit ARM ET_DYN image shaped for the flattener: {flattened} of "
              f"{count - 1} body/bodies flattened, and it prints what it printed before")

    # The same shape again, except that every body carries a value in ip from its first block to its last. ip is where the dispatcher wants to keep its state when a body calls nothing, and a body that calls nothing may still use it -- between those two blocks sits a transition, and a transition that writes ip destroys what the body put there. Every one of these has to be refused.
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "arm32"
        build(exe, branchy=True, scratch_clash=True)
        before = subprocess.run([qemu, str(exe)], capture_output=True, text=True)
        if before.returncode != 0 or before.stdout != want:
            print(f"the ip-carrying image does not work before obfuscation: "
                  f"rc={before.returncode} out={before.stdout!r}")
            return 1
        got = subprocess.run([str(tool), "--cff", str(exe)], input="", capture_output=True, text=True)
        out = exe.parent / f"{exe.name}_cff"
        m = re.search(r"Flattened (\d+) of", got.stdout)
        flattened = int(m.group(1)) if m else 0
        if flattened or out.is_file():
            after = (subprocess.run([qemu, str(out)], capture_output=True, text=True)
                     if out.is_file() else None)
            print(f"{flattened} body/bodies that carry a value in ip across a block "
                  f"boundary were flattened; every one should have been refused"
                  + (f"\n  the result prints {after.stdout!r} where it printed "
                     f"{before.stdout!r}" if after else ""))
            return 1
        print("32-bit ARM ET_DYN image whose bodies carry a value in ip across a block "
              "boundary: all refused, as they have to be")

    # The flattener carries its own copy of the branch scan, so the branch no index entry covers has to be put in front of it too and not only in front of the junk engine further down. One fewer body than the plain branchy image: the first is branched into, and the last covers _start as it does there.
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "arm32"
        count = build(exe, branchy=True, gap_caller=True)
        before = subprocess.run([qemu, str(exe)], capture_output=True, text=True)
        if before.returncode != 0 or before.stdout != want:
            print(f"the flattenable gap-caller image does not work before obfuscation: "
                  f"rc={before.returncode} out={before.stdout!r}")
            return 1
        got = subprocess.run([str(tool), "--cff", str(exe)], input="", capture_output=True, text=True)
        out = exe.parent / f"{exe.name}_cff"
        m = re.search(r"Flattened (\d+) of", got.stdout)
        flattened = int(m.group(1)) if m else 0
        if flattened != count - 2:
            print(f"{flattened} bodies flattened, where {count - 2} should be: the one "
                  f"branched into from before the first index entry has to be refused")
            return 1
        out.chmod(0o755)
        after = subprocess.run([qemu, str(out)], capture_output=True, text=True)
        if after.returncode != 0 or after.stdout != want:
            print(f"the flattened gap-caller image stopped working: rc={after.returncode} "
                  f"out={after.stdout!r}")
            return 1
        print(f"32-bit ARM ET_DYN image with an interior branch outside the index, "
              f"flattened: {flattened} taken, that one refused")

    # Nothing here is entered at its first instruction, which is the shape the junk engine used to refuse outright. Five are entered sixteen bytes in: everything past the jump it leaves behind is the code that was always there, and these entries already say EXIDX_CANTUNWIND, so moving the body takes away no unwind rule that existed. The sixth is entered two bytes in, where the jump itself will be, and no description makes that safe.
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "arm32"
        count = build(exe, interior=True)
        before = subprocess.run([qemu, str(exe)], capture_output=True, text=True)
        if before.returncode != 0 or before.stdout != want:
            print(f"the interior-entry image does not work before obfuscation: "
                  f"rc={before.returncode} out={before.stdout!r}")
            return 1
        got = subprocess.run([str(tool), "--junk", str(exe)], input="", capture_output=True, text=True)
        out = exe.parent / f"{exe.name}_junk"
        m = re.search(r"Relocated (\d+) of", got.stdout + got.stderr)
        moved = int(m.group(1)) if m else 0
        if moved != count - 1:
            print(f"{moved} of {count} bodies entered from outside were moved, where "
                  f"{count - 1} should be: the five entered past the jump, and not the "
                  f"one entered inside it")
            return 1
        if not out.is_file():
            print("the interior-entry image produced no output at all")
            return 1
        out.chmod(0o755)
        after = subprocess.run([qemu, str(out)], capture_output=True, text=True)
        if after.returncode != 0 or after.stdout != want:
            print(f"the interior-entry image stopped working: rc={after.returncode} "
                  f"out={after.stdout!r}")
            return 1
        print(f"32-bit ARM ET_DYN image entered only below the top: {moved} of {count} "
              f"moved, the one entered inside the jump refused, and it still prints what "
              f"it printed before")

    # The branch that refuses a body can come from code no index entry describes, and only one place in an image can hold such code: before the first entry, since an entry runs to the next one's start and the last runs to the end. _start calls every speaker at its first instruction here, so the four bytes at the front are never executed and the program prints the same thing whatever the engine decides. They are there to be read.
    #
    # Without them the engine reads each body in the set that body's own entry settles and nothing else, which is faster and wrong: it would move a body that something branches into two bytes down.
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "arm32"
        count = build(exe, gap_caller=True)
        before = subprocess.run([qemu, str(exe)], capture_output=True, text=True)
        if before.returncode != 0 or before.stdout != want:
            print(f"the gap-caller image does not work before obfuscation: "
                  f"rc={before.returncode} out={before.stdout!r}")
            return 1
        got = subprocess.run([str(tool), "--junk", str(exe)], input="", capture_output=True, text=True)
        out = exe.parent / f"{exe.name}_junk"
        m = re.search(r"Relocated (\d+) of", got.stdout + got.stderr)
        moved = int(m.group(1)) if m else 0
        if moved != count - 1:
            print(f"{moved} of {count} bodies moved, where {count - 1} should be: the one "
                  f"branched into from before the first index entry has to be refused, and "
                  f"it is only seen if bytes no entry covers are read at all")
            return 1
        if not out.is_file():
            print("the gap-caller image produced no output at all")
            return 1
        out.chmod(0o755)
        after = subprocess.run([qemu, str(out)], capture_output=True, text=True)
        if after.returncode != 0 or after.stdout != want:
            print(f"the gap-caller image stopped working: rc={after.returncode} "
                  f"out={after.stdout!r}")
            return 1
        print(f"32-bit ARM ET_DYN image whose only interior branch sits outside the index: "
              f"{moved} of {count} moved, that one refused")
    return 0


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
    if run_flattener(tool, qemu, want):
        return 1
    results = []
    shapes = ((False, False, False, False, "an index that names every function"),
              (True, False, False, False, "an index that names none of them"),
              (True, True, False, False,
               "an index that names none of them and unwinds through a routine of its own"),
              (False, False, True, False,
               "every address reached by loading a constant and adding the pc"),
              (False, False, False, True,
               "an index that names every function and a .dynsym that names none, so the "
               "instruction set of each one has to be worked out"))
    for lean, personality, pic, blind, label in shapes:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "arm32"
            count = build(exe, lean_index=lean, personality=personality, pic=pic, blind=blind)

            before = subprocess.run([qemu, str(exe)], capture_output=True, text=True)
            if before.returncode != 0 or before.stdout != want:
                print(f"with {label}, the program does not work before obfuscation: "
                      f"rc={before.returncode} out={before.stdout!r}")
                return 1

            got = subprocess.run([str(tool), "--junk", str(exe)], input="",
                                 capture_output=True, text=True)
            out = exe.parent / f"{exe.name}_junk"
            if not out.is_file():
                print(f"with {label}, the tool wrote no output:\n"
                      f"{got.stdout}\n{got.stderr}")
                return 1
            m = re.search(r"Relocated (\d+) of", got.stdout)
            moved = int(m.group(1)) if m else 0
            # Every body in this image is movable by construction, so the count is exact and not a floor. "More than zero" is what this used to ask, and it passes with one body moved out of seven -- which is what removing the split that finds functions in an undescribed region looks like.
            #
            # With blind the count is a floor of one instead. No symbol says which instruction set any of these bodies is in, so working that out from the bytes is a thing the engine may decline to do, and declining is the safe answer; what it may never do is move a body as the wrong set. The program printing what it printed and verify_arm32 reading the trampolines, both below, are what hold it to that.
            if blind and moved == 0:
                print(f"with {label}, nothing moved at all:\n{got.stdout}")
                return 1
            if not blind and moved != count:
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
            # Running it is not enough on its own. The engine leaves the original body in place behind its trampoline, so a reference that wrongly keeps naming the old address still finds what it was looking for and the program prints the right thing. Only the structural check compares what each address resolves to before and after.
            # No -I here. It implies -s, which drops the user site directory, and that is where pip puts capstone and pyelftools on a CI runner. The isolation flag is for reading things that were downloaded; this reads an image built three lines up in a temporary directory.
            check = subprocess.run([sys.executable,
                                    str(Path(__file__).with_name("verify_arm32.py")),
                                    str(exe), str(out)],
                                   capture_output=True, text=True)
            if check.returncode != 0:
                head = (check.stdout + check.stderr).strip().splitlines()
                blame = ("verify_arm32.py could not run at all -- it needs capstone and "
                         "pyelftools" if "ModuleNotFoundError" in check.stderr
                         else "the obfuscated image runs but does not verify")
                print(f"with {label}, {blame}:\n"
                      + "\n".join("  " + l for l in head[:6]))
                return 1
            results.append((label, moved, count, after.returncode))

    for label, moved, count, rc in results:
        print(f"32-bit ARM ET_DYN image with {label}: {moved} of {count} "
              f"body/bodies relocated, output identical before and after, exit code {rc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""An i386 program that computes its own address, obfuscated and then run.

There are two ways an i386 function reaches global data, and they are not interchangeable for this engine. gcc calls a four-byte thunk that returns the address after the call. clang emits the call inline, targeting the very next instruction, so the pushed return address is itself the program counter. Both then add a link-time constant to turn that address into the GOT.

Move such a body and the register holds an address that is too high by exactly the distance moved, so the add produces the wrong pointer. Nothing structural can see it: the call still targets the same place, and the add is not a branch. The engine relocated 5975 bodies of libconscrypt_jni with the inline form unhandled, and `verify_elf.py` reported every check passing.

So this does not inspect the output. It runs it. Each function here obtains its own address the way clang does, derives a pointer to its own message from it, and writes it. If the engine moves a body without correcting the add, the pointer is wrong by the distance moved and the program writes the wrong bytes or dies -- either way the comparison fails.

Built with the assembler rather than a compiler: the host needs no clang, no 32-bit libc and no emulator, because i386 runs natively on an x86-64 kernel. The program makes raw syscalls and links -nostdlib.

Usage:
    python3 selftest_i386_pic.py /path/to/ObfuGuard
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Every function uses the inline idiom: `call 1f` targeting the next instruction, `pop` to take the pushed address, `add` to turn it into a pointer. That add is the one the engine has to correct.
#
# .cfi_startproc and .cfi_endproc are what give each function an FDE, and an FDE is the only thing this engine will move.
PROGRAM = r"""
    .text
    .globl _start

.macro SPEAKER name, msg, len
    .globl \name
    .type \name, @function
\name:
    .cfi_startproc
    push    %ebp
    .cfi_def_cfa_offset 8
    mov     %esp, %ebp
    .cfi_def_cfa_register 5
    push    %ebx
    call    1f
1:  pop     %ebx
    add     $(\msg - 1b), %ebx
    mov     $4, %eax
    mov     $1, %ecx
    xchg    %ebx, %ecx
    mov     $\len, %edx
    int     $0x80
    mov     %ecx, %ebx
    xor     %eax, %eax
    pop     %ebx
    pop     %ebp
    .cfi_def_cfa 4, 4
    ret
    .cfi_endproc
    .size \name, .-\name
.endm

    SPEAKER speak_one,   m_one,   14
    SPEAKER speak_two,   m_two,   14
    SPEAKER speak_three, m_three, 16
    SPEAKER speak_four,  m_four,  15
    SPEAKER speak_five,  m_five,  15
    SPEAKER speak_six,   m_six,   14

    .globl _start
    .type _start, @function
_start:
    .cfi_startproc
    call    speak_one
    call    speak_two
    call    speak_three
    call    speak_four
    call    speak_five
    call    speak_six
    mov     $1, %eax
    xor     %ebx, %ebx
    int     $0x80
    .cfi_endproc

    .section .rodata
m_one:   .ascii "pic: one\n....\n"
m_two:   .ascii "pic: two\n....\n"
m_three: .ascii "pic: three\n.....\n"
m_four:  .ascii "pic: four\n....\n"
m_five:  .ascii "pic: five\n....\n"
m_six:   .ascii "pic: six\n....\n"
    .section .note.GNU-stack,"",@progbits
"""


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def build(d: Path, cc: str, ld: str) -> Path | None:
    src, obj, exe = d / "pic.S", d / "pic.o", d / "pic"
    src.write_text(PROGRAM)
    if run([cc, "-m32", "-c", str(src), "-o", str(obj)]).returncode != 0:
        return None
    # --eh-frame-hdr is what produces PT_GNU_EH_FRAME, and the engine refuses an image without one: a rebuilt unwind table that nothing reads is worse than none. --build-id gives a PT_NOTE, which is the spare program header the engine converts into the load it appends; a hand-linked image has no other.
    if run([ld, "-m", "elf_i386", "--eh-frame-hdr", "--build-id",
            "-o", str(exe), str(obj)]).returncode != 0:
        return None
    exe.chmod(0o755)
    return exe


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    tool = Path(sys.argv[1]).resolve()
    if not tool.is_file():
        print(f"{tool} is not there")
        return 2

    cc = shutil.which("gcc") or shutil.which("cc")
    ld = shutil.which("ld")
    if not cc or not ld:
        print("no assembler or linker - the test did not run")
        return 2

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        exe = build(d, cc, ld)
        if exe is None:
            print("this toolchain would not build a 32-bit image - the test did not run")
            return 2

        before = run([str(exe)])
        if before.returncode != 0 or "pic: six" not in before.stdout:
            print(f"the program does not work before obfuscation: rc={before.returncode} "
                  f"out={before.stdout!r}")
            return 1

        got = run([str(tool), "--junk", str(exe)], input="")
        out = exe.parent / f"{exe.name}_junk"
        if not out.is_file():
            print(f"the tool wrote no output:\n{got.stdout}\n{got.stderr}")
            return 1
        # Searched for rather than matched at the start of a line: the tool's prompt has no trailing newline, so the count arrives on the same line as "Enter input PE or ELF file path: ".
        m = re.search(r"Relocated (\d+) of (\d+) eligible", got.stdout)
        moved = int(m.group(1)) if m else 0
        if moved == 0:
            print(f"no body was moved, so nothing was tested:\n{got.stdout}")
            return 1
        out.chmod(0o755)

        after = run([str(out)])
        if after.returncode != before.returncode or after.stdout != before.stdout:
            print(f"the obfuscated program behaves differently\n"
                  f"  before: rc={before.returncode} {before.stdout!r}\n"
                  f"  after:  rc={after.returncode} {after.stdout!r}\n"
                  f"  {moved} body/bodies were relocated")
            return 1

        print(f"i386 inline-PIC image: {moved} body/bodies relocated, "
              f"output identical before and after, exit code {after.returncode}")
        return 0


if __name__ == "__main__":
    sys.exit(main())

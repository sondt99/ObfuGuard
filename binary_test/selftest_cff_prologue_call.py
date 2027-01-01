#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""An x86-64 program whose prologues end on a call, flattened and then run.

The flattening engine preserves the bytes up to the last CFI rule and reorders everything after. For a long time it copied that prefix verbatim, which is right only if the prefix never names an address. A direct call names one. The whole function moves to an appended section, so five bytes of `call rel32` carried across unchanged point rel32 bytes from the wrong place: in librealm-jni a prologue ending `call 0x8d7e30` became `call 0xce2550`, three megabytes past the last PT_LOAD.

Whether the call falls inside the prefix depends on where the last CFI rule sits, and that is a question about the compiler rather than the program. gcc emits a rule in the epilogue as well, which puts the last rule near the end of the function and leaves the call far outside the prefix -- and also makes the function too CFI-deep for the engine to accept at all. clang commonly emits nothing after the prologue, so the last rule lands on the frame setup and the next instruction, often a call, is the last thing in the prefix. No C compiler on a Linux build host reliably produces the clang shape, so the program here is written in assembler with the rules placed by hand.

It is not inspected, it is run. Each speaker calls a helper that writes its message, then does arithmetic across several blocks so there is something for the engine to flatten. A prologue call left uncorrected reaches neither the helper nor anything else that returns.

Usage:
    python3 selftest_cff_prologue_call.py /path/to/ObfuGuard
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# The one rule is `.cfi_def_cfa_offset` after the `sub`, which an FDE records as an advance to the instruction that follows -- the call. Nothing is emitted in the epilogue, so that rule is also the last one, and the prefix the engine preserves ends on the call. The arithmetic afterwards is there to make blocks: three loops and two conditionals give the engine something to shuffle, and the body comes to roughly 75 bytes, past the 48 it requires and past the 48 it requires beyond the last rule.
PROGRAM = r"""
    .text
    .globl _start

.macro SPEAKER name, msg, len
    .globl \name
    .type \name, @function
\name:
    .cfi_startproc
    endbr64
    sub     $0x18, %rsp
    .cfi_def_cfa_offset 0x20
    call    say_\name
    xor     %eax, %eax
    xor     %ecx, %ecx
1:  add     %ecx, %eax
    inc     %ecx
    cmp     $8, %ecx
    jl      1b
    cmp     $28, %eax
    jne     9f
    xor     %edx, %edx
2:  add     $3, %edx
    cmp     $21, %edx
    jl      2b
    cmp     $21, %edx
    jne     9f
    mov     $7, %r8d
3:  dec     %r8d
    test    %r8d, %r8d
    jnz     3b
    add     $0x18, %rsp
    ret
9:  mov     $1, %eax
    add     $0x18, %rsp
    ret
    .cfi_endproc

say_\name:
    .cfi_startproc
    endbr64
    sub     $0x18, %rsp
    .cfi_def_cfa_offset 0x20
    call    write_out_\name
    add     $0x18, %rsp
    ret
    .cfi_endproc

write_out_\name:
    .cfi_startproc
    mov     $1, %eax
    mov     $1, %edi
    lea     \msg(%rip), %rsi
    mov     $\len, %edx
    syscall
    ret
    .cfi_endproc
.endm

    SPEAKER f_one,   m_one,   9
    SPEAKER f_two,   m_two,   9
    SPEAKER f_three, m_three, 11
    SPEAKER f_four,  m_four,  10
    SPEAKER f_five,  m_five,  10
    SPEAKER f_six,   m_six,   9

_start:
    .cfi_startproc
    call    f_one
    call    f_two
    call    f_three
    call    f_four
    call    f_five
    call    f_six
    mov     $60, %eax
    xor     %edi, %edi
    syscall
    .cfi_endproc

    .section .rodata
m_one:   .ascii "cff: one\n"
m_two:   .ascii "cff: two\n"
m_three: .ascii "cff: three\n"
m_four:  .ascii "cff: four\n"
m_five:  .ascii "cff: five\n"
m_six:   .ascii "cff: six\n"
"""

EXPECTED = ("cff: one\ncff: two\ncff: three\n"
            "cff: four\ncff: five\ncff: six\n")


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def build(d: Path, cc: str, ld: str) -> Path | None:
    src, obj, exe = d / "cffpro.S", d / "cffpro.o", d / "cffpro"
    src.write_text(PROGRAM)
    if run([cc, "-c", str(src), "-o", str(obj)]).returncode != 0:
        return None
    # --eh-frame-hdr is what produces PT_GNU_EH_FRAME, without which the engine refuses. --build-id gives the PT_NOTE it converts into the load it appends; a hand-linked image has no other spare program header.
    if run([ld, "--eh-frame-hdr", "--build-id", "-o", str(exe), str(obj)]).returncode != 0:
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
            print("this toolchain would not build the image - the test did not run")
            return 2

        before = run([str(exe)])
        if before.returncode != 0 or before.stdout != EXPECTED:
            print(f"the program does not work before obfuscation: rc={before.returncode} "
                  f"out={before.stdout!r}")
            return 1

        got = run([str(tool), "--cff", str(exe)], input="")
        out = exe.parent / f"{exe.name}_cff"
        if not out.is_file():
            print(f"the tool wrote no output:\n{got.stdout}\n{got.stderr}")
            return 1
        # Searched for rather than matched at the start of a line: the tool's prompt has no trailing newline, so the count arrives on the same line as the prompt.
        m = re.search(r"Flattened (\d+) of (\d+) eligible", got.stdout)
        moved = int(m.group(1)) if m else 0
        if moved == 0:
            print(f"no function was flattened, so nothing was tested:\n{got.stdout}")
            return 1
        out.chmod(0o755)

        after = run([str(out)])
        if after.returncode != before.returncode or after.stdout != before.stdout:
            print(f"the flattened program behaves differently\n"
                  f"  before: rc={before.returncode} {before.stdout!r}\n"
                  f"  after:  rc={after.returncode} {after.stdout!r}\n"
                  f"  {moved} function(s) were flattened")
            return 1

        print(f"x86-64 prologue-call image: {moved} function(s) flattened, "
              f"output identical before and after, exit code {after.returncode}")
        return 0


if __name__ == "__main__":
    sys.exit(main())

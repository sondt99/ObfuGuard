#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""The search for branches must reach the end of the code, and must not hold all of it in memory.

An engine leaves a body alone when something outside branches in below its top. It knows that from a list of every branch in the section, and the list was made with one call that decodes until something will not decode. Hand-written assembly keeps its tables in .text, so in a library with OpenSSL in it the call stopped at the first table and everything after went unread: 2.3% of the way into one library in the corpus. Fifteen functions in five libraries were taken with a branch landing inside the jump written over them.

That same call kept every instruction it decoded, at over a kilobyte each. An 80 MB library took 26 GB, and eight at once took the machine down.

So this builds a library with a long run of code, then bytes that are not instructions, then the functions that matter, and asks three things: that calling every function gives the same answers after both engines, that the bodies nothing enters are still taken, and that the memory used is a small fraction of what holding the code would need.

It runs what it builds, so it needs an x86-64 Linux host with gcc, and says so and skips anywhere else.
"""
from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Held decoded, this many instructions need more than the limit several times over. It is one byte each on disk.
FILLER = 600_000
LIMIT_MB = 300

# Each `late` body is entered three ways: at the top by its own symbol, and by a neighbour past its first instruction, which is two bytes long, so the neighbour lands inside a five-byte jump. `plain` is the same body with nobody entering it.
BODY = """
    .globl {name}
    .type {name}, @function
    .p2align 4
{name}:
    .cfi_startproc
    xorl %eax, %eax
{name}_inside:
    leal {k}(%rax,%rdi,2), %eax
    testl %edi, %edi
    jle 1f
    addl $3, %eax
1:  cmpl $9, %edi
    jg 2f
    imull $5, %eax, %eax
2:  testl $1, %edi
    je 3f
    addl $11, %eax
3:  cmpl $-7, %edi
    jl 4f
    addl $0x01020304, %eax
4:  cmpl $4, %edi
    jne 5f
    xorl $0x05060708, %eax
5:  addl $0x11, %eax
    ret
    .cfi_endproc
    .size {name}, .-{name}
"""

ENTER = """
    .globl enter_{name}
    .type enter_{name}, @function
    .p2align 4
enter_{name}:
    .cfi_startproc
    movl $40, %eax
    addl $2, %eax
    jmp {name}_inside
    .cfi_endproc
    .size enter_{name}, .-enter_{name}
"""

# The same on aarch64, where the jump is four bytes and one instruction long. A landing pad in front makes it eight, and the second instruction is then inside it.
A64_BODY = """
    .globl {name}
    .type {name}, %function
    .p2align 4
{name}:
    .cfi_startproc
    hint #34
{name}_inside:
    add w1, w0, #{k}
    cmp w0, #0
    b.le 1f
    add w1, w1, #3
1:  cmp w0, #9
    b.gt 2f
    lsl w1, w1, #2
2:  tbz w0, #0, 3f
    add w1, w1, #11
3:  cmn w0, #7
    b.lt 4f
    eor w1, w1, #0xff
4:  cmp w0, #4
    b.ne 5f
    add w1, w1, #0x123
5:  mov w0, w1
    ret
    .cfi_endproc
    .size {name}, .-{name}
"""

A64_ENTER = """
    .globl enter_{name}
    .type enter_{name}, %function
    .p2align 4
enter_{name}:
    .cfi_startproc
    b {name}_inside
    .cfi_endproc
    .size enter_{name}, .-enter_{name}
"""

# The only way into the first of them is the word straight after the data, and it is a branch twenty words forward, so its low byte is 0x14. Read one byte out of step, that byte becomes the top of the word and says `b` as well: a search that moves a byte at a time after bad data, where instructions are words, reads that and steps over the real one.
A64_DATA = """
    .p2align 4
    .word 0xffffffff
    .globl enter_late_a
    .type enter_late_a, %function
enter_late_a:
    .cfi_startproc
    b late_a_inside
    .cfi_endproc
    .size enter_late_a, .-enter_late_a
    .rept 18
    nop
    .endr
"""

LATE = ("late_a", "late_b")
PLAIN = ("plain_a", "plain_b")


def source(body: str, enter: str, data: str, entered: tuple[str, ...] = LATE) -> str:
    out = ["    .text", f"    .rept {FILLER}", "    nop", "    .endr", data]
    for i, name in enumerate(LATE + PLAIN):
        out.append(body.format(name=name, k=7 + i))
    out += [enter.format(name=n) for n in entered]
    out.append('    .section .note.GNU-stack,"",@progbits\n')
    return "\n".join(out)


def answers(lib: Path) -> list[int]:
    """Every function over its whole input range, in a process of its own so a crash is an answer too."""
    code = ("import ctypes, sys\n"
            "h = ctypes.CDLL(sys.argv[1])\n"
            "for n in sys.argv[2:]:\n"
            "    print(n, [getattr(h, n)(x) for x in range(-20, 21)])\n")
    names = [*LATE, *PLAIN, *(f"enter_{n}" for n in LATE)]
    r = subprocess.run([sys.executable, "-c", code, str(lib), *names], capture_output=True, text=True, timeout=60)
    return [r.returncode, r.stdout]


def obfuscate(tool: Path, mode: int, lib: Path) -> tuple[int, str, float]:
    """Exit code, what was said, and the peak memory of that one process in megabytes."""
    with tempfile.TemporaryFile() as said:
        flag = "--cff" if mode == 1 else "--junk"
        p = subprocess.Popen([str(tool), flag, str(lib)], stdin=subprocess.PIPE,
                             stdout=said, stderr=subprocess.STDOUT)
        p.stdin.close()
        _pid, status, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
        said.seek(0)
        return p.returncode, said.read().decode(errors="replace"), usage.ru_maxrss / 1024


def starts(lib: Path) -> dict[str, bytes]:
    """The first five bytes of every function under test, read back through the loader."""
    code = ("import ctypes, sys\n"
            "h = ctypes.CDLL(sys.argv[1])\n"
            "for n in sys.argv[2:]:\n"
            "    print(n, ctypes.string_at(ctypes.cast(getattr(h, n), ctypes.c_void_p).value, 5).hex())\n")
    r = subprocess.run([sys.executable, "-c", code, str(lib), *LATE, *PLAIN], capture_output=True, text=True, timeout=60)
    return dict(line.split() for line in r.stdout.splitlines())


def verified(python: str, lib: Path, out: Path) -> str:
    v = subprocess.run([python, str(HERE / "verify_elf.py"), str(lib), str(out)], capture_output=True, text=True)
    return "verify_elf.py: " + (v.stdout + v.stderr).strip()[-600:] if v.returncode else ""


def too_much(peak: float, lib: Path) -> str:
    return "" if peak <= LIMIT_MB else f"used {peak:.0f} MB on a library of {lib.stat().st_size / 2**20:.1f} MB; the limit is {LIMIT_MB}"


def aarch64(tool: Path, python: str, compiler: str, root: Path) -> int:
    """The same shape, asked of the engines' own account rather than run: which bodies were taken is the whole question, and it needs no emulator."""
    lib = root / "scan64.so"
    (root / "scan64.S").write_text(source(A64_BODY, A64_ENTER, A64_DATA, LATE[1:]))
    r = subprocess.run([compiler, "-shared", "-nostdlib", "-Wl,--build-id", "-o", str(lib), str(root / "scan64.S")], capture_output=True, text=True)
    if r.returncode:
        print(f"the aarch64 library would not build:\n{r.stderr}", file=sys.stderr)
        return 1
    if b"\xff\xff\xff\xff\x14\x00\x00\x14" not in lib.read_bytes():
        print("the aarch64 library does not have the data and the twenty-word branch side by side, so it would not test a search out of step", file=sys.stderr)
        return 1
    failures = 0
    for mode, name, verb in ((1, "cff", "Flattened"), (2, "junk", "Relocated")):
        code, said, peak = obfuscate(tool, mode, lib)
        out = root / f"scan64_{name}.so"
        wrong = [w for w in (too_much(peak, lib), verified(python, lib, out) if out.is_file() else f"no output, exit {code}") if w]
        # The count is enough: verify_elf.py fails if either of these two is an entered one.
        if f"{verb} {len(PLAIN)} of" not in said:
            wrong.append(f"should have taken the {len(PLAIN)} bodies nothing enters and left the other {len(LATE)}; it said:\n{said.strip()[-500:]}")
        print(f"  aarch64 {name:<5} {'FAIL' if wrong else 'ok':<5} {peak:.0f} MB")
        for w in wrong:
            print(f"        {w}")
        failures += bool(wrong)
    return failures


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tool", required=True)
    ap.add_argument("--verifier-python", default=sys.executable, help="an interpreter with pyelftools and capstone")
    ap.add_argument("--arm64-compiler", default="aarch64-linux-gnu-gcc")
    args = ap.parse_args()
    tool = Path(args.tool).resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64" or not shutil.which("gcc"):
        print("skipped: this runs what it builds, and needs an x86-64 Linux host with gcc")
        return 0

    failures = 0
    with tempfile.TemporaryDirectory(prefix="og_scan_") as d:
        root = Path(d)
        # 0x06 is `push %es`, which 64-bit mode does not have. Eleven of them, so that no reading of the bytes gets past in one step.
        (root / "scan.S").write_text(source(BODY, ENTER, "    .fill 11, 1, 0x06"))
        lib = root / "scan.so"
        r = subprocess.run(["gcc", "-shared", "-o", str(lib), str(root / "scan.S")], capture_output=True, text=True)
        if r.returncode:
            print(f"the library would not build:\n{r.stderr}", file=sys.stderr)
            return 1
        before, heads = answers(lib), starts(lib)
        if before[0]:
            print("the library does not run before anything is done to it", file=sys.stderr)
            return 1

        for mode, name in ((1, "cff"), (2, "junk")):
            wrong = []
            code, said, peak = obfuscate(tool, mode, lib)
            out = root / f"scan_{name}.so"
            if not out.is_file():
                print(f"  x86-64  {name:<5} FAIL  no output, exit {code}\n{said}")
                failures += 1
                continue
            after = answers(out)
            if after != before:
                wrong.append(f"the functions answer differently, exit {after[0]}")
            now = starts(out)
            took = {n for n in heads if now.get(n) != heads[n]}
            if took & set(LATE):
                wrong.append(f"took {sorted(took & set(LATE))}, which a neighbour enters past the top")
            if not set(PLAIN) <= took:
                wrong.append(f"left {sorted(set(PLAIN) - took)} alone, which nothing enters past the top")
            wrong += [w for w in (too_much(peak, lib), verified(args.verifier_python, lib, out)) if w]
            print(f"  x86-64  {name:<5} {'FAIL' if wrong else 'ok':<5} {len(took)} body/bodies taken, {peak:.0f} MB")
            for w in wrong:
                print(f"        {w}")
            failures += bool(wrong)

        cross = shutil.which(args.arm64_compiler)
        if cross:
            failures += aarch64(tool, args.verifier_python, cross, root)
        else:
            print(f"  aarch64 not checked: no {args.arm64_compiler}")

    if failures:
        print(f"\n{failures} engine(s) failed")
        return 1
    print("every engine read past the data, left the entered bodies alone and kept to the memory limit")
    return 0


if __name__ == "__main__":
    sys.exit(main())

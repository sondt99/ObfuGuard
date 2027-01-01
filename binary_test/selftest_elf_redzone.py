#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""The x86-64 dispatcher must keep its state where the function keeps nothing.

It writes sixteen bytes below rsp on every edge. The ABI keeps signal handlers out of those bytes and gives them to the function, and a leaf puts its own locals there. The engine never asked: over the corpus 298 of the 10,273 functions it had flattened name the very bytes it was writing to. The program does not crash. It computes something else, and every structural check passed.

Two halves. The assembly is one function for each way of using those bytes, and says for each whether the engine is entitled to it: some leave room and must be taken, in some the room cannot be shown and they must be left alone. The C is a few hundred generated leaves with small local arrays, at every optimisation level, without the stack protector, which would otherwise give each of them a frame and hide this.

The assembly also holds the other things a reordered or moved body can get wrong at its edges: a `loop`, which capstone does not call a jump; a last instruction that lets control run on into the next function; and a branch back into the bytes the jump took.

It runs what it builds, so it needs an x86-64 Linux host with gcc, and says so and skips anywhere else.
"""
from __future__ import annotations

import argparse
import platform
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Enough branches to be worth flattening and enough length to be eligible. What it computes depends on edi and eax only.
MIX = """
    cmpl $3, %edi
    jle 71f
    addl $5, %eax
71: testl $1, %edi
    je 72f
    imull $7, %eax, %eax
72: cmpl $-4, %edi
    jge 73f
    xorl $0x01020304, %eax
73: cmpl $11, %edi
    jne 74f
    subl $0x111, %eax
74: testl $4, %edi
    je 75f
    addl $0x222, %eax
75: cmpl $-9, %edi
    jle 76f
    xorl $0x333, %eax
76:
"""

# name -> (body, taken by the flattener, taken by the junk engine). None: either answer is allowed, and only the results are held to.
SHAPES: dict[str, tuple[str, bool | None, bool | None]] = {
    # Nothing below rsp at all: the ordinary case, and the control for everything here.
    "plain": ("    movl %edi, %eax\n" + MIX + "    ret\n", True, True),
    # The bytes the engine has always used, and nothing else. There is room underneath.
    "usual_slot": ("    leal 9(%rdi), %eax\n    movq %rax, -16(%rsp)\n    movq %rax, -24(%rsp)\n" + MIX + "    addl -16(%rsp), %eax\n    xorl -24(%rsp), %eax\n    ret\n", True, True),
    # Eight bytes free in every sixteen, all the way down, except for one gap at the bottom.
    "bottom_gap": ("    leal 9(%rdi), %eax\n" + "".join(f"    movq %rax, -{k}(%rsp)\n" for k in range(8, 113, 16)) + MIX + "".join(f"    addl -{k}(%rsp), %eax\n" for k in range(8, 113, 16)) + "    ret\n", True, True),
    # The same without the gap.
    "no_gap": ("    leal 9(%rdi), %eax\n" + "".join(f"    movq %rax, -{k}(%rsp)\n" for k in range(8, 129, 16)) + MIX + "".join(f"    addl -{k}(%rsp), %eax\n" for k in range(8, 129, 16)) + "    ret\n", False, True),
    # x87 state saved in the red zone. fnsave writes 108 bytes and capstone says the operand is four, so an engine that believes the operand leaves the other hundred unguarded: it is the one shape here whose size cannot be read off the instruction.
    "x87_state": ("    movl %edi, -4(%rsp)\n    fildl -4(%rsp)\n    fnsave -112(%rsp)\n    movl %edi, %eax\n" + MIX + "    frstor -112(%rsp)\n    fiaddl -4(%rsp)\n    fistpl -4(%rsp)\n    addl -4(%rsp), %eax\n    ret\n", False, True),
    # A vector store reaches sixteen bytes up from the address it names.
    "vector": ("    movd %edi, %xmm0\n    pshufd $0, %xmm0, %xmm0\n    movups %xmm0, -32(%rsp)\n    movl %edi, %eax\n" + MIX + "    addl -20(%rsp), %eax\n    ret\n", True, True),
    # The address leaves in a register, as gcc does with an array, and no later instruction names rsp.
    "escape_lea": ("    leaq -40(%rsp), %rcx\n    leal 9(%rdi), %eax\n    movl %eax, 24(%rcx)\n    movl %eax, 16(%rcx)\n" + MIX + "    addl 24(%rcx), %eax\n    xorl 16(%rcx), %eax\n    ret\n", False, True),
    "escape_mov": ("    movq %rsp, %rcx\n    leal 9(%rdi), %eax\n    movl %eax, -16(%rcx)\n" + MIX + "    addl -16(%rcx), %eax\n    ret\n", False, True),
    "indexed": ("    movq $-2, %rcx\n    leal 9(%rdi), %eax\n    movq %rax, (%rsp,%rcx,8)\n" + MIX + "    addl (%rsp,%rcx,8), %eax\n    ret\n", False, True),
    # Saved below rsp before the frame is made, which is where they are above rsp afterwards: gcc does this instead of pushing.
    "saved_first": ("    movq %rbx, -16(%rsp)\n    movq %r12, -8(%rsp)\n    subq $24, %rsp\n    .cfi_adjust_cfa_offset 24\n    leal 3(%rdi), %ebx\n    leal 1(%rdi), %r12d\n    movl %ebx, %eax\n" + MIX + "    addl %ebx, %eax\n    xorl %r12d, %eax\n    movq 8(%rsp), %rbx\n    movq 16(%rsp), %r12\n    addq $24, %rsp\n    ret\n", True, True),
    # rsp moves between edges, and there is something below it: where that is at a given edge is not known.
    "moves_and_uses": ("    leal 9(%rdi), %eax\n    movl %eax, -32(%rsp)\n" + MIX + "    pushq %rdi\n    cmpl $2, %edi\n    jle 81f\n    addl -24(%rsp), %eax\n81: popq %rdi\n" + "    addl -32(%rsp), %eax\n    ret\n", False, True),
    # rsp moves between edges and nothing is below it.
    "moves_only": ("    movl %edi, %eax\n" + MIX + "    pushq %rdi\n    cmpl $2, %edi\n    jle 81f\n    addl (%rsp), %eax\n81: popq %rdi\n    ret\n", True, True),
    # A call, and pointers to locals above rsp: compilers never put a local below rsp here.
    "frame_and_call": ("    subq $40, %rsp\n    .cfi_adjust_cfa_offset 40\n    leaq 8(%rsp), %rsi\n    movl %edi, (%rsi)\n    movl %edi, %eax\n" + MIX + "    call helper\n    addl 8(%rsp), %eax\n    addq $40, %rsp\n    ret\n", True, True),
    # `loop` within the body, back over a block.
    "uses_loop": ("    movl $6, %ecx\n    movl %edi, %eax\n91: addl $3, %eax\n" + "    testl $1, %eax\n    je 92f\n    addl $2, %eax\n92: loop 91b\n" + MIX + "    ret\n", None, True),
    # `loop` out of the body, over the few bytes to the neighbour.
    "leaves_by_loop": ("    movl $2, %ecx\n    movl %edi, %eax\n" + MIX + "    addl $1, %eax\n    loop landing\n    ret\n", None, None),
    # Ends in a call that comes back, and runs on into the neighbour.
    "runs_on_call": ("    movl %edi, %eax\n" + MIX + "    subq $8, %rsp\n    call helper\n", None, None),
    "after_call": ("    addq $8, %rsp\n    addl $1, %eax\n    ret\n", None, None),
    # Ends in an ordinary instruction and runs on.
    "runs_on": ("    movl %edi, %eax\n" + MIX + "    addl $21, %eax\n", True, True),
    "after": ("    addl $2, %eax\n    ret\n", None, None),
    # Goes round again from its third byte, which is inside the jump.
    "back_into_top": ("    movl %edi, %eax\n85: addl $1, %eax\n    pushq %rbx\n    .cfi_adjust_cfa_offset 8\n    movl %eax, %ebx\n" + MIX + "    movl %ebx, %eax\n    popq %rbx\n    cmpl $40, %eax\n    jge 86f\n    .byte 0xe9\n    .long 85b - . - 4\n86: addl %edi, %eax\n    ret\n", None, None),
}
# Reached only from the function before it, so not called.
FRAGMENTS = {"after_call", "after"}


def assembly() -> str:
    out = ["    .text\n    .p2align 4\nhelper:\n    .cfi_startproc\n    addl $100, %eax\n    ret\n    .cfi_endproc\n"]
    for name, (body, _cff, _junk) in SHAPES.items():
        align = "" if name in FRAGMENTS else "    .p2align 4\n"
        out.append(f"{align}    .globl {name}\n    .type {name}, @function\n{name}:\n    .cfi_startproc\n{body}    .cfi_endproc\n    .size {name}, .-{name}\n")
        if name == "leaves_by_loop":
            out.append("landing:\n    .cfi_startproc\n    addl $50, %eax\n    ret\n    .cfi_endproc\n")
    return "".join(out) + '    .section .note.GNU-stack,"",@progbits\n'


def scalars(rng: random.Random, k: int) -> str:
    """One leaf that needs no memory of its own, which is what most of the functions this engine takes are like."""
    n = rng.randrange(2, 6)
    lines = [f"__attribute__((noinline)) long leaf_{k}(const long *in, long n) {{"]
    lines += [f"    long v{i} = in[{rng.randrange(8)}] * {rng.randrange(2, 99)} + {rng.randrange(99)};" for i in range(n)]
    lines.append("    for (long i = 0; i <= n; i++) {")
    for _ in range(rng.randrange(3, 9)):
        a, b, c = (rng.randrange(n) for _ in range(3))
        lines.append(f"        if (v{a} & {1 << rng.randrange(6)}) v{b} += v{c} ^ i; else v{c} -= v{b} >> {rng.randrange(1, 6)};")
    lines.append("    }")
    return "\n".join(lines) + "\n    return " + " ^ ".join(f"v{i} * {2 * i + 1}" for i in range(n)) + ";\n}\n"


def leaf(rng: random.Random, k: int) -> str:
    """One leaf with a local array small enough for the red zone, written and read across branches and loops."""
    if k % 2:
        return scalars(rng, k)
    n = rng.choice((3, 4, 6, 8, 12, 14))
    t = rng.choice(("long", "int", "short", "unsigned char", "unsigned")) if n > 4 else "long"
    lines = [f"__attribute__((noinline)) long leaf_{k}(const long *in, long n) {{", f"    {t} t[{n}];", f"    long s = {rng.randrange(1, 99)};"]
    if rng.random() < 0.5:
        lines.append(f"    for (long i = 0; i < {n}; i++) t[i] = ({t})(in[i & 7] * {rng.randrange(2, 9)} + i);")
    else:
        lines += [f"    t[{i}] = ({t})(in[{rng.randrange(8)}] + {rng.randrange(50)});" for i in range(n)]
    for _ in range(rng.randrange(1, 4)):
        c = rng.randrange(5)
        a, b = rng.randrange(n), rng.randrange(n)
        if c == 0:
            lines.append(f"    for (long i = 0; i < n; i++) s += t[i % {n}] ^ (i << {rng.randrange(4)});")
        elif c == 1:
            lines.append(f"    if (s & {1 << rng.randrange(5)}) t[{a}] += ({t})s; else t[{b}] ^= ({t})(s >> 3);")
        elif c == 2:
            lines.append(f"    for (long i = n; i > 0; i -= {rng.randrange(1, 4)}) {{ {t} x = t[i % {n}]; t[i % {n}] = t[{a}]; t[{a}] = x; if (x > {rng.randrange(60)}) s += i; }}")
        elif c == 3:
            lines.append(f"    while (s > {rng.randrange(1000, 90000)}) {{ s -= t[s % {n} < 0 ? 0 : s % {n}] | 1; s /= 2; }}")
        else:
            lines.append(f"    switch (n & 3) {{ case 0: s += t[{a}]; break; case 1: s ^= t[{b}]; break; case 2: t[{a}] = t[{b}]; break; default: s -= t[{a}] * 3; }}")
    lines.append(f"    for (int i = 0; i < {n}; i++) s = s * 31 + t[i];")
    return "\n".join(lines) + "\n    return s;\n}\n"


CALL_ASM = """import ctypes, sys
h = ctypes.CDLL(sys.argv[1])
for n in sys.argv[2:]:
    print(n, [getattr(h, n)(x) for x in range(-20, 21)], flush=True)
"""
CALL_C = """import ctypes, sys
h = ctypes.CDLL(sys.argv[1])
a = (ctypes.c_long * 8)(3, -7, 11, 250, -1000, 65537, 1 << 40, 5)
for n in sys.argv[2:]:
    f = getattr(h, n); f.restype = ctypes.c_long; f.argtypes = [ctypes.c_void_p, ctypes.c_long]
    print(n, [f(a, x) for x in (0, 1, 2, 3, 7, 16, 33, 100)], flush=True)
"""
HEADS = """import ctypes, sys
h = ctypes.CDLL(sys.argv[1])
for n in sys.argv[2:]:
    print(n, ctypes.string_at(ctypes.cast(getattr(h, n), ctypes.c_void_p).value, 5).hex())
"""


def ask(code: str, lib: Path, names: list[str]) -> tuple[int, dict[str, str]]:
    """What each function answered, in a process of its own so that a crash is an answer too. So is never coming back, and one of these did that."""
    p = subprocess.Popen([sys.executable, "-c", code, str(lib), *names], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        said, _ = p.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        p.kill()
        said, _ = p.communicate()
    return p.returncode, dict(line.split(" ", 1) for line in said.splitlines() if line.endswith("]") or " " in line)


def build(source: Path, lib: Path, *flags: str) -> None:
    r = subprocess.run(["gcc", "-shared", "-fPIC", *flags, "-o", str(lib), str(source)], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"{source.name} would not build with {flags}:\n{r.stderr}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tool", required=True)
    ap.add_argument("--verifier-python", default=sys.executable, help="an interpreter with pyelftools and capstone")
    ap.add_argument("--leaves", type=int, default=60, help="generated leaves per optimisation level")
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    tool = Path(args.tool).resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64" or not shutil.which("gcc"):
        print("skipped: this runs what it builds, and needs an x86-64 Linux host with gcc")
        return 0

    failures = 0
    with tempfile.TemporaryDirectory(prefix="og_redzone_") as d:
        root = Path(d)

        def through(lib: Path, mode: int, kind: str) -> tuple[Path, str, list[str]]:
            # The engine is named on the command line and the path beside it. The one question either engine still asks is the junk engine's, it is asked only about a PE, and these are libraries: nothing here reads stdin.
            flag = "--cff" if mode == 1 else "--junk"
            r = subprocess.run([str(tool), flag, str(lib)], input="", capture_output=True, text=True, errors="replace", timeout=300)
            out = lib.with_name(f"{lib.stem}_{kind}.so")
            if not out.is_file():
                return out, r.stdout + r.stderr, [f"no output, exit {r.returncode}: {(r.stdout + r.stderr).strip()[-300:]}"]
            v = subprocess.run([args.verifier_python, str(HERE / "verify_elf.py"), str(lib), str(out)], capture_output=True, text=True)
            return out, r.stdout + r.stderr, ["verify_elf.py: " + v.stdout.strip()[-500:]] if v.returncode else []

        (root / "shapes.S").write_text(assembly())
        lib = root / "shapes.so"
        build(root / "shapes.S", lib)
        names = [n for n in SHAPES if n not in FRAGMENTS]
        code, want = ask(CALL_ASM, lib, names)
        if code or len(want) != len(names):
            print("the shapes do not run before anything is done to them", file=sys.stderr)
            return 1
        _code, heads = ask(HEADS, lib, names)
        for mode, kind in ((1, "cff"), (2, "junk")):
            out, said, wrong = through(lib, mode, kind)
            if out.is_file():
                code, got = ask(CALL_ASM, out, names)
                now = ask(HEADS, out, names)[1]
                took = {n for n in names if now.get(n) != heads[n]}
                # One crash hides everything after it, so what follows it is asked again on its own.
                if code:
                    got = {n: ask(CALL_ASM, out, [n])[1].get(n, "does not come back") for n in names}
                wrong += [f"{n}: {'does not come back' if got.get(n) == 'does not come back' else 'answers differently'}" for n in names if got.get(n) != want[n]]
                for n in names:
                    entitled = SHAPES[n][mode]
                    if entitled is not None and entitled != (n in took):
                        wrong.append(f"{n}: {'left alone, and it leaves room' if entitled else 'taken, and nothing shows the room'}")
                print(f"  shapes {kind:<5} {'FAIL' if wrong else 'ok':<5} {len(took)} of {len(names)} taken")
            else:
                print(f"  shapes {kind:<5} FAIL")
            for w in wrong:
                print(f"        {w}")
            failures += bool(wrong)

        rng = random.Random(args.seed)
        source = root / "leaves.c"
        source.write_text("\n".join(leaf(rng, k) for k in range(args.leaves)))
        names = [f"leaf_{k}" for k in range(args.leaves)]
        flattened = 0
        for level in ("-O0", "-O1", "-O2", "-O3", "-Os"):
            lib = root / f"leaves{level}.so"
            build(source, lib, level, "-fno-stack-protector", "-fwrapv")
            code, want = ask(CALL_C, lib, names)
            if code:
                print(f"the leaves do not run at {level} before anything is done to them", file=sys.stderr)
                return 1
            for mode, kind in ((1, "cff"), (2, "junk")):
                out, said, wrong = through(lib, mode, kind)
                if not out.is_file():
                    # Every body refused is an answer the flattener may give at a level where gcc leaves nothing eligible.
                    if mode == 1 and "no body was eligible" in said:
                        print(f"  leaves {level} {kind:<5} none eligible")
                        continue
                else:
                    code, got = ask(CALL_C, out, names)
                    wrong += [f"{n} answers differently" for n in names if got.get(n) != want[n]][:8] + ([f"exit {code}"] if code else [])
                m = re.search(r"(?:Flattened|Relocated) (\d+)", said)
                n = int(m[1]) if m else 0
                flattened += n if mode == 1 else 0
                room = re.search(r"(\d+) with nowhere below rsp", said)
                print(f"  leaves {level} {kind:<5} {'FAIL' if wrong else 'ok':<5} {n} taken" + (f", {room[1]} left for want of room" if room else ""))
                for w in wrong:
                    print(f"        {w}")
                failures += bool(wrong)
        if flattened < args.leaves // 2:
            print(f"        only {flattened} generated leaves were flattened over every level, so the C half tested next to nothing")
            failures += 1

    if failures:
        print(f"\n{failures} run(s) failed")
        return 1
    print("every function answers the same, and each shape was taken or left as it should be")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""An aarch64 program must still do the same thing after its bodies move.

The aarch64 engine is not a port of the x86-64 one. Only the half that reads
and rewrites instructions differs, but that half is where every displacement
lives, and on a machine with fixed-width instructions a displacement cannot be
widened in place: b and bl reach 128 MB, b.cond and adr reach 1 MB, tbz
reaches 32 KB. What makes a move possible at all is that a reference INSIDE
the body keeps its displacement when the whole body moves.

adrp is the one that always has to change. It names a 4 KB page relative to
the page it sits in, so moving the instruction changes what it computes even
though its target has not moved -- and getting that arithmetic wrong produces
a pointer into the wrong page rather than a crash, which the program may then
read from happily. So this compares the whole output, not the exit code.

Needs an aarch64 cross-compiler and qemu-aarch64; it skips cleanly without
them rather than reporting a pass it did not earn.
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

# CLI option, output suffix, and the word the tool counts with.
ENGINES = [("--junk", "_junk", "Relocated"), ("--cff", "_cff", "Flattened")]

# The tool refusing because no function qualified, as opposed to failing.
NOTHING_ELIGIBLE = re.compile(r"No function could be flattened|no body was eligible")

# msr nzcv, x17 -- the last instruction of a dispatcher arm before it enters its block. One per block, and nothing else in ordinary code emits it.
MSR_NZCV_X17 = bytes((0x11, 0x42, 0x1B, 0xD5))

SOURCE = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>

/* A switch, so the body holds the shape the engine refuses rather than
   mangles, and the refusal is exercised too. */
int opcode(int op, int a, int b) {
    switch (op) {
    case 0: return a + b;   case 1: return a - b;   case 2: return a * b;
    case 3: return b ? a / b : -1;  case 4: return b ? a % b : -1;
    case 5: return a & b;   case 6: return a | b;   case 7: return a ^ b;
    case 8: return a << (b & 31);   case 9: return a >> (b & 31);
    default: return 0;
    }
}

/* adrp + add, over and over: a table of pointers into .rodata. */
static const char* const kNames[] = { "alpha", "beta", "gamma", "delta" };
const char* name(int i) { return (i >= 0 && i < 4) ? kNames[i] : "none"; }

uint32_t crc32_of(const unsigned char* p, size_t n) {
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i];
        for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xedb88320u & (-(int32_t)(c & 1)));
    }
    return ~c;
}

int run(int seed, int rounds) {
    int acc = seed;
    for (int i = 0; i < rounds; ++i) acc = opcode(i % 10, acc, i + 1) & 0x7fffffff;
    return acc;
}

/* Deep recursion, so the return address path is walked many times. */
int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

/* A long if-else chain: b.cond everywhere, all of it inside one body. */
int bucket(int v) {
    if (v < -100) return 0;  if (v < -50) return 1;   if (v < -20) return 2;
    if (v < -10) return 3;   if (v < -5) return 4;    if (v < 0) return 5;
    if (v == 0) return 6;    if (v < 5) return 7;     if (v < 10) return 8;
    if (v < 20) return 9;    if (v < 50) return 10;   if (v < 100) return 11;
    return 12;
}

/* A dense switch over a value forced into range, each arm doing real work.
   This is here for one reason: without it the dispatcher's flag handling is
   not tested at all. Turning every `msr nzcv, x17` into a nop -- the
   dispatcher forgetting to put NZCV back -- changed nothing in this program
   at any optimisation level until this function was added, and changes the
   answer at -O1 and -O2 now. Every one of the twelve generated programs that
   caught the same forging had a switch of this shape in it. */
int spread(int x) {
    int acc = 0;
    for (int k = 0; k < 9; ++k) {
        switch (((x + k) % 11 + 11) % 11) {
        case 0: acc += x * 2;              break;
        case 1: acc -= x + 3;              break;
        case 2: acc ^= x << 1;             break;
        case 3: acc += (x > k) ? 5 : -5;   break;
        case 4: acc -= x / (k + 1);        break;
        case 5: acc += x % (k + 2);        break;
        case 6: acc ^= x * 3 - k;          break;
        case 7: acc += (x < k) ? 7 : -7;   break;
        case 8: acc -= x ^ k;              break;
        case 9: acc += x + k * 2;          break;
        default: acc -= 1;                 break;
        }
    }
    return acc;
}

int main(void) {
    for (int op = -1; op <= 11; ++op)
        for (int a = -2; a <= 6; ++a)
            for (int b = -2; b <= 6; ++b)
                printf("op %d %d %d = %d\n", op, a, b, opcode(op, a, b));
    for (int i = -1; i <= 5; ++i) printf("name %d = %s\n", i, name(i));
    unsigned char buf[128];
    for (int i = 0; i < 128; ++i) buf[i] = (unsigned char)(i * 11 + 5);
    for (size_t n = 0; n <= 128; ++n) printf("crc %zu = %08x\n", n, crc32_of(buf, n));
    for (int s = -3; s <= 3; ++s)
        for (int r = 0; r <= 40; ++r) printf("run %d %d = %d\n", s, r, run(s, r));
    for (int n = 0; n <= 22; ++n) printf("fib %d = %d\n", n, fib(n));
    for (int v = -150; v <= 150; v += 7) printf("bucket %d = %d\n", v, bucket(v));
    for (int v = -60; v <= 60; ++v) printf("spread %d = %d\n", v, spread(v));
    puts("done");
    return 3;
}
"""


# The Android case: a library something dlopens, not a program something runs. It is a different shape for both engines -- every call leaves through a PLT, every global is reached with adrp plus a GOT load, and the image is position-independent, so e_entry is zero and the writer cannot use it to find the code section.
LIB_SOURCE = r"""
#include <stdint.h>

int opcode(int op, int a, int b) {
    switch (op) {
    case 0: return a + b;   case 1: return a - b;   case 2: return a * b;
    case 3: return b ? a / b : -1;  case 4: return b ? a % b : -1;
    case 5: return a & b;   case 6: return a | b;   case 7: return a ^ b;
    case 8: return a << (b & 31);   case 9: return a >> (b & 31);
    default: return 0;
    }
}

static const char* const kNames[] = { "alpha", "beta", "gamma", "delta" };
const char* nm(int i) { return (i >= 0 && i < 4) ? kNames[i] : "none"; }

uint32_t crc(const unsigned char* p, unsigned n) {
    uint32_t c = 0xffffffffu;
    for (unsigned i = 0; i < n; ++i) {
        c ^= p[i];
        for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xedb88320u & (-(int32_t)(c & 1)));
    }
    return ~c;
}

int bucket(int v) {
    if (v < -100) return 0;  if (v < -50) return 1;   if (v < -20) return 2;
    if (v < -10) return 3;   if (v < -5) return 4;    if (v < 0) return 5;
    if (v == 0) return 6;    if (v < 5) return 7;     if (v < 10) return 8;
    if (v < 20) return 9;    if (v < 50) return 10;   if (v < 100) return 11;
    return 12;
}

/* A tail call through a pointer the loader filled in, which gcc compiles to a br
   whose address came from memory. Flattening shuffles the blocks, and that br is
   the one indirect branch whose destination does not depend on where they ended
   up, so the engine is entitled to it. Until it was fixed it admitted the body
   and then dropped it at the last moment, booking the loss as a reference that
   could not reach: over the mobile corpus, 827 bodies in 23 libraries.
   The arms are static so the compiler has no reason to keep a call, and the
   tests before the tail call are there to give the body blocks worth shuffling. */
static long arm_add(long x) { return x + 17; }
static long arm_mul(long x) { return x * 3 - 1; }
static long arm_xor(long x) { return x ^ 0x5a5a; }
static long arm_shr(long x) { return (x >> 2) + 9; }
static long (*const kArms[4])(long) = { arm_add, arm_mul, arm_xor, arm_shr };

long tailcall(long x, int which) {
    if (which < 0) return -1;
    if (x < -40) x = -x;
    if (x & 1) x += 3; else x -= 5;
    if (x > 1000) x %= 997;
    if (which > 3) which &= 3;
    return kArms[which](x);
}

int run(int seed, int rounds) {
    int acc = seed;
    for (int i = 0; i < rounds; ++i) acc = opcode(i % 10, acc, i + 1) & 0x7fffffff;
    return acc;
}

/* A dense switch over a value forced into range, each arm doing real work.
   This is here for one reason: without it the dispatcher's flag handling is
   not tested at all. Turning every `msr nzcv, x17` into a nop -- the
   dispatcher forgetting to put NZCV back -- changed nothing in this program
   at any optimisation level until this function was added, and changes the
   answer at -O1 and -O2 now. Every one of the twelve generated programs that
   caught the same forging had a switch of this shape in it. */
int spread(int x) {
    int acc = 0;
    for (int k = 0; k < 9; ++k) {
        switch (((x + k) % 11 + 11) % 11) {
        case 0: acc += x * 2;              break;
        case 1: acc -= x + 3;              break;
        case 2: acc ^= x << 1;             break;
        case 3: acc += (x > k) ? 5 : -5;   break;
        case 4: acc -= x / (k + 1);        break;
        case 5: acc += x % (k + 2);        break;
        case 6: acc ^= x * 3 - k;          break;
        case 7: acc += (x < k) ? 7 : -7;   break;
        case 8: acc -= x ^ k;              break;
        case 9: acc += x + k * 2;          break;
        default: acc -= 1;                 break;
        }
    }
    return acc;
}
"""

DRIVER_SOURCE = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>

int main(int argc, char** argv) {
    if (argc < 2) { puts("no library given"); return 9; }
    void* h = dlopen(argv[1], RTLD_NOW);
    if (!h) { printf("dlopen: %s\n", dlerror()); return 9; }
    int (*opcode)(int, int, int) = dlsym(h, "opcode");
    const char* (*nm)(int) = dlsym(h, "nm");
    uint32_t (*crc)(const unsigned char*, unsigned) = dlsym(h, "crc");
    int (*bucket)(int) = dlsym(h, "bucket");
    int (*run)(int, int) = dlsym(h, "run");
    int (*spread)(int) = dlsym(h, "spread");
    long (*tailcall)(long, int) = dlsym(h, "tailcall");
    if (!opcode || !nm || !crc || !bucket || !run || !spread || !tailcall) {
        puts("dlsym failed");
        return 8;
    }

    for (int op = -1; op <= 11; ++op)
        for (int a = -2; a <= 6; ++a)
            for (int b = -2; b <= 6; ++b)
                printf("op %d %d %d = %d\n", op, a, b, opcode(op, a, b));
    for (int i = -1; i <= 5; ++i) printf("nm %d = %s\n", i, nm(i));
    unsigned char buf[128];
    for (int i = 0; i < 128; ++i) buf[i] = (unsigned char)(i * 11 + 5);
    for (unsigned n = 0; n <= 128; ++n) printf("crc %u = %08x\n", n, crc(buf, n));
    for (int s = -3; s <= 3; ++s)
        for (int r = 0; r <= 40; ++r) printf("run %d %d = %d\n", s, r, run(s, r));
    for (int v = -150; v <= 150; v += 7) printf("bucket %d = %d\n", v, bucket(v));
    for (int v = -60; v <= 60; ++v) printf("spread %d = %d\n", v, spread(v));
    for (int w = -1; w <= 5; ++w)
        for (long x = -50; x <= 50; x += 3) printf("tail %ld %d = %ld\n", x, w, tailcall(x, w));
    puts("done");
    return 3;
}
"""


# A switch whose table holds offsets from THE TABLE rather than from a byte inside the function. Moving the body leaves the table where it was while every case moves with the code, so the sum names the wrong instruction.
#
# Neither gcc nor clang emits this shape on aarch64 -- both pick a base inside the function, which is why moving their switches is safe and why this one has to be written by hand. Without it the engine could trust every indirect branch and no test here would notice: forging exactly that passes the whole suite, because an engine that leaves the original bytes in place makes even a stale table land on code that still works. What it does not leave behind is the FDE, so the landing site is no longer described to any unwinder. That is the damage, and refusing is what prevents it.
# The indirect branch an engine may keep. Its address is read out of memory, so where the blocks end up changes nothing about where it goes -- unlike the one in DANGEROUS_ASM, whose address is an offset from a label inside the body.
#
# Written by hand because this toolchain will not produce it: gcc compiles an indirect tail call to "mov x16, x1; br x16", and x16 is the register the dispatcher needs, so every such body is refused for that instead. The Android NDK's clang emits the shape below, and over the mobile corpus it is 827 bodies in 23 libraries -- every one of which the engine admitted and then dropped at the last moment, because the code that writes a block out met the br and gave up.
SAFE_INDIRECT_ASM = """
    .arch armv8-a
    .text
    .globl  via_memory
    .type   via_memory, %function
via_memory:
    .cfi_startproc
    cmp     w0, #0
    b.lt    .Lvneg
    cmp     w0, #100
    b.gt    .Lvbig
    and     w1, w0, #3
    tbz     w0, #2, .Lvskip
    add     w0, w0, #7
.Lvskip:
    cmp     w0, #50
    b.lo    .Lvsmall
    sub     w0, w0, #11
.Lvsmall:
    adrp    x9, .Lvptrs
    add     x9, x9, :lo12:.Lvptrs
    ldr     x9, [x9, w1, uxtw #3]
    br      x9
.Lvneg:
    mov     w0, #-1
    ret
.Lvbig:
    mov     w0, #999
    ret
    .cfi_endproc
    .size   via_memory, .-via_memory

    .globl  vt0
    .type   vt0, %function
vt0:
    .cfi_startproc
    add     w0, w0, #1000
    ret
    .cfi_endproc
    .size   vt0, .-vt0

    .globl  vt1
    .type   vt1, %function
vt1:
    .cfi_startproc
    lsl     w0, w0, #1
    ret
    .cfi_endproc
    .size   vt1, .-vt1

    .globl  vt2
    .type   vt2, %function
vt2:
    .cfi_startproc
    eor     w0, w0, #0x3f
    ret
    .cfi_endproc
    .size   vt2, .-vt2

    .globl  vt3
    .type   vt3, %function
vt3:
    .cfi_startproc
    sub     w0, w0, #3
    ret
    .cfi_endproc
    .size   vt3, .-vt3

    .section .rodata
    .align  3
.Lvptrs:
    .quad   vt0
    .quad   vt1
    .quad   vt2
    .quad   vt3
"""

SAFE_INDIRECT_DRIVER = """
#include <stdio.h>
int via_memory(int);
int main(void) {
    long t = 0;
    for (int i = -3; i <= 110; ++i) { int v = via_memory(i); printf("%d -> %d\\n", i, v); t += v; }
    printf("t %ld\\n", t);
    return (int)(t % 5);
}
"""

DANGEROUS_ASM = """
    .arch armv8-a
    .text
    .globl  pick
    .type   pick, %function
pick:
    .cfi_startproc
    cmp     w0, #3
    b.hi    .Ldef
    adrp    x1, .Ltab
    add     x1, x1, :lo12:.Ltab
    ldrsw   x2, [x1, w0, uxtw #2]
    adrp    x1, .Ltab
    add     x1, x1, :lo12:.Ltab
    add     x1, x1, x2
    br      x1
.Lc0:
    mov     w0, #10
    nop
    nop
    ret
.Lc1:
    mov     w0, #20
    nop
    nop
    ret
.Lc2:
    mov     w0, #30
    nop
    nop
    ret
.Lc3:
    mov     w0, #40
    nop
    nop
    ret
.Ldef:
    mov     w0, #99
    ret
    .cfi_endproc
    .size   pick, .-pick

    .section .rodata
    .align  2
.Ltab:
    .word   .Lc0 - .Ltab
    .word   .Lc1 - .Ltab
    .word   .Lc2 - .Ltab
    .word   .Lc3 - .Ltab
"""

DANGEROUS_DRIVER = """
#include <stdio.h>
int pick(int);
int main(void) {
    int t = 0;
    for (int i = -1; i <= 4; ++i) { int v = pick(i); printf("%d -> %d\\n", i, v); t += v; }
    printf("t %d\\n", t);
    return t % 7;
}
"""


def tool_for(name: str) -> str | None:
    return shutil.which(name)


def run(argv: list[str], limit: int = 600):
    """Run it, and treat never finishing as an answer rather than a crash.

    A dispatcher whose state matches no arm does not produce wrong output, it
    produces none: control goes round again for ever. That is a failure to
    report, not a traceback to end the run with.
    """
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=limit)
    except subprocess.TimeoutExpired:
        return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path, help="the built ObfuGuard")
    ap.add_argument("--compiler", default="aarch64-linux-gnu-gcc")
    ap.add_argument("--qemu", default="qemu-aarch64")
    ap.add_argument("--sysroot", default="/usr/aarch64-linux-gnu")
    args = ap.parse_args()
    # The tool runs with its own directory as the working directory, so a relative path would resolve against that one and not against here.
    args.tool = args.tool.resolve()

    cc, qemu = tool_for(args.compiler), tool_for(args.qemu)
    if not cc or not qemu:
        missing = ", ".join(n for n, p in ((args.compiler, cc), (args.qemu, qemu)) if not p)
        print(f"skipped: {missing} not installed")
        return 0

    shapes = [("O2", ["-O2"]), ("O1", ["-O1"]), ("O0", ["-O0"]), ("Os", ["-Os"])]
    failures = checked = 0
    moved = {suffix: 0 for _, suffix, _ in ENGINES}

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "prog.c").write_text(SOURCE)
        for label, flags in shapes:
            # Dynamically linked on purpose: a static program has no PT_GNU_EH_FRAME, so a rebuilt unwind table would be read by nothing and the engine refuses it. That refusal is its own check, below.
            prog = d / f"prog_{label}"
            if subprocess.run([cc, *flags, "-o", str(prog), str(d / "prog.c")],
                              capture_output=True).returncode != 0:
                print(f"  {label:<10} skip  this compiler would not build it")
                continue

            want = run([qemu, "-L", args.sysroot, str(prog)])
            if want is None:
                print(f"  {label:<10} FAIL  the program does not finish before "
                      f"obfuscation")
                failures += 1
                continue
            if want.returncode != 3:
                print(f"  {label:<10} FAIL  the program does not work before obfuscation "
                      f"(exit {want.returncode})")
                failures += 1
                continue

            for flag, suffix, verb in ENGINES:
                name = f"{label} {suffix.lstrip('_')}"
                proc = subprocess.run([str(args.tool), flag, str(prog)], input="",
                                      capture_output=True, text=True, timeout=900,
                                      cwd=str(args.tool.parent))
                log = proc.stdout + proc.stderr
                obf = prog.with_name(prog.name + suffix)
                if not obf.is_file():
                    # Nothing eligible is an answer, not a failure: at -O0 gcc puts CFI rules deep enough into every function that the flattener has nothing left it is allowed to reorder.
                    if NOTHING_ELIGIBLE.search(log):
                        print(f"  {name:<10} none  nothing was eligible, and it said why")
                        continue
                    last = log.strip().splitlines()[-1] if log.strip() else "no output"
                    print(f"  {name:<10} FAIL  the tool wrote nothing: {last}")
                    failures += 1
                    continue
                checked += 1
                obf.chmod(0o755)
                m = re.search(verb + r" (\d+) of", log)
                if m:
                    moved[suffix] += int(m.group(1))

                got = run([qemu, "-L", args.sysroot, str(obf)])
                if got is None:
                    print(f"  {name:<10} FAIL  never finished, where the original "
                          f"ran straight through")
                    failures += 1
                    continue
                if got.returncode != want.returncode or got.stdout != want.stdout:
                    first = next((i for i, (x, y) in enumerate(
                        zip(want.stdout.splitlines(), got.stdout.splitlines())) if x != y), None)
                    where = f", first difference on line {first + 1}" if first is not None else ""
                    print(f"  {name:<10} FAIL  exit {want.returncode} -> "
                          f"{got.returncode}{where}")
                    if got.stderr.strip():
                        print(f"  {'':<10}       {got.stderr.strip().splitlines()[0][:110]}")
                    failures += 1
                    continue

                verify = subprocess.run(
                    [sys.executable, str(HERE / "verify_elf.py"), str(prog), str(obf)],
                    capture_output=True, text=True, timeout=900)
                if verify.returncode != 0:
                    why = [l.strip() for l in verify.stdout.splitlines()
                           if l.strip().startswith("X ")]
                    print(f"  {name:<10} FAIL  structure: "
                          f"{why[0][2:] if why else verify.stdout.strip()[-200:]}")
                    for extra in why[1:3]:
                        print(f"  {'':<10}       {extra[2:]}")
                    failures += 1
                    continue
                recovered = next((l.strip() for l in verify.stdout.splitlines()
                                  if "recovered from trampolines" in l), "")
                if "bodies recovered from trampolines: 0" in recovered:
                    print(f"  {name:<10} FAIL  the verifier found no trampoline to follow, "
                          f"so it checked nothing")
                    failures += 1
                    continue
                # Running and verifying would both pass on a body that was merely copied. Flattening has to have happened, and the dispatcher is what says so: one restore per block, and no block without one.
                if suffix == "_cff":
                    arms = obf.read_bytes().count(MSR_NZCV_X17)
                    want = int(m.group(1)) if m else 0
                    if arms < want:
                        print(f"  {name:<10} FAIL  {want} function(s) reported flattened but "
                              f"only {arms} dispatcher arm(s) in the file")
                        failures += 1
                        continue
                print(f"  {name:<10} ok    {m.group(0) if m else ''} | "
                      f"{recovered.lstrip('- ')}")

        # The Android shape: obfuscate a library, then dlopen it and call every export over its whole input range.
        (d / "lib.c").write_text(LIB_SOURCE)
        (d / "drv.c").write_text(DRIVER_SOURCE)
        lib = d / "libt.so"
        drv = d / "drv"
        built = subprocess.run([cc, "-O2", "-shared", "-fPIC", "-o", str(lib), str(d / "lib.c")],
                               capture_output=True).returncode == 0
        built = built and subprocess.run([cc, "-O2", "-o", str(drv), str(d / "drv.c"), "-ldl"],
                                         capture_output=True).returncode == 0
        if built:
            base = run([qemu, "-L", args.sysroot, str(drv), str(lib)])
            if base is None:
                print("  shared     FAIL  the library does not finish before obfuscation")
                failures += 1
                base = None
            elif base.returncode != 3:
                print(f"  shared     FAIL  the library does not work before obfuscation "
                      f"(exit {base.returncode})")
                failures += 1
            else:
                for flag, suffix, verb in ENGINES:
                    name = f"shared {suffix.lstrip('_')}"
                    out = lib.with_name("libt" + suffix + ".so")
                    proc = subprocess.run([str(args.tool), flag, str(lib)], input="",
                                          capture_output=True, text=True, timeout=900,
                                          cwd=str(args.tool.parent))
                    log = proc.stdout + proc.stderr
                    if not out.is_file():
                        if NOTHING_ELIGIBLE.search(log):
                            print(f"  {name:<10} none  nothing was eligible, and it said why")
                            continue
                        last = log.strip().splitlines()[-1] if log.strip() else "no output"
                        print(f"  {name:<10} FAIL  the tool wrote nothing: {last}")
                        failures += 1
                        continue
                    checked += 1
                    m = re.search(verb + r" (\d+) of", log)
                    if m:
                        moved[suffix] += int(m.group(1))
                    got = run([qemu, "-L", args.sysroot, str(drv), str(out)])
                    if got is None:
                        print(f"  {name:<10} FAIL  never finished, where the original "
                              f"ran straight through")
                        failures += 1
                        continue
                    if got.returncode != base.returncode or got.stdout != base.stdout:
                        first = next((i for i, (x, y) in enumerate(
                            zip(base.stdout.splitlines(), got.stdout.splitlines()))
                            if x != y), None)
                        where = (f", first difference on line {first + 1}"
                                 if first is not None else "")
                        print(f"  {name:<10} FAIL  exit {base.returncode} -> "
                              f"{got.returncode}{where}")
                        failures += 1
                        continue
                    print(f"  {name:<10} ok    {m.group(0) if m else ''} | "
                          f"dlopened and answered the same over "
                          f"{len(base.stdout.splitlines())} lines")

        else:
            # Said out loud rather than skipped quietly: without this the library shape has no coverage at all, and the run would still report every other check passing.
            print("  shared     skip  this toolchain would not build a .so and a dl driver")

        # A statically linked program has no PT_GNU_EH_FRAME. Moving bodies in one and rebuilding a table nothing reads would leave the relocated code with no unwind description at all, so it has to be refused.
        static = d / "prog_static"
        if subprocess.run([cc, "-O2", "-static", "-o", str(static), str(d / "prog.c")],
                          capture_output=True).returncode == 0:
            for flag, suffix, _ in ENGINES:
                name = f"static {suffix.lstrip('_')}"
                proc = subprocess.run([str(args.tool), flag, str(static)], input="",
                                      capture_output=True, text=True, timeout=900,
                                      cwd=str(args.tool.parent))
                out = static.with_name(static.name + suffix)
                log = proc.stdout + proc.stderr
                if out.is_file():
                    print(f"  {name:<10} FAIL  a program with no PT_GNU_EH_FRAME "
                          f"was written anyway")
                    failures += 1
                elif "PT_GNU_EH_FRAME" not in log:
                    print(f"  {name:<10} FAIL  refused, but not for the right reason: "
                          f"{log.strip().splitlines()[-1][:110]}")
                    failures += 1
                else:
                    print(f"  {name:<10} ok    refused, and said why")
                    checked += 1

        # The indirect branch an engine must not trust. Both engines have to leave this one alone, and say that an indirect branch is why.
        (d / "bad.S").write_text(DANGEROUS_ASM)
        (d / "baddrv.c").write_text(DANGEROUS_DRIVER)
        bad = d / "bad"
        if subprocess.run([cc, "-O2", "-o", str(bad), str(d / "baddrv.c"), str(d / "bad.S")],
                          capture_output=True).returncode == 0:
            before = run([qemu, "-L", args.sysroot, str(bad)])
            for flag, suffix, _ in ENGINES:
                name = f"unsafe br {suffix.lstrip('_')[0]}"
                out = bad.with_name(bad.name + suffix)
                if out.exists():
                    out.unlink()
                proc = subprocess.run([str(args.tool), flag, str(bad)], input="",
                                      capture_output=True, text=True, timeout=900,
                                      cwd=str(args.tool.parent))
                log = proc.stdout + proc.stderr
                refused = re.search(r"(\d+) (?:with an indirect branch|"
                                    r"reached through an indirect jump)", log)
                if not refused or int(refused.group(1)) < 1:
                    print(f"  {name:<10} FAIL  the engine did not refuse a single "
                          f"indirect branch in a program written to need refusing")
                    failures += 1
                    continue
                # Refusing is not enough on its own: it has to still work.
                if out.is_file():
                    out.chmod(0o755)
                    after = run([qemu, "-L", args.sysroot, str(out)])
                    if before is None or after is None or \
                            after.returncode != before.returncode or \
                            after.stdout != before.stdout:
                        print(f"  {name:<10} FAIL  refused the branch and broke the "
                              f"program anyway")
                        failures += 1
                        continue
                checked += 1
                print(f"  {name:<10} ok    left {refused.group(1)} alone, "
                      f"and the rest still runs")
        else:
            print("  unsafe br  skip  this toolchain would not assemble it")

        # The indirect branch the flattener is entitled to keep. Refusing it is not an answer here: the body has to be taken and the program has to still agree with itself.
        (d / "safe.S").write_text(SAFE_INDIRECT_ASM)
        (d / "safedrv.c").write_text(SAFE_INDIRECT_DRIVER)
        safe = d / "safe"
        if subprocess.run([cc, "-O2", "-o", str(safe), str(d / "safedrv.c"), str(d / "safe.S")],
                          capture_output=True).returncode == 0:
            before = run([qemu, "-L", args.sysroot, str(safe)])
            if before is None:
                print("  safe br    FAIL  the program does not finish before obfuscation")
                failures += 1
            else:
                for flag, suffix, verb in ENGINES:
                    name = f"safe br {suffix.lstrip('_')[0]}"
                    out = safe.with_name(safe.name + suffix)
                    if out.exists():
                        out.unlink()
                    proc = subprocess.run([str(args.tool), flag, str(safe)], input="",
                                          capture_output=True, text=True, timeout=900,
                                          cwd=str(args.tool.parent))
                    log = proc.stdout + proc.stderr
                    took = re.search(verb + r" (\d+)", log)
                    if not took or int(took.group(1)) < 1 or not out.is_file():
                        last = log.strip().splitlines()[-1][:120] if log.strip() else "no output"
                        print(f"  {name:<10} FAIL  the only body here is one this engine "
                              f"may keep, and it kept none: {last}")
                        failures += 1
                        continue
                    out.chmod(0o755)
                    after = run([qemu, "-L", args.sysroot, str(out)])
                    if after is None or after.returncode != before.returncode or \
                            after.stdout != before.stdout:
                        print(f"  {name:<10} FAIL  took the body and the program "
                              f"stopped agreeing with itself")
                        failures += 1
                        continue
                    moved[suffix] += int(took.group(1))
                    checked += 1
                    print(f"  {name:<10} ok    took {took.group(1)}, and the program "
                          f"still answers the same")
        else:
            print("  safe br    skip  this toolchain would not assemble it")

    if not checked:
        print("nothing could be built - the test did not run")
        return 2
    idle = [k.lstrip("_") for k, v in moved.items() if not v]
    if idle:
        print(f"\n{' and '.join(idle)} touched nothing in any program - that proves nothing")
        return 1
    print(f"\n{checked} check(s), {failures} failing.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

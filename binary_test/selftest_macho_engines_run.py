#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Run what the Mach-O engines emit, on a host that cannot run a Mach-O.

The two engines rewrite arm64 instructions and then put them in a Mach-O, and only the second half needs a Mac. This takes the first half -- macho_cff.flatten and macho_junk.relocate, the same functions and not copies of them -- applies it to functions of an aarch64 Linux program, and runs that under qemu. The output has to be what the untouched program printed.

The checkers next to this read the result, and a reader only finds what it was told to look for: the flattener's agreed with all 173 bodies of jq while eight of them took their flags or x16 from the far side of a dispatcher that overwrites both. So each rule that keeps such a body out is switched off here in turn, and the program has to stop printing the right answer. A rule whose removal changes nothing is not being tested.

What this does not cover is everything about the container: the segment, the load commands, the signature and the unwinder. Those are the macOS job's.
"""
from __future__ import annotations

import pathlib
import random
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

try:
    import capstone
    from elftools.elf.elffile import ELFFile
except ImportError as missing:
    print(f"skipped: {missing.name} is not installed")
    sys.exit(2)

import macho_cff
import macho_junk
import macho_obf

GCC, QEMU = "aarch64-linux-gnu-gcc", "qemu-aarch64"

# og_dirty does what the stub of any external call is allowed to do to x16, x17 and the flags. The big arrays date from a flattener that wanted a constant sub sp, and give some functions that frame while others open theirs with a pre-indexed store.
SOURCE = r"""
#include <stdio.h>
#include <string.h>
typedef long L;
#define F __attribute__((noinline, noclone))
F void og_dirty(void) { __asm__ volatile("mov x16, #-1\n mov x17, #-1\n cmp sp, #0\n" ::: "x16", "x17", "cc"); }
F L og_fill(L *v, L n, L s) { for (L i = 0; i < n; ++i) { v[i] = s * 31 + i; s ^= v[i] >> 3; if (i % 7 == 0) og_dirty(); } return s; }
F L og_calls(L n) {
    L v[90], acc = og_fill(v, 90, n);
    for (L i = 0; i < 90; ++i) {
        if (v[i] & 1) { acc += v[i]; og_dirty(); } else if (v[i] % 3 == 0) acc ^= i; else { acc -= 1; if (acc < 0) { og_dirty(); acc = -acc; } }
    }
    return acc;
}
F L og_recurse(L n) { L v[80]; og_fill(v, 80, n); if (n <= 0) return v[3]; if (n & 1) return v[n] + og_recurse(n - 1); og_dirty(); return og_recurse(n - 2) ^ v[n + 1]; }
F L og_stackargs(L a, L b, L c, L d, L e, L f, L g, L h, L i, L j, L k) {
    L v[80]; og_fill(v, 80, a + k);
    L r = i * 3 + j * 5 + k * 7;
    for (L q = 0; q < 12; ++q) { if ((a + q) % 2) r += b * i; else if (c > q) r ^= d + j; else r += e + f + g + h + k; r += v[q]; }
    return r;
}
typedef struct { L w[6]; } S;
F L og_vectors(const S *in, L n) {
    S t[14]; L r = 0;
    for (L i = 0; i < n; ++i) { t[i % 14] = in[i]; if (in[i].w[0] & 2) { S u = t[(i * 5) % (i % 14 + 1)]; t[i % 14] = u; og_dirty(); } r += t[i % 14].w[i % 6]; if (r % 5 == 0) r += t[0].w[5]; }
    return r;
}
F double og_floats(double x) {
    double v[80]; for (int i = 0; i < 80; ++i) { v[i] = x / (i + 1); if (i % 9 == 4) og_dirty(); }
    double a = 0; for (int i = 0; i < 80; ++i) { if (v[i] > 0.5) a += v[i]; else if (i & 1) a -= v[i] * 2; else a *= 1.01; }
    return a;
}
F L og_string(const char *s) { char b[700]; L r = 7; strncpy(b, s, sizeof b - 1); b[699] = 0; for (char *p = b; *p; ++p) { if (*p >= 'a' && *p <= 'm') r = r * 31 + *p; else if (*p == ' ') r ^= 0x5a; else r += *p; } return r; }
F L og_passes(L n) {
    L v[80], r = 0; og_fill(v, 80, n);
    for (L i = 0; i < 8; ++i) { if (v[i] & 1) r += og_stackargs(v[i] & 15, 2, 3, 4, 5, 6, 7, 8, v[i + 1] & 255, v[i + 2] & 255, i); else { og_dirty(); r ^= v[i]; } }
    return r;
}
L og_flags(L);
L og_scratch(L, L);
L og_borrows(L, L);
L og_lends(L, L);
L og_ninth(L, L, L, L, L, L, L, L, L);
L og_below(L, L);
L og_chain(L, L);
L og_within(L, L);
L og_tests(L, L);
L og_hands(L, L);
L og_full(L, L);
/* Hand-written, because a compiler emits these shapes when it feels like it and a gate needs them every time. */
__asm__(
".text\n.globl og_flags\n.type og_flags,%function\nog_flags:\n sub sp, sp, #32\n cmp x0, #5\n b.lt 1f\n b.eq 2f\n mov x0, #300\n b 3f\n"
"1: mov x0, #100\n b 3f\n2: mov x0, #200\n3: add sp, sp, #32\n ret\n.size og_flags, .-og_flags\n"
".globl og_scratch\n.type og_scratch,%function\nog_scratch:\n sub sp, sp, #32\n add x16, x0, #7\n cbz x0, 1f\n add x0, x0, #1\n"
"1: cbz x1, 2f\n add x0, x0, #2\n2: add x0, x0, x16\n add sp, sp, #32\n ret\n.size og_scratch, .-og_scratch\n"
/* What an outliner leaves behind: hp_frame reads the frame of whoever calls it, and hp_flags the flags. Then the frame clang makes for Darwin, with x29 at the top: an argument above it, a local below it that is stored from sp and loaded from x29, and somebody who walks up the frames as an unwinder does. */
".globl og_borrows\n.type og_borrows,%function\nog_borrows:\n sub sp, sp, #48\n str x30, [sp, #32]\n str x0, [sp]\n str x1, [sp, #8]\n cbz x0, 1f\n bl hp_frame\n"
"1: cbz x1, 2f\n add x0, x0, #1\n2: ldr x30, [sp, #32]\n add sp, sp, #48\n ret\n.size og_borrows, .-og_borrows\n"
"hp_frame: ldp x9, x10, [sp]\n add x0, x9, x10, lsl #4\n ret\n"
".globl og_lends\n.type og_lends,%function\nog_lends:\n sub sp, sp, #48\n str x30, [sp, #32]\n cmp x0, #5\n cbz x1, 1f\n bl hp_flags\n"
"1: cbz x0, 2f\n add x0, x0, #1\n2: ldr x30, [sp, #32]\n add sp, sp, #48\n ret\n.size og_lends, .-og_lends\n"
"hp_flags: cset x0, lt\n ret\n"
".globl og_ninth\n.type og_ninth,%function\nog_ninth:\n sub sp, sp, #48\n stp x29, x30, [sp, #32]\n add x29, sp, #32\n cbz x0, 1f\n add x0, x0, #1\n"
"1: cbz x1, 2f\n ldr x9, [x29, #16]\n add x0, x0, x9\n2: ldp x29, x30, [sp, #32]\n add sp, sp, #48\n ret\n.size og_ninth, .-og_ninth\n"
".globl og_below\n.type og_below,%function\nog_below:\n sub sp, sp, #48\n stp x29, x30, [sp, #32]\n add x29, sp, #32\n str x0, [sp, #8]\n str x1, [sp, #24]\n cbz x0, 1f\n add x0, x0, #1\n"
"1: cbz x1, 2f\n ldur x9, [x29, #-24]\n add x0, x0, x9, lsl #4\n2: sub x9, x29, #8\n ldr x9, [x9]\n add x0, x0, x9, lsl #8\n ldp x29, x30, [sp, #32]\n add sp, sp, #48\n ret\n.size og_below, .-og_below\n"
".globl og_chain\n.type og_chain,%function\nog_chain:\n sub sp, sp, #48\n stp x29, x30, [sp, #32]\n add x29, sp, #32\n cbz x0, 1f\n bl hp_walk\n"
"1: cbz x1, 2f\n add x0, x0, #1\n2: ldp x29, x30, [sp, #32]\n add sp, sp, #48\n ret\n.size og_chain, .-og_chain\n"
".globl og_within\n.type og_within,%function\nog_within:\n str x30, [sp, #-16]!\n cbz x0, 1f\n add x16, x0, #7\n cmp x0, #5\n bl hp_both\n"
"1: cbz x1, 2f\n add x17, x1, #1\n add x0, x0, x17\n2: ldr x30, [sp], #16\n ret\n.size og_within, .-og_within\n"
"hp_both: cset x9, lt\n add x0, x16, x9, lsl #5\n ret\n"
".globl og_tests\n.type og_tests,%function\nog_tests:\n cbz x1, 1f\n add x0, x0, #1\n1: and x16, x0, #2\n cbz x16, 2f\n add x0, x0, #40\n2: cbz x1, 3f\n add x0, x0, #3\n3: ret\n.size og_tests, .-og_tests\n"
/* x15 is read by what it calls, and x14 by itself after a call that leaves it alone. Then a function with every register the number could travel in live from end to end. */
".globl og_hands\n.type og_hands,%function\nog_hands:\n str x30, [sp, #-16]!\n add x14, x0, #4\n add x15, x0, #3\n add x16, x0, #2\n add x17, x0, #1\n cbz x1, 1f\n add x0, x0, #9\n"
"1: add x0, x0, x16\n add x0, x0, x17, lsl #1\n bl hp_fifteen\n add x0, x0, x14, lsl #3\n cbz x1, 2f\n add x0, x0, #1\n2: ldr x30, [sp], #16\n ret\n.size og_hands, .-og_hands\n"
"hp_fifteen: add x0, x0, x15, lsl #2\n ret\n"
".globl og_full\n.type og_full,%function\nog_full:\n add x10, x0, #1\n add x11, x0, #2\n add x12, x0, #3\n add x13, x0, #4\n add x14, x0, #5\n add x15, x0, #6\n add x16, x0, #7\n add x17, x0, #8\n cbz x1, 1f\n add x0, x0, #1\n"
"1: cbz x0, 2f\n add x0, x0, #2\n2: add x0, x0, x10\n add x0, x0, x11\n add x0, x0, x12\n add x0, x0, x13\n add x0, x0, x14\n add x0, x0, x15\n add x0, x0, x16\n add x0, x0, x17\n ret\n.size og_full, .-og_full\n"
"hp_walk: stp x29, x30, [sp, #-16]!\n mov x29, sp\n ldr x9, [x29]\n ldr x0, [x9, #8]\n ldp x29, x30, [sp], #16\n ret\n"
".section .text.ogspace,\"ax\",%progbits\n.globl og_space\n.balign 4096\nog_space:\n .space 1048576\n.text\n");
int main(void) {
    S s[20]; for (int i = 0; i < 20; ++i) for (int k = 0; k < 6; ++k) s[i].w[k] = i * 17 + k * 5 + (i ^ k);
    for (L n = 0; n < 12; ++n) printf("%ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld\n", og_hands(n, n & 1), og_full(n, n & 1), og_within(n, n & 1), og_tests(n, n & 1), og_below(n, n & 3), og_chain(n, n & 1), og_passes(n), og_borrows(n, n & 3), og_lends(n, n & 1), og_ninth(n, n & 1, 3, 4, 5, 6, 7, 8, 1000 + n), og_calls(n), og_recurse(n), og_stackargs(n, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 + n), og_flags(n), og_scratch(n, n & 1));
    printf("%ld %.9f %ld\n", og_vectors(s, 20), og_floats(9.5), og_string("the quick brown fox, jumped over 13 lazy dogs"));
    return 0;
}
"""


def transform(path: pathlib.Path, out: pathlib.Path, how: str, seed: int) -> tuple[int, int, dict[str, str]]:
    """Rewrite every og_ function that `how` accepts. Returns how many were, how many of those `both` flattened before scattering, and {name: why not} for the rest."""
    data = bytearray(path.read_bytes())
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    with path.open("rb") as fh:
        elf = ELFFile(fh)
        syms = {s.name: (s["st_value"], s["st_size"]) for s in elf.get_section_by_name(".symtab").iter_symbols()
                if s.name.startswith("og_")}
        loads = [(p["p_vaddr"], p["p_offset"], p["p_filesz"]) for p in elf.iter_segments() if p["p_type"] == "PT_LOAD"]

    def off(a):
        return next(o + a - v for v, o, n in loads if v <= a < v + n)

    rng, at, refused, flattened = random.Random(seed), syms.pop("og_space")[0], {}, 0
    def read(a, n):
        return bytes(data[off(a):off(a) + n]) if any(v <= a < v + size for v, _o, size in loads) else b""

    callees = macho_cff.Callees(read, md)
    for name, (addr, size) in sorted(syms.items()):
        body = bytes(data[off(addr):off(addr) + size])
        if how == "cff":
            blob, plan, why = macho_cff.flatten(body, addr, at, md, rng, callees)
            entry = plan["entry"] if blob else None
        elif how == "both":
            blob, entry, record, why = macho_obf.both(body, addr, at, md, rng, 4, callees)
            flattened += bool(blob and record["plan"])
        else:
            blob, placed, why = macho_junk.relocate(body, addr, at, md, rng, 4)
            entry = placed[0] if blob else None
        if blob is None:
            refused[name] = why
            continue
        data[off(at):off(at) + len(blob)] = blob
        struct.pack_into("<I", data, off(addr), macho_junk.write_imm(0x14000000, macho_junk.FORMS[0], entry - addr))
        at += len(blob)
    out.write_bytes(data)
    out.chmod(0o755)
    return len(syms) - len(refused), flattened, refused


def run(path: pathlib.Path) -> str:
    try:
        got = subprocess.run([QEMU, str(path)], capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return "it did not finish"
    return got.stdout if got.returncode == 0 else f"exit {got.returncode}"


def main() -> int:
    for tool in (GCC, QEMU):
        if not shutil.which(tool):
            print(f"skipped: no {tool}")
            return 0
    bad = 0
    totals, joined = {"cff": 0, "junk": 0, "both": 0}, 0
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        (work / "p.c").write_text(SOURCE)
        for opt in ("-O0", "-O1", "-O2", "-Os"):
            exe = work / f"p{opt}"
            made = subprocess.run([GCC, opt, "-static", "-no-pie", "-fomit-frame-pointer", "-fno-stack-protector",
                                   "-o", str(exe), str(work / "p.c")], capture_output=True, text=True)
            if made.returncode:
                print(f"  {opt} did not build: {made.stderr.strip()[:400]}")
                return 1
            want = run(exe)
            if want.count("\n") != 13:
                print(f"  {opt}: the untouched program said {want[:80]!r}")
                return 1
            for how in totals:
                for seed in range(3):
                    done, flattened, refused = transform(exe, work / "t", how, seed)
                    got = run(work / "t")
                    if got != want:
                        bad += 1
                        print(f"  {opt} {how} seed {seed}: {done} functions rewritten and the output changed: {got[:80]!r}")
                totals[how] += done
                joined += flattened
                if how == "cff":
                    print(f"  {opt}: {done} flattened; refused " + "; ".join(f"{k[3:]}: {v}" for k, v in sorted(refused.items())))
                    if "og_full" not in refused:
                        bad += 1
                        print(f"  {opt}: og_full was flattened, and it has no register to lend")
                    for name, what in (("og_borrows", "has a callee that reads its frame"), ("og_ninth", "finds an argument through x29"),
                                       ("og_below", "finds a local through x29"), ("og_chain", "is walked through"), ("og_within", "hands x16 and the flags over inside a block"),
                                       ("og_flags", "compares once and branches twice"), ("og_lends", "calls code that reads flags set a block earlier"),
                                       ("og_scratch", "keeps x16 from one block to another"), ("og_tests", "branches on x16"), ("og_hands", "has a callee that reads x15"),
                                       ("og_fill", "opens its frame with a pre-indexed store")):
                        if name in refused:
                            bad += 1
                            print(f"  {opt}: {name} was refused, so nothing here {what}")

        exe = work / "p-O1"
        want, count_down, sets = run(exe), macho_cff.count_down, macho_cff.sets
        for what, name, stand_in in (
                ("a dispatcher that leaves the flags alone", "count_down", lambda r, by: count_down(r, by) | 0x20000000),
                ("the rule about what a block needs", "needs", lambda block, r, callees: False),
                ("what callees take", "Callees", type("Nothing", (macho_cff.Callees,), {"want": lambda self, i, r: False})),
                ("the rule that a call leaves a temporary alone", "sets", lambda i, r: i.mnemonic in ("bl", "blr") or sets(i, r)),
                ("the relocation of what counts from the pc", "relocate_one", lambda word, ins, addr, n, pos: word)):
            kept = getattr(macho_cff, name)
            setattr(macho_cff, name, stand_in)
            try:
                transform(exe, work / "t", "cff", 0)
            finally:
                setattr(macho_cff, name, kept)
            if run(work / "t") == want:
                bad += 1
                print(f"  without {what} the program still printed the right answer, so nothing here tests it")
    if totals["cff"] < 12:
        bad += 1
        print(f"  only {totals['cff']} functions were flattened over four optimisation levels, which is too few to mean anything")
    if joined != totals["cff"]:
        bad += 1
        print(f"  the combined mode flattened {joined} functions and the flattener alone {totals['cff']}")
    print(f"{bad} thing(s) wrong" if bad else
          f"{totals['cff']} functions flattened, {totals['junk']} scattered, and in the combined mode {joined} flattened then scattered with {totals['both'] - joined} scattered only, over four optimisation levels, three seeds each, "
          "ran under qemu and printed what the untouched program printed; each of five rules, switched off, broke it")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

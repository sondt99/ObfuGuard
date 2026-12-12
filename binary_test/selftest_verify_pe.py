#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""Self-test for verify_pe.py -- an oracle is only useful if it can still fail.

verify_pe.py is the gate for the two defects match_check.py cannot see: relocated
code with no RUNTIME_FUNCTION entry, and branches into bytes the obfuscator
overwrote. A checker that has quietly stopped detecting anything still reports a
green build, so each check here feeds it input with a known verdict.

The synthetic cases build a minimal PE32+ in memory rather than relying on the
committed corpus, so this keeps working once those artifacts are regenerated.

Run: python selftest_verify_pe.py
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import verify_pe  # noqa: E402

SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT = 0x200
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_CNT_CODE = 0x00000020


def build_pe(sections, pdata_entries, tmp: Path) -> Path:
    """Write a minimal PE32+ whose EXCEPTION directory holds `pdata_entries`.

    `sections` is a list of (name, rva, bytes, characteristics). A `.pdata`
    section holding the table is appended automatically.
    """
    def align(v, a):
        return (v + a - 1) // a * a

    secs = list(sections)
    table = b"".join(struct.pack("<III", *e) for e in pdata_entries)
    pdata_rva = align(max(r + max(len(b), 1) for _n, r, b, _c in secs), SECTION_ALIGNMENT)
    secs.append((".pdata", pdata_rva, table, IMAGE_SCN_MEM_READ))

    headers_size = align(0x40 + 0x18 + 0xF0 + 40 * len(secs), FILE_ALIGNMENT)
    raw = headers_size
    laid = []
    for name, rva, body, chars in secs:
        rsize = align(max(len(body), 1), FILE_ALIGNMENT)
        laid.append((name, rva, body, chars, raw, rsize))
        raw += rsize

    size_of_image = align(max(r + max(len(b), 1) for _n, r, b, _c, _p, _s in laid),
                          SECTION_ALIGNMENT)

    data = bytearray(raw)
    data[0:2] = b"MZ"
    e_lfanew = 0x40
    struct.pack_into("<I", data, 0x3C, e_lfanew)
    struct.pack_into("<I", data, e_lfanew, 0x00004550)                 # "PE\0\0"
    struct.pack_into("<HHIIIHH", data, e_lfanew + 4,
                     0x8664, len(laid), 0, 0, 0, 0xF0, 0x22)
    opt = e_lfanew + 24
    struct.pack_into("<H", data, opt, 0x20B)                           # PE32+
    struct.pack_into("<Q", data, opt + 24, 0x140000000)                # ImageBase
    struct.pack_into("<II", data, opt + 32, SECTION_ALIGNMENT, FILE_ALIGNMENT)
    struct.pack_into("<I", data, opt + 56, size_of_image)
    struct.pack_into("<I", data, opt + 60, headers_size)
    struct.pack_into("<I", data, opt + 108, 16)                        # NumberOfRvaAndSizes
    if table:
        struct.pack_into("<II", data, opt + 112 + 3 * 8, pdata_rva, len(table))

    table_off = opt + 0xF0
    for i, (name, rva, body, chars, praw, rsize) in enumerate(laid):
        off = table_off + i * 40
        data[off:off + 8] = name.encode().ljust(8, b"\0")
        struct.pack_into("<IIII", data, off + 8, max(len(body), 1), rva, rsize, praw)
        struct.pack_into("<I", data, off + 36, chars)
        data[praw:praw + len(body)] = body

    out = tmp / f"synthetic_{abs(hash((tuple(pdata_entries), len(laid)))) & 0xFFFF:04x}.exe"
    out.write_bytes(bytes(data))
    return out


CODE = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ


def run(name, fn, failures):
    try:
        fn()
        print(f"  ok   {name}")
    except AssertionError as e:
        print(f"  FAIL {name}: {e}")
        failures.append(name)


def main() -> int:
    tmp = SCRIPT_DIR / ".selftest"
    tmp.mkdir(exist_ok=True)
    failures: list[str] = []

    text = bytes([0x90]) * 0x40 + bytes([0xC3])

    def pair(orig_secs, obf_secs, orig_pdata, obf_pdata):
        a = build_pe(orig_secs, orig_pdata, tmp)
        b = build_pe(obf_secs, obf_pdata, tmp)
        return verify_pe.verify_pair(a, b)

    print("verify_pe.py self-test")

    # 1. A binary compared against itself must pass: nothing moved, nothing to cover.
    def identical():
        secs = [(".text", 0x1000, text, CODE)]
        pd = [(0x1000, 0x1041, 0)]
        res = pair(secs, secs, pd, pd)
        assert res.ok, f"clean pair reported failures: {res.failures}"
    run("clean pair passes", identical, failures)

    # 2. A zero slot AFTER a live entry breaks the ascending invariant the unwinder
    #    binary-searches. Leading zero padding must stay acceptable.
    def interior_zero():
        secs = [(".text", 0x1000, text, CODE)]
        res = pair(secs, secs, [(0x1000, 0x1041, 0)],
                   [(0x1000, 0x1041, 0), (0, 0, 0), (0x1100, 0x1141, 0)])
        assert not res.ok, "interior zero slot was accepted"
        assert any("follows a live entry" in f for f in res.failures), res.failures
    run("interior zero slot rejected", interior_zero, failures)

    def leading_zero():
        secs = [(".text", 0x1000, text, CODE)]
        res = pair(secs, secs, [(0x1000, 0x1041, 0)],
                   [(0, 0, 0), (0, 0, 0), (0x1000, 0x1041, 0)])
        assert res.ok, f"leading zero padding rejected: {res.failures}"
    run("leading zero padding accepted", leading_zero, failures)

    # 3. Out-of-order and overlapping entries must both be caught.
    def unsorted():
        secs = [(".text", 0x1000, text, CODE)]
        res = pair(secs, secs, [(0x1000, 0x1041, 0)],
                   [(0x1100, 0x1141, 0), (0x1000, 0x1041, 0)])
        assert not res.ok, "descending .pdata was accepted"
        assert any("not sorted ascending" in f for f in res.failures), res.failures
    run("unsorted .pdata rejected", unsorted, failures)

    def overlapping():
        secs = [(".text", 0x1000, text, CODE)]
        res = pair(secs, secs, [(0x1000, 0x1041, 0)],
                   [(0x1000, 0x1100, 0), (0x1040, 0x1080, 0)])
        assert not res.ok, "overlapping ranges were accepted"
        assert any("overlaps" in f for f in res.failures), res.failures
    run("overlapping .pdata rejected", overlapping, failures)

    # 4. An entry whose End leaves the section, or whose Begin is non-executable,
    #    cannot describe a real frame.
    def end_out_of_section():
        secs = [(".text", 0x1000, text, CODE)]
        res = pair(secs, secs, [(0x1000, 0x1041, 0)], [(0x1000, 0x9000, 0)])
        assert not res.ok, "End past the section was accepted"
    run("End outside the section rejected", end_out_of_section, failures)

    # 5. The headline case: a new executable section carrying code, with no entry.
    def uncovered_section():
        orig = [(".text", 0x1000, text, CODE)]
        obf = [(".text", 0x1000, text, CODE), (".0Cff", 0x5000, text, CODE)]
        res = pair(orig, obf, [(0x1000, 0x1041, 0)], [(0x1000, 0x1041, 0)])
        assert not res.ok, "relocated section with no unwind entry was accepted"
        assert any("RUNTIME_FUNCTION entries" in f for f in res.failures), res.failures
    run("uncovered relocated section rejected", uncovered_section, failures)

    # 6. A relocated section that IS covered must not be flagged.
    def covered_section():
        orig = [(".text", 0x1000, text, CODE)]
        obf = [(".text", 0x1000, text, CODE), (".0Cff", 0x5000, text, CODE)]
        res = pair(orig, obf, [(0x1000, 0x1041, 0)],
                   [(0x1000, 0x1041, 0), (0x5000, 0x5041, 0)])
        assert res.ok, f"covered relocated section reported failures: {res.failures}"
    run("covered relocated section accepted", covered_section, failures)

    for f in tmp.glob("synthetic_*.exe"):
        f.unlink()
    try:
        tmp.rmdir()
    except OSError:
        pass

    print()
    if failures:
        print(f"{len(failures)} self-test(s) failed: {', '.join(failures)}")
        return 1
    print("all self-tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

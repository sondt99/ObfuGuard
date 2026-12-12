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


def build_pe(sections, pdata_entries, tmp: Path, rebuilt_entries=None) -> Path:
    """Write a minimal PE32+ whose EXCEPTION directory holds a RUNTIME_FUNCTION table.

    `sections` is a list of (name, rva, bytes, characteristics).

    `pdata_entries` goes into `.pdata`. When `rebuilt_entries` is given it goes
    into an additional `.0Pdata` section and the directory points THERE, with
    `.pdata` left holding its original bytes -- which is exactly what
    pdata_builder does to a real binary. Writing the new table over `.pdata`
    instead would be a fiction, and one that check_untouched_sections would
    rightly flag.
    """
    def align(v, a):
        return (v + a - 1) // a * a

    secs = list(sections)
    table = b"".join(struct.pack("<III", *e) for e in pdata_entries)
    pdata_rva = align(max(r + max(len(b), 1) for _n, r, b, _c in secs), SECTION_ALIGNMENT)
    secs.append((".pdata", pdata_rva, table, IMAGE_SCN_MEM_READ))

    directory_rva, directory_len = pdata_rva, len(table)
    if rebuilt_entries is not None:
        rebuilt = b"".join(struct.pack("<III", *e) for e in rebuilt_entries)
        rebuilt_rva = align(pdata_rva + max(len(table), 1), SECTION_ALIGNMENT)
        secs.append((".0Pdata", rebuilt_rva, rebuilt, IMAGE_SCN_MEM_READ))
        directory_rva, directory_len = rebuilt_rva, len(rebuilt)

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
    if directory_len:
        struct.pack_into("<II", data, opt + 112 + 3 * 8, directory_rva, directory_len)

    table_off = opt + 0xF0
    for i, (name, rva, body, chars, praw, rsize) in enumerate(laid):
        off = table_off + i * 40
        data[off:off + 8] = name.encode().ljust(8, b"\0")
        struct.pack_into("<IIII", data, off + 8, max(len(body), 1), rva, rsize, praw)
        struct.pack_into("<I", data, off + 36, chars)
        data[praw:praw + len(body)] = body

    # A monotonic counter, NOT a hash of the inputs: two PEs that differ only in
    # SECTION CONTENT hash the same, so the second write silently overwrote the
    # first and the verifier was handed one file twice. That made every case
    # whose original and obfuscated .pdata match -- exactly the cases that test
    # body damage -- compare a binary against itself and pass for free.
    build_pe.counter = getattr(build_pe, "counter", 0) + 1
    out = tmp / f"synthetic_{build_pe.counter:03d}.exe"
    out.write_bytes(bytes(data))
    return out


CODE = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ

XDATA_RVA = 0x8000


def unwind_info(code_count: int = 0, flags: int = 0) -> bytes:
    """A minimal UNWIND_INFO: version 1, `code_count` unwind codes, `flags`."""
    header = bytes([0x01 | (flags << 3), 0x04, code_count, 0x00])
    padded = (code_count + 1) & ~1          # codes are padded to an even count
    return header + b"\x00\x00" * padded


def xdata_section(blocks):
    """Lay `blocks` out at XDATA_RVA; returns (section_tuple, [rva per block])."""
    body = b""
    rvas = []
    for b in blocks:
        rvas.append(XDATA_RVA + len(body))
        body += b
    return (".xdata", XDATA_RVA, body, IMAGE_SCN_MEM_READ), rvas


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
        # When the obfuscated table differs it lives in .0Pdata, with .pdata
        # untouched -- the real layout. Overwriting .pdata would model something
        # the tool never does.
        if obf_pdata == orig_pdata:
            b = build_pe(obf_secs, obf_pdata, tmp)
        else:
            b = build_pe(obf_secs, orig_pdata, tmp, rebuilt_entries=obf_pdata)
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

    # 5. The headline case: a function carrying PROLOG unwind codes whose body was
    #    overwritten in place, with no replacement entry. Its UNWIND_INFO now
    #    describes instructions that are gone -- this is what CFF must never do.
    changed = bytes([0xCC]) * 0x40 + bytes([0xC3])

    def prolog_body_overwritten():
        xd, (rva,) = xdata_section([unwind_info(code_count=1)])
        orig = [(".text", 0x1000, text, CODE), xd]
        obf = [(".text", 0x1000, changed, CODE), (".0Cff", 0x5000, text, CODE), xd]
        res = pair(orig, obf, [(0x1000, 0x1041, rva)], [(0x1000, 0x1041, rva)])
        assert not res.ok, "overwritten body with prolog unwind codes was accepted"
        assert any("no longer there" in f for f in res.failures), res.failures
    run("overwritten body with prolog unwind rejected", prolog_body_overwritten, failures)

    # 6. The same shape with TRIVIAL unwind data must pass. A true leaf needs no
    #    entry at its new address, so the absence of one is correct, not a defect.
    #    The old blanket "new section with zero entries fails" rule failed this --
    #    i.e. it failed every correctly gated CFF binary.
    def trivial_body_overwritten():
        xd, (rva,) = xdata_section([unwind_info(code_count=0)])
        orig = [(".text", 0x1000, text, CODE), xd]
        obf = [(".text", 0x1000, changed, CODE), (".0Cff", 0x5000, text, CODE), xd]
        res = pair(orig, obf, [(0x1000, 0x1041, rva)], [(0x1000, 0x1041, rva)])
        assert res.ok, f"leaf function relocation reported failures: {res.failures}"
    run("overwritten body with trivial unwind accepted", trivial_body_overwritten, failures)

    # 7. The junk-mode SUCCESS case, which had no coverage at all: a prolog-unwind
    #    function whose body was relocated and which got a replacement entry
    #    {new_rva, new_rva + size, same UnwindInfoAddress}. Must pass. Without this
    #    the exemption that recognises such an entry could be deleted outright and
    #    every test still passed.
    def prolog_body_relocated_with_entry():
        xd, (rva,) = xdata_section([unwind_info(code_count=1)])
        orig = [(".text", 0x1000, text, CODE), xd]
        obf = [(".text", 0x1000, changed, CODE), (".main1", 0x5000, text, CODE), xd]
        res = pair(orig, obf, [(0x1000, 0x1041, rva)],
                   [(0x1000, 0x1041, rva), (0x5000, 0x5041, rva)])
        assert res.ok, f"relocated-with-entry reported failures: {res.failures}"
    run("relocated body WITH replacement entry accepted",
        prolog_body_relocated_with_entry, failures)

    # 8. The same shape but the replacement entry has the WRONG length, so it does
    #    not describe the copy. Must fail.
    def prolog_relocated_wrong_length():
        xd, (rva,) = xdata_section([unwind_info(code_count=1)])
        orig = [(".text", 0x1000, text, CODE), xd]
        obf = [(".text", 0x1000, changed, CODE), (".main1", 0x5000, text, CODE), xd]
        res = pair(orig, obf, [(0x1000, 0x1041, rva)],
                   [(0x1000, 0x1041, rva), (0x5000, 0x5020, rva)])
        assert not res.ok, "a replacement entry of the wrong length was accepted"
    run("replacement entry of wrong length rejected",
        prolog_relocated_wrong_length, failures)

    # 9. A byte changed in a section that is not .text. This is what made a junk
    #    binary pass every code-level invariant and still die: the PE writer
    #    rewrote the CodeView record and the replacement ran past the old one,
    #    over live .rdata including the CRT's power-of-ten table.
    rodata = bytes(range(256)) * 2

    def section_damage(touch_rdata: bool):
        ro_orig = rodata
        ro_obf = (bytearray(rodata))
        if touch_rdata:
            ro_obf[0x40:0x50] = b"RSDS" + b"D:\\a\\path" + b"\x00\x00"
        obf_text = bytearray(text)
        obf_text[0] = 0xCC           # .text is always allowed to differ
        orig = [(".text", 0x1000, text, CODE),
                (".rdata", 0x3000, ro_orig, IMAGE_SCN_MEM_READ)]
        obf = [(".text", 0x1000, bytes(obf_text), CODE),
               (".rdata", 0x3000, bytes(ro_obf), IMAGE_SCN_MEM_READ)]
        return pair(orig, obf, [(0x1000, 0x1041, 0)], [(0x1000, 0x1041, 0)])

    def rdata_damaged():
        res = section_damage(touch_rdata=True)
        assert not res.ok, "a modified .rdata was accepted"
        assert any("bytes were modified" in f for f in res.failures), res.failures
    run("modified .rdata rejected", rdata_damaged, failures)

    def only_text_changed():
        res = section_damage(touch_rdata=False)
        assert res.ok, f"changing only .text was rejected: {res.failures}"
    run("changing only .text accepted", only_text_changed, failures)

    # 11. A SHORT function that was not moved, immediately followed by one that
    #     was. Scanning a fixed window past the short function's end picks up the
    #     neighbour's trampoline and credits it to the wrong function, which then
    #     looks relocated-without-an-entry. Real output had exactly this: a
    #     0x11-byte function blamed for a jump 0x20 bytes past its end.
    def short_function_not_overscanned():
        import struct as _s
        short_rva, short_len = 0x1000, 0x11
        next_rva = 0x1020
        copy_rva = 0x5000
        body = bytearray(b"\x90" * 0x80)
        obf_body = bytearray(body)
        # the NEXT function (not the short one) gets the trampoline
        rel = copy_rva - (next_rva + 5)
        obf_body[next_rva - 0x1000: next_rva - 0x1000 + 5] = b"\xE9" + _s.pack("<i", rel)
        # Prolog-class unwind, like the real case: a leaf would be exempt from the
        # missing-entry rule and the over-scan would stay invisible.
        xd, (urva,) = xdata_section([unwind_info(code_count=1)])
        orig = [(".text", 0x1000, bytes(body), CODE), xd]
        obf = [(".text", 0x1000, bytes(obf_body), CODE),
               (".cp1", copy_rva, bytes(body[:0x20]), CODE), xd]
        # Only the SHORT function has a .pdata entry. The relocated neighbour has
        # none -- a leaf the PDB knows and .pdata does not -- so it never claims
        # the trampoline itself, and an over-wide scan leaves the short function
        # as the sole claimant instead of producing a harmless tie.
        pd = [(short_rva, short_rva + short_len, urva)]
        res = pair(orig, obf, pd, pd)
        blamed = [f for f in res.failures if hex(short_rva)[2:] in f.lower()]
        assert not blamed, f"the short function was blamed for its neighbour: {blamed}"
    run("short function not blamed for a neighbour's trampoline",
        short_function_not_overscanned, failures)

    # 12. A RIP-relative displacement that was NOT adjusted when the body moved.
    #    This is what made a junk binary pass every other structural check and
    #    still die with an access violation: the copy reads `delta` bytes away
    #    from its operand. Capstone reports disp_size 2 for several SSE forms
    #    whose encoded width is really 4, and gating the fixup on that skipped it.
    def rip_relative(adjust: bool):
        import struct as _s
        fn, copy, data = 0x1000, 0x5000, 0x3000
        orig_disp = data - (fn + 7)
        copy_disp = data - (copy + 7) if adjust else orig_disp
        body = lambda d: b"\x48\x8b\x05" + _s.pack("<i", d) + b"\xC3"
        tramp = b"\xE9" + _s.pack("<i", copy - (fn + 5)) + b"\x90" * 3
        orig = [(".text", fn, body(orig_disp), CODE)]
        obf = [(".text", fn, tramp, CODE), (".cp1", copy, body(copy_disp), CODE)]
        return pair(orig, obf, [(fn, fn + 8, 0)], [(fn, fn + 8, 0)])

    def rip_unadjusted():
        res = rip_relative(adjust=False)
        assert not res.ok, "an unadjusted RIP-relative displacement was accepted"
        assert any("was not adjusted" in f for f in res.failures), res.failures
    run("unadjusted RIP-relative displacement rejected", rip_unadjusted, failures)

    def rip_adjusted():
        res = rip_relative(adjust=True)
        assert res.ok, f"a correctly adjusted copy was rejected: {res.failures}"
    run("adjusted RIP-relative displacement accepted", rip_adjusted, failures)

    # 11. A branch to a stub that has no RUNTIME_FUNCTION of its own but WAS
    #    relocated: a jmp rel32 sits at its old entry and that is the correct
    #    redirect. Must pass. Real junk output has three of these per binary.
    def branch_to_trampoline():
        import struct as _s
        stub_rva = 0x1800
        reloc_rva = 0x5000
        rel = reloc_rva - (stub_rva + 5)
        orig_text = bytearray(text) + bytearray(0x7C0) + bytearray(b"\x90" * 16)
        obf_text = bytearray(orig_text)
        obf_text[stub_rva - 0x1000: stub_rva - 0x1000 + 5] = b"\xE9" + _s.pack("<i", rel)
        caller = b"\xE8" + _s.pack("<i", stub_rva - (reloc_rva + 5)) + b"\xC3"
        orig = [(".text", 0x1000, bytes(orig_text), CODE)]
        obf = [(".text", 0x1000, bytes(obf_text), CODE), (".stub1", reloc_rva, caller, CODE)]
        res = pair(orig, obf, [(0x1000, 0x1041, 0)], [(0x1000, 0x1041, 0)])
        assert res.ok, f"valid trampoline reported as destroyed: {res.failures}"
    run("branch to a relocated stub's trampoline accepted", branch_to_trampoline, failures)

    # 10. A handler (UNW_FLAG_EHANDLER) is never relocatable: its scope table holds
    #    RVAs of the original body.
    def handler_body_overwritten():
        xd, (rva,) = xdata_section([unwind_info(code_count=1, flags=0x1)])
        orig = [(".text", 0x1000, text, CODE), xd]
        obf = [(".text", 0x1000, changed, CODE), xd]
        res = pair(orig, obf, [(0x1000, 0x1041, rva)], [(0x1000, 0x1041, rva)])
        assert not res.ok, "overwritten body with an exception handler was accepted"
    run("overwritten body with handler rejected", handler_body_overwritten, failures)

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

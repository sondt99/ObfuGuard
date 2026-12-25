#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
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


def build_pe(sections, pdata_entries, tmp: Path, rebuilt_entries=None,
             extra_dirs=None, entry_point=0) -> Path:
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
    # At one address in every image, above anything a case lays out: the tool does not move `.pdata` when it adds a section, and an address that followed the last one did.
    pdata_rva = PDATA_RVA
    assert max(r + len(b) for _n, r, b, _c in secs) <= pdata_rva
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
    for index, (dir_rva, dir_size) in (extra_dirs or {}).items():
        struct.pack_into("<II", data, opt + 112 + index * 8, dir_rva, dir_size)
    struct.pack_into("<I", data, opt + 16, entry_point)

    table_off = opt + 0xF0
    for i, (name, rva, body, chars, praw, rsize) in enumerate(laid):
        off = table_off + i * 40
        data[off:off + 8] = name.encode().ljust(8, b"\0")
        struct.pack_into("<IIII", data, off + 8, max(len(body), 1), rva, rsize, praw)
        struct.pack_into("<I", data, off + 36, chars)
        data[praw:praw + len(body)] = body

    # A monotonic counter, NOT a hash of the inputs: two PEs that differ only in SECTION CONTENT hash the same, so the second write silently overwrote the first and the verifier was handed one file twice. That made every case whose original and obfuscated .pdata match -- exactly the cases that test body damage -- compare a binary against itself and pass for free.
    build_pe.counter = getattr(build_pe, "counter", 0) + 1
    out = tmp / f"synthetic_{build_pe.counter:03d}.exe"
    out.write_bytes(bytes(data))
    return out


CODE = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ

XDATA_RVA = 0x8000
PDATA_RVA = 0x10000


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
        # When the obfuscated table differs it lives in .0Pdata, with .pdata untouched -- the real layout. Overwriting .pdata would model something the tool never does.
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
    # binary-searches. Leading zero padding must stay acceptable.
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
    # cannot describe a real frame.
    def end_out_of_section():
        secs = [(".text", 0x1000, text, CODE)]
        res = pair(secs, secs, [(0x1000, 0x1041, 0)], [(0x1000, 0x9000, 0)])
        assert not res.ok, "End past the section was accepted"
    run("End outside the section rejected", end_out_of_section, failures)

    # 5. The headline case: a function carrying PROLOG unwind codes whose body was
    # overwritten in place, with no replacement entry. Its UNWIND_INFO now describes instructions that are gone -- this is what CFF must never do.
    changed = bytes([0xCC]) * 0x40 + bytes([0xC3])

    def moved(body: bytes, fn: int, copy: int) -> bytes:
        """What a move leaves at the old address: the jump, and the body from its sixth byte on."""
        return b"\xE9" + struct.pack("<i", copy - (fn + 5)) + body[5:]

    jumped = moved(text, 0x1000, 0x5000)
    padded = jumped[:5] + changed[5:]       # a jump with the rest of the old body written over, which no engine here may do any more

    def prolog_body_overwritten():
        xd, (rva,) = xdata_section([unwind_info(code_count=1)])
        orig = [(".text", 0x1000, text, CODE), xd]
        obf = [(".text", 0x1000, changed, CODE), (".0Cff", 0x5000, text, CODE), xd]
        res = pair(orig, obf, [(0x1000, 0x1041, rva)], [(0x1000, 0x1041, rva)])
        assert not res.ok, "overwritten body with prolog unwind codes was accepted"
        assert any("no longer there" in f for f in res.failures), res.failures
    run("overwritten body with prolog unwind rejected", prolog_body_overwritten, failures)

    # 6. The same shape with TRIVIAL unwind data must pass. A true leaf needs no
    # entry at its new address, so the absence of one is correct, not a defect. The old blanket "new section with zero entries fails" rule failed this -- i.e. it failed every correctly gated CFF binary.
    def trivial_body_overwritten():
        xd, (rva,) = xdata_section([unwind_info(code_count=0)])
        orig = [(".text", 0x1000, text, CODE), xd]
        obf = [(".text", 0x1000, jumped, CODE), (".0Cff", 0x5000, text, CODE), xd]
        res = pair(orig, obf, [(0x1000, 0x1041, rva)], [(0x1000, 0x1041, rva)])
        assert res.ok, f"leaf function relocation reported failures: {res.failures}"
    run("overwritten body with trivial unwind accepted", trivial_body_overwritten, failures)

    # 7. The junk-mode SUCCESS case, which had no coverage at all: a prolog-unwind
    # function whose body was relocated and which got a replacement entry {new_rva, new_rva + size, same UnwindInfoAddress}. Must pass. Without this the exemption that recognises such an entry could be deleted outright and every test still passed.
    def prolog_body_relocated_with_entry():
        xd, (rva,) = xdata_section([unwind_info(code_count=1)])
        orig = [(".text", 0x1000, text, CODE), xd]
        obf = [(".text", 0x1000, jumped, CODE), (".og0", 0x5000, text, CODE), xd]
        res = pair(orig, obf, [(0x1000, 0x1041, rva)],
                   [(0x1000, 0x1041, rva), (0x5000, 0x5041, rva)])
        assert res.ok, f"relocated-with-entry reported failures: {res.failures}"
    run("relocated body WITH replacement entry accepted",
        prolog_body_relocated_with_entry, failures)

    # 8. The same shape but the replacement entry has the WRONG length, so it does
    # not describe the copy. Must fail.
    def prolog_relocated_wrong_length():
        xd, (rva,) = xdata_section([unwind_info(code_count=1)])
        orig = [(".text", 0x1000, text, CODE), xd]
        obf = [(".text", 0x1000, jumped, CODE), (".og0", 0x5000, text, CODE), xd]
        res = pair(orig, obf, [(0x1000, 0x1041, rva)],
                   [(0x1000, 0x1041, rva), (0x5000, 0x5020, rva)])
        assert not res.ok, "a replacement entry of the wrong length was accepted"
        assert any("covers only" in f for f in res.failures), res.failures
    run("replacement entry of wrong length rejected",
        prolog_relocated_wrong_length, failures)

    # 9. A byte changed in a section that is not .text. This is what made a junk
    # binary pass every code-level invariant and still die: the PE writer rewrote the CodeView record and the replacement ran past the old one, over live .rdata including the CRT's power-of-ten table.
    rodata = bytes(range(256)) * 2

    def section_damage(touch_rdata: bool):
        ro_orig = rodata
        ro_obf = (bytearray(rodata))
        if touch_rdata:
            ro_obf[0x40:0x50] = b"RSDS" + b"D:\\a\\path" + b"\x00\x00"
        orig = [(".text", 0x1000, text, CODE),
                (".rdata", 0x3000, ro_orig, IMAGE_SCN_MEM_READ)]
        obf = [(".text", 0x1000, jumped, CODE),           # a jump is always allowed there
               (".rdata", 0x3000, bytes(ro_obf), IMAGE_SCN_MEM_READ),
               (".og0", 0x5000, text, CODE)]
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
    # was. Scanning a fixed window past the short function's end picks up the neighbour's trampoline and credits it to the wrong function, which then looks relocated-without-an-entry. Real output had exactly this: a 0x11-byte function blamed for a jump 0x20 bytes past its end.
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
        # Prolog-class unwind, like the real case: a leaf would be exempt from the missing-entry rule and the over-scan would stay invisible.
        xd, (urva,) = xdata_section([unwind_info(code_count=1)])
        orig = [(".text", 0x1000, bytes(body), CODE), xd]
        obf = [(".text", 0x1000, bytes(obf_body), CODE),
               (".og0", copy_rva, bytes(body[:0x20]), CODE), xd]
        # Only the SHORT function has a .pdata entry. The relocated neighbour has none -- a leaf the PDB knows and .pdata does not -- so it never claims the trampoline itself, and an over-wide scan leaves the short function as the sole claimant instead of producing a harmless tie.
        pd = [(short_rva, short_rva + short_len, urva)]
        res = pair(orig, obf, pd, pd)
        blamed = [f for f in res.failures if hex(short_rva)[2:] in f.lower()]
        assert not blamed, f"the short function was blamed for its neighbour: {blamed}"
    run("short function not blamed for a neighbour's trampoline",
        short_function_not_overscanned, failures)

    # 12. A RIP-relative displacement that was NOT adjusted when the body moved.
    # This is what made a junk binary pass every other structural check and still die with an access violation: the copy reads `delta` bytes away from its operand. Capstone reports disp_size 2 for several SSE forms whose encoded width is really 4, and gating the fixup on that skipped it.
    def rip_relative(adjust: bool):
        import struct as _s
        fn, copy, data = 0x1000, 0x5000, 0x3000
        orig_disp = data - (fn + 7)
        copy_disp = data - (copy + 7) if adjust else orig_disp
        body = lambda d: b"\x48\x8b\x05" + _s.pack("<i", d) + b"\xC3"
        tramp = moved(body(orig_disp), fn, copy)
        orig = [(".text", fn, body(orig_disp), CODE)]
        obf = [(".text", fn, tramp, CODE), (".og0", copy, body(copy_disp), CODE)]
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
    # relocated: a jmp rel32 sits at its old entry and that is the correct redirect. Must pass. Real junk output has three of these per binary.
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
        obf = [(".text", 0x1000, bytes(obf_text), CODE), (".og0", reloc_rva, caller, CODE)]
        res = pair(orig, obf, [(0x1000, 0x1041, 0)], [(0x1000, 0x1041, 0)])
        assert res.ok, f"valid trampoline reported as destroyed: {res.failures}"
    run("branch to a relocated stub's trampoline accepted", branch_to_trampoline, failures)

    # 10. A handler (UNW_FLAG_EHANDLER) is never relocatable: its scope table holds
    # RVAs of the original body.
    def handler_body_overwritten():
        xd, (rva,) = xdata_section([unwind_info(code_count=1, flags=0x1)])
        orig = [(".text", 0x1000, text, CODE), xd]
        obf = [(".text", 0x1000, changed, CODE), xd]
        res = pair(orig, obf, [(0x1000, 0x1041, rva)], [(0x1000, 0x1041, rva)])
        assert not res.ok, "overwritten body with an exception handler was accepted"
        assert any("no longer there" in f for f in res.failures), res.failures
    run("overwritten body with handler rejected", handler_body_overwritten, failures)

    # 15. A verbatim-relocated body must be the SAME program, not merely a body
    # whose branch targets happen to be legal addresses. An intra-function rel32 copied without adjustment lands delta bytes from the instruction it meant to reach -- still inside the copy, so check_branch_targets() calls it fine -- and the function then runs the wrong code.
    def internal_branch(adjust: bool):
        import struct as _s
        fn, copy = 0x1000, 0x5000
        # `jmp +2` over an int3, then ret. A SHORT jmp would be the natural encoding and is useless here: its displacement is relative, so a verbatim byte copy is already correct and there is no way to express the defect. rel32 is the form that carries a wrong displacement.
        want = 2 if adjust else 2 - (copy - fn)
        body = b"\xE9" + _s.pack("<i", 2) + b"\xCC\xC3" + b"\x90" * 9
        cbody = b"\xE9" + _s.pack("<i", want) + b"\xCC\xC3" + b"\x90" * 9
        orig = [(".text", fn, body, CODE)]
        obf = [(".text", fn, moved(body, fn, copy), CODE), (".og0", copy, cbody, CODE)]
        return pair(orig, obf, [(fn, fn + 0x10, 0)], [(fn, fn + 0x10, 0)])

    def internal_branch_unadjusted():
        res = internal_branch(adjust=False)
        assert not res.ok, "an internal branch pointing outside the copy was accepted"
        assert any("not a faithful copy" in f for f in res.failures), res.failures
    run("relocated body with a mis-aimed internal branch rejected",
        internal_branch_unadjusted, failures)

    def internal_branch_adjusted():
        res = internal_branch(adjust=True)
        assert res.ok, f"a faithful copy was rejected: {res.failures}"
    run("relocated body with a correct internal branch accepted",
        internal_branch_adjusted, failures)

    # 16. The mirror image: an EXTERNAL call must still reach the same absolute
    # address. Rebasing it the way an internal branch is rebased sends it `new - old` bytes past the callee.
    def external_call(adjust_wrongly: bool):
        import struct as _s
        fn, copy, callee = 0x1000, 0x5000, 0x2000
        rel_old = callee - (fn + 5)
        rel_new = rel_old if adjust_wrongly else callee - (copy + 5)
        body = b"\xE8" + _s.pack("<i", rel_old) + b"\xC3" + b"\x90" * 10
        cbody = b"\xE8" + _s.pack("<i", rel_new) + b"\xC3" + b"\x90" * 10
        tramp = moved(body, fn, copy)
        orig = [(".text", fn, body, CODE), (".more", callee, b"\xC3" * 16, CODE)]
        obf = [(".text", fn, tramp, CODE), (".more", callee, b"\xC3" * 16, CODE),
               (".og0", copy, cbody, CODE)]
        return pair(orig, obf, [(fn, fn + 0x10, 0)], [(fn, fn + 0x10, 0)])

    def external_call_unadjusted():
        res = external_call(adjust_wrongly=True)
        assert not res.ok, "an external call that no longer reaches its callee was accepted"
        assert any("external" in f for f in res.failures), res.failures
    run("relocated body whose external call drifted rejected",
        external_call_unadjusted, failures)

    def external_call_adjusted():
        res = external_call(adjust_wrongly=False)
        assert res.ok, f"a correctly adjusted external call was rejected: {res.failures}"
    run("relocated body with a correct external call accepted",
        external_call_adjusted, failures)

    # 17. A copy whose instruction stream diverges at all. check_rip_targets()
    # `continue`s past exactly this case, so before this test a relocation that emitted a different instruction was invisible.
    def rewritten_body():
        import struct as _s
        fn, copy = 0x1000, 0x5000
        body = b"\x48\x31\xC0\xC3" + b"\x90" * 12          # xor rax,rax; ret
        cbody = b"\x48\xFF\xC0\xC3" + b"\x90" * 12         # inc rax;     ret
        tramp = moved(body, fn, copy)
        orig = [(".text", fn, body, CODE)]
        obf = [(".text", fn, tramp, CODE), (".og0", copy, cbody, CODE)]
        res = pair(orig, obf, [(fn, fn + 0x10, 0)], [(fn, fn + 0x10, 0)])
        assert not res.ok, "a copy running different instructions was accepted"
        assert any("became" in f for f in res.failures), res.failures
    run("relocated body running different instructions rejected",
        rewritten_body, failures)

    # 18. Base relocations. ObfuGuard does not clone .reloc entries and relies on
    # its gate to refuse any function that needs one. These two cases are the only thing that keeps that promise honest: an uncloned fixup is silent on a binary that loads at its preferred base and fatal on every ASLR build that gets rebased.
    def reloc_block(page: int, offsets_and_types) -> bytes:
        import struct as _s
        words = b"".join(_s.pack("<H", (t << 12) | o) for o, t in offsets_and_types)
        if len(words) % 4:
            words += b"\x00\x00"                     # IMAGE_REL_BASED_ABSOLUTE pad
        return _s.pack("<II", page, 8 + len(words)) + words

    IMAGE_REL_BASED_DIR64 = 10
    BASERELOC_DIR = 5

    def base_reloc(clone: bool, ahead: int = 5):
        import struct as _s
        fn, copy, site = 0x1000, 0x5000, ahead + 2
        # mov rax, <absolute address>; ret -- the imm64 two bytes in needs a fixup, and the instruction starts clear of the jump unless a case says otherwise.
        body = b"\x90" * ahead + b"\x48\xB8" + _s.pack("<Q", 0x140003000) + b"\xC3" + b"\x90" * (5 - ahead)
        tramp = moved(body, fn, copy)
        orig_blocks = reloc_block(0x1000, [(site, IMAGE_REL_BASED_DIR64)])
        orig = [(".text", fn, body, CODE),
                (".reloc", 0x9000, orig_blocks, IMAGE_SCN_MEM_READ)]
        obf = [(".text", fn, tramp, CODE), (".og0", copy, body, CODE),
               (".reloc", 0x9000, orig_blocks, IMAGE_SCN_MEM_READ)]
        dirs_a = {BASERELOC_DIR: (0x9000, len(orig_blocks))}
        dirs_b = dict(dirs_a)
        if clone:
            # The tool never edits a section it did not create, so a cloned table has to live in a new section with the directory repointed -- the same shape pdata_builder uses for .0Pdata.
            both = orig_blocks + reloc_block(0x5000, [(site, IMAGE_REL_BASED_DIR64)])
            obf.append((".0Reloc", 0xA000, both, IMAGE_SCN_MEM_READ))
            dirs_b = {BASERELOC_DIR: (0xA000, len(both))}
        pd = [(fn, fn + 0x10, 0)]
        a = build_pe(orig, pd, tmp, extra_dirs=dirs_a)
        b = build_pe(obf, pd, tmp, extra_dirs=dirs_b)
        return verify_pe.verify_pair(a, b)

    def reloc_uncloned():
        res = base_reloc(clone=False)
        assert not res.ok, "a relocated body with an uncloned base relocation was accepted"
        assert any("not cloned" in f for f in res.failures), res.failures
    run("uncloned base relocation in a moved body rejected", reloc_uncloned, failures)

    def reloc_cloned():
        res = base_reloc(clone=True)
        assert res.ok, f"a correctly cloned base relocation was rejected: {res.failures}"
    run("cloned base relocation accepted", reloc_cloned, failures)

    def reloc_under_jump():
        # Cloned correctly and still broken: the original entry is applied to the original address, which is now the middle of the jump.
        res = base_reloc(clone=True, ahead=0)
        assert not res.ok, "a jump the loader will write over was accepted"
        assert any("under a base relocation" in f for f in res.failures), res.failures
    run("base relocation inside the jump rejected", reloc_under_jump, failures)

    def reloc_dropped():
        import struct as _s
        fn = 0x1000
        blocks = reloc_block(0x1000, [(0x002, IMAGE_REL_BASED_DIR64)])
        empty = reloc_block(0x1000, [])
        secs_a = [(".text", fn, b"\x90" * 0x40, CODE),
                  (".reloc", 0x9000, blocks, IMAGE_SCN_MEM_READ)]
        secs_b = [(".text", fn, b"\x90" * 0x40, CODE),
                  (".reloc", 0x9000, blocks, IMAGE_SCN_MEM_READ),
                  (".0Reloc", 0xA000, empty, IMAGE_SCN_MEM_READ)]
        pd = [(fn, fn + 0x40, 0)]
        a = build_pe(secs_a, pd, tmp, extra_dirs={BASERELOC_DIR: (0x9000, len(blocks))})
        b = build_pe(secs_b, pd, tmp, extra_dirs={BASERELOC_DIR: (0xA000, len(empty))})
        res = verify_pe.verify_pair(a, b)
        assert not res.ok, "a base relocation table that lost an entry was accepted"
        assert any("are gone" in f for f in res.failures), res.failures
    run("dropped base relocation rejected", reloc_dropped, failures)

    # 19. Data directories. The loader reads imports, relocations, exceptions and
    # TLS before the entry point runs, so a directory left pointing past the image is a load-time failure that running the program cannot reveal -- the process never starts.
    def dir_out_of_image():
        secs = [(".text", 0x1000, text, CODE)]
        pd = [(0x1000, 0x1041, 0)]
        a = build_pe(secs, pd, tmp)
        b = build_pe(secs, pd, tmp, extra_dirs={1: (0x900000, 0x40)})   # IMPORT
        res = verify_pe.verify_pair(a, b)
        assert not res.ok, "an IMPORT directory past SizeOfImage was accepted"
        assert any("runs past SizeOfImage" in f for f in res.failures), res.failures
    run("data directory past SizeOfImage rejected", dir_out_of_image, failures)

    def entry_point_not_executable():
        secs = [(".text", 0x1000, text, CODE),
                (".rdata", 0x3000, b"\x00" * 0x40, IMAGE_SCN_MEM_READ)]
        pd = [(0x1000, 0x1041, 0)]
        a = build_pe(secs, pd, tmp)
        b = build_pe(secs, pd, tmp, entry_point=0x3000)
        res = verify_pe.verify_pair(a, b)
        assert not res.ok, "an entry point in a non-executable section was accepted"
        assert any("non-executable" in f for f in res.failures), res.failures
    run("entry point in a non-executable section rejected",
        entry_point_not_executable, failures)

    # 20. A debug record that claims space past the end of its own section. This
    # is the direct form of the bug check_untouched_sections() caught only by its consequences: a rewritten CodeView record built from a longer PDB path ran 771 bytes past the old one and over the CRT's tables.
    def debug_record(size_of_data: int):
        import struct as _s
        entry = (_s.pack("<IIHHI", 0, 0, 0, 0, 2) +            # Type 2 = CODEVIEW
                 _s.pack("<III", size_of_data, 0x3100, 0))
        rdata = bytearray(b"\x00" * 0x180)
        rdata[0:len(entry)] = entry
        secs = [(".text", 0x1000, text, CODE),
                (".rdata", 0x3000, bytes(rdata), IMAGE_SCN_MEM_READ)]
        pd = [(0x1000, 0x1041, 0)]
        a = build_pe(secs, pd, tmp)
        b = build_pe(secs, pd, tmp, extra_dirs={6: (0x3000, 28)})
        return verify_pe.verify_pair(a, b)

    def debug_overruns():
        res = debug_record(0x400)
        assert not res.ok, "a debug record running past its section was accepted"
        assert any("past the end of section" in f for f in res.failures), res.failures
    run("debug record overrunning its section rejected", debug_overruns, failures)

    def debug_fits():
        res = debug_record(0x40)
        assert res.ok, f"a debug record that fits was rejected: {res.failures}"
    run("debug record inside its section accepted", debug_fits, failures)

    # 21. A function described by several RUNTIME_FUNCTIONs: a primary entry for
    # the first range and a continuation whose UNWIND_INFO carries UNW_FLAG_CHAININFO and points back at the primary. It cannot be relocated -- the ranges need not be contiguous and the obfuscator moves one block -- so moving the primary copies half a function and fills the rest with junk. 52 of the 63 corpus programs were damaged this way, and running them on Windows caught 6: the other 46 had the damage on a path the test input never walked.
    def chained_split(relocate_primary: bool):
        import struct as _s
        primary, cont, copy = 0x1000, 0x1020, 0x5000
        normal_unwind_rva = XDATA_RVA
        # unwind_info(code_count=1) is 8 bytes, not 4: the header is followed by unwind codes padded to an even count.
        chained_unwind_rva = XDATA_RVA + len(unwind_info(code_count=1))
        # version 1, UNW_FLAG_CHAININFO, no codes, then the RUNTIME_FUNCTION of the range it continues.
        chained = bytes([0x01 | (0x4 << 3), 0x00, 0x00, 0x00]) + \
            _s.pack("<III", primary, cont, normal_unwind_rva)
        xd = (".xdata", XDATA_RVA, unwind_info(code_count=1) + chained,
              IMAGE_SCN_MEM_READ)

        body = bytes([0x90]) * 0x40
        orig = [(".text", primary, body, CODE), xd]
        if relocate_primary:
            touched = bytearray(body)
            touched[0:5] = b"\xE9" + _s.pack("<i", copy - (primary + 5))
            obf = [(".text", primary, bytes(touched), CODE),
                   (".og0", copy, body[:0x20], CODE), xd]
        else:
            obf = [(".text", primary, body, CODE), xd]

        pd = [(primary, cont, normal_unwind_rva),
              (cont, cont + 0x20, chained_unwind_rva)]
        return pair(orig, obf, pd, pd)

    def chained_primary_moved():
        res = chained_split(relocate_primary=True)
        assert not res.ok, "relocating half a split function was accepted"
        assert any("cannot move as one block" in f for f in res.failures), res.failures
    run("relocated primary of a chained-split function rejected",
        chained_primary_moved, failures)

    def chained_left_alone():
        res = chained_split(relocate_primary=False)
        assert res.ok, f"an untouched split function was rejected: {res.failures}"
    run("untouched chained-split function accepted", chained_left_alone, failures)

    # 22. An unwind operation with a payload must be stepped over whole. The offset of this saved xmm register is 0x00100200, and the second byte of that is 0x02, which read as an operation is an allocation of 8 bytes. The function allocates 0x100300, correctly described by the operation after it, and used to be reported as wrong by the difference.
    def payload_is_not_an_operation():
        body = b"\x48\x81\xEC\x00\x03\x10\x00" + b"\x90" * 0x18 + b"\xC3"
        codes = (b"\x07\x69" + struct.pack("<I", 0x00100200) +      # save xmm6, far
                 b"\x07\x11" + struct.pack("<I", 0x00100300))       # allocate, 32-bit size
        block = bytes([0x01, 0x07, len(codes) // 2, 0x00]) + codes
        xd, rvas = xdata_section([block])
        secs = [(".text", 0x1000, body, CODE), xd]
        pd = [(0x1000, 0x1000 + len(body), rvas[0])]
        res = pair(secs, secs, pd, pd)
        assert res.ok, f"a payload was read as an allocation: {res.failures}"
    run("payload of an unwind operation not read as an operation",
        payload_is_not_an_operation, failures)

    # 23. A register saved in the caller's home space, by a function whose copy has a frame sixteen bytes bigger. rbx is where it was, so its unwind code has to say sixteen more. The other three descriptions of the frame are right in both copies.
    def home_space_save(described_at: int):
        def body(frame: int) -> bytes:
            return (b"\x48\x89\x5C\x24\x08"                   # mov  [rsp+8], rbx
                    b"\x57\x48\x83\xEC" + bytes([frame]) +    # push rdi ; sub rsp, frame
                    b"\x31\xC0"                               # xor  eax, eax
                    b"\x48\x8B\x5C\x24" + bytes([frame + 0x10]) +
                    b"\x48\x83\xC4" + bytes([frame]) + b"\x5F\xC3")

        def describe(frame: int, saved: int) -> bytes:
            codes = (b"\x0A\x34" + struct.pack("<H", saved // 8) +        # save rbx
                     bytes([0x0A, 0x02 | (frame // 8 - 1) << 4]) +         # allocate
                     b"\x06\x70")                                        # push rdi
            return bytes([0x01, 0x0A, len(codes) // 2, 0x00]) + codes

        old, copy = 0x1000, 0x5000
        xd, rvas = xdata_section([describe(0x20, 0x30), describe(0x30, described_at)])
        small, big = body(0x20), body(0x30)
        entry = b"\xE9" + struct.pack("<i", copy - (old + 5)) + b"\xCC" * (len(small) - 5)
        orig = [(".text", old, small, CODE), xd]
        obf = [(".text", old, entry, CODE), (".0Cff", copy, big, CODE), xd]
        return pair(orig, obf, [(old, old + len(small), rvas[0])],
                    [(old, old + len(small), rvas[0]), (copy, copy + len(big), rvas[1])])

    def save_left_behind():
        res = home_space_save(0x30)
        assert any("stores rbx" in f for f in res.failures), res.failures
    run("saved register described where the old frame had it rejected", save_left_behind, failures)

    def save_moved():
        res = home_space_save(0x40)
        assert not any("stores rbx" in f for f in res.failures), res.failures
        assert any("saved by a relocated prologue" in n and n.endswith(": 1") for n in res.notes), res.notes
    run("saved register described where it is accepted", save_moved, failures)

    # 24. A copy with a frame sixteen bytes bigger, two ways out of it, and one of the two not told. Its unwind data is right: that describes the way in.
    def two_ways_out(second_release: int):
        def body(frame: int, second: int) -> bytes:
            return (b"\x48\x83\xEC" + bytes([frame]) + b"\x85\xC9\x74\x05"    # sub rsp ; test ; je +5
                    b"\x48\x83\xC4" + bytes([frame]) + b"\xC3"
                    b"\x48\x83\xC4" + bytes([second]) + b"\xC3")

        old, copy = 0x1000, 0x5000
        xd, rvas = xdata_section([bytes([1, 4, 1, 0, 4, 0x02 | (f // 8 - 1) << 4, 0, 0]) for f in (0x28, 0x38)])
        small, big = body(0x28, 0x28), body(0x38, second_release)
        entry = b"\xE9" + struct.pack("<i", copy - (old + 5)) + b"\xCC" * (len(small) - 5)
        return pair([(".text", old, small, CODE), xd],
                    [(".text", old, entry, CODE), (".0Cff", copy, big, CODE), xd],
                    [(old, old + len(small), rvas[0])],
                    [(old, old + len(small), rvas[0]), (copy, copy + len(big), rvas[1])])

    def one_way_out_not_widened():
        res = two_ways_out(0x28)
        assert any("return to the wrong address" in f for f in res.failures), res.failures
    run("way out that gives back the old frame rejected", one_way_out_not_widened, failures)

    def every_way_out_widened():
        res = two_ways_out(0x38)
        assert not any("wrong address" in f for f in res.failures), res.failures
        assert any("checked against the way in: 2" in n for n in res.notes), res.notes
    run("ways out that all give back the new frame accepted", every_way_out_widened, failures)

    # 25. A function that can return before it has a frame. The branch in front of the push had to be made four bytes longer in the copy, and everything after it ends four bytes later.
    def prologue_grew(offsets: bytes):
        def describe(size: int, allocated: int, pushed: int) -> bytes:
            return bytes([1, size, 2, 0, allocated, 0x32, pushed, 0x30])

        rest = b"\x53\x48\x83\xEC\x20\x31\xC0\x48\x83\xC4\x20\x5B\xC3"   # push rbx ; sub ; ... ; pop ; ret
        small = b"\x85\xC9\x74\x0C" + rest                              # test ecx, ecx ; je ret
        big = b"\x85\xC9\x0F\x84\x0C\x00\x00\x00" + rest
        old, copy = 0x1000, 0x5000
        xd, rvas = xdata_section([describe(9, 9, 5), describe(*offsets)])
        entry = b"\xE9" + struct.pack("<i", copy - (old + 5)) + b"\xCC" * (len(small) - 5)
        return pair([(".text", old, small, CODE), xd],
                    [(".text", old, entry, CODE), (".0Cff", copy, big, CODE), xd],
                    [(old, old + len(small), rvas[0])],
                    [(old, old + len(small), rvas[0]), (copy, copy + len(big), rvas[1])])

    def offsets_not_moved():
        # SizeOfProlog was told and the codes were not.
        res = prologue_grew(bytes([13, 9, 5]))
        assert any("unwind codes that say" in f for f in res.failures), res.failures
    run("unwind codes that count from the old prologue rejected", offsets_not_moved, failures)

    def offsets_moved():
        res = prologue_grew(bytes([13, 13, 9]))
        assert not any("unwind codes that say" in f for f in res.failures), res.failures
        assert any("unwind offsets were checked: 1" in n for n in res.notes), res.notes
    run("unwind codes that count from the new prologue accepted", offsets_moved, failures)

    # 26. One function moved, and one that stayed and goes into the middle of it. `what` is the instruction it does that with, whose last four bytes are the distance.
    def goes_into_moved(what: bytes, offset: int):
        old, stayed, copy = 0x1000, 0x1040, 0x5000
        body = b"\x31\xC0\x83\xC0\x03\x83\xC0\x05\xC3"            # xor eax, eax ; add eax, 3 ; add eax, 5 ; ret
        source = what + struct.pack("<i", old + offset - (stayed + len(what) + 4)) + b"\xC3"
        xd, rvas = xdata_section([bytes([1, 0, 0, 0])])
        entry = b"\xE9" + struct.pack("<i", copy - (old + 5)) + b"\xCC" * (len(body) - 5)
        gap = b"\xCC" * (stayed - old - len(body))
        table = [(old, old + len(body), rvas[0]), (stayed, stayed + len(source), rvas[0])]
        return pair([(".text", old, body + gap + source, CODE), xd],
                    [(".text", old, entry + gap + source, CODE), (".0Cff", copy, body, CODE), xd],
                    table, table + [(copy, copy + len(body), rvas[0])])

    for title, what in (("branch", b"\xE9"), ("operand", b"\x48\x8D\x05")):
        def into_the_middle(what=what, title=title):
            res = goes_into_moved(what, 5)
            assert any(f"the {title} at" in f and "in the middle of the function" in f
                       for f in res.failures), res.failures
        run(f"{title} left behind that goes into a moved body rejected", into_the_middle, failures)

        def to_the_top(what=what):
            res = goes_into_moved(what, 0)
            assert not any("in the middle of the function" in f for f in res.failures), res.failures
            assert any("references checked against the bodies" in n for n in res.notes), res.notes
        run(f"{title} left behind that goes to the top of a moved body accepted", to_the_top, failures)

    # 27. A pair of entries with one begin. The table grows by what was moved, and the search arrives at the other of the two.
    def pair_with(added: int, entries: list, kept: list):
        xd, rvas = xdata_section([bytes([1, 0, 0, 0]), bytes([1, 0, 0, 0, 0, 0, 0, 0])])
        secs = [(".text", 0x1000, b"\x90" * 0x80, CODE), (".0Cff", 0x5000, b"\x90" * 0x80, CODE), xd]
        rows = [(b, e, rvas[u]) for b, e, u in entries]
        more = [(0x5000 + i * 16, 0x5010 + i * 16, rvas[0]) for i in range(added)]
        return pair(secs, secs, rows, [(b, e, rvas[u]) for b, e, u in kept] + more)

    double = [(0x1000, 0x1020, 0), (0x1000, 0x1020, 1), (0x1020, 0x1030, 0)]

    def other_answer():
        res = pair_with(3, double, double)          # the middle of three is the second, the middle of six the third
        assert any("the unwinder used to find" in f for f in res.failures), res.failures
    run("exception table that answers differently for an old address rejected", other_answer, failures)

    def same_answer():
        res = pair_with(3, double, double[1:])      # without the one that was never found
        assert not any("the unwinder used to find" in f for f in res.failures), res.failures
    run("exception table that answers the same for every old address accepted", same_answer, failures)
    # 28. A move costs the original code the five bytes of its jump. The rest of the
    # range has to survive, because the entry that describes it does not promise there is one function in there. The second function in these sits 0x20 bytes into the range of the first, with no entry of its own, and .rdata holds a pointer to it.
    def two_in_one_range(after, section=".og0", pointer_to=0x1020, body=text):
        pointer = struct.pack("<Q", 0x140000000 + pointer_to)
        blocks = reloc_block(0x3000, [(0, IMAGE_REL_BASED_DIR64)])
        rest = [(".rdata", 0x3000, pointer, IMAGE_SCN_MEM_READ), (".reloc", 0x9000, blocks, IMAGE_SCN_MEM_READ)]
        pd, dirs = [(0x1000, 0x1041, 0)], {BASERELOC_DIR: (0x9000, len(blocks))}
        a = build_pe([(".text", 0x1000, body, CODE)] + rest, pd, tmp, extra_dirs=dirs)
        b = build_pe([(".text", 0x1000, after, CODE), (section, 0x5000, body, CODE)] + rest, pd, tmp, extra_dirs=dirs)
        return verify_pe.verify_pair(a, b)

    def tail_kept():
        res = two_in_one_range(jumped)
        assert res.ok, f"a jump and nothing else was rejected: {res.failures}"
        assert any("written over original code: 1, bytes changed that belong to none: 0" in n for n in res.notes), res.notes
    run("jump over the first five bytes accepted", tail_kept, failures)

    def tail_filled():
        res = two_in_one_range(jumped[:5] + b"\xCC" * 0x3C)
        assert any("no jump occupies" in f for f in res.failures), res.failures
        assert any("the pointer at 0x3000 leads to RVA 0x1020" in f for f in res.failures), res.failures
    run("body filled past its jump rejected", tail_filled, failures)

    def one_byte_elsewhere():
        after = bytearray(jumped)
        after[0x30] ^= 0xFF
        res = two_in_one_range(bytes(after))
        assert any("0x1030..0x1031 was changed" in f for f in res.failures), res.failures
    run("one changed byte outside the jump rejected", one_byte_elsewhere, failures)

    def flattener_padding():
        # The flattener used to fill the rest of the range it was given, and this used to let it. It does not any more, for the reason #56 gave the junk engine: a RUNTIME_FUNCTION's extent is no promise that it holds one function, so the fill destroyed switch tables, neighbours with no entry of their own, and addresses the image names outright.
        res = two_in_one_range(padded, section=".0Cff", pointer_to=0x1000)
        assert any("0x1005..0x1040 was changed" in f for f in res.failures), res.failures
        res = two_in_one_range(padded, section=".0Cff")
        assert any("the pointer at 0x3000 leads to RVA 0x1020" in f for f in res.failures), res.failures
    run("the flattener may no longer write past its jump", flattener_padding, failures)

    def pointer_into_jump():
        res = two_in_one_range(jumped, pointer_to=0x1002)
        assert any("leads to RVA 0x1002" in f for f in res.failures), res.failures
    run("pointer into the middle of a jump rejected", pointer_into_jump, failures)

    def entry_already_a_jump():
        # The opcode does not change when the body began with a `jmp rel32` of its own, so the first byte that differs is the second one.
        body = b"\xE9" + struct.pack("<i", 0x10) + text[5:]
        after = moved(body, 0x1000, 0x5000)
        copy = b"\xE9" + struct.pack("<i", 0x10) + text[5:]
        res = two_in_one_range(after, body=copy)
        assert res.ok, f"a jump over a jump was rejected: {res.failures}"
    run("jump written over an entry that was one already accepted", entry_already_a_jump, failures)

    # 29. A branch from one function into the middle of another is a place that has
    # to survive too, and a jump may not be written over it. The table of a switch is no branch: MSVC keeps it in .text, at the end of the function and inside its range, and its entries decode as anything.
    def neighbour(tail: bytes, table: bool, apart: bool = False):
        # 0x1000: the body that moves. 0x1010: a neighbour whose last bytes read as `jmp 0x1002`.
        body = b"\x31\xC0\xFF\xC0\xFF\xC0\xFF\xC0\xC3" + b"\xCC" * 7
        load = b"\x8B\x8C\x82" + struct.pack("<I", 0x101A) if table else b"\x0F\x1F\x80\x00\x00\x00\x00"
        other = load + b"\x31\xC0\xC3" + tail
        code = body + other
        pd = [(0x1000, 0x1009, 0), (0x1010, 0x1010 + len(other), 0)]
        if apart:                       # the table is in a part of the function with an entry of its own
            pd[1:] = [(0x1010, 0x101A, 0), (0x101A, 0x1010 + len(other), 0)]
        orig = [(".text", 0x1000, code, CODE)]
        obf = [(".text", 0x1000, moved(code, 0x1000, 0x5000), CODE), (".og0", 0x5000, body[:9], CODE)]
        return pair(orig, obf, pd, pd)

    into_the_jump = b"\xE9" + struct.pack("<i", 0x1002 - (0x101A + 5))

    def branch_into_jump():
        res = neighbour(into_the_jump, table=False)
        assert any("the branch at 0x101a leads to RVA 0x1002" in f for f in res.failures), res.failures
    run("branch into the middle of another body's jump rejected", branch_into_jump, failures)

    def table_is_not_a_branch():
        for apart in (False, True):
            res = neighbour(into_the_jump, table=True, apart=apart)
            assert res.ok, f"the entries of a switch table were read as code (apart={apart}): {res.failures}"
        assert not neighbour(into_the_jump, table=False, apart=True).ok
    run("switch table that reads as such a branch accepted", table_is_not_a_branch, failures)

    # 30. The section table names no function, and no two sections alike.
    def names(added: str, there: str = ".rdata"):
        ro = (there, 0x3000, b"\x01" * 16, IMAGE_SCN_MEM_READ)
        pd = [(0x1000, 0x1041, 0)]
        orig = [(".text", 0x1000, text, CODE), ro]
        obf = [(".text", 0x1000, jumped, CODE), ro, (added, 0x5000, text, CODE)]
        return pair(orig, obf, pd, pd)

    def fixed_names():
        for good, there in ((".og0", ".rdata"), (".og1", ".og0"), (".og12", ".rdata")):
            res = names(good, there)
            assert res.ok, f"{good}: {res.failures}"
        for bad in (".Decr12", ".sub_1", ".jk80", ".og", "og0", ".og0x", ".text"):
            res = names(bad)
            assert any("not one of the tool's fixed ones" in f for f in res.failures), (bad, res.failures)
    run("section named after a function rejected", fixed_names, failures)

    def same_name():
        res = names(".og0", there=".og0")
        assert any("and so is another one" in f for f in res.failures), res.failures
    run("added section with a name already taken rejected", same_name, failures)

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

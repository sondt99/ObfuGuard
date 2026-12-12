#!/usr/bin/env python3
"""Malformed PEs must be refused, not crash the tool.

Every case here is a PE32+ that is structurally wrong in one specific way.
The tool is allowed to reject any of them -- that is the point -- but it may
not die on a signal, hang, or trip a sanitizer. Case `section_va_in_header`
is a regression test for a real crash: a section whose VirtualAddress lands
inside the headers was copied over the DOS header by the image mapper, which
destroyed e_lfanew, and the next get_nt() followed the wreckage off the end
of the buffer.

Run with the built tool:  python3 selftest_pe_reject.py [path/to/ObfuGuard]
"""
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SEED = REPO / "binary_exeption" / "test_no_pdb.exe"
TIMEOUT = 120


def tool_path() -> Path:
    if len(sys.argv) > 1:
        return Path(sys.argv[1])
    env = os.environ.get("OBFUGUARD_EXE")
    if env:
        return Path(env)
    for c in (REPO / "build" / "ObfuGuard",
              REPO / "x64" / "Release" / "ObfuGuard.exe"):
        if c.exists():
            return c
    sys.exit("ObfuGuard not found; pass its path or set OBFUGUARD_EXE")


def cases(base: bytes):
    lfanew = struct.unpack_from("<I", base, 0x3C)[0]
    opt = struct.unpack_from("<H", base, lfanew + 20)[0]
    sectab = lfanew + 24 + opt
    hdr_size = struct.unpack_from("<I", base, lfanew + 24 + 60)[0]

    def mutate(fn):
        b = bytearray(base)
        fn(b)
        return bytes(b)

    yield "empty", b""
    yield "truncated_half", base[: len(base) // 2]
    yield "mz_only", b"MZ" + b"\0" * 62
    yield "not_a_pe", b"#!/bin/sh\necho hello\n" * 200
    yield "bad_pe_signature", mutate(lambda b: b.__setitem__(
        slice(lfanew, lfanew + 4), b"XXXX"))
    yield "lfanew_past_eof", mutate(lambda b: struct.pack_into(
        "<I", b, 0x3C, len(b) + 0x1000))
    yield "lfanew_negative", mutate(lambda b: struct.pack_into(
        "<i", b, 0x3C, -16))
    yield "sizeofimage_zero", mutate(lambda b: struct.pack_into(
        "<I", b, lfanew + 24 + 56, 0))
    yield "rawptr_past_eof", mutate(lambda b: struct.pack_into(
        "<I", b, sectab + 20, len(b) + 0x10000))
    yield "rawsize_huge", mutate(lambda b: struct.pack_into(
        "<I", b, sectab + 16, 0xFFFFFFF0))
    # The regression cases: a section that starts inside the header region.
    yield "section_va_one", mutate(lambda b: struct.pack_into(
        "<I", b, sectab + 12, 1))
    yield "section_va_in_header", mutate(lambda b: struct.pack_into(
        "<I", b, sectab + 12, max(1, hdr_size // 2)))


def main() -> int:
    tool = tool_path()
    if not SEED.exists():
        sys.exit(f"seed PE missing: {SEED}")
    base = SEED.read_bytes()

    failures = []
    with tempfile.TemporaryDirectory() as td:
        for name, data in cases(base):
            d = Path(td) / name
            d.mkdir()
            target = d / "t.exe"
            target.write_bytes(data)
            for mode, stdin in ((1, f"1\n{target}\n"),
                                (2, f"2\n{target}\n1\n")):
                try:
                    r = subprocess.run([str(tool)], input=stdin.encode(),
                                       capture_output=True, timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    failures.append(f"{name} mode{mode}: hung >{TIMEOUT}s")
                    continue
                out = (r.stdout + r.stderr).decode("utf-8", "replace")
                if r.returncode < 0:
                    failures.append(f"{name} mode{mode}: died on signal "
                                    f"{-r.returncode}")
                elif "AddressSanitizer" in out or "runtime error:" in out:
                    key = next((l for l in out.splitlines()
                                if "runtime error:" in l
                                or "AddressSanitizer" in l), "")
                    failures.append(f"{name} mode{mode}: sanitizer :: "
                                    f"{key.strip()[:120]}")
                else:
                    print(f"  ok   {name} mode{mode} (exit {r.returncode})")

    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  {f}")
        return 1
    print("\nevery malformed PE was refused without crashing")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Moving a PE body must cost the original code the five bytes of the jump, and nothing else.

A RUNTIME_FUNCTION's extent is no promise about what lies inside it. The junk engine used to write its jump and then fill the rest of the range with filler, so a second function inside that range, one with no entry of its own and reached only through a pointer, was erased. Nothing refuses such a body, because no branch leads to the second function, and nothing reported it. The ELF engines had the same fill and dropped it after finding _dl_tlsdesc_undefweak under it.

So this builds that image by hand and asks four things of the junk engine:

  the hidden function    still has its bytes, and still answers when it is called through its pointer
  the ordinary bodies    are still moved, all of them: refusing everything would pass the question above
  an absolute address    in the first five bytes of a body, or after them, or running into them from in front, never leaves a jump the loader will write over
  the verifier           says no to an output with the filler put back

The images import nothing, so on x86-64 Linux they are also run: mapped away from their preferred base, relocated the way the loader does it, and called. Elsewhere only the bytes are checked, and it says so.

Run:  python3 selftest_pe_junk_body.py [path/to/ObfuGuard]
"""
from __future__ import annotations

import ctypes
import mmap
import os
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))

import verify_pe  # noqa: E402

IMAGE_BASE = 0x140000000
TEXT, RDATA, XDATA, PDATA, RELOC = 0x2000, 0x3000, 0x4000, 0x5000, 0x6000
CODE = 0x60000020            # CNT_CODE | MEM_EXECUTE | MEM_READ
DATA = 0x40000040            # CNT_INITIALIZED_DATA | MEM_READ
TIMEOUT = 120


def tool_path() -> Path:
    # Always absolute: the tool is run from other directories, and CI passes `./build/ObfuGuard`.
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        return Path(sys.argv[1]).expanduser().resolve()
    env = os.environ.get("OBFUGUARD_EXE")
    if env:
        return Path(env).expanduser().resolve()
    for c in (REPO / "build" / "ObfuGuard", REPO / "build" / "Release" / "ObfuGuard.exe"):
        if c.exists():
            return c.resolve()
    sys.exit("ObfuGuard not found; pass its path or set OBFUGUARD_EXE")


def align(value: int, to: int) -> int:
    return (value + to - 1) // to * to


def write_pe(path: Path, sections, directories, entry: int) -> Path:
    """A PE32+ out of (name, rva, bytes, characteristics), with a page of headers so there is room for more of them."""
    raw = 0x1000
    laid = []
    for name, rva, blob, chars in sections:
        size = align(max(len(blob), 1), 0x200)
        laid.append((name, rva, blob, chars, raw, size))
        raw += size
    data = bytearray(raw)
    data[0:2] = b"MZ"
    nt = 0x40
    struct.pack_into("<I", data, 0x3C, nt)
    struct.pack_into("<IHHIIIHH", data, nt, 0x00004550, 0x8664, len(laid), 0, 0, 0, 0xF0, 0x22)
    opt = nt + 24
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 16, entry)
    struct.pack_into("<QII", data, opt + 24, IMAGE_BASE, 0x1000, 0x200)
    last = laid[-1]
    struct.pack_into("<II", data, opt + 56, align(last[1] + len(last[2]), 0x1000), 0x1000)
    struct.pack_into("<H", data, opt + 70, 0x8160)               # DYNAMIC_BASE among them
    struct.pack_into("<I", data, opt + 108, 16)
    for index, (rva, size) in directories.items():
        struct.pack_into("<II", data, opt + 112 + index * 8, rva, size)
    for i, (name, rva, blob, chars, at, size) in enumerate(laid):
        off = opt + 0xF0 + i * 40
        data[off:off + 8] = name.encode().ljust(8, b"\0")
        struct.pack_into("<IIII", data, off + 8, max(len(blob), 1), rva, size, at)
        struct.pack_into("<I", data, off + 36, chars)
        data[at:at + len(blob)] = blob
    path.write_bytes(bytes(data))
    return path


def relocation_table(sites) -> bytes:
    """IMAGE_REL_BASED_DIR64 for each RVA in `sites`, one block a page."""
    out = b""
    for page in sorted({s & ~0xFFF for s in sites}):
        words = [0xA000 | (s & 0xFFF) for s in sorted(sites) if s & ~0xFFF == page]
        if len(words) % 2:
            words.append(0)
        out += struct.pack("<II", page, 8 + 2 * len(words)) + struct.pack(f"<{len(words)}H", *words)
    return out


def answer(value: int) -> bytes:
    """A leaf that returns `value`, long enough that a jump over its top leaves most of it."""
    return b"\x31\xC0" + b"\x05" + struct.pack("<I", value - 1) + b"\xFF\xC0" + b"\xC3"


class Image:
    """Bodies laid out in .text one after another, and what each one was called."""

    def __init__(self):
        self.text = b""
        self.at: dict[str, int] = {}
        self.functions: list[tuple[int, int, int]] = []        # begin, end, unwind
        self.relocations: list[int] = []
        self.rdata = b""

    def add(self, name: str, body: bytes, unwind: int = XDATA, described: bool = True) -> int:
        self.text += b"\xCC" * (align(len(self.text), 16) - len(self.text))
        rva = TEXT + len(self.text)
        self.text += body
        self.at[name] = rva
        if described:
            self.functions.append((rva, rva + len(body), unwind))
        return rva

    def pointer(self, target: int) -> int:
        """An absolute address in .rdata that the loader relocates; returns where it is."""
        site = RDATA + len(self.rdata)
        self.rdata += struct.pack("<Q", IMAGE_BASE + target)
        self.relocations.append(site)
        return site

    def write(self, path: Path, entry: int, extra_sections=()) -> Path:
        # Two descriptions: a leaf, and `sub rsp, 28h` in four bytes.
        xdata = bytes([1, 0, 0, 0]) + bytes([1, 4, 1, 0, 4, 0x42, 0, 0])
        pdata = b"".join(struct.pack("<III", *f) for f in sorted(self.functions))
        reloc = relocation_table(self.relocations)
        sections = [(".text", TEXT, self.text, CODE), (".rdata", RDATA, self.rdata or b"\0", DATA),
                    (".xdata", XDATA, xdata, DATA), (".pdata", PDATA, pdata, DATA),
                    (".reloc", RELOC, reloc or b"\0", DATA)]
        sections += [(n, RELOC + 0x1000 * (i + 1), b, c) for i, (n, b, c) in enumerate(extra_sections)]
        directories = {3: (PDATA, len(pdata))}
        if reloc:
            directories[5] = (RELOC, len(reloc))
        return write_pe(path, sections, directories, entry)


LEAF, FRAMED = XDATA, XDATA + 4


def call_through(slot_rva: int, at: int) -> bytes:
    """`sub rsp, 28h; call [rip + slot]; add rsp, 28h; ret`, for a body that will sit at `at`."""
    return b"\x48\x83\xEC\x28" + b"\xFF\x15" + struct.pack("<i", slot_rva - (at + 10)) + b"\x48\x83\xC4\x28\xC3"


def obfuscate(tool: Path, source: Path, policy: str = "") -> tuple[Path | None, str]:
    env = dict(os.environ, OBFUGUARD_SEED="7")
    env.pop("OBFUGUARD_UNWIND_POLICY", None)
    if policy:
        env["OBFUGUARD_UNWIND_POLICY"] = policy
    r = subprocess.run([str(tool), "--junk", str(source)], input="1\n".encode(), capture_output=True,
                       timeout=TIMEOUT, env=env)
    log = (r.stdout + r.stderr).decode("utf-8", "replace")
    out = source.with_name(source.stem + ".junk.exe")
    if r.returncode < 0:
        return None, f"died on signal {-r.returncode}\n{log}"
    return (out if out.exists() else None), log


def jumped(image: Path, rva: int) -> bool:
    """Whether a `jmp rel32` out of .text sits at `rva`."""
    pe = verify_pe.PE(image)
    raw = pe.read_rva(rva, 5)
    if raw is None or raw[0] != 0xE9:
        return False
    target = rva + 5 + struct.unpack_from("<i", raw, 1)[0]
    home, there = pe.section_of(rva), pe.section_of(target)
    return there is not None and there is not home and bool(there["chars"] & verify_pe.IMAGE_SCN_MEM_EXECUTE)


# --- running one ----------------------------------------------------------------

CAN_RUN = sys.platform == "linux" and platform.machine() in ("x86_64", "AMD64")


def load_and_call(image: str, rva: int) -> int:
    """Map the image where the kernel likes, relocate it as the loader would, call `rva`. Runs in a process of its own."""
    pe = verify_pe.PE(Path(image))
    memory = mmap.mmap(-1, pe.size_of_image, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    for s in pe.sections:
        n = min(s["rsize"], s["vsize"] or s["rsize"])
        memory[s["va"]:s["va"] + n] = pe.data[s["praw"]:s["praw"] + n]
    base = ctypes.addressof(ctypes.c_char.from_buffer(memory))
    delta = base - pe.image_base
    for kind, site in verify_pe.base_relocations(pe) or []:
        if kind == 10:
            (value,) = struct.unpack_from("<Q", memory, site)
            struct.pack_into("<Q", memory, site, (value + delta) & 0xFFFFFFFFFFFFFFFF)
    return ctypes.CFUNCTYPE(ctypes.c_uint32)(base + rva)()


def call(image: Path, rva: int) -> str:
    r = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "--call", str(image), hex(rva)],
                       capture_output=True, text=True, timeout=TIMEOUT)
    if r.returncode < 0:
        return f"signal {-r.returncode}"
    return r.stdout.strip() or r.stderr.strip()[-200:]


# --- the questions --------------------------------------------------------------

def hidden_image(path: Path) -> tuple[Path, Image, dict[int, str]]:
    """A RUNTIME_FUNCTION over two functions, the second of which only a pointer in .rdata names."""
    im = Image()
    outer, hidden = answer(1000), answer(42)
    outer = outer.ljust(16, b"\xCC")
    start = im.add("outer", outer + hidden)
    im.at["hidden"] = start + 16
    im.add("next", answer(7777))
    im.add("plain", answer(55))
    slot = im.pointer(im.at["hidden"])
    im.at["entry"] = align(TEXT + len(im.text), 16)
    im.add("entry", call_through(slot, im.at["entry"]), unwind=FRAMED)
    im.write(path, im.at["entry"])
    return path, im, {im.at["entry"]: "42", im.at["outer"]: "1000", im.at["next"]: "7777", im.at["plain"]: "55"}


def ask_hidden(tool: Path, work: Path) -> list[str]:
    source, im, answers = hidden_image(work / "hidden.exe")
    out, log = obfuscate(tool, source)
    if out is None:
        return [f"hidden: no output\n{log[-600:]}"]
    problems = []
    before, after = verify_pe.PE(source), verify_pe.PE(out)
    n = len(answer(42))
    if before.read_rva(im.at["hidden"], n) != after.read_rva(im.at["hidden"], n):
        problems.append(f"hidden: the function at {im.at['hidden']:#x} was overwritten. It sits inside the range of the one at {im.at['outer']:#x}, and only a pointer in .rdata leads to it")
    for name in ("outer", "next", "plain", "entry"):
        if not jumped(out, im.at[name]):
            problems.append(f"hidden: `{name}` was not moved, and nothing about it says it should have been left")
    if CAN_RUN:
        for rva, want in answers.items():
            if call(source, rva) != want:
                problems.append(f"hidden: the untouched image answers {call(source, rva)} at {rva:#x}, not {want}, so this test is wrong")
            elif call(out, rva) != want:
                problems.append(f"hidden: calling {rva:#x} gave {want} before and {call(out, rva)} after")
    problems += [f"hidden: verify_pe.py: {f}" for f in verify_pe.verify_pair(source, out).failures]
    return problems


def ask_verifier(tool: Path, work: Path) -> list[str]:
    """Put the old filler back, by hand, and the verifier has to object. The rest of the output is untouched."""
    source, im, _ = hidden_image(work / "filled.exe")
    out, log = obfuscate(tool, source)
    if out is None:
        return [f"verifier: no output\n{log[-600:]}"]
    pe = verify_pe.PE(out)
    data = bytearray(pe.data)
    begin, end, _u = im.functions[0]
    off = pe.rva_to_off(begin + 5)
    data[off:off + end - begin - 5] = b"\x90" * (end - begin - 5)
    out.write_bytes(bytes(data))
    failures = verify_pe.verify_pair(source, out).failures
    if not any("no jump occupies" in f for f in failures):
        return [f"verifier: a body filled past its jump was accepted: {failures}"]
    return []


def absolute_image(path: Path, site: str) -> tuple[Path, Image, str]:
    """One body holding an absolute address the loader relocates: inside the first five bytes, after them, or running into them from in front."""
    im = Image()
    im.add("before", answer(11))
    load = b"\x48\xB8" + struct.pack("<Q", IMAGE_BASE + RDATA)         # mov rax, imm64: the address starts two bytes in
    tail = b"\x31\xC0\x83\xC0\x21\xC3"                                 # and the answer does not depend on it
    if site == "inside":
        im.relocations.append(im.add("absolute", load + tail) + 2)
    elif site == "after":
        im.relocations.append(im.add("absolute", b"\x31\xC9\x31\xD2\x90\x90" + load + tail) + 8)
    else:
        # The address begins five bytes ahead of the entry, so its last three bytes are the body's first three. No compiler emits this; the loader would write them all the same.
        im.relocations.append(im.add("absolute", answer(33)) - 5)
    im.add("after", answer(22))
    im.rdata += b"\0" * 8
    im.write(path, im.at["before"])
    return path, im, "33"


def ask_absolute(tool: Path, work: Path) -> list[str]:
    problems = []
    for site in ("inside", "after", "straddling"):
        for policy in ("", "permissive"):
            label = f"absolute address {site}{', gates off' if policy else ''}"
            source, im, want = absolute_image(work / f"abs_{site}{policy}.exe", site)
            out, log = obfuscate(tool, source, policy)
            if out is None:
                problems.append(f"{label}: no output\n{log[-600:]}")
                continue
            # The bodies on either side hold no address, and have to go. This is what makes the refusal of the one between them worth anything.
            for name in ("before", "after"):
                if not jumped(out, im.at[name]):
                    problems.append(f"{label}: `{name}` was not moved")
            at = im.at["absolute"]
            moved = jumped(out, at)
            hit = [s for _k, s in verify_pe.base_relocations(verify_pe.PE(out)) if s < at + 5 and at < s + 8]
            if moved and hit:
                problems.append(f"{label}: a jump was written at {at:#x} and the loader will relocate the eight bytes at {hit[0]:#x}, over it")
            if not policy:
                if moved:
                    problems.append(f"{label}: the body was moved and its base relocation was not")
                elif "base relocation" not in log:
                    problems.append(f"{label}: the body was left alone and the report does not say why")
                # Not the straddling one: there the loader rewrites the first bytes of the original too, so there is nothing to call.
                if CAN_RUN and site != "straddling" and call(out, at) != want:
                    problems.append(f"{label}: calling it away from the preferred base gave {call(out, at)}, not {want}")
            if policy and site == "after" and not moved:
                problems.append(f"{label}: refused, and this address is nowhere near the jump")
    return problems


def main() -> int:
    if len(sys.argv) == 4 and sys.argv[1] == "--call":
        print(load_and_call(sys.argv[2], int(sys.argv[3], 0)))
        return 0
    tool = tool_path()
    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="obfuguard-pe-junk-") as td:
        for name, ask in (("a function only a pointer names", ask_hidden),
                          ("the verifier can still say no", ask_verifier),
                          ("absolute addresses near the jump", ask_absolute)):
            got = ask(tool, Path(td))
            print(f"  {'FAIL' if got else 'ok  '} {name}")
            failures += got
    if not CAN_RUN:
        print("  note: the images were not run, this host is not x86-64 Linux; only their bytes were checked")
    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  {f}")
        return 1
    print("a moved body costs the original code five bytes, and no jump sits where the loader writes")
    return 0


if __name__ == "__main__":
    sys.exit(main())

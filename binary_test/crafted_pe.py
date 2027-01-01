#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Builds PE32+ images instruction by instruction, and calls the functions in them.

A compiler gives a test whatever shape it likes, and most of what breaks the PE engines is a shape MSVC emits once in a thousand programs: a `sub rsp` in its long encoding, two exception entries for one address, a two-byte function whose only instruction is a jump into the middle of another. Here the bytes, the unwind data and the exception table are all written down, so a test can hold exactly the shape it is about.

The other half is `call`. What is in .text is x86-64 machine code, and that is the same code on Linux as on Windows, so a function that touches nothing but its registers and its stack can be mapped and called on either. That is not the program running: nothing here loads an import, applies a relocation or unwinds a frame. But a body that returns the wrong number, jumps into bytes that were overwritten, or gives back more stack than it took is caught doing it, not merely suspected of it. The call happens in a child process with a time limit, because the interesting answers are a crash and a hang.

It is a library. The tests that use it are selftest_pe_*.py.
"""
from __future__ import annotations

import ctypes
import os
import platform
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT = 0x200
IMAGE_SCN_CODE = 0x60000020        # CNT_CODE | MEM_EXECUTE | MEM_READ
IMAGE_SCN_RDATA = 0x40000040       # CNT_INITIALIZED_DATA | MEM_READ
IMAGE_BASE = 0x140000000

DIR_EXCEPTION = 3

# Long enough for a loaded machine and far shorter than any test's own patience.
CALL_TIMEOUT = 20


def align(value: int, to: int) -> int:
    return (value + to - 1) // to * to


def header_size(section_count: int, slack: int = 0) -> int:
    return align(0x40 + 0x18 + 0xF0 + 40 * section_count + slack, FILE_ALIGNMENT)


def write_image(path: Path, sections, exception_directory, entry_point: int,
                header_slack: int = 0) -> Path:
    """Write `sections`, a list of (name, rva, bytes, characteristics), as a PE32+.

    `header_slack` pads SizeOfHeaders so the tool has room to append section headers. Without it an image with few sections has barely a header's worth of space left, which is itself something worth testing.
    """
    headers = header_size(len(sections), header_slack)
    raw = headers
    laid = []
    for name, rva, blob, chars in sections:
        rsize = align(max(len(blob), 1), FILE_ALIGNMENT)
        laid.append((name, rva, blob, chars, raw, rsize))
        raw += rsize
    size_of_image = align(max(r + max(len(b), 1) for _n, r, b, _c, _p, _s in laid),
                          SECTION_ALIGNMENT)

    data = bytearray(raw)
    data[0:2] = b"MZ"
    lfanew = 0x40
    struct.pack_into("<I", data, 0x3C, lfanew)
    struct.pack_into("<I", data, lfanew, 0x00004550)                 # "PE\0\0"
    struct.pack_into("<HHIIIHH", data, lfanew + 4,
                     0x8664, len(laid), 0, 0, 0, 0xF0, 0x22)
    opt = lfanew + 24
    struct.pack_into("<H", data, opt, 0x20B)                         # PE32+
    struct.pack_into("<I", data, opt + 16, entry_point)
    struct.pack_into("<Q", data, opt + 24, IMAGE_BASE)
    struct.pack_into("<II", data, opt + 32, SECTION_ALIGNMENT, FILE_ALIGNMENT)
    struct.pack_into("<I", data, opt + 56, size_of_image)
    struct.pack_into("<I", data, opt + 60, headers)
    struct.pack_into("<H", data, opt + 70, 0x8160)                   # DllCharacteristics
    struct.pack_into("<I", data, opt + 108, 16)                      # NumberOfRvaAndSizes
    struct.pack_into("<II", data, opt + 112 + DIR_EXCEPTION * 8, *exception_directory)

    table_off = opt + 0xF0
    for i, (name, rva, blob, chars, praw, rsize) in enumerate(laid):
        off = table_off + i * 40
        data[off:off + 8] = name.encode().ljust(8, b"\0")
        struct.pack_into("<IIII", data, off + 8, max(len(blob), 1), rva, rsize, praw)
        struct.pack_into("<I", data, off + 36, chars)
        data[praw:praw + len(blob)] = blob

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(data))
    return path


# --- unwind data -------------------------------------------------------------

PUSH_NONVOL, ALLOC_LARGE, ALLOC_SMALL, SET_FPREG = 0, 1, 2, 3
SAVE_NONVOL, SAVE_NONVOL_FAR, EPILOG, SPARE = 4, 5, 6, 7
SAVE_XMM128, SAVE_XMM128_FAR, PUSH_MACHFRAME = 8, 9, 10

RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)


def code(offset: int, op: int, info: int, payload: bytes = b"") -> bytes:
    """One unwind code: where in the prologue, what, and any slots that follow it."""
    return bytes([offset, op | (info << 4)]) + payload


def unwind_info(prolog: int, codes=(), version: int = 1, flags: int = 0,
                count: int | None = None) -> bytes:
    """An UNWIND_INFO block. `count` overrides CountOfCodes, for one that lies."""
    body = b"".join(codes)
    slots = len(body) // 2
    if slots % 2:
        body += b"\0\0"
    return bytes([version | (flags << 3), prolog,
                  slots if count is None else count, 0]) + body


LEAF = unwind_info(0)


# --- code --------------------------------------------------------------------

_SHORT = {"jo": 0x70, "jno": 0x71, "jb": 0x72, "jae": 0x73, "je": 0x74, "jne": 0x75,
          "jbe": 0x76, "ja": 0x77, "js": 0x78, "jns": 0x79, "jp": 0x7A, "jnp": 0x7B,
          "jl": 0x7C, "jge": 0x7D, "jle": 0x7E, "jg": 0x7F,
          "jmp": 0xEB, "loopne": 0xE0, "loope": 0xE1, "loop": 0xE2, "jrcxz": 0xE3}


class Function:
    """A body written as a list whose items are bytes, labels and branches.

    A string ending in ":" names the address it stands at. A tuple is a branch: ("je", "there") is the two-byte form, ("je.near", "there") the long one, and ("call", "there") a call. ("rip", prefix, "there") is `prefix` followed by a four-byte displacement to the label, for `lea` and loads. Labels are shared by the whole image, and every function's own name is one.

    `unwind` is the UNWIND_INFO, or None for a function the exception table does not mention, which is what a leaf is on Windows. `entries` replaces the single exception entry the function would get with a list of (first label or offset, end label or offset, UNWIND_INFO).
    """

    def __init__(self, name: str, items, unwind=LEAF, entries=None, alignment: int = 16):
        self.name = name
        self.items = list(items)
        self.unwind = unwind
        self.entries = entries
        self.alignment = alignment

    @staticmethod
    def width(item) -> int:
        if isinstance(item, (bytes, bytearray)):
            return len(item)
        if isinstance(item, str):
            return 0
        op = item[0]
        if op == "rip":
            return len(item[1]) + 4
        if op in ("call", "jmp.near"):
            return 5
        if op.endswith(".near"):
            return 6
        return 2


class Image:
    """Where everything in a built image ended up."""

    def __init__(self, path: Path, labels: dict, sizes: dict, table: list):
        self.path = path
        self.labels = labels
        self.sizes = sizes
        self.table = table


def build(path: Path, functions, *, elsewhere=(), table_order=None,
          header_slack: int = 4096) -> Image:
    """Lay the functions out in .text, `elsewhere` in a second executable section.

    `table_order` rearranges the exception table's entries, given the sorted list. The format wants them ascending, and it says nothing about two with the same start.
    """
    groups = [(".text", list(functions))]
    if elsewhere:
        groups.append((".other", list(elsewhere)))
    count = len(groups) + 2
    rva = align(max(header_size(count, header_slack), SECTION_ALIGNMENT), SECTION_ALIGNMENT)

    labels: dict[str, int] = {}
    sizes: dict[str, int] = {}
    placed = []
    for section, group in groups:
        start = rva
        at = rva
        spots = []
        for fn in group:
            at = align(at, fn.alignment)
            labels[fn.name] = at
            spots.append((fn, at))
            for item in fn.items:
                if isinstance(item, str):
                    labels[item.rstrip(":")] = at
                at += Function.width(item)
            sizes[fn.name] = at - labels[fn.name]
        placed.append((section, start, spots, at))
        rva = align(max(at, start + 1), SECTION_ALIGNMENT)

    sections = []
    for section, start, spots, end in placed:
        blob = bytearray(b"\xCC" * (end - start))
        for fn, where in spots:
            at = where
            for item in fn.items:
                size = Function.width(item)
                if not size:
                    continue
                blob[at - start:at - start + size] = _encode(item, at, size, labels)
                at += size
        sections.append((section, start, bytes(blob), IMAGE_SCN_CODE))

    xdata_rva = rva
    xdata = bytearray()
    known: dict[bytes, int] = {}

    def place(block: bytes) -> int:
        if block not in known:
            while len(xdata) % 4:
                xdata.append(0)
            known[block] = xdata_rva + len(xdata)
            xdata.extend(block)
        return known[block]

    def resolve(fn: Function, spot) -> int:
        return labels[spot] if isinstance(spot, str) else labels[fn.name] + spot

    entries = []
    for _section, _start, spots, _end in placed:
        for fn, where in spots:
            if fn.entries is not None:
                for first, end, block in fn.entries:
                    entries.append((resolve(fn, first), resolve(fn, end), place(block)))
            elif fn.unwind is not None:
                entries.append((where, where + sizes[fn.name], place(fn.unwind)))
    entries.sort(key=lambda e: e[0])
    if table_order:
        entries = table_order(entries)
    table = b"".join(struct.pack("<III", *e) for e in entries)

    sections.append((".xdata", xdata_rva, bytes(xdata), IMAGE_SCN_RDATA))
    pdata_rva = align(xdata_rva + max(len(xdata), 1), SECTION_ALIGNMENT)
    sections.append((".pdata", pdata_rva, table, IMAGE_SCN_RDATA))
    write_image(path, sections, (pdata_rva, len(table)), sections[0][1], header_slack)
    return Image(path, labels, sizes, entries)


def _encode(item, at: int, size: int, labels: dict) -> bytes:
    if isinstance(item, (bytes, bytearray)):
        return bytes(item)
    op, target = item[0], labels[item[-1]] if isinstance(item[-1], str) else item[-1]
    delta = target - (at + size)
    if op == "rip":
        return bytes(item[1]) + struct.pack("<i", delta)
    if op == "call":
        return b"\xE8" + struct.pack("<i", delta)
    if op == "jmp.near":
        return b"\xE9" + struct.pack("<i", delta)
    if op.endswith(".near"):
        return bytes([0x0F, _SHORT[op[:-5]] + 0x10]) + struct.pack("<i", delta)
    if not -128 <= delta <= 127:
        raise ValueError(f"{op} at {at:#x} cannot reach {target:#x}")
    return bytes([_SHORT[op]]) + struct.pack("<b", delta)


def work(name: str, k: int = 7, before=(), **how) -> Function:
    """A leaf that branches four ways on its argument, so a wrong path gives a wrong number.

    The first instruction is two bytes long. `<name>.inside` is the second one, which is inside the five bytes a jump over the top takes.
    """
    return Function(name, [
        *before,
        b"\x31\xC0",                                   # xor  eax, eax
        f"{name}.inside:",
        b"\x8D\x04\x4D" + struct.pack("<I", k),        # lea  eax, [rcx*2+k]
        b"\x85\xC9", ("jle", f"{name}.1"),             # test ecx, ecx
        b"\x83\xC0\x03",                               # add  eax, 3
        f"{name}.1:",
        b"\x83\xF9\x09", ("jg", f"{name}.2"),          # cmp  ecx, 9
        b"\x6B\xC0\x05",                               # imul eax, eax, 5
        f"{name}.2:",
        b"\xF6\xC1\x01", ("je", f"{name}.3"),          # test cl, 1
        b"\x83\xC0\x0B",                               # add  eax, 11
        f"{name}.3:",
        b"\x83\xC0\x11",                               # add  eax, 17
        b"\xC3",                                       # ret
    ], **how)


# What a function is called with. Every branch in `work` goes both ways over these.
ARGUMENTS = (0, 1, 2, 3, 9, 10, 11, 2**32 - 5)


# --- obfuscating it ----------------------------------------------------------

CFF, JUNK = 1, 2


class Run:
    """What one pass over one image did."""

    def __init__(self, source: Path, produced: Path | None, code: int | None, log: str,
                 seconds: float):
        self.source = source
        self.produced = produced
        self.code = code          # None when it had to be killed
        self.log = log
        self.seconds = seconds


def obfuscate(tool: Path, source: Path, mode: int, seed: int = 7, timeout: int = 60,
              beside: dict | None = None) -> Run:
    """One pass, with a time limit, over a copy of `source` in a directory of its own.

    `beside` is {name: text} for files to put next to it, which is where the tool looks for its blacklists.
    """
    where = source.parent / f"{source.stem}_m{mode}_s{seed}"
    shutil.rmtree(where, ignore_errors=True)
    where.mkdir(parents=True)
    target = where / "t.exe"
    shutil.copyfile(source, target)
    for name, text in (beside or {}).items():
        (where / name).write_text(text, encoding="utf-8")
    env = dict(os.environ, OBFUGUARD_SEED=str(seed))
    began = time.monotonic()
    # On a PE, --junk asks one question: 1 is every eligible function. --cff asks nothing.
    flag, answer = ("--cff", b"") if mode == CFF else ("--junk", b"1\n")
    try:
        r = subprocess.run([str(tool), flag, str(target)], input=answer,
                           capture_output=True, timeout=timeout, env=env, cwd=str(where))
    except subprocess.TimeoutExpired:
        return Run(target, None, None, "", time.monotonic() - began)
    log = (r.stdout + r.stderr).decode("utf-8", "replace")
    produced = where / ("t.cff.exe" if mode == CFF else "t.junk.exe")
    return Run(target, produced if produced.exists() else None, r.returncode, log,
               time.monotonic() - began)


def moved(run: Run, image: Image) -> set:
    """Names of the functions whose top is now a jump into a section the input did not have."""
    import verify_pe
    if run.produced is None:
        return set()
    before, after = verify_pe.PE(run.source), verify_pe.PE(run.produced)
    fresh = verify_pe.relocated_sections(before, after)
    out = set()
    for name in image.sizes:
        rva = image.labels[name]
        top, was = after.read_rva(rva, 5), before.read_rva(rva, 5)
        if not top or top == was or top[0] != 0xE9:
            continue
        target = rva + 5 + struct.unpack_from("<i", top, 1)[0]
        if any(s["va"] <= target < s["va"] + max(s["vsize"], s["rsize"]) for s in fresh):
            out.add(name)
    return out


def judge(run: Run, image: Image, want: set | None, says: str = "") -> list:
    """What is wrong with a pass that should have moved exactly `want`, or, if that is None, something.

    `says` is text the report has to contain, because a refusal nobody can read is not one. Every function is called before and after, moved or not: the ones left alone are the ones something else may have broken.
    """
    import verify_pe
    if run.code is None:
        return [f"still running after {run.seconds:.0f}s"]
    if run.code not in (0, 1):      # a signal on Linux, an NTSTATUS on Windows
        return [f"died, exit code {run.code:#x}"]
    if run.produced is None:
        last = (run.log.strip().splitlines() or ["(it said nothing)"])[-1]
        return [f"wrote no output at all: {last[:150]}"]
    problems = []
    got = moved(run, image)
    if want is None:
        if not got:
            problems.append("nothing was moved")
    elif got != want:
        for name in sorted(got - want):
            problems.append(f"{name} was moved and must be left alone")
        for name in sorted(want - got):
            problems.append(f"{name} was left alone and nothing is wrong with it")
    if says and says not in run.log:
        problems.append(f"the report never says {says!r}")
    # Some of these images are wrong on purpose, and what was wrong with one before is not the engine's doing.
    already = verify_pe.verify_pair(run.source, run.source).failures
    problems += [f"verify_pe: {f}" for f in
                 verify_pe.verify_pair(run.source, run.produced).failures if f not in already][:3]
    if can_run():
        rvas = {name: image.labels[name] for name in image.sizes}
        was, now = call(run.source, rvas.values()), call(run.produced, rvas.values())
        for name, rva in rvas.items():
            before, after = was[rva], now[rva]
            if isinstance(before, str):
                problems.append(f"{name} does not work before obfuscation: {before}")
            elif before != after:
                problems.append(f"{name} answered {before} and now "
                                f"{after if isinstance(after, str) else f'answers {after}'}")
    return problems


def tool_path(argv) -> Path:
    if len(argv) != 2:
        sys.exit(f"usage: {Path(argv[0]).name} path/to/ObfuGuard")
    tool = Path(argv[1]).expanduser().resolve()
    if not tool.is_file():
        sys.exit(f"{tool} is not there")
    return tool


# --- running it --------------------------------------------------------------

def can_run() -> bool:
    return platform.machine().lower() in ("x86_64", "amd64") and \
        ctypes.sizeof(ctypes.c_void_p) == 8


def call(path: Path, rvas, arguments=ARGUMENTS, timeout: int = CALL_TIMEOUT) -> dict:
    """{rva: the function's answer for each argument, or a string saying how it died}."""
    rvas = list(rvas)
    try:
        r = subprocess.run(
            [sys.executable, "-I", str(HERE / "crafted_pe.py"), str(path),
             ",".join(hex(rva) for rva in rvas)] + [str(a) for a in arguments],
            capture_output=True, text=True, timeout=timeout)
        said = "" if not r.returncode else f"died, exit code {r.returncode:#x}"
    except subprocess.TimeoutExpired:
        said = f"still running after {timeout}s"
    if not said:
        return {rva: [int(x) for x in line.split()]
                for rva, line in zip(rvas, r.stdout.splitlines())}
    if len(rvas) == 1:
        return {rvas[0]: said}
    # One of them took the process with it. Each gets a process of its own, to say which.
    return {rva: answer for one in rvas for rva, answer in call(path, [one], arguments, timeout).items()}


def _map(path: Path):
    """The image's sections at their addresses in memory that can be executed."""
    data = path.read_bytes()
    (nt,) = struct.unpack_from("<I", data, 0x3C)
    count, opt_size = struct.unpack_from("<H", data, nt + 6)[0], \
        struct.unpack_from("<H", data, nt + 20)[0]
    (size,) = struct.unpack_from("<I", data, nt + 24 + 56)
    size += SECTION_ALIGNMENT
    if os.name == "nt":
        k32 = ctypes.windll.kernel32
        k32.VirtualAlloc.restype = ctypes.c_void_p
        k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                     ctypes.c_uint32, ctypes.c_uint32]
        base = k32.VirtualAlloc(None, size, 0x3000, 0x40)   # COMMIT|RESERVE, RWX
        keep = None
    else:
        import mmap
        keep = mmap.mmap(-1, size, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        base = ctypes.addressof(ctypes.c_char.from_buffer(keep))
    for i in range(count):
        off = nt + 24 + opt_size + i * 40
        _vsize, va, rsize, praw = struct.unpack_from("<IIII", data, off + 8)
        blob = data[praw:praw + rsize]
        ctypes.memmove(base + va, blob, len(blob))
    return base, size, keep


def _child(argv) -> int:
    base, size, _keep = _map(Path(argv[0]))
    for rva in argv[1].split(","):
        target = base + int(rva, 16)
        if os.name != "nt":
            # The functions here are written to the Windows convention: argument in rcx, and 32 bytes above the return address that belong to the function called. Linux passes it in rdi and promises no such thing, so the call goes through a few instructions that provide both.
            thunk = (b"\x48\x83\xEC\x28"                               # sub  rsp, 0x28
                     b"\x48\x89\xF9"                                   # mov  rcx, rdi
                     b"\x48\xB8" + struct.pack("<Q", target) +         # mov  rax, target
                     b"\xFF\xD0"                                       # call rax
                     b"\x48\x83\xC4\x28\xC3")                          # add  rsp, 0x28 ; ret
            target = base + size - SECTION_ALIGNMENT
            ctypes.memmove(target, thunk, len(thunk))
        fn = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_uint64)(target)
        print(*[fn(int(a)) for a in argv[2:]], flush=True)
    os._exit(0)


if __name__ == "__main__":
    sys.exit(_child(sys.argv[1:]))

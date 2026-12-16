"""Shared plumbing for the benchmark suite: finding what to measure, and
reading it once it is found.

Every one of the three measurement scripts used to carry its own copy of the
discovery logic, and each copy opened the same way::

    if f.endswith(".exe") and ".cff." not in f and ".junk." not in f:

That line was written when a Windows PE was the only thing the tool could
read. The tool now has four engines across two container formats and two
architectures; the line did not move, so pointing any script at a directory of
ELF binaries wrote a CSV header, found nothing to put under it, and printed a
green tick. An empty result that announces success is worse than a crash,
because it is quotable.

Discovery here goes by the file's own first four bytes rather than by its
name. That costs one read per file and in exchange it recognises an ELF
executable with no extension, which is the normal shape of a Linux program,
and it stops treating `build_tests.ps1` and `app.log` as candidate binaries.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Iterator, Optional

import capstone

__all__ = [
    "Format",
    "Pair",
    "sniff_format",
    "find_pairs",
    "require_pairs",
    "text_section",
    "disassembler_for",
    "extra_function_addrs",
    "is_code_function",
    "load_results",
    "discard_empty",
    "add_plot_arguments",
    "restrict_to_format",
]

MAGIC_PE = b"MZ"
MAGIC_ELF = b"\x7fELF"


class Format:
    PE = "pe"
    ELF = "elf"


# main.cpp builds every output with build_output_path(), which splices the
# suffix between stem and extension -- so foo.exe becomes foo.cff.exe and
# libfoo.so becomes libfoo_cff.so. The two engines disagree only on the
# separator: the PE path passes ".cff"/".junk", the ELF path "_cff"/"_junk".
VARIANT_SUFFIXES = {
    Format.PE: ((".cff", "cff"), (".junk", "junk")),
    Format.ELF: (("_cff", "cff"), ("_junk", "junk")),
}


@dataclass(frozen=True)
class Pair:
    """One original and one obfuscated variant of it."""

    original: str
    variant: str
    kind: str          # "cff" or "junk"
    fmt: str           # Format.PE or Format.ELF


def sniff_format(path: str) -> Optional[str]:
    """PE, ELF, or None for anything that is not an executable image.

    Reads the magic rather than trusting the extension: a Linux executable
    usually has no extension at all, so an extension filter cannot see one.
    """
    try:
        with open(path, "rb") as handle:
            magic = handle.read(4)
    except OSError:
        return None
    if magic.startswith(MAGIC_ELF):
        return Format.ELF
    if magic.startswith(MAGIC_PE):
        return Format.PE
    return None


def _is_variant(stem: str, fmt: str) -> bool:
    return any(stem.endswith(suffix) for suffix, _ in VARIANT_SUFFIXES[fmt])


def find_pairs(root: str) -> Iterator[Pair]:
    """Every (original, variant) pair under `root`, both formats.

    An original is any PE or ELF image whose stem does not already end in an
    obfuscation suffix. A hand-written ELF named `foo_junk` would therefore be
    mistaken for a variant of `foo` and skipped; nothing in the corpus is
    named that way, and the alternative -- pairing by content -- costs a load
    per file to settle a case that does not arise.
    """
    for subdir, _, files in os.walk(root):
        for name in sorted(files):
            path = os.path.join(subdir, name)
            fmt = sniff_format(path)
            if fmt is None:
                continue
            stem, ext = os.path.splitext(path)
            if _is_variant(stem, fmt):
                continue
            for suffix, kind in VARIANT_SUFFIXES[fmt]:
                variant = stem + suffix + ext
                if os.path.exists(variant):
                    yield Pair(original=path, variant=variant, kind=kind, fmt=fmt)


def require_pairs(root: str) -> list[Pair]:
    """find_pairs(), but refuse to report success on an empty corpus.

    The scripts used to walk a directory, find nothing, close the CSV holding
    only its header and print a tick. Whoever ran it learned that the run had
    succeeded, which was true, and nothing about there being no data in it.
    """
    pairs = list(find_pairs(root))
    if not pairs:
        raise SystemExit(
            f"No obfuscated pairs under {os.path.abspath(root)}.\n"
            "  Expected PE   <name>.exe beside <name>.cff.exe / <name>.junk.exe,\n"
            "        or ELF  <name>     beside <name>_cff     / <name>_junk.\n"
            "  Build the corpus and run ObfuGuard over it first; a run with no\n"
            "  input produces an empty CSV, which is not a measurement."
        )
    return pairs


def discard_empty(*paths: str) -> None:
    """Delete output files a run opened but never put a row in.

    A CSV holding only its header is the artefact this suite exists to stop
    anyone quoting. Having refused the run, leaving the file behind to be
    found later would undo the refusal.
    """
    for path in paths:
        try:
            os.remove(path)
        except OSError:
            pass


def text_section(project):
    return next(
        (s for s in project.loader.main_object.sections if s.name == ".text"), None
    )


# archinfo's name for each architecture the tool can emit, mapped to the
# capstone that reads it. ELF32 and PE32 are refused by the tool itself, but a
# corpus can still hold one, and decoding 32-bit code as 64-bit silently
# produces nonsense rather than an error -- so the mapping is explicit and
# anything absent from it raises.
_CAPSTONE_BY_ARCH = {
    "AMD64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
    "X86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
    "AARCH64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
}


def disassembler_for(project) -> capstone.Cs:
    arch = project.arch.name
    if arch not in _CAPSTONE_BY_ARCH:
        raise ValueError(
            f"No disassembler configured for {arch}. Add it to _CAPSTONE_BY_ARCH "
            "rather than letting the x86-64 default decode it into noise."
        )
    cs_arch, cs_mode = _CAPSTONE_BY_ARCH[arch]
    md = capstone.Cs(cs_arch, cs_mode)
    md.skipdata = True
    md.detail = True
    return md


# A function angr's CFG did not reach is still a function, and both engines
# move bodies around, so the recovery rate differs between an original and its
# variant -- which is part of what is being measured. Finding the leftovers
# means recognising a frame setup.
_X86_PROLOGUES = (
    b"\x55\x48\x89\xe5",          # push rbp; mov rbp, rsp
    b"\x40\x55\x48\x89\xe5",      # push rbp (REX); mov rbp, rsp
)
_X86_32_PROLOGUES = (
    b"\x55\x89\xe5",              # push ebp; mov ebp, esp
)

# aarch64 has no byte-identical prologue: `stp x29, x30, [sp, #-N]!` carries a
# 7-bit immediate that varies with the frame size, so a fixed byte string would
# match one frame size and miss every other. Match the encoding instead --
# pre-indexed 64-bit STP with Rt=x29, Rt2=x30, Rn=sp -- leaving bits 21:15,
# the immediate, free.
_A64_STP_FRAME_MASK = 0xFFC07FFF
_A64_STP_FRAME_VALUE = 0xA9807BFD   # e.g. 0xA9BF7BFD = stp x29, x30, [sp, #-16]!


def extra_function_addrs(project, code: bytes, vaddr: int, known) -> set:
    """Addresses that look like a function entry and are not already known."""
    arch = project.arch.name
    found = set()

    if arch == "AARCH64":
        for offset in range(0, len(code) - 3, 4):
            word = struct.unpack_from("<I", code, offset)[0]
            if word & _A64_STP_FRAME_MASK == _A64_STP_FRAME_VALUE:
                addr = vaddr + offset
                if addr not in known:
                    found.add(addr)
        return found

    prologues = _X86_PROLOGUES if arch == "AMD64" else _X86_32_PROLOGUES
    longest = max(len(p) for p in prologues)
    for offset in range(0, len(code) - longest):
        for prologue in prologues:
            if code[offset:offset + len(prologue)] == prologue:
                addr = vaddr + offset
                if addr not in known:
                    found.add(addr)
                break
    return found


def is_code_function(project, func) -> bool:
    """True for a real function whose entry sits in executable memory.

    This used to ask whether the containing segment's *name* held ".text" or
    "CODE". cle gives a PE's sections to find_segment_containing(), so the name
    was there to read; an ELF's program headers have no names at all, so on
    Linux the test either raised or rejected every function in the binary.
    Asking whether the memory is executable is the question that was meant,
    and it is one both formats can answer.
    """
    if func.is_simprocedure or func.is_syscall:
        return False
    section = project.loader.find_section_containing(func.addr)
    if section is not None:
        return bool(section.is_executable)
    segment = project.loader.find_segment_containing(func.addr)
    return segment is not None and bool(segment.is_executable)


def load_results(csv_path: str):
    """pandas.read_csv with an error that says what to do about it.

    The CSVs are generated, not committed -- a missing one means the
    measurement has not been run yet, which a bare FileNotFoundError does not
    convey to someone who has just cloned the repository.
    """
    import pandas as pd

    if not os.path.exists(csv_path):
        raise SystemExit(
            f"{csv_path} is not here.\n"
            "  Measurements are generated, not committed. Run the matching\n"
            "  benchmark script first; benchmark/README.md lists which one\n"
            "  produces this file."
        )
    return pd.read_csv(csv_path)


def add_plot_arguments(parser, default_csv: str):
    parser.add_argument("--csv", default=default_csv,
                        help=f"results to plot (default: {default_csv})")
    parser.add_argument("--format", choices=("pe", "elf"), default=None,
                        help="which container's rows to draw; required when the "
                             "CSV holds both")
    return parser


def restrict_to_format(df, requested: Optional[str]):
    """Keep one container's rows, and refuse to pool two into one box.

    A CSV produced before the suite could read ELF has no Format column at all
    and is PE by construction. One that holds both is a different thing: a box
    drawn over the pooled rows would put a PE result and an ELF result in the
    same distribution and label it by technique, which says something about
    neither.
    """
    if "Format" not in df.columns:
        return df, "pe (inferred: no Format column)"

    present = sorted(set(df["Format"].dropna()))
    if requested is None:
        if len(present) > 1:
            raise SystemExit(
                f"This CSV holds {' and '.join(present)} rows. Pass --format to pick "
                "one.\n  Pooling them into one box would average a PE result "
                "together with an ELF\n  one and label the result by technique."
            )
        requested = present[0] if present else "pe"

    out = df[df["Format"] == requested]
    if out.empty:
        raise SystemExit(
            f"No {requested} rows in this CSV (it holds: {', '.join(present) or 'nothing'})."
        )
    return out, requested


# --------------------------------------------------------------------------
# Self-test
#
# The discovery rules decide what gets measured, so a wrong one does not raise
# -- it silently measures a smaller corpus, or none, and the CSV still looks
# like a result. That was the original defect. These checks need no binary, no
# build and no angr: they write a few magic headers into a temporary directory
# and assert what comes back.
#
#   python benchlib.py --self-test
# --------------------------------------------------------------------------

def _self_test() -> int:
    import tempfile

    failures = []

    def check(name, got, want):
        if got != want:
            failures.append(f"{name}\n    got  {got}\n    want {want}")

    pe, elf = b"MZ\x90\x00", b"\x7fELF\x02\x01\x01"

    with tempfile.TemporaryDirectory() as root:
        def put(rel, magic):
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as h:
                h.write(magic + b"padding")
            return path

        # PE, the shape the suite always understood.
        put("prog.exe", pe); put("prog.cff.exe", pe); put("prog.junk.exe", pe)
        # ELF executable: no extension at all, which an *.exe filter cannot see.
        put("tool", elf); put("tool_cff", elf); put("tool_junk", elf)
        # ELF library: the suffix goes before .so, not after.
        put("lib/libfoo.so", elf); put("lib/libfoo_junk.so", elf)
        # An ELF that happens to be named .exe still takes the ELF suffixes.
        put("odd.exe", elf); put("odd_cff.exe", elf)
        # No variant beside it, and not a binary at all.
        put("lonely.exe", pe); put("notes.txt", b"just t")

        pairs = sorted(
            (os.path.relpath(p.original, root).replace(os.sep, "/"),
             os.path.relpath(p.variant, root).replace(os.sep, "/"),
             p.kind, p.fmt)
            for p in find_pairs(root)
        )
        check("pairs found", pairs, [
            ("lib/libfoo.so", "lib/libfoo_junk.so", "junk", "elf"),
            ("odd.exe", "odd_cff.exe", "cff", "elf"),
            ("prog.exe", "prog.cff.exe", "cff", "pe"),
            ("prog.exe", "prog.junk.exe", "junk", "pe"),
            ("tool", "tool_cff", "cff", "elf"),
            ("tool", "tool_junk", "junk", "elf"),
        ])
        check("text file is not a binary", sniff_format(os.path.join(root, "notes.txt")), None)

    # An empty corpus must stop the run, not produce a header and a tick.
    with tempfile.TemporaryDirectory() as empty:
        try:
            require_pairs(empty)
            failures.append("require_pairs accepted an empty corpus")
        except SystemExit:
            pass

    # The aarch64 frame-setup mask, against encodings taken from the manual.
    # Three frame sizes, because a fixed byte string matches one and misses
    # the rest -- which is how the x86-only scan failed on aarch64.
    for word, want, what in (
        (0xA9BF7BFD, True,  "stp x29, x30, [sp, #-16]!"),
        (0xA9BC7BFD, True,  "stp x29, x30, [sp, #-64]!"),
        (0xA9BE7BFD, True,  "stp x29, x30, [sp, #-32]!"),
        (0xA9BF7FFD, False, "stp x29, x31, ... (wrong Rt2)"),
        (0xA90F7BFD, False, "stp x29, x30, [sp, #240] (no writeback)"),
        (0xD503201F, False, "nop"),
    ):
        got = (word & _A64_STP_FRAME_MASK) == _A64_STP_FRAME_VALUE
        check(f"a64 mask on {what}", got, want)

    if failures:
        print(f"benchlib self-test: {len(failures)} failure(s)")
        for f in failures:
            print("  -", f)
        return 1
    print("benchlib self-test: discovery, refusal and the aarch64 mask all hold")
    return 0


if __name__ == "__main__":
    import sys
    if "--self-test" in sys.argv:
        raise SystemExit(_self_test())
    raise SystemExit(
        "benchlib is a library for the benchmark scripts.\n"
        "  python benchlib.py --self-test   checks the discovery rules"
    )

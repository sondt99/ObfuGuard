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
    "decode",
    "arm_mode_mix",
    "extra_function_addrs",
    "is_code_function",
    "load_results",
    "discard_empty",
    "add_plot_arguments",
    "restrict_to_format",
]

MAGIC_PE = b"MZ"
MAGIC_ELF = b"\x7fELF"
MAGIC_MACHO = b"\xcf\xfa\xed\xfe"     # 64-bit little-endian, the only kind the Mach-O scripts write; a fat file is not one image


class Format:
    PE = "pe"
    ELF = "elf"
    MACHO = "macho"


# main.cpp builds every output with build_output_path(), which splices the suffix between stem and extension -- so foo.exe becomes foo.cff.exe and libfoo.so becomes libfoo_cff.so. The two engines disagree only on the separator: the PE path passes ".cff"/".junk"/".obf", the ELF path "_cff"/"_junk"/"_obf".
#
# "obf" is what the menu produces, and it is the one of the three a reader is most likely to be holding: the other two exist because the test suite asks for an engine by name. It is both engines over one image, flattened first and then injected, so it is not the sum of the other two columns and must not be read as one -- going through the flattener first costs the junk engine some of its bodies, and what is measured here is the image somebody would actually ship.
VARIANT_SUFFIXES = {
    Format.PE: ((".cff", "cff"), (".junk", "junk"), (".obf", "obf")),
    Format.ELF: (("_cff", "cff"), ("_junk", "junk"), ("_obf", "obf")),
    Format.MACHO: (("_cff", "cff"), ("_junk", "junk"), ("_obf", "obf")),
}


@dataclass(frozen=True)
class Pair:
    """One original and one obfuscated variant of it."""

    original: str
    variant: str
    kind: str          # "cff" or "junk"
    fmt: str           # one of Format


def sniff_format(path: str) -> Optional[str]:
    """PE, ELF, Mach-O, or None for anything that is not an executable image.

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
    if magic == MAGIC_MACHO:
        return Format.MACHO
    return None


# The machine each container names in its header, mapped to the same short labels _ARCH_TABLE uses. This is the cheap path: it needs no angr, so the runtime collector -- which never loads a binary, it runs one -- can record the machine too.
#
# ELF e_machine, from the ABI supplement. PE IMAGE_FILE_MACHINE, from winnt.h. A machine absent here has no engine and no suite support, and sniff_arch returns None for it rather than guessing.
_ELF_MACHINE = {
    0x03: "i386", 0x08: "mips", 0x28: "arm32", 0x3E: "x86-64", 0xB7: "aarch64",
}
_PE_MACHINE = {
    0x014C: "i386", 0x01C0: "arm32", 0x01C4: "arm32",
    0x8664: "x86-64", 0xAA64: "aarch64",
}


# Mach-O cputype, from mach/machine.h.
_MACHO_CPU = {0x01000007: "x86-64", 0x0100000C: "aarch64"}


def sniff_arch(path: str) -> Optional[str]:
    """The machine a file's own header names, or None if nothing here reads it.

    MIPS is the one case the header's machine field does not settle on its own: e_machine is 8 at both widths, and o32 and n64 are told apart by EI_CLASS. Every other machine in the table has one width.
    """
    fmt = sniff_format(path)
    if fmt is None:
        return None
    try:
        with open(path, "rb") as handle:
            head = handle.read(0x40)
    except OSError:
        return None

    if fmt == Format.MACHO:
        return _MACHO_CPU.get(struct.unpack_from("<I", head, 4)[0]) if len(head) >= 8 else None

    if fmt == Format.ELF:
        if len(head) < 20 or head[5] != 1:     # little-endian only, as the engines are
            return None
        machine = struct.unpack_from("<H", head, 18)[0]
        label = _ELF_MACHINE.get(machine)
        if label == "mips":
            return "mips64" if head[4] == 2 else "mips32"
        return label

    if len(head) < 0x40:
        return None
    pe_at = struct.unpack_from("<I", head, 0x3C)[0]
    try:
        with open(path, "rb") as handle:
            handle.seek(pe_at)
            sig = handle.read(6)
    except OSError:
        return None
    if len(sig) < 6 or sig[:4] != b"PE\0\0":
        return None
    return _PE_MACHINE.get(struct.unpack_from("<H", sig, 4)[0])


def _is_variant(stem: str, fmt: str) -> bool:
    return any(stem.endswith(suffix) for suffix, _ in VARIANT_SUFFIXES[fmt])


def find_pairs(root: str) -> Iterator[Pair]:
    """Every (original, variant) pair under `root`, all formats.

    An original is any PE, ELF or Mach-O image whose stem does not already end in an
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
            "  Expected PE   <name>.exe beside <name>.obf.exe / <name>.cff.exe / <name>.junk.exe,\n"
            "        or ELF or Mach-O  <name>  beside <name>_obf / <name>_cff / <name>_junk.\n"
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
    # Mach-O calls it __text, and an image the scripts have been over has a second one of that name in __OBFU. The linker's comes first, and it is the one both images have.
    return next(
        (s for s in project.loader.main_object.sections if s.name in (".text", "__text")), None
    )


# archinfo's name for each architecture the tool can emit, mapped to the capstone that reads it and to the short label the CSVs carry. Decoding one machine's bytes as another's silently produces nonsense rather than an error, so the mapping is explicit and anything absent from it raises.
#
# The list is the engines' list: x86-64, aarch64, i386, 32-bit ARM and MIPS at both widths all have both transforms. A corpus can hold a machine with no engine at all -- ppc64, riscv64, s390x all ship in the artifacts the mobile corpus pins -- and for those there is no variant to pair an original with, so they never reach a disassembler. Raising is still right: it means a pair was built for a machine nobody taught this suite to read.
_ARCH_TABLE = {
    "AMD64":   (capstone.CS_ARCH_X86,   capstone.CS_MODE_64,                          "x86-64"),
    "X86":     (capstone.CS_ARCH_X86,   capstone.CS_MODE_32,                          "i386"),
    "AARCH64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM,                         "aarch64"),
    "ARMEL":   (capstone.CS_ARCH_ARM,   capstone.CS_MODE_ARM,                         "arm32"),
    "ARMHF":   (capstone.CS_ARCH_ARM,   capstone.CS_MODE_ARM,                         "arm32"),
    "ARMCortexM": (capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB,                      "arm32"),
    "MIPS32":  (capstone.CS_ARCH_MIPS,  capstone.CS_MODE_MIPS32 | capstone.CS_MODE_LITTLE_ENDIAN, "mips32"),
    "MIPS64":  (capstone.CS_ARCH_MIPS,  capstone.CS_MODE_MIPS64 | capstone.CS_MODE_LITTLE_ENDIAN, "mips64"),
}

# Every short label the suite can produce, in the order a reader wants them: widest coverage first, then the junk-only machines.
ARCH_LABELS = ("x86-64", "aarch64", "i386", "arm32", "mips32", "mips64")


def arch_name(project) -> str:
    """The short label for a loaded binary's machine.

    Recorded per row for the same reason Format is: a boxplot drawn over x86-64 and aarch64 rows together is a distribution of two different machines labelled as one technique. That is a worse pooling than PE with ELF, because the instruction count, the branch density and the function recovery rate all differ by machine before any obfuscation happens.

    A big-endian MIPS image would decode as little-endian nonsense, so it is named rather than silently mapped: the engine refuses big-endian too, and for the same reason.
    """
    arch = project.arch.name
    if arch not in _ARCH_TABLE:
        raise ValueError(
            f"No architecture label configured for {arch}. Add it to _ARCH_TABLE "
            "rather than letting an unnamed machine be pooled with a named one."
        )
    if arch in ("MIPS32", "MIPS64") and project.arch.memory_endness != "Iend_LE":
        raise ValueError(
            f"{arch} big-endian is not read by this suite, and the engine refuses it too."
        )
    return _ARCH_TABLE[arch][2]


def _elf32_func_symbols(path: str) -> list[tuple[int, bool]]:
    """Every 32-bit ELF function symbol as (address, is_thumb), link-time addresses.

    Read here rather than through cle, which masks the low bit off a symbol's address -- and that bit is the whole answer. On 32-bit ARM it is how the linker records which instruction set a function is in; there is nothing else in the file that says.
    """
    try:
        with open(path, "rb") as handle:
            blob = handle.read()
    except OSError:
        return []
    if len(blob) < 52 or blob[:4] != MAGIC_ELF or blob[4] != 1 or blob[5] != 1:
        return []
    e_shoff, = struct.unpack_from("<I", blob, 32)
    e_shentsize, e_shnum = struct.unpack_from("<HH", blob, 46)
    out: list[tuple[int, bool]] = []
    for i in range(e_shnum):
        at = e_shoff + i * e_shentsize
        if at + 40 > len(blob):
            break
        sh_type, = struct.unpack_from("<I", blob, at + 4)
        if sh_type not in (2, 11):            # SHT_SYMTAB, SHT_DYNSYM
            continue
        sh_offset, sh_size, _link, _info, _align, sh_entsize = \
            struct.unpack_from("<IIIIII", blob, at + 16)
        if sh_entsize != 16:
            continue
        for off in range(sh_offset, min(sh_offset + sh_size, len(blob)) - 15, 16):
            st_value, = struct.unpack_from("<I", blob, off + 4)
            st_info = blob[off + 12]
            if (st_info & 0xF) == 2 and st_value:      # STT_FUNC
                out.append((st_value & ~1, bool(st_value & 1)))
    out.sort()
    return out


def arm_mode_mix(project) -> tuple[int, int]:
    """How many functions are Thumb and how many are ARM."""
    syms = _elf32_func_symbols(project.filename)
    thumb = sum(1 for _a, t in syms if t)
    return thumb, len(syms) - thumb


def _arm32_spans(project, vaddr: int, length: int) -> list[tuple[int, int, bool]]:
    """The code split into spans, each tagged with the instruction set it is in.

    One span per named function, plus whatever lies before the first and between two. A stripped library names very few -- these ship with .dynsym and no .symtab, so 30 KB of code can carry twenty names -- and the rest falls into gaps, which take whichever set the image mostly uses. That is a guess, but it is the right one: a library is overwhelmingly one set or the other, and the names present say which.
    """
    base = project.loader.main_object.mapped_base
    syms = [(a + base, t) for a, t in _elf32_func_symbols(project.filename)]
    inside = [(a, t) for a, t in syms if vaddr <= a < vaddr + length]
    thumb_count, arm_count = arm_mode_mix(project)
    default_thumb = thumb_count > arm_count

    bounds = sorted({vaddr} | {a for a, _t in inside} | {vaddr + length})
    mode_at = dict(inside)
    return [(start, end, mode_at.get(start, default_thumb))
            for start, end in zip(bounds, bounds[1:]) if end > start]


def decode(project, code: bytes, vaddr: int):
    """Every instruction in a block of code, in the instruction set it is actually in.

    One linear sweep with one mode is right for every machine here except 32-bit ARM, where it is wrong for the case that matters most. Android's armeabi-v7a libraries are overwhelmingly Thumb -- libsqlcipher.so is 425 Thumb functions and no ARM ones, libconscrypt_jni.so is 3,313 against 1 -- and decoding Thumb as ARM does not fail. It returns half as many instructions, each one invented, and the figures look plausible.

    So on ARM the sweep follows the symbol table: each function is decoded in the set its own low bit names, and whatever falls between named functions is decoded in whichever set the image mostly uses.
    """
    md = disassembler_for(project)
    if project.arch.name not in ("ARMEL", "ARMHF", "ARMCortexM"):
        yield from md.disasm(code, vaddr)
        return

    thumb_md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    thumb_md.skipdata = True
    thumb_md.detail = True

    for start, end, use_thumb in _arm32_spans(project, vaddr, len(code)):
        chunk = code[start - vaddr:end - vaddr]
        yield from (thumb_md if use_thumb else md).disasm(chunk, start)


def disassembler_for(project) -> capstone.Cs:
    arch = project.arch.name
    if arch not in _ARCH_TABLE:
        raise ValueError(
            f"No disassembler configured for {arch}. Add it to _ARCH_TABLE "
            "rather than letting the x86-64 default decode it into noise."
        )
    cs_arch, cs_mode, _label = _ARCH_TABLE[arch]
    md = capstone.Cs(cs_arch, cs_mode)
    md.skipdata = True
    md.detail = True
    return md


# A function angr's CFG did not reach is still a function, and both engines move bodies around, so the recovery rate differs between an original and its variant -- which is part of what is being measured. Finding the leftovers means recognising a frame setup.
_X86_PROLOGUES = (
    b"\x55\x48\x89\xe5",          # push rbp; mov rbp, rsp
    b"\x40\x55\x48\x89\xe5",      # push rbp (REX); mov rbp, rsp
)
_X86_32_PROLOGUES = (
    b"\x55\x89\xe5",              # push ebp; mov ebp, esp
)

# aarch64 has no byte-identical prologue: `stp x29, x30, [sp, #-N]!` carries a 7-bit immediate that varies with the frame size, so a fixed byte string would match one frame size and miss every other. Match the encoding instead -- pre-indexed 64-bit STP with Rt=x29, Rt2=x30, Rn=sp -- leaving bits 21:15, the immediate, free.
_A64_STP_FRAME_MASK = 0xFFC07FFF
_A64_STP_FRAME_VALUE = 0xA9807BFD   # e.g. 0xA9BF7BFD = stp x29, x30, [sp, #-16]!

# 32-bit ARM stores the link register on the way in, and the register list is a bitmask, so the immediate that varies is the list itself. Match the opcode and the LR bit and leave the rest free. The ARM form is a word; the Thumb form is a halfword, and because an image mixes the two the scan steps by two and tries both -- a word-aligned ARM prologue is also found by the halfword step, and a Thumb one at an odd halfword is not missed.
_A32_PUSH_LR_MASK = 0xFFFFC000
_A32_PUSH_LR_VALUE = 0xE92D4000     # push {..., lr}
_T16_PUSH_LR_MASK = 0xFF00
_T16_PUSH_LR_VALUE = 0xB500         # push {..., lr}
_T32_PUSH_LR = (0xE92D, 0x4000)     # push.w {..., lr}: mask the second halfword's LR bit

# MIPS opens a frame by moving the stack pointer down, and the immediate is the frame size. `addiu $sp, $sp, -N` at o32 and `daddiu $sp, $sp, -N` at n64; the sign bit of the immediate is what separates a prologue from the epilogue that undoes it.
_MIPS_SP_ADJUST = {0x27BD, 0x67BD}  # addiu / daddiu, both with rs = rt = $sp


def _arm32_entries_in(code: bytes, vaddr: int, thumb: bool, known) -> set:
    """Frame setups in one span, matched in the instruction set that span is in."""
    found = set()
    if thumb:
        for offset in range(0, len(code) - 3, 2):
            half = struct.unpack_from("<H", code, offset)[0]
            hit = half & _T16_PUSH_LR_MASK == _T16_PUSH_LR_VALUE
            if not hit and half == _T32_PUSH_LR[0]:
                hit = bool(struct.unpack_from("<H", code, offset + 2)[0] & _T32_PUSH_LR[1])
            if hit and vaddr + offset not in known:
                found.add(vaddr + offset)
        return found
    for offset in range(-vaddr % 4, len(code) - 3, 4):
        word = struct.unpack_from("<I", code, offset)[0]
        if word & _A32_PUSH_LR_MASK == _A32_PUSH_LR_VALUE and vaddr + offset not in known:
            found.add(vaddr + offset)
    return found


def _arm32_entries(project, code: bytes, vaddr: int, known) -> set:
    """Frame setups in a 32-bit ARM image, each span scanned in its own instruction set.

    Trying both patterns everywhere is wrong by construction, whatever the hit rate looks like: a Thumb `push {..., lr}` is the halfword 0xB5xx, and that pattern sits inside perfectly ordinary ARM words. Scanning an all-ARM library both ways returned 169 candidates where scanning it as ARM alone returns 105, and the 64 extra cannot be function entries because nothing in that region is decoded as Thumb.

    What the remaining candidates are is not something this can settle. These libraries are stripped -- 20 exported functions for 30 KB of code -- so a candidate that matches no symbol is as likely to be a static function angr missed, which is the whole reason this scan exists, as it is to be a false match. The count is evidence, not ground truth, and it is reported as a recovery rate rather than a function count for that reason.
    """
    found = set()
    for start, end, thumb in _arm32_spans(project, vaddr, len(code)):
        chunk = code[start - vaddr:end - vaddr]
        found |= _arm32_entries_in(chunk, start, thumb, known)
    return found


def _mips_entries(code: bytes, vaddr: int, known) -> set:
    found = set()
    for offset in range(0, len(code) - 3, 4):
        word = struct.unpack_from("<I", code, offset)[0]
        if (word >> 16) in _MIPS_SP_ADJUST and (word & 0x8000):
            if vaddr + offset not in known:
                found.add(vaddr + offset)
    return found


def extra_function_addrs(project, code: bytes, vaddr: int, known) -> set:
    """Addresses that look like a function entry and are not already known.

    Every machine needs its own answer. Running the x86 byte scan over aarch64 or MIPS does not fail, it reports a number -- the rate at which four fixed bytes happen to appear in unrelated code -- and that number goes into the same column as a real recovery rate.
    """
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

    if arch in ("ARMEL", "ARMHF", "ARMCortexM"):
        return _arm32_entries(project, code, vaddr, known)

    if arch in ("MIPS32", "MIPS64"):
        return _mips_entries(code, vaddr, known)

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
    parser.add_argument("--format", choices=("pe", "elf", "macho"), default=None,
                        help="which container's rows to draw; required when the "
                             "CSV holds both")
    parser.add_argument("--arch", choices=ARCH_LABELS, default=None,
                        help="which machine's rows to draw; required when the "
                             "CSV holds more than one")
    return parser


def restrict_to_arch(df, requested: Optional[str]):
    """Keep one machine's rows, and refuse to pool two into one box.

    The same rule as restrict_to_format and for a stronger reason. Two containers of the same machine at least measure the same instruction set; two machines do not. An aarch64 function is a fixed four bytes per instruction and an x86-64 one is not, so instruction counts, branch density and the fraction of functions angr recovers all differ before any obfuscation happens. A box drawn over both is a distribution of that difference, labelled as a technique.

    A CSV written before the suite recorded Arch has no such column. Those rows are x86-64 and aarch64 pooled together, which is exactly what this refuses, so they are passed through with the gap named rather than silently relabelled.
    """
    if "Arch" not in df.columns:
        return df, "machine not recorded"

    present = sorted(set(df["Arch"].dropna()))
    if requested is None:
        if len(present) > 1:
            raise SystemExit(
                f"This CSV holds {', '.join(present)} rows. Pass --arch to pick one.\n"
                "  Pooling them into one box would put two instruction sets in the\n"
                "  same distribution and label the result by technique."
            )
        requested = present[0] if present else "x86-64"

    out = df[df["Arch"] == requested]
    if out.empty:
        raise SystemExit(
            f"No {requested} rows in this CSV (it holds: {', '.join(present) or 'nothing'})."
        )
    return out, requested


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


# -------------------------------------------------------------------------- Self-test
#
# The discovery rules decide what gets measured, so a wrong one does not raise -- it silently measures a smaller corpus, or none, and the CSV still looks like a result. That was the original defect. These checks need no binary, no build and no angr: they write a few magic headers into a temporary directory and assert what comes back.
#
# python benchlib.py --self-test --------------------------------------------------------------------------

def _self_test() -> int:
    import tempfile

    failures = []

    def check(name, got, want):
        if got != want:
            failures.append(f"{name}\n    got  {got}\n    want {want}")

    pe, elf, macho = b"MZ\x90\x00", b"\x7fELF\x02\x01\x01", MAGIC_MACHO + struct.pack("<I", 0x0100000C)

    with tempfile.TemporaryDirectory() as root:
        def put(rel, magic):
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as h:
                h.write(magic + b"padding")
            return path

        # PE, the shape the suite always understood, plus the combined output the menu now writes.
        put("prog.exe", pe); put("prog.cff.exe", pe); put("prog.junk.exe", pe); put("prog.obf.exe", pe)
        # ELF executable: no extension at all, which an *.exe filter cannot see.
        put("tool", elf); put("tool_cff", elf); put("tool_junk", elf); put("tool_obf", elf)
        # ELF library: the suffix goes before .so, not after.
        put("lib/libfoo.so", elf); put("lib/libfoo_junk.so", elf)
        # An ELF that happens to be named .exe still takes the ELF suffixes.
        put("odd.exe", elf); put("odd_cff.exe", elf)
        # Mach-O takes the ELF suffixes, before .dylib as before .so.
        put("lib/libbar.dylib", macho); put("lib/libbar_obf.dylib", macho)
        # No variant beside it, and not a binary at all.
        put("lonely.exe", pe); put("notes.txt", b"just t")

        pairs = sorted(
            (os.path.relpath(p.original, root).replace(os.sep, "/"),
             os.path.relpath(p.variant, root).replace(os.sep, "/"),
             p.kind, p.fmt)
            for p in find_pairs(root)
        )
        check("pairs found", pairs, [
            ("lib/libbar.dylib", "lib/libbar_obf.dylib", "obf", "macho"),
            ("lib/libfoo.so", "lib/libfoo_junk.so", "junk", "elf"),
            ("odd.exe", "odd_cff.exe", "cff", "elf"),
            ("prog.exe", "prog.cff.exe", "cff", "pe"),
            ("prog.exe", "prog.junk.exe", "junk", "pe"),
            ("prog.exe", "prog.obf.exe", "obf", "pe"),
            ("tool", "tool_cff", "cff", "elf"),
            ("tool", "tool_junk", "junk", "elf"),
            ("tool", "tool_obf", "obf", "elf"),
        ])
        # The combined output is itself an obfuscated image, so it must never be taken for an original and paired with anything. Miss this and prog.obf.exe acquires variants of its own, and the corpus grows rows that compare obfuscated code against obfuscated code.
        check("a combined output is not an original",
              [p for p in pairs if p[0].endswith(("obf", "obf.exe"))], [])
        check("sniff_arch on a Mach-O", sniff_arch(os.path.join(root, "lib/libbar.dylib")), "aarch64")
        check("text file is not a binary", sniff_format(os.path.join(root, "notes.txt")), None)

    # An empty corpus must stop the run, not produce a header and a tick.
    with tempfile.TemporaryDirectory() as empty:
        try:
            require_pairs(empty)
            failures.append("require_pairs accepted an empty corpus")
        except SystemExit:
            pass

    # The aarch64 frame-setup mask, against encodings taken from the manual. Three frame sizes, because a fixed byte string matches one and misses the rest -- which is how the x86-only scan failed on aarch64.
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

    # The two tables that name a machine have to name the same set. One is keyed by archinfo's name and feeds capstone; the other is keyed by the number in the file's own header and feeds the collectors that never load a binary. A label in one and not the other means a row says a machine the plotter's --arch cannot select.
    from_table = {label for _a, _m, label in _ARCH_TABLE.values()}
    from_header = set(_ELF_MACHINE.values()) - {"mips"} | {"mips32", "mips64"}
    from_header |= set(_PE_MACHINE.values())
    check("every machine the disassembler reads has a header entry",
          sorted(from_table - from_header), [])
    check("every machine a header names can be disassembled",
          sorted(from_header - from_table), [])
    check("ARCH_LABELS lists exactly those", sorted(ARCH_LABELS), sorted(from_table))

    # sniff_arch against real headers, built byte by byte. e_machine alone does not settle MIPS: 8 is both widths, and EI_CLASS is what separates them.
    def elf_header(cls, machine, little=1):
        h = bytearray(b"\x7fELF" + bytes([cls, little, 1]) + b"\0" * 9)
        h += struct.pack("<HH", 3, machine)
        return bytes(h) + b"\0" * 32

    with tempfile.TemporaryDirectory() as root:
        def put_raw(name, blob):
            path = os.path.join(root, name)
            with open(path, "wb") as h:
                h.write(blob)
            return path

        for name, blob, want in (
            ("a64", elf_header(2, 0xB7), "aarch64"),
            ("x64", elf_header(2, 0x3E), "x86-64"),
            ("i386", elf_header(1, 0x03), "i386"),
            ("arm", elf_header(1, 0x28), "arm32"),
            ("mips32", elf_header(1, 0x08), "mips32"),
            ("mips64", elf_header(2, 0x08), "mips64"),
            ("ppc64", elf_header(2, 0x15), None),
            ("mips-be", elf_header(1, 0x08, little=2), None),
        ):
            check(f"sniff_arch on {name}", sniff_arch(put_raw(name, blob)), want)

        # A PE names its machine at the signature, which the e_lfanew at 0x3C points to.
        pe_blob = bytearray(b"MZ" + b"\0" * 0x3E)
        struct.pack_into("<I", pe_blob, 0x3C, 0x40)
        pe_blob += b"PE\0\0" + struct.pack("<H", 0x8664)
        check("sniff_arch on a PE", sniff_arch(put_raw("win.exe", bytes(pe_blob))), "x86-64")

    # The Thumb bit, which decides which instruction set a 32-bit ARM function is read in. Getting it wrong does not fail: libsqlcipher.so for armeabi-v7a is 425 Thumb functions and no ARM ones, and reading it as ARM returns 381,935 instructions where there are 739,764, every one of them invented.
    with tempfile.TemporaryDirectory() as root:
        def arm_elf_with_symbols(entries):
            """A minimal ELF32 ARM image carrying one SHT_SYMTAB of (value, is_func)."""
            syms = b"\0" * 16
            for value, is_func in entries:
                syms += struct.pack("<IIIBBH", 0, value, 4, 2 if is_func else 1, 0, 1)
            sym_off = 52 + 40
            head = bytearray(b"\x7fELF\x01\x01\x01" + b"\0" * 9)
            head += struct.pack("<HHIIIIIHHHHHH", 3, 40, 1, 0, 0, 52, 0, 52, 0, 0, 40, 1, 0)
            sh = struct.pack("<IIIIIIIIII", 0, 2, 0, 0, sym_off, len(syms), 0, 0, 4, 16)
            return bytes(head) + sh + syms

        blob = arm_elf_with_symbols([(0x1001, True), (0x2000, True),
                                     (0x3001, True), (0x4000, False)])
        path = os.path.join(root, "armsyms.so")
        with open(path, "wb") as h:
            h.write(blob)
        got = _elf32_func_symbols(path)
        check("function symbols, with the Thumb bit read off the address",
              got, [(0x1000, True), (0x2000, False), (0x3000, True)])
        check("a non-function symbol is not one", [a for a, _t in got], [0x1000, 0x2000, 0x3000])

    # The 32-bit ARM and MIPS entry scans, against encodings taken from the manuals.
    # push.w is two halfwords in order, 0xE92D then the register list; packing it as one little-endian word reverses them, which is how the first version of this check looked right and tested nothing.
    check("thumb span finds push {r4-r7, lr} and push.w {..., lr}",
          sorted(_arm32_entries_in(struct.pack("<HHHHH", 0xB5F0, 0xBF00, 0xE92D, 0x4800, 0),
                                   0x1000, True, set())),
          [0x1000, 0x1004])
    check("thumb span ignores a nop and a pop",
          sorted(_arm32_entries_in(struct.pack("<HH", 0xBF00, 0xBD10), 0x1000, True, set())), [])
    check("arm span finds push {r11, lr}",
          sorted(_arm32_entries_in(struct.pack("<II", 0xE92D4800, 0xE1A00000),
                                   0x1000, False, set())),
          [0x1000])
    # The reason the scan is split by span at all: a Thumb push is the halfword 0xB5xx, and that sits inside ordinary ARM words. 0xB5F0E1A0 is not an ARM push and its upper halfword is one in Thumb, so the two spans must disagree about it.
    hidden = struct.pack("<II", 0xB5F0E1A0, 0)
    check("arm span does not match a thumb push hiding in an arm word",
          sorted(_arm32_entries_in(hidden, 0x1000, False, set())), [])
    check("thumb span does match that same halfword",
          sorted(_arm32_entries_in(hidden, 0x1000, True, set())), [0x1002])
    check("mips finds addiu $sp and daddiu $sp going down",
          sorted(_mips_entries(struct.pack("<II", 0x27BDFFE0, 0x67BDFF80), 0x2000, set())),
          [0x2000, 0x2004])
    check("mips ignores the epilogue that undoes it",
          sorted(_mips_entries(struct.pack("<I", 0x27BD0020), 0x2000, set())), [])

    if failures:
        print(f"benchlib self-test: {len(failures)} failure(s)")
        for f in failures:
            print("  -", f)
        return 1
    print("benchlib self-test: discovery, refusal, the machine tables, the Thumb bit and every entry scan all hold")
    return 0


if __name__ == "__main__":
    import sys
    if "--self-test" in sys.argv:
        raise SystemExit(_self_test())
    raise SystemExit(
        "benchlib is a library for the benchmark scripts.\n"
        "  python benchlib.py --self-test   checks the discovery rules"
    )

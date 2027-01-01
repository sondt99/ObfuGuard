#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Measure what an engine costs and what it buys, as a percentage, over a corpus.

Both engines leave the original code where it was and put what they add in a section of their own, .text.cold or .text.unlikely, so the two images can be measured the same way: decode every executable section of each, count the same five things, and compare. Nothing here depends on reaching code from an entry point, which an indirect dispatch would hide, and nothing depends on symbol sizes, which neither engine updates.

    file bytes          what the image costs on disk, padding included
    executable bytes    the bytes of every SHF_EXECINSTR section
    instructions        what those bytes decode to
    basic blocks        a block begins at a branch target or after a branch
    cyclomatic          decision points plus one for each function, which is McCabe's
                        number summed over the image; the function count is the same in
                        both images because neither engine adds or removes a symbol, so
                        the difference is entirely in the decisions

A percentage is reported per image, and the corpus is summarised by the median and the quartiles rather than the mean, because one enormous library would otherwise speak for all of them. The sign test says whether the direction is an accident: it asks how often a coin would land the same way as many times running.

    python3 measure_growth.py --tool ./ObfuGuard --engine junk lib/*.so
    python3 measure_growth.py --pairs before.so after.so
"""

from __future__ import annotations

import argparse
import bisect
import math
import shutil
import statistics
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

try:
    import capstone
except ImportError:
    print("capstone is needed: pip install capstone")
    raise SystemExit(2)

from elftools.elf.elffile import ELFFile
from elftools.elf.constants import SH_FLAGS
from elftools.elf.sections import SymbolTableSection

# What capstone has to be told, per e_machine, as (arch, 64-bit mode, 32-bit mode).
MACHINES = {
    "EM_X86_64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64, capstone.CS_MODE_32),
    "EM_386": (capstone.CS_ARCH_X86, capstone.CS_MODE_64, capstone.CS_MODE_32),
    "EM_AARCH64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM, capstone.CS_MODE_ARM),
    "EM_ARM": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM, capstone.CS_MODE_ARM),
}


@dataclass
class Counts:
    file_bytes: int = 0
    exec_bytes: int = 0
    instructions: int = 0
    blocks: int = 0
    cyclomatic: int = 0

    def as_row(self) -> tuple[int, ...]:
        return (self.file_bytes, self.exec_bytes, self.instructions, self.blocks,
                self.cyclomatic)


FIELDS = ("file bytes", "executable bytes", "instructions", "basic blocks", "cyclomatic")
HEADINGS = ("file", "exec bytes", "instructions", "blocks", "cyclomatic")


def arm_regions(elf: ELFFile) -> list[tuple[int, str]]:
    """Where ARM changes instruction set, from the mapping symbols, sorted by address.

    On 32-bit ARM the only thing that says whether bytes are ARM, Thumb or a literal pool is a $a, $t or $d symbol in front of them. Decoding a Thumb body as ARM would count instructions that are not there, so a sweep that ignores these is not measuring the same thing twice.
    """
    marks: list[tuple[int, str]] = []
    for sec in elf.iter_sections():
        if not isinstance(sec, SymbolTableSection):
            continue
        for sym in sec.iter_symbols():
            if sym.name in ("$a", "$t", "$d"):
                marks.append((sym["st_value"] & ~1, sym.name))
    marks.sort()
    return marks


def function_count(elf: ELFFile) -> int:
    names = set()
    for sec in elf.iter_sections():
        if not isinstance(sec, SymbolTableSection):
            continue
        for sym in sec.iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] and sym.name:
                names.add(sym.name)
    return len(names)


def decoders(elf: ELFFile):
    machine = elf.header["e_machine"]
    if machine not in MACHINES:
        return None
    arch, wide, narrow = MACHINES[machine]
    mode = wide if elf.elfclass == 64 else narrow
    made = {}
    for key, m in (("arm", mode), ("thumb", capstone.CS_MODE_THUMB)):
        if key == "thumb" and arch != capstone.CS_ARCH_ARM:
            continue
        md = capstone.Cs(arch, m)
        md.detail = True
        made[key] = md
    return made


KINDS = {capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL, capstone.CS_GRP_RET,
         capstone.CS_GRP_IRET, capstone.CS_GRP_BRANCH_RELATIVE}


# How much is handed to capstone at a time. Its disasm() is a generator in Python and is not one underneath: cs_disasm decodes the whole buffer into one array before the first instruction comes back, so a section given whole costs an allocation the size of the section times the size of a decoded instruction. A 17-million-instruction library asked for 35 GB that way and was killed for it; in windows it asks for a few megabytes and takes the same time.
WINDOW = 1 << 18
# Enough to finish an instruction that begins in the last bytes of a window.
OVERLAP = 16


def walk(md, data: bytes, base: int, step: int):
    """Decode a run of bytes, yielding each instruction and what it does to control flow.

    Capstone stops at the first byte it cannot read, and an executable section has such bytes in it: alignment padding, a jump table, the constant pool an ARM function keeps among its own instructions. Stopping there would count only as far as the first one, and the two images being compared do not have them in the same places, so the shortfall would differ between them and the difference would be read as growth. Decoding resumes at the next aligned byte instead.
    """
    at = 0
    size = len(data)
    while at < size:
        edge = min(size, at + WINDOW)
        window = bytes(data[at:min(size, edge + OVERLAP)])
        count = 0
        for ins in md.disasm(window, base + at):
            here = ins.address - base
            if here >= edge:
                break
            count += 1
            yield ins, set(ins.groups) & KINDS
            at = here + ins.size
        if at >= edge:
            continue
        if count == 0:
            at += step
        else:
            at += step - (at % step) if at % step else step


def measure(path: Path) -> Counts | None:
    with path.open("rb") as fh:
        elf = ELFFile(fh)
        mds = decoders(elf)
        if mds is None:
            return None
        is_arm32 = elf.header["e_machine"] == "EM_ARM"
        marks = arm_regions(elf) if is_arm32 else []

        counts = Counts(file_bytes=path.stat().st_size)
        # One byte per byte of executable code, rather than a set of addresses. A set holding every block boundary of a 50 MB library wants gigabytes and is killed for it; this wants what the code itself does, and the lookup is a bisect over a handful of sections.
        spans: list[tuple[int, int, bytearray]] = []
        for sec in elf.iter_sections():
            if sec["sh_flags"] & SH_FLAGS.SHF_EXECINSTR and sec["sh_type"] != "SHT_NOBITS":
                spans.append((sec["sh_addr"], sec["sh_size"], bytearray(sec["sh_size"])))
        spans.sort()
        starts = [s for s, _, _ in spans]

        def mark(addr: int) -> None:
            """Note that a block begins here, if here is executable code at all."""
            i = bisect.bisect_right(starts, addr) - 1
            if i < 0:
                return
            at, size, bits = spans[i]
            if addr - at < size:
                bits[addr - at] = 1

        decisions = 0
        instructions = 0

        for sec in elf.iter_sections():
            if not sec["sh_flags"] & SH_FLAGS.SHF_EXECINSTR or sec["sh_type"] == "SHT_NOBITS":
                continue
            data = sec.data()
            start = sec["sh_addr"]
            counts.exec_bytes += len(data)
            # A 32-bit ARM section is decoded one mapping run at a time; everything else is one run in one mode.
            runs: list[tuple[int, int, str]] = []
            if is_arm32:
                inside = [(a, k) for a, k in marks if start <= a < start + len(data)]
                if not inside or inside[0][0] != start:
                    inside.insert(0, (start, "$a"))
                for i, (at, kind) in enumerate(inside):
                    stop = inside[i + 1][0] if i + 1 < len(inside) else start + len(data)
                    if kind != "$d" and stop > at:
                        runs.append((at, stop, "thumb" if kind == "$t" else "arm"))
            else:
                runs.append((start, start + len(data), "arm"))

            # How far to step over a byte that will not decode: one for x86, whose instructions are any length, and otherwise the width of the instruction set.
            machine = elf.header["e_machine"]
            widths = {"EM_X86_64": 1, "EM_386": 1, "EM_AARCH64": 4, "EM_ARM": 4}
            for at, stop, how in runs:
                md = mds[how]
                step = 2 if how == "thumb" else widths[machine]
                chunk = data[at - start:stop - start]
                mark(at)
                for ins, kind in walk(md, chunk, at, step):
                    instructions += 1
                    if not kind or kind == {capstone.CS_GRP_CALL}:
                        continue
                    after = ins.address + ins.size
                    if capstone.CS_GRP_RET in kind or capstone.CS_GRP_IRET in kind:
                        mark(after)
                        continue
                    mark(after)
                    op = ins.operands[-1] if ins.operands else None
                    direct = op is not None and op.type in (capstone.CS_OP_IMM,)
                    if direct:
                        mark(op.imm)
                    # A conditional branch decides something; so does a branch whose destination is computed, which is how a switch and a flattened dispatcher both land.
                    if not direct or _is_conditional(ins):
                        decisions += 1

        counts.instructions = instructions
        counts.blocks = sum(sum(bits) for _, _, bits in spans)
        counts.cyclomatic = decisions + function_count(elf)
        return counts


def _is_conditional(ins) -> bool:
    m = ins.mnemonic
    if m.startswith(("j", "b.", "cb", "tb")) and m not in ("jmp",):
        return True
    return m.startswith("b") and len(m) > 1 and m not in ("bl", "bx", "blx", "br", "blr")


def obfuscate(tool: Path, src: Path, workdir: Path, engine: str) -> Path | None:
    staged = workdir / src.name
    shutil.copy2(src, staged)
    staged.chmod(0o755)
    option = "--junk" if engine == "junk" else "--cff"
    subprocess.run([str(tool), option, str(staged)], input="", capture_output=True, text=True,
                   timeout=1800, cwd=str(tool.parent))
    out = staged.with_name(staged.stem + f"_{engine}" + staged.suffix)
    return out if out.is_file() else None


def one(job: tuple[str, str, str]) -> tuple[str, Counts, Counts] | None:
    """Put one image through the engine and measure both, in a worker of its own.

    The worker runs a copy of the tool rather than the tool, because the tool is run from the directory it sits in and several at once in one directory is a question about the tool that this is not the place to ask.
    """
    raw, engine, tooldir = job
    src = Path(raw).resolve()
    tool = Path(tooldir) / "ObfuGuard"
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        out = obfuscate(tool, src, workdir, engine)
        if out is None:
            return None
        before, after = measure(workdir / src.name), measure(out)
    if before is None or after is None or not before.exec_bytes:
        return None
    return src.name, before, after


def tool_copies(tool: Path, how_many: int, into: Path) -> list[str]:
    """One directory per worker, each holding the tool and whatever sits beside it."""
    made = []
    for i in range(how_many):
        d = into / f"tool{i}"
        d.mkdir(parents=True, exist_ok=True)
        shutil.copy2(tool, d / "ObfuGuard")
        (d / "ObfuGuard").chmod(0o755)
        made.append(str(d))
    return made


def sign_test(changes: list[float]) -> float:
    """How likely a coin is to land the same way at least this often, both directions counted."""
    up = sum(1 for c in changes if c > 0)
    down = sum(1 for c in changes if c < 0)
    n = up + down
    if n == 0:
        return 1.0
    k = max(up, down)
    tail = sum(math.comb(n, i) for i in range(k, n + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def summarise(name: str, changes: list[float]) -> str:
    changes = sorted(changes)
    q = statistics.quantiles(changes, n=4) if len(changes) >= 4 else [float("nan")] * 3
    p = sign_test(changes)
    said = "p < 0.001" if p < 0.001 else f"p = {p:.3f}"
    return (f"  {name:<18} median {changes[len(changes) // 2]:+8.1f}%   "
            f"quartiles {q[0]:+7.1f}% to {q[2]:+7.1f}%   "
            f"range {changes[0]:+8.1f}% to {changes[-1]:+8.1f}%   {said}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binaries", nargs="*", help="images to put through the engine")
    ap.add_argument("--tool", type=Path)
    ap.add_argument("--engine", choices=("junk", "cff"), default="junk")
    ap.add_argument("--pairs", nargs=2, metavar=("BEFORE", "AFTER"),
                    help="measure two images that already exist, no engine run")
    ap.add_argument("--quiet", action="store_true", help="the summary only")
    ap.add_argument("--jobs", type=int, default=1,
                    help="images to measure at once; the whole corpus is many hours at one")
    args = ap.parse_args()

    columns: dict[str, list[float]] = {f: [] for f in FIELDS}
    seen = 0

    def record(name: str, a: Counts, b: Counts) -> None:
        """Take one pair, and print its row before the next one starts.

        A corpus of a few hundred libraries takes long enough that a run holding every row until the end looks like a run that has hung, and a run cut short would have nothing to show for the images it did get through.
        """
        nonlocal seen
        seen += 1
        pcts = []
        for field, x, y in zip(FIELDS, a.as_row(), b.as_row()):
            pct = 100.0 * (y - x) / x if x else 0.0
            columns[field].append(pct)
            pcts.append(pct)
        if not args.quiet:
            print(f"{name[:34]:<34} " + "  ".join(f"{v:+11.1f}%" for v in pcts), flush=True)

    if not args.quiet:
        print(f"{'image':<34} " + "  ".join(f"{h:>12}" for h in HEADINGS), flush=True)

    if args.pairs:
        before, after = (Path(p) for p in args.pairs)
        a, b = measure(before), measure(after)
        if a is None or b is None:
            print("one of the two is a machine this cannot decode")
            return 2
        record(before.name, a, b)
    else:
        if not args.tool or not args.binaries:
            ap.error("give --tool and some binaries, or --pairs")
        tool = args.tool.resolve()
        workers = max(1, args.jobs)
        with tempfile.TemporaryDirectory() as tmp:
            dirs = tool_copies(tool, workers, Path(tmp))
            # Largest first, because the corpus has libraries of 80 MB and of 20 KB in it and starting a long one last leaves every other worker idle until it is done.
            order = sorted(args.binaries, key=lambda b: -Path(b).stat().st_size)
            jobs = [(raw, args.engine, dirs[i % workers]) for i, raw in enumerate(order)]
            if workers == 1:
                for job in jobs:
                    got = one(job)
                    if got:
                        record(*got)
            else:
                with ProcessPoolExecutor(max_workers=workers) as pool:
                    for done in as_completed([pool.submit(one, j) for j in jobs]):
                        got = done.result()
                        if got:
                            record(*got)

    if not seen:
        print("nothing was measured")
        return 1

    print(f"\n{seen} image(s), each measured before and against itself after.")
    for field in FIELDS:
        print(summarise(field, columns[field]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

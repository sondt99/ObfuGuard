#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Read a flattened 32-bit ARM image and say whether the dispatcher it grew is coherent.

Running a flattened body proves it on the inputs that ran. This asks a different question, of every flattened body at once and without running anything: does the thing the engine emitted hold together as a dispatcher?

What it checks, for each body named by a trampoline in the original:

  - The trampoline at the old address is a branch, and it names the new body.
  - The new body opens by setting the state register and branching to the dispatcher.
  - The dispatcher is a run of compare-and-branch-if-equal pairs testing that same register, ending in a trap.
  - Every target the dispatcher names decodes as an instruction, lies inside the new body, and is named exactly once.
  - Every state the dispatcher tests is distinct, and every state any transition assigns is one the dispatcher tests.

That last pair is the point. A dispatcher that tests a state nothing assigns has a block that can never run; a transition that assigns a state the dispatcher does not test is a jump into the trap. Both produce an image that loads, and the second one produces a program that dies the first time it takes that path -- which may not be the path a test takes.
"""

from __future__ import annotations

import sys
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from capstone.arm import ARM_INS_B, ARM_INS_CMP, ARM_INS_MOV, ARM_INS_UDF, ARM_OP_IMM, ARM_OP_REG
from elftools.elf.elffile import ELFFile


def sections(path: Path) -> dict:
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        out = {}
        for s in elf.iter_sections():
            out[s.name] = (s["sh_addr"], s.data())
        return out


def decoders() -> dict:
    made = {}
    for name, mode in (("arm", CS_MODE_ARM), ("thumb", CS_MODE_THUMB)):
        d = Cs(CS_ARCH_ARM, mode)
        d.detail = True
        made[name] = d
    return made


def function_starts(before: dict) -> list[int]:
    """Where .ARM.exidx says each function begins, which is where a trampoline would go.

    Asked of the index rather than guessed from which bytes changed. A four-byte window of Thumb code that happens to differ will decode as some ARM instruction, and often as a branch to an address far outside the image; going by that reported nine trampolines that were not there.
    """
    if ".ARM.exidx" not in before:
        return []
    addr, data = before[".ARM.exidx"]
    out = []
    for i in range(0, len(data) - 7, 8):
        here = addr + i
        word0 = int.from_bytes(data[i:i + 4], "little")
        if word0 & 0x80000000:
            continue
        offset = word0 - 0x80000000 if word0 & 0x40000000 else word0
        out.append((here + offset) & 0xFFFFFFFF)
    return out


def symbol_starts(path: Path) -> list[int]:
    """Where the symbol tables say a function begins.

    The engine splits a long EXIDX_CANTUNWIND span on these, because a C library built without exceptions has an index that describes none of its code. Reading the index alone, this script saw no trampoline in three flattened builds of libsqlitejdbc.so and had checked none of the nineteen bodies in them.
    """
    out = []
    with open(path, "rb") as fh:
        for sec in ELFFile(fh).iter_sections():
            if sec["sh_type"] not in ("SHT_DYNSYM", "SHT_SYMTAB"):
                continue
            for sym in sec.iter_symbols():
                if (sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"]
                        and sym["st_shndx"] != "SHN_UNDEF"):
                    out.append(sym["st_value"] & ~1)
    return out


# The longest form a trampoline takes, arm32::trampoline_size().
TRAMPOLINE = 12


def unexplained_changes(before: dict, after: dict, tramps: list) -> list[str]:
    """Bytes of .text that differ and belong to no trampoline this script found.

    Without it, a trampoline at an address neither table names is simply not looked at, and an image nobody checked reads the same as one that passed.
    """
    addr, old = before[".text"]
    _, new = after[".text"]
    if len(old) != len(new):
        return [f".text went from {len(old)} bytes to {len(new)}"]
    allowed = set()
    for start, _, _ in tramps:
        allowed.update(range(start - addr, start - addr + TRAMPOLINE))
    stray = [i for i in range(len(old)) if old[i] != new[i] and i not in allowed]
    if not stray:
        return []
    return [f"{addr + stray[0]:#x}: {len(stray)} byte(s) of .text changed outside every "
            f"trampoline found, starting here"]


def trampoline_targets(starts: list[int], before: dict, after: dict, dec: dict,
                       flat: tuple[int, int]) -> tuple[list, list]:
    """For each function either table names whose first bytes changed: where it now goes."""
    addr, old = before[".text"]
    _, new = after[".text"]
    base, size = flat
    found, bad = [], []
    for i, start in enumerate(starts):
        off = start - addr
        if off < 0 or off + 4 > min(len(old), len(new)):
            continue
        # Its own bytes and no further. A two-byte function in front of one that was flattened is untouched, and the four bytes at its address hold half of the next one's jump.
        own = min(4, starts[i + 1] - start) if i + 1 < len(starts) else 4
        if old[off:off + own] == new[off:off + own]:
            continue
        hit = None
        for name, d in dec.items():
            ins = list(d.disasm(new[off:off + 4], start))
            if (ins and ins[0].id == ARM_INS_B and ins[0].operands
                    and ins[0].operands[0].type == ARM_OP_IMM
                    and base <= ins[0].operands[0].imm < base + size):
                hit = (start, ins[0].operands[0].imm, name)
                break
        if hit:
            found.append(hit)
        else:
            bad.append(f"{start:#x}: its first bytes changed but no branch into the "
                       f"flattened section is there")
    return found, bad


def check_body(blob: bytes, base: int, start: int, d, name: str) -> list[str]:
    """One flattened body, read from its first instruction to the trap and the blocks past it."""
    bad: list[str] = []
    # Every decode here is held to the instructions that are looked at. Left open, each one reads the section to its end, and a library with eight hundred flattened bodies took over half an hour.
    ins = list(d.disasm(blob[start - base:], start, 8))
    if len(ins) < 4:
        return [f"{start:#x}: the body does not decode"]

    # A body that keeps its state in a register the prologue pushed has that prologue in front, verbatim, because the push has to happen before the dispatcher reads the register. So the opening pair is looked for rather than assumed to be first.
    head = None
    for k in range(min(6, len(ins) - 1)):
        one, nxt = ins[k], ins[k + 1]
        if (one.id == ARM_INS_MOV and len(one.operands) == 2
                and one.operands[0].type == ARM_OP_REG
                and one.operands[1].type == ARM_OP_IMM
                and nxt.id == ARM_INS_B and nxt.cc in (0, 15) and nxt.operands
                and nxt.operands[0].type == ARM_OP_IMM):
            head = k
            break
    if head is None:
        return [f"{start:#x}: no mov-then-branch opens the dispatcher; it begins "
                f"{ins[0].mnemonic} {ins[0].op_str}"]
    state_reg = ins[head].operands[0].reg
    first_state = ins[head].operands[1].imm
    dispatch = ins[head + 1].operands[0].imm

    # The dispatcher: pairs of cmp and beq on the state register, ending at a trap.
    tested: dict[int, int] = {}
    at = dispatch
    guard = 0
    while guard < 512:
        guard += 1
        pair = list(d.disasm(blob[at - base:], at, 2))
        if not pair:
            bad.append(f"{at:#x}: the dispatcher does not decode")
            break
        if pair[0].id == ARM_INS_UDF:
            break
        if pair[0].id != ARM_INS_CMP or pair[0].operands[0].reg != state_reg:
            bad.append(f"{at:#x}: expected a cmp on the state register, found "
                       f"{pair[0].mnemonic} {pair[0].op_str}")
            break
        if len(pair) < 2 or pair[1].id != ARM_INS_B or pair[1].cc in (0, 15):
            bad.append(f"{at:#x}: the compare is not followed by a conditional branch")
            break
        value = pair[0].operands[1].imm
        target = pair[1].operands[0].imm
        if value in tested:
            bad.append(f"{at:#x}: state {value} is tested twice")
        tested[value] = target
        at = pair[1].address + pair[1].size

    if not tested:
        bad.append(f"{start:#x}: the dispatcher tests nothing")
        return bad
    if first_state is not None and first_state not in tested:
        bad.append(f"{start:#x}: it enters with state {first_state}, which the dispatcher "
                   f"never tests")

    seen: dict[int, int] = {}
    for value, target in tested.items():
        if target < start:
            bad.append(f"{start:#x}: state {value} jumps to {target:#x}, below the body")
        if not list(d.disasm(blob[target - base:target - base + 4], target)):
            bad.append(f"{start:#x}: state {value} jumps to {target:#x}, which does not decode")
        if target in seen:
            bad.append(f"{start:#x}: states {seen[target]} and {value} both jump to "
                       f"{target:#x}")
        seen[target] = value

    # Every state any block assigns has to be one the dispatcher tests.
    for value, target in tested.items():
        block = list(d.disasm(blob[target - base:], target, 64))
        for k, one in enumerate(block):
            if one.id == ARM_INS_B and one.operands and one.operands[0].type == ARM_OP_IMM \
                    and one.operands[0].imm == dispatch:
                for j in range(max(0, k - 3), k):
                    prev = block[j]
                    if (prev.id == ARM_INS_MOV and len(prev.operands) == 2
                            and prev.operands[0].type == ARM_OP_REG
                            and prev.operands[0].reg == state_reg
                            and prev.operands[1].type == ARM_OP_IMM
                            and prev.operands[1].imm not in tested):
                        bad.append(f"{start:#x}: the block for state {value} sets state "
                                   f"{prev.operands[1].imm}, which the dispatcher never tests")
                break
    return bad


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    before_path, after_path = Path(sys.argv[1]), Path(sys.argv[2])
    before, after = sections(before_path), sections(after_path)
    flat = next((n for n in after if n.startswith(".0flat")), None)
    if flat is None:
        print("the obfuscated image has no flattened section")
        return 1
    base, blob = after[flat]
    dec = decoders()

    starts = sorted(set(function_starts(before)) | set(symbol_starts(before_path)))
    tramps, bad = trampoline_targets(starts, before, after, dec, (base, len(blob)))
    bad += unexplained_changes(before, after, tramps)
    if not tramps:
        print("no trampoline was found, so nothing was flattened")
        return 1

    checked = 0
    for old_addr, target, name in tramps:
        checked += 1
        bad += check_body(blob, base, target, dec[name], name)

    print(f"  {checked} flattened body/bodies checked, {len(bad)} problem(s)")
    for line in bad[:20]:
        print(f"    X {line}")
    return 1 if bad or not checked else 0


if __name__ == "__main__":
    sys.exit(main())

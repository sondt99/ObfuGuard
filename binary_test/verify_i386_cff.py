#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""A flattened i386 body has to still be a dispatcher that can reach every block it was cut into.

Running the obfuscated library answers for the blocks the run reached. It cannot answer for the rest, and the rest is where a flattening defect lives: an arm whose `jne` misses the arm behind it leaves every state past it testing nothing, and the program that finds out is the one that takes that path, which may be a path no test takes. So this reads the shape elf_i386_cff.cpp emits and asks whether it holds together, for every body at once and without running any of it.

The shape, as bytes in .text.unlikely: the body's first instructions copied verbatim at the offsets they had, one `mov R, 1` entering the loop, then one arm per block in block-id order -- `cmp R, id` (`3D id` when R is eax, `81 F8+r id` otherwise), `jne` to the next arm with the last one going back to the first, and `jmp` to that block's offset -- and behind the arms the blocks themselves, shuffled, each ending in the transitions the engine appended: `mov R, id` and `jmp` to the first arm.

What it checks, for an original and a flattened copy of the same image:

  * Every section the engine does not claim to touch is byte-identical, and the one holding the trampolines differs only inside the five bytes of a trampoline this script found. A byte written anywhere else is a byte the engine did not mean to write.
  * .text.unlikely exists, is allocated and executable, and a PT_LOAD maps every byte of it. A section header alone makes no page.
  * The five bytes at the old entry are `E9` and a displacement that lands on the start of a new body, each new body behind exactly one trampoline and each trampoline on a body of its own.
  * An FDE names the new body at its new address with the size the layout actually came to, and the FDE the engine rebuilt does not still describe the body where it used to be. The original .eh_frame entry is a different matter and is meant to stay: the trampoline sits at that address now, and an exception crossing it needs those rules.
  * The arms are a complete cycle: one register and one compare encoding throughout, every `jne` on the arm behind it and the last on the first, the ids they test all different, every id a transition writes tested by one of them, and every `jmp` of theirs on the first instruction of a block of its own body.
  * The blocks tile the body from the end of the arms to the end of the FDE's range with nothing over and nothing left out, each one decoding end to end and ending in one of the five shapes the engine emits. A block that merely runs out falls into whatever the shuffle laid behind it, which is not the block that followed it before.
  * Every `jmp` that belongs to a transition lands exactly on the first arm. One byte off and the state is set for a dispatcher that never reads it.
  * Every direct branch and call computed anywhere in .text.unlikely lands inside the mapped image, none of them back inside the body it was copied from, and one into the copy of the head names a byte the original body also branched to. The distance is in the instruction, and copied as it was it leads somewhere else from the new place.
  * The head is the original body's own first instructions, byte for byte, with two exceptions that are both about addresses: a direct branch out of the body, which is re-encoded and must still name what it named, and the `add` that completes a global offset table pointer, which must still name what it named.

Usage:
    python3 verify_i386_cff.py original.so obfuscated.so
"""
from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

try:
    from elftools.elf.elffile import ELFFile
except ImportError:
    print("pyelftools is not installed - cannot verify")
    sys.exit(2)

try:
    import capstone
    from capstone import x86 as X
except ImportError:
    print("capstone is not installed - cannot verify")
    sys.exit(2)

MOV_LEN = 5                      # B8+r id
JMP_LEN = 5                      # E9 rel32
JNE_LEN = 6                      # 0F 85 rel32
JCC_LEN = 6                      # 0F 8x rel32
TRAMPOLINE = 5                   # E9 rel32, kJmpLen at the old entry
PAD = 0xCC                       # what the engine writes between one body and the next
SHF_ALLOC, SHF_EXEC = 0x2, 0x4
PF_X = 0x1

# The seven a dispatcher may use, by the number i386 puts in an opcode byte. esp is number four and is not among them, which is why the gap is here too.
REG_NAME = {0: "eax", 1: "ecx", 2: "edx", 3: "ebx", 5: "ebp", 6: "esi", 7: "edi"}

# What control cannot run on past. Everything else can, a call included: most that end a body never return, but the ones that do run on into what follows.
STOPS = {X.X86_INS_JMP, X.X86_INS_LJMP, X.X86_INS_UD0, X.X86_INS_UD1, X.X86_INS_UD2,
         X.X86_INS_HLT, X.X86_INS_INT3}


def u32(b: bytes, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]


def i32(b: bytes, off: int) -> int:
    return struct.unpack_from("<i", b, off)[0]


class Image:
    def __init__(self, path: Path):
        self.fh = path.open("rb")
        self.elf = ELFFile(self.fh)
        self.sections = [s for s in self.elf.iter_sections() if s.name]
        self.by_name = {s.name: s for s in self.sections}
        self.mapped = [(s.header.sh_addr, s.header.sh_size, s.data()) for s in self.sections
                       if s.header.sh_flags & SHF_ALLOC and s.header.sh_type != "SHT_NOBITS"]
        self.loads = [(p.header.p_vaddr, p.header.p_memsz, p.header.p_flags)
                      for p in self.elf.iter_segments() if p.header.p_type == "PT_LOAD"]

    def read(self, addr: int, n: int):
        if n == 0:
            return b""
        for base, size, data in self.mapped:
            if base <= addr and addr + n <= base + size:
                return data[addr - base:addr - base + n]
        return None

    def is_mapped(self, addr: int) -> bool:
        """Whether the loader puts anything at this address. Asked of the program headers rather than the sections, because they are what mmap reads."""
        return any(base <= addr < base + size for base, size, _ in self.loads)

    def fdes(self):
        """(section name, initial_location, address_range) for every FDE in the image.

        Read as pcrel sdata4, which is what the engine itself reads: a body whose FDE is encoded any other way is refused before anything is emitted for it, so an entry this misreads is an entry no body here came from. The table the engine rebuilds lives in a section of its own -- .eh_frame.1 for the first pass over an image, .eh_frame.2 for the next -- and the original .eh_frame stays exactly as it was, so both are read.
        """
        out = []
        for s in self.sections:
            if s.name != ".eh_frame" and not re.fullmatch(r"\.eh_frame\.\d+", s.name):
                continue
            d, base, off = s.data(), s.header.sh_addr, 0
            while off + 16 <= len(d):
                ln = u32(d, off)
                if ln == 0 or ln == 0xFFFFFFFF:
                    break
                if u32(d, off + 4) != 0:                 # a CIE has zero here and describes no range
                    pc = (base + off + 8 + i32(d, off + 8)) & 0xFFFFFFFF
                    out.append((s.name, pc, u32(d, off + 12)))
                off += 4 + ln
        return out


def transfers(ins) -> bool:
    """Whether this can send control to an address it names. capstone files `loop`, `loope` and `loopne` under relative branches and not under jumps, so asking only about jumps takes one for an ordinary instruction."""
    g = ins.groups
    return (capstone.CS_GRP_JUMP in g or capstone.CS_GRP_CALL in g
            or capstone.CS_GRP_BRANCH_RELATIVE in g)


def direct_target(ins):
    """Where the instruction says it goes, when it says it with an immediate and not with a register or a memory operand."""
    ops = ins.operands
    if len(ops) != 1 or ops[0].type != X.X86_OP_IMM:
        return None
    return ops[0].imm & 0xFFFFFFFF


def runs_on(ins) -> bool:
    return ins.id not in STOPS and capstone.CS_GRP_RET not in ins.groups and capstone.CS_GRP_IRET not in ins.groups


def is_state_mov(ins, reg: int) -> bool:
    return ins.id == X.X86_INS_MOV and ins.size == MOV_LEN and ins.bytes[0] == 0xB8 + reg


def is_near_jmp(ins) -> bool:
    return ins.id == X.X86_INS_JMP and ins.size == JMP_LEN and ins.bytes[0] == 0xE9


def is_near_jcc(ins) -> bool:
    """Read from the bytes rather than from the mnemonic, because what the engine emits is `0F 8x rel32` and nothing else: six bytes beginning 0F with the condition in the second are that and can be nothing else, since a prefix would be the first byte instead."""
    return ins.size == JCC_LEN and ins.bytes[0] == 0x0F and 0x80 <= ins.bytes[1] <= 0x8F


def decode(md, blob: bytes, base: int):
    """Every instruction of a blob by address, in order, and how many bytes they cover. A byte capstone will not read ends the walk, and the caller compares what came back against the length it asked for."""
    order, covered = [], 0
    for ins in md.disasm(blob, base):
        order.append(ins)
        covered += ins.size
    return order, covered


def find_dispatcher(md, blob: bytes, base: int):
    """(the offset of the `mov` that enters the loop, the register it writes), found rather than assumed to be first.

    The head in front of it is as long as the unwind rules make it, which over sixty shipping x86 libraries is a median of 260 bytes, so there is no fixed place to look. What is looked for is the `mov R, imm32` whose next five or six bytes are a compare of that same R in the one encoding the engine emits, followed by `0F 85` and then `E9`. The head is a copy of real instructions, so the walk through it lands on real boundaries, and a head instruction that happens to be `mov R, imm32` is only a false start if the twelve bytes behind it also spell an arm.
    """
    for ins in md.disasm(blob, base):
        if ins.size != MOV_LEN or ins.id != X.X86_INS_MOV or not 0xB8 <= ins.bytes[0] <= 0xBF:
            continue
        reg = ins.bytes[0] - 0xB8
        if reg not in REG_NAME:
            continue
        arms = ins.address - base + MOV_LEN
        cmp_len = 5 if reg == 0 else 6
        if arms + cmp_len + JNE_LEN + JMP_LEN > len(blob):
            continue
        if reg == 0:
            if blob[arms] != 0x3D:
                continue
        elif blob[arms] != 0x81 or blob[arms + 1] != 0xF8 + reg:
            continue
        if blob[arms + cmp_len] != 0x0F or blob[arms + cmp_len + 1] != 0x85:
            continue
        if blob[arms + cmp_len + JNE_LEN] != 0xE9:
            continue
        return ins.address - base, reg
    return None, None


def read_arms(blob: bytes, arms: int, reg: int, base: int, say):
    """The whole chain, carried out the way the processor would: one arm, then the arm its `jne` names, until one of them names the first again.

    What it returns is one (id, where its `jmp` goes) per arm, or None when the chain is not a cycle. A chain that does not close is the defect this is here for: an arm whose `jne` misses leaves every state tested behind it unreachable, and the image still loads.
    """
    cmp_len = 5 if reg == 0 else 6
    arm_len = cmp_len + JNE_LEN + JMP_LEN
    out, at = [], arms
    while True:
        k = len(out)
        if at + arm_len > len(blob):
            say(f"arm {k} of the chain at {base + arms:#x} runs past the end of its own body")
            return None
        if (blob[at] != 0x3D) if reg == 0 else (blob[at] != 0x81 or blob[at + 1] != 0xF8 + reg):
            say(f"arm {k} of the chain at {base + arms:#x} begins {blob[at]:#04x} {blob[at + 1]:#04x} and not a `cmp {REG_NAME[reg]}, imm32` in the encoding the arm in front of it uses")
            return None
        if blob[at + cmp_len] != 0x0F or blob[at + cmp_len + 1] != 0x85:
            say(f"arm {k} of the chain at {base + arms:#x} compares and then does not `jne`, which leaves the state it tested deciding nothing")
            return None
        if blob[at + cmp_len + JNE_LEN] != 0xE9:
            say(f"arm {k} of the chain at {base + arms:#x} has no `jmp rel32` behind its `jne`, so the state it tests reaches no block")
            return None
        ident = u32(blob, at + cmp_len - 4)
        jne_to = at + cmp_len + JNE_LEN + i32(blob, at + cmp_len + 2)
        jmp_to = at + arm_len + i32(blob, at + cmp_len + JNE_LEN + 1)
        out.append((ident, jmp_to))
        at += arm_len
        if jne_to == arms:
            return out
        if jne_to != at:
            say(f"arm {k} of the chain at {base + arms:#x} tests state {ident} and its `jne` goes to {base + jne_to:#x}, where neither the arm behind it at {base + at:#x} nor the first arm begins, so a state it does not match reaches no arm that does")
            return None


def classify(ins_list, reg: int, arms_addr: int, head_hi: int, body_hi: int):
    """How a block ends, which of the five shapes the engine appends it got, and every transition in it.

    Returns (what it is, the transitions as (where the jmp is, where it goes, the state it writes), what is wrong with it).

    A transition is a `mov` of the state register and a near `jmp` behind it going anywhere from the first arm to the end of the body, so that a displacement one byte off is reported as the wrong destination rather than as a shape nobody recognises. The `jmp` has to land somewhere in that range for this to call the pair a transition at all, because the engine emits one other thing that looks exactly like one: a block ending in a jump back into the head, whose last instruction before it may well write the state register. In librealm-jni a block ends `mov esi, -1` and jumps to the epilogue the head holds, and esi is the state register of that body -- the -1 is the value the function returns, and the head's `mov eax, esi` is what reads it.
    """
    def is_transition(i: int) -> bool:
        if not is_state_mov(ins_list[i], reg) or not is_near_jmp(ins_list[i + 1]):
            return False
        goes = direct_target(ins_list[i + 1])
        return goes is not None and arms_addr <= goes < body_hi

    found = []
    for i in range(len(ins_list) - 1):
        if is_transition(i):
            found.append((ins_list[i + 1].address, direct_target(ins_list[i + 1]),
                          u32(ins_list[i].bytes, 1)))
    tail = []
    k = len(ins_list)
    while len(tail) < 2 and k >= 2 and is_transition(k - 2):
        tail.append(ins_list[k - 2])
        k -= 2
    tail.reverse()
    last = ins_list[-1]
    if len(tail) == 2:
        if k < 1 or not is_near_jcc(ins_list[k - 1]):
            return "conditional", found, "ends in two transitions with no `jcc` in front of them, and the one it does not take is then run as well as the one it does"
        over = direct_target(ins_list[k - 1])
        if over != tail[1].address:
            return "conditional", found, f"ends in a `jcc` at {ins_list[k - 1].address:#x} going to {over:#x}, and the transition it has to skip over ends at {tail[1].address:#x}"
        return "conditional", found, ""
    if len(tail) == 1:
        if k >= 1 and is_near_jcc(ins_list[k - 1]):
            # The side that takes it keeps the target it had, which is either another function or the head's new copy: a loop whose top sits among the unwind rules comes back to the head, and the head falls into the `mov` that starts the body over.
            goes = direct_target(ins_list[k - 1])
            if goes is None or head_hi <= goes < body_hi:
                return "cond-out", found, f"ends in a `jcc` at {ins_list[k - 1].address:#x} going to {goes:#x}, which is neither out of the body nor in the copy of the head at its start, so the side that takes it lands in a block or an arm"
            return "cond-out", found, ""
        return "plain", found, ""
    if capstone.CS_GRP_RET in last.groups:
        return "return", found, ""
    if is_near_jmp(last):
        return "jump", found, ""
    if not runs_on(last):
        return "terminal", found, ""
    return "open", found, f"ends with `{last.mnemonic} {last.op_str}` at {last.address:#x}, which runs on into whatever the shuffle laid out behind it"


def check_head(md, old_bytes: bytes, old_addr: int, old_len: int, blob: bytes, new_va: int,
               prefix: int, tally: dict, say) -> None:
    """The head against the body it was copied from, instruction by instruction.

    It keeps its bytes at the offsets they had so the unwind rules keep meaning what they meant, and that is also what says the trampoline landed on the body it claims. Two instructions in it are allowed to differ and both differ about an address: a direct branch out of the body, re-encoded where it now sits, and the `add` that turns a program counter into a global offset table pointer, whose immediate was fixed at link time against where the `call` in front of it sat.
    """
    was, was_covered = decode(md, old_bytes[:prefix], old_addr)
    now, now_covered = decode(md, blob[:prefix], new_va)
    if was_covered != prefix or now_covered != prefix or len(was) != len(now):
        say(f"the head of the body moved from {old_addr:#x} to {new_va:#x} is {prefix} bytes and is not the same instructions in both, so what the trampoline landed on is not the body it came from")
        return
    for a, b in zip(was, now):
        if a.bytes == b.bytes:
            tally["head"] += 1
            continue
        ta, tb = direct_target(a), direct_target(b)
        if transfers(a) and transfers(b) and ta is not None and ta == tb and not old_addr <= ta < old_addr + old_len:
            tally["head"] += 1
            continue
        if (a.id == b.id == X.X86_INS_ADD and len(a.operands) == len(b.operands) == 2
                and a.operands[1].type == b.operands[1].type == X.X86_OP_IMM
                and (a.address + a.operands[1].imm) & 0xFFFFFFFF == (b.address + b.operands[1].imm) & 0xFFFFFFFF):
            tally["head"] += 1                      # the global offset table pointer, naming what it named
            continue
        say(f"instruction {a.address - old_addr:#x} into the head of the body moved from {old_addr:#x} to {new_va:#x} is now `{b.mnemonic} {b.op_str}` and was `{a.mnemonic} {a.op_str}`, and no re-pointed branch or global offset table pointer accounts for the difference")
        return


def check_body(orig: Image, obf: Image, md, old, new, limit: int, flat_name: str,
               tally: dict, bad: list) -> None:
    """One flattened body: the head, the chain of arms, and the blocks behind them. Nothing of it reaches limit, which is where the next body begins or where the section ends."""
    old_addr, old_len = old
    new_va, new_len = new

    def say(where, what):
        bad.append((where, what))

    blob = obf.read(new_va, new_len)
    if blob is None:
        say("unwind", f"the body at {new_va:#x} is not mapped for the {new_len} bytes its FDE claims")
        return
    whole, covered = decode(md, blob, new_va)
    if covered != new_len:
        say("dispatcher", f"the body at {new_va:#x} does not decode end to end ({covered} of {new_len} bytes)")
        return
    at_addr = {ins.address: i for i, ins in enumerate(whole)}

    prefix, reg = find_dispatcher(md, blob, new_va)
    if prefix is None:
        say("dispatcher", f"the body at {new_va:#x} holds no `mov R, imm32` entering a chain of compares, so nothing in it dispatches")
        return
    arms_off = prefix + MOV_LEN
    arms_addr = new_va + arms_off
    entry_state = u32(blob, prefix + 1)
    tally["reg"].add(REG_NAME[reg])

    # Before the chain, because a body whose chain does not hold together is still a body worth knowing the head of: what the head says is whether the trampoline landed on the function it claims.
    old_bytes = orig.read(old_addr, old_len)
    named = set()
    if old_bytes is None:
        say("trampolines", f"the body at {old_addr:#x} is not mapped for the {old_len} bytes its FDE claims")
    else:
        check_head(md, old_bytes, old_addr, old_len, blob, new_va, prefix, tally,
                   lambda m: say("trampolines", m))
        # Where the body went when it was still at its old address. The head sits at the offsets it had, so a branch into it is the one place inside the new body where the original says what the right answer is.
        was, _ = decode(md, old_bytes, old_addr)
        named = {direct_target(ins) for ins in was if transfers(ins)} - {None}

    arms = read_arms(blob, arms_off, reg, new_va, lambda m: say("dispatcher", m))
    if arms is None:
        return
    tally["arm"] += len(arms)
    cmp_len = 5 if reg == 0 else 6
    arm_len = cmp_len + JNE_LEN + JMP_LEN
    blocks_at = arms_off + len(arms) * arm_len

    ids = [state for state, _ in arms]
    if len(set(ids)) != len(ids):
        say("dispatcher", f"the chain at {arms_addr:#x} tests the same state at two arms, so the block behind one of them can never be reached")
    starts = [t for _, t in arms]
    for k, t in enumerate(starts):
        if not blocks_at <= t < new_len:
            say("dispatcher", f"arm {k} of the chain at {arms_addr:#x} tests state {ids[k]} and jumps to {new_va + t:#x}, which is not a block of the body at {new_va:#x}")
            return
        if new_va + t not in at_addr:
            say("dispatcher", f"arm {k} of the chain at {arms_addr:#x} jumps to {new_va + t:#x}, which is inside an instruction and not the start of one")
            return
    if len(set(starts)) != len(starts):
        say("dispatcher", f"two arms of the chain at {arms_addr:#x} jump to the same offset, so one state can never be told from another")
        return
    if min(starts) != blocks_at:
        say("dispatcher", f"the arms of the body at {new_va:#x} end at {new_va + blocks_at:#x} and the first block laid out behind them begins at {new_va + min(starts):#x}")

    # The blocks tile what is left of the body: the shuffle decides their order and nothing else, so the one laid out after another begins where it ends.
    edges = sorted(starts) + [new_len]
    assigned = []
    for lo, hi in zip(edges, edges[1:]):
        held = whole[at_addr[new_va + lo]:at_addr[new_va + hi] if new_va + hi in at_addr else len(whole)]
        if not held or held[-1].address + held[-1].size != new_va + hi:
            say("dispatcher", f"the block at {new_va + lo:#x} does not end where the block laid out behind it begins, at {new_va + hi:#x}")
            continue
        kind, found, wrong = classify(held, reg, arms_addr, new_va + prefix, new_va + new_len)
        if wrong:
            say("dispatcher", f"the block at {new_va + lo:#x} {wrong}")
        tally["block"] += 1
        tally[kind] = tally.get(kind, 0) + 1
        for where, goes, state in found:
            tally["transition"] += 1
            assigned.append((where, state))
            if goes != arms_addr:
                say("transitions", f"the `jmp` at {where:#x}, behind a `mov {REG_NAME[reg]}, {state}`, goes to {goes:#x} and the first arm of its body is at {arms_addr:#x}")

    # Every state anything writes has to have an arm that tests it, or the loop runs the whole chain, comes back round to the first arm and spins there forever.
    tested = set(ids)
    for where, state in [(new_va + prefix, entry_state)] + assigned:
        if state in tested:
            tally["state"] += 1
        else:
            say("transitions", f"the state {state} written at {where:#x} is tested by no arm of the chain at {arms_addr:#x}, so the loop runs the whole chain and comes back round to where it started")
    # The other direction is counted and not held against the body. A leader goes in behind every `ret` and every `jmp`, and what sits there is as often as not the padding a linker put between two functions and an FDE happened to cover: in libt.so the eight-byte nop at 0x1168, which the original reached no more than the flattened copy does. An arm for it is dead weight rather than a defect, and the number is worth having in front of whoever reads this.
    written = {s for _, s in assigned} | {entry_state}
    tally["unreached"] += sum(1 for state in ids if state not in written)

    # Every distance in the body is a distance from where it sits now. One copied unchanged from somewhere else names somewhere else.
    for ins in whole:
        if not transfers(ins):
            continue
        goes = direct_target(ins)
        if goes is None:
            tally["indirect"] += 1
            continue
        if capstone.CS_GRP_CALL in ins.groups:
            tally["call"] += 1
        elif new_va <= goes < new_va + new_len:
            tally["in"] += 1
        else:
            tally["out"] += 1
        if not obf.is_mapped(goes):
            say("targets", f"the `{ins.mnemonic}` at {ins.address:#x} in {flat_name} goes to {goes:#x}, which no PT_LOAD maps")
        elif old_addr < goes < old_addr + old_len:
            # The entry itself is allowed and is how a recursive body calls itself: five bytes of trampoline are there and they lead back here. Anywhere else inside is a displacement that was copied rather than worked out, and what it names now is whichever of the original's instructions the engine left behind.
            say("targets", f"the `{ins.mnemonic}` at {ins.address:#x} still names {goes:#x}, {goes - old_addr} bytes into the body it was copied from, which nothing branches to any more")
        elif old_bytes is not None and new_va <= goes < new_va + prefix and old_addr + (goes - new_va) not in named:
            say("targets", f"the `{ins.mnemonic}` at {ins.address:#x} names {goes:#x}, {goes - new_va} bytes into the copy of the head, and the body at {old_addr:#x} never branched to its byte {goes - new_va}")

    pad = -new_len % 16
    behind = obf.read(new_va + new_len, pad)
    if behind is None or behind != bytes([PAD]) * pad:
        say("unwind", f"the {pad} byte(s) behind the body at {new_va:#x} are not the {PAD:#04x} the engine pads with, so its FDE stops short of what was emitted there")
    elif new_va + new_len + pad != limit:
        say("unwind", f"the body at {new_va:#x} and its padding end at {new_va + new_len + pad:#x} and what comes next in {flat_name} begins at {limit:#x}")


def check_sections(orig: Image, obf: Image, tramps: list, bad: list, tally: dict) -> None:
    """Every section the original had, against the one of the same name in the output.

    The engine adds to an image and does not rewrite it, so there are exactly three things it may change: the bytes of a trampoline, the section name table that the names of its new sections go into, and nothing else. A section that moved address is the failure mode worth naming on its own -- once every address is allowed to move, no later check can tell a deliberate edit from a wrong one.
    """
    allowed = set()
    for start in tramps:
        allowed.update(range(start, start + TRAMPOLINE))
    for name, s in orig.by_name.items():
        t = obf.by_name.get(name)
        if t is None:
            bad.append(("sections", f"section {name} is gone from the output"))
            continue
        if s.header.sh_addr != t.header.sh_addr:
            bad.append(("sections", f"section {name} changed address {s.header.sh_addr:#x} -> {t.header.sh_addr:#x}; the engine must add to the image, not relocate it"))
        if s.header.sh_type == "SHT_NOBITS" or not s.header.sh_size:
            continue
        if name == ".shstrtab":
            continue                            # the names of the sections it adds are written here
        a, b = s.data(), t.data()
        if a == b:
            tally["section"] += 1
            continue
        if len(a) != len(b):
            bad.append(("sections", f"section {name} went from {len(a)} bytes to {len(b)}"))
            continue
        stray = [i for i in range(len(a)) if a[i] != b[i] and s.header.sh_addr + i not in allowed]
        if stray:
            bad.append(("sections", f"{s.header.sh_addr + stray[0]:#x}: {len(stray)} byte(s) of {name} changed outside every trampoline found, starting here"))
        else:
            tally["section"] += 1
    for name in obf.by_name:
        if name not in orig.by_name and not re.fullmatch(r"\.text\.(unlikely|cold)(\.\d+)?|\.eh_frame(_hdr)?\.\d+", name):
            bad.append(("sections", f"the output has a section {name} that the original did not, and the engine adds none by that name"))


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    orig, obf = Image(Path(sys.argv[1])), Image(Path(sys.argv[2]))
    for im, name in ((orig, "original"), (obf, "obfuscated")):
        if im.elf.header.e_machine != "EM_386":
            print(f"the {name} is not an i386 image")
            return 2
        if im.elf.elfclass != 32:
            print(f"the {name} is not ELF32, and an i386 image must be")
            return 2

    # The section this pass added. An image flattened before has that pass's as well, under a lower number.
    flat = next((s for s in obf.sections if re.fullmatch(r"\.text\.unlikely(\.\d+)?", s.name)
                 and s.name not in orig.by_name), None)
    if flat is None:
        print("the obfuscated image has no flattened section")
        return 1
    lo, hi = flat.header.sh_addr, flat.header.sh_addr + flat.header.sh_size

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    bad: list = []
    tally = {"section": 0, "head": 0, "arm": 0, "transition": 0, "state": 0, "call": 0,
             "in": 0, "out": 0, "indirect": 0, "unreached": 0, "block": 0, "reg": set()}

    if not flat.header.sh_flags & SHF_EXEC or not flat.header.sh_flags & SHF_ALLOC:
        bad.append(("flat", f"{flat.name} has flags {flat.header.sh_flags:#x} and holds code that has to be allocated and executable"))
    if not any(base <= lo and hi <= base + size and flags & PF_X for base, size, flags in obf.loads):
        bad.append(("flat", f"{flat.name} covers {lo:#x} to {hi:#x} and no executable PT_LOAD maps all of it, so nothing in it can be run"))

    # Which FDE describes which body is how the two images are tied together: the new ones are inside the flattened section, and the old ones name the addresses a trampoline may be at.
    new_bodies = sorted((a, n) for name, a, n in obf.fdes() if lo <= a < hi)
    if not new_bodies:
        print(f"no FDE describes {flat.name}, so nothing can be checked there")
        return 1
    rebuilt = {(a, n) for name, a, n in obf.fdes() if name not in orig.by_name}
    was_described = {a: n for _, a, n in orig.fdes()}
    described = dict(new_bodies)

    pairs, landed, tramps = [], {}, []
    for old_addr, old_len in sorted(was_described.items()):
        # Only as far as the body itself reaches. A body shorter than a trampoline can never be holding one, and reading five bytes from its start reads into whatever comes next -- which in a library whose .text is dense with one- and three-byte thunks is the trampoline of the body after it, and that is not this body changing.
        window = min(TRAMPOLINE, old_len)
        before, now = orig.read(old_addr, window), obf.read(old_addr, window)
        if before is None or now is None or before == now:
            continue
        if window < TRAMPOLINE:
            bad.append(("trampolines", f"the {window} byte(s) at {old_addr:#x} changed, and a body that short cannot be holding a trampoline"))
            continue
        tramps.append(old_addr)
        if now[0] != 0xE9:
            bad.append(("trampolines", f"the first bytes at {old_addr:#x} changed and begin {now[0]:#04x}, which is no five-byte `jmp rel32` onto a flattened body"))
            continue
        dest = (old_addr + TRAMPOLINE + i32(now, 1)) & 0xFFFFFFFF
        if not lo <= dest < hi:
            bad.append(("trampolines", f"the trampoline at {old_addr:#x} jumps to {dest:#x}, which is not inside {flat.name}"))
            continue
        if dest not in described:
            bad.append(("trampolines", f"the trampoline at {old_addr:#x} jumps to {dest:#x}, which is inside {flat.name} and is the start of no body there"))
            continue
        landed.setdefault(dest, []).append(old_addr)
        pairs.append((old_addr, old_len, dest))

    for dest, froms in sorted(landed.items()):
        if len(froms) > 1:
            bad.append(("trampolines", f"{len(froms)} trampolines jump to {dest:#x}, and the body there is the body of one of them"))
    for a, _ in new_bodies:
        if a not in landed:
            bad.append(("trampolines", f"the body at {a:#x} is described by an FDE and reached by no trampoline, so nothing in the image can run it"))

    check_sections(orig, obf, tramps, bad, tally)

    edges = [a for a, _ in new_bodies] + [hi]
    checked = 0
    for old_addr, old_len, dest in pairs:
        if (old_addr, old_len) in rebuilt:
            bad.append(("unwind", f"the FDE the engine rebuilt still describes the body at {old_addr:#x} over its old {old_len} bytes, where only a trampoline is now"))
        limit = next(e for e in edges if e > dest)
        check_body(orig, obf, md, (old_addr, old_len), (dest, described[dest]), limit,
                   flat.name, tally, bad)
        checked += 1

    groups = [
        ("sections", f"{tally['section']} section(s) byte for byte, each at the address it had, and the {len(tramps)} that changed are {len(tramps) * TRAMPOLINE} bytes of trampoline"),
        ("flat", f"{flat.name} is {hi - lo} executable byte(s) at {lo:#x}, mapped by a PT_LOAD"),
        ("trampolines", f"{len(pairs)} trampoline(s) of `E9 rel32`, each onto a body of its own, and {tally['head']} head instruction(s) still saying what they said"),
        ("unwind", f"{len(new_bodies)} FDE(s) naming a new body at its new address over a range its blocks fill end to end, and none rebuilt still naming an old one"),
        ("dispatcher", f"{tally['arm']} arm(s) in {checked} closed cycle(s) on {'/'.join(sorted(tally['reg'])) or 'no register'}, over {tally['block']} block(s) that tile their bodies: {tally.get('plain', 0)} ending in one transition, {tally.get('conditional', 0)} in two, {tally.get('cond-out', 0)} in a branch out of the flattened part, {tally.get('jump', 0)} in a `jmp` and {tally.get('return', 0) + tally.get('terminal', 0)} going nowhere"),
        ("transitions", f"{tally['transition']} transition(s), every `jmp` of them on the first arm, and {tally['state']} state(s) written that an arm tests ({tally['unreached']} arm(s) test a state nothing writes, for a block the original could not reach either)"),
        ("targets", f"{tally['in']} branch(es) inside a flattened body, {tally['out']} leaving one and {tally['call']} call(s), all of them inside the mapped image and none back into the body they came from ({tally['indirect']} through a register or memory, which name nothing this can read)"),
    ]
    print(f"{len(pairs)} flattened bod(ies) behind a five-byte trampoline, {checked} checked")
    for key, line in groups:
        mine = [m for k, m in bad if k == key]
        if not mine:
            print(f"  ok   {line}")
            continue
        for m in mine[:6]:
            print(f"  X    {m}")
        if len(mine) > 6:
            print(f"  ...  and {len(mine) - 6} more")
    if bad:
        return 1
    if not checked:
        print("no body was checked")
        return 1
    print("every check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <vector>

#include <capstone/capstone.h>

namespace ObfuGuard {

inline constexpr uint16_t EM_MIPS = 8;

// Every MIPS instruction is a word, and a great deal below depends on that: a displacement can be rewritten in place because the instruction cannot change length, and a body can be cut at any boundary because every boundary is a multiple of four.
inline constexpr std::size_t kMipsInsn = 4;

// The two registers the engines may not use for their own purposes, and the one they may.
//
// $t9 holds the callee's own address on entry to position-independent code, and the first three instructions of such a body build $gp out of it. Nothing here may write it before those have run, and a trampoline left at the original entry may not write it at all.
//
// $at is the assembler's scratch. The ABI reserves it, so no compiler keeps a value in it across an instruction it did not itself expand, which is what makes it the one register a dispatcher can take without saving anything. That it is *usually* dead is not enough to rely on, so the flattener checks it: see elf_mips_cff.h.
inline constexpr unsigned kMipsRegAt = 1;
inline constexpr unsigned kMipsRegT9 = 25;

[[nodiscard]] uint32_t mips_read_word(const uint8_t* p);
void mips_write_word(uint8_t* p, uint32_t v);

// The top four bits the hardware takes from the program counter when it expands a 26-bit jump. Measured from the delay slot, because that is the instruction whose address the expansion uses.
[[nodiscard]] uint64_t mips_jump_region(uint64_t delay_slot_addr);

[[nodiscard]] bool mips_is_absolute_jump(unsigned id);
[[nodiscard]] bool mips_is_indirect_jump(unsigned id);

// The instructions that write $ra on the way, which is to say the calls.
[[nodiscard]] bool mips_is_call(unsigned id);

// Every instruction that transfers control, which on MIPS is also every instruction followed by a delay slot.
//
// Capstone's generic groups do not answer this, and an engine that asks them is wrong in a way that assembles cleanly. Measured on capstone 5.0.7: `bal`, `jal`, `bgezal` and `bltzal` are in neither CS_GRP_JUMP nor CS_GRP_CALL, so a body moved to a new address keeps their displacements and they land wherever the distance from the old place now points -- a `bal` in one corpus program came out 245,920 bytes off, at an address the image does not map. Only `j` of the five is in a group. So the ids are listed instead, and the groups are asked afterwards for anything the list has missed.
[[nodiscard]] bool mips_transfers(csh cs, const cs_insn& in);

// $ra returns, $t9 is how position-independent code calls and tail-calls through the GOT. Both name an address that does not depend on where this body sits. Anything else through a register is a dispatch whose table these engines cannot see.
[[nodiscard]] bool mips_indirect_is_safe(const cs_insn& in);

// Whether the instruction nullifies its delay slot when the branch is not taken. The "likely" branches do, and a rewrite that moves the delay slot out from under one would run it on a path that never ran it. They are deprecated and compilers have stopped emitting them, so the engines refuse the body rather than carry a second rule for the shape.
[[nodiscard]] bool mips_is_branch_likely(unsigned id);

// Whether the instruction reads the program counter for anything but a branch. MIPS32r2 has nothing of the kind; release 6 added ADDIUPC, AUIPC, ALUIPC, LWPC and others, and every one of them would name the wrong place after a move.
[[nodiscard]] bool mips_reads_pc(const cs_insn& in);

// The instructions that leave `value` in $at, or nothing when no form here can.
//
// lui sign-extends what it loads and ori does not. A value that is its own low half sign-extended takes the two of them. Any other starts sixteen bits higher and is shifted up, so that the bits lui fills in are the ones above bit 47, which are the same for every address a MIPS64 program can be given.
[[nodiscard]] std::vector<uint32_t> mips_load_at(uint64_t value, bool wide);

// The jump left where a body was, or nothing when the destination is out of its reach.
//
// Two forms, because there are two right answers and which one applies is a property of the image.
//
// In an ET_EXEC the addresses in the file are the addresses at run time, so the jump can name its destination outright. In an ET_DYN -- every shared library, which is what these engines are for -- the loader adds a bias to everything, and a jump naming a link-time address lands in whatever happens to be mapped there. It has to compute the destination instead, and the one thing it can compute from is $t9: position-independent MIPS requires the caller to put the callee's address there, which after the move is still the original address, so adding the distance to it gives the right answer wherever the library was loaded.
[[nodiscard]] std::vector<uint8_t> mips_trampoline(uint64_t from, uint64_t to,
                                                   bool relocatable, bool wide);

} // namespace ObfuGuard

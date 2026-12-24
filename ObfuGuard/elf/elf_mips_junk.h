// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "elf_junk.h"

#include <string>

namespace ObfuGuard {

inline constexpr uint16_t EM_MIPS = 8;

// Moves 32- and 64-bit MIPS function bodies into appended executable memory, leaves a jump behind, and describes each body at its new address.
//
// MIPS finds its functions the way x86-64 does -- through .eh_frame, reached by PT_GNU_EH_FRAME -- so ElfIndex, ElfWriter and rebuild_unwind are used unchanged and only what the instruction set does differently is written here.
//
// What it does differently, and what that costs:
//
// Position independence needs no repair at all, which is the opposite of i386. A PIC MIPS function reaches global data through $gp, and it builds $gp itself out of $t9: `lui $gp, %hi(_gp_disp); addiu $gp, $gp, %lo(_gp_disp); addu $gp, $gp, $t9`, where _gp_disp is the link-time distance from the function to _gp. The caller loads the callee's address from the GOT into $t9 and jumps through it, so $t9 holds the address the function was linked at -- which, after a move, is the address of the trampoline. _gp_disp is measured from that same address, so $gp comes out right without anything being touched. 117 of the 161 bodies in libjnidispatch for mips do this. The one requirement it places on the trampoline is that it must not clobber $t9, which is why the trampoline below goes through $at, the assembler's own scratch register and dead at a function entry.
//
// A conditional branch is PC-relative with a 16-bit word offset, so it reaches 128 KB. Inside the body the distance does not change and the instruction is left alone; leaving it, the distance does change, and the engine re-encodes the offset when it still fits and refuses the body when it does not.
//
// `j` and `jal` are not relative at all: they keep 26 bits of word address and take the top four bits of the program counter from wherever the delay slot happens to sit. The same instruction at a new address therefore still names the same place, but only while both are in the same 256 MB region, which is checked rather than assumed.
//
// An indirect jump is refused unless it is a return or a call through $t9. `jr $ra` returns, and `jalr $t9` and `jr $t9` are how PIC code calls and tail-calls through the GOT, so all three are correct wherever the body sits. Anything else through a register is a dispatch whose table this engine cannot see, and a table of labels would still name the old addresses.
[[nodiscard]] ElfJunkReport elf_mips_inject_junk(const std::string& in_path,
                                                 const std::string& out_path,
                                                 const ElfJunkOptions& opts = {});

} // namespace ObfuGuard

// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace ObfuGuard {

struct ElfI386CffOptions {
    std::size_t max_functions = 0;   // 0 means every eligible body
    uint64_t min_size = 48;
    std::size_t min_blocks = 3;      // below this there is nothing to flatten
};

struct ElfI386CffReport {
    std::size_t eligible = 0;
    std::size_t flattened = 0;
    std::size_t rejected_handler = 0;
    std::size_t rejected_size = 0;             // smaller than there is any point flattening
    std::size_t rejected_encoding = 0;         // the FDE or the instructions could not be read
    std::size_t rejected_tail_branch = 0;      // a conditional branch that leaves the body
    std::size_t rejected_shape = 0;
    std::size_t rejected_cfi_depth = 0;
    // A body whose rules reach too far in to copy, and whose blocks then turned out not to agree about the frame, so a rule program could not be written for the shuffled layout either. Separate from rejected_cfi_depth because the two say different things: that one is a body nobody tried to describe, this one is a body that was tried and could not be.
    std::size_t rejected_cfi_shape = 0;
    // And how many were taken only because their rules were written again for the new layout, which is the measure of what regenerating them buys.
    std::size_t regenerated = 0;
    std::size_t rejected_prologue_branch = 0;
    std::size_t rejected_blocks = 0;
    std::size_t rejected_indirect = 0;
    std::size_t rejected_interior_entry = 0;
    std::size_t rejected_state_register = 0;   // no register is dead wherever a block begins
    std::size_t rejected_flags = 0;            // one block tests what another one compared
    std::size_t rejected_rel8 = 0;             // a short branch that would have to be widened
    std::size_t rejected_got_setup = 0;        // the two instructions that learn the body's own address are not together
    std::size_t rejected_interior_call = 0;    // a call to a byte of the body that is about to move
    std::size_t rejected_reach = 0;
    std::string error;
    std::vector<std::pair<uint64_t, uint64_t>> moves;
};

// Control flow flattening for 32-bit x86 ELF.
//
// Same shape as the other four engines -- the body becomes a dispatcher loop over blocks whose order no longer says anything about the order they run in -- and it finds its functions the way the x86-64 engine does, through .eh_frame.
//
// Where a dispatcher keeps its state is the whole of the difference between the five, and i386 is the one with nowhere to put it. x86-64 saves a register and the flags in the System V red zone, which signal delivery is required to leave alone; the i386 ABI has no red zone, so there is nothing below esp to write to. AAPCS64 lends x16 and x17, MIPS lends $at, i386 reserves nothing, and over 2,548 bodies of the right shape not one leaves a general register untouched from its first instruction to its last.
//
// Growing the frame instead was measured and dropped. On i386 the canonical frame address follows esp through every push, so it would be every rule that had to move and not a few, and 44,762 of 150,468 bodies realign the stack with `and esp,-16` and would lose the slot anyway.
//
// So this engine pays for the state with analysis instead of memory. It builds the block graph, runs backward liveness over it to a fixed point, and takes a general register that is dead wherever any block begins -- which is the only place the dispatcher can clobber one. The flags are treated as an eighth register and have to be dead there too, because the dispatcher compares the state and a block that tested what another block had compared would then be testing that comparison. Nothing is saved, nothing is restored, and no unwind rule changes.
//
// How conservative that liveness has to be is decided by two things rather than by the ABI, and both are written out where they are implemented: what a call is allowed to destroy, which is less than the ABI says because gcc has had -fipa-ra on at -O2 for a decade, and what a jump out of the body hands over, which is every general register, because the dispatcher never puts the old value back.
//
// What this engine cannot do is the same thing the other four cannot do, and on i386 it is the whole story. The bytes up to the last unwind rule are kept verbatim at the front so those rules keep meaning what they meant -- and on i386, where System V passes arguments on the stack, the compiler writes a rule for every push before every call. Measured over 31 shipping Android x86 libraries and 540,777 bodies of 48 bytes or more: the last rule sits a median of 168 bytes in, which is a median of 98 per cent of the way through the body, and 533,524 of them have a rule past their first byte. Over those libraries this engine flattens 1,288 bodies in 18 of the 31, and leaves 364,750 alone for that one reason -- more than for every other reason put together. Lifting it means generating a fresh unwind program for the new layout instead of preserving the old one, which would lift it for all four flatteners that read .eh_frame at once.
//
// The one repair that is not about addresses is how an i386 body learns its own: `call __x86.get_pc_thunk.bx` and `add $(_GLOBAL_OFFSET_TABLE_ - .), %ebx`, or clang's `call .L0$pb / pop %ebx / add`. The add's immediate is fixed at link time against where the call sat, so moving the call means correcting it. The two have to end up adjacent in the output, which they do because a call makes no block boundary -- and the body is refused when a leader falls between them, or when the add names an address inside the body, which is not that idiom and has no one correction after a shuffle.
[[nodiscard]] ElfI386CffReport elf_i386_flatten(const std::string& in_path,
                                                const std::string& out_path,
                                                const ElfI386CffOptions& opts = {});

} // namespace ObfuGuard

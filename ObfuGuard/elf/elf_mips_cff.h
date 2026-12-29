// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace ObfuGuard {

struct ElfMipsCffOptions {
    std::size_t max_functions = 0;   // 0 means every eligible body
    uint64_t min_size = 48;
    std::size_t min_blocks = 3;      // below this there is nothing to flatten
};

struct ElfMipsCffReport {
    std::size_t eligible = 0;
    std::size_t flattened = 0;
    std::size_t rejected_handler = 0;
    std::size_t rejected_encoding = 0;
    std::size_t rejected_size = 0;
    std::size_t rejected_shape = 0;
    std::size_t rejected_cfi_depth = 0;
    // A body whose rules reach too far in to copy, and whose blocks then turned out not to agree about the frame, so a rule program could not be written for the shuffled layout either.
    std::size_t rejected_cfi_shape = 0;
    // And how many were taken only because their rules were written again for the new layout.
    std::size_t regenerated = 0;
    std::size_t rejected_prologue_branch = 0;
    std::size_t rejected_blocks = 0;
    std::size_t rejected_indirect = 0;
    std::size_t rejected_interior_entry = 0;
    std::size_t rejected_scratch_live = 0;    // the body keeps a value in $at across an edge
    std::size_t rejected_delay_slot = 0;
    std::size_t rejected_pc_relative = 0;
    std::size_t rejected_reach = 0;           // a branch inside the flattened body would not reach
    std::size_t rejected_unreachable = 0;     // no trampoline can name the new address
    std::string error;
    std::vector<std::pair<uint64_t, uint64_t>> moves;
};

// Control flow flattening for 32- and 64-bit MIPS ELF.
//
// Same shape as the other four engines -- the body becomes a dispatcher loop over blocks whose order no longer says anything about the order they run in -- and it finds its functions the way the MIPS junk engine does, through .eh_frame.
//
// Where a dispatcher keeps its state is the whole of the difference between the five, and MIPS is the only one that pays nothing for it. x86-64 has no free register and puts the state in the System V red zone. AAPCS64 reserves x16 and x17. AAPCS32 reserves neither and the engine has to borrow a register the prologue already pushed. i386 has six registers, all of them in use, and has to prove one dead at every edge. MIPS has $at, which the ABI reserves for the assembler: no compiler keeps a value in it across an instruction it did not itself expand, so the state can live there and nothing has to be saved, no frame has to grow, and no unwind rule has to change.
//
// That $at is *usually* dead is not a reason to assume it. An assembler macro expands to real instructions, and capstone shows them: `lui $at, %hi(x)` followed by `lw $v0, %lo(x)($at)` keeps a value in $at across an instruction boundary. A boundary is only a problem when a block begins there, so the check is exactly that -- no block may read $at before writing it -- and a body that fails it is refused rather than flattened into one that loses an address.
//
// The second difference is the delay slot. Every MIPS branch runs the instruction after it whether or not it branches, so a branch and its delay slot are one unit: a block may not end between them, no block may begin on one, and a branch that is replaced has to leave its delay slot still running. The "likely" branches, which nullify the delay slot when not taken, are refused outright.
//
// The third is that MIPS has no condition flags. On x86 and ARM a dispatcher that compares anything destroys what the block before it computed, and both engines refuse a body whose blocks share flags. Here a comparison is a branch on two registers and leaves nothing behind, so that whole class of refusal does not exist.
//
// The dispatcher itself is a chain of subtractions rather than a chain of comparisons, for the same reason: with no flags and one scratch register, `addiu $at, $at, -delta` followed by `beqz $at, block` tests one state and leaves $at holding the distance to the next one, so the chain needs no second register and no constant pool. A state that matches no arm reaches a `break`, which is a trap: a dispatcher that fell through would otherwise run into the first block.
[[nodiscard]] ElfMipsCffReport elf_mips_flatten(const std::string& in_path,
                                                const std::string& out_path,
                                                const ElfMipsCffOptions& opts = {});

} // namespace ObfuGuard

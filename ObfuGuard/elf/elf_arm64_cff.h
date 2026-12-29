// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace ObfuGuard {

struct ElfArm64CffOptions {
    std::size_t max_functions = 0;   // 0 means every eligible body
    uint64_t min_size = 48;
    std::size_t min_blocks = 3;      // below this there is nothing to flatten
};

struct ElfArm64CffReport {
    std::size_t eligible = 0;
    std::size_t flattened = 0;
    std::size_t rejected_handler = 0;
    std::size_t rejected_scratch = 0;       // the function uses x16 or x17 itself
    std::size_t rejected_indirect = 0;
    std::size_t rejected_blocks = 0;
    std::size_t rejected_cfi_depth = 0;
    // A body whose rules reach too far in to copy, and whose blocks then turned out not to agree about the frame, so a rule program could not be written for the shuffled layout either.
    std::size_t rejected_cfi_shape = 0;
    // And how many were taken only because their rules were written again for the new layout.
    std::size_t regenerated = 0;
    std::size_t rejected_prologue_branch = 0;
    std::size_t rejected_interior_entry = 0;
    std::size_t rejected_inner_reference = 0;  // an adr or adrp naming the body itself
    std::size_t rejected_literal_pool = 0;
    std::size_t rejected_reach = 0;
    std::size_t rejected_emit = 0;         // admitted, and then could not be written out
    std::size_t rejected_shape = 0;
    std::string error;
    std::vector<std::pair<uint64_t, uint64_t>> moves;
};

// Control-flow flattening for aarch64 ELF64.
//
// Same shape as the x86-64 engine -- the body becomes a dispatcher loop over blocks whose order no longer says anything about the order they run in -- and the same rule about where CFI sits: the bytes up to and including the last rule stay verbatim at the front, because a rule that takes effect part-way through would otherwise apply at whatever instruction happened to land at that offset.
//
// What differs is the cost of a dispatcher. x86-64 has no free register, so it keeps the state and the flags in the System V red zone. AAPCS64 has no red zone -- the bytes below SP belong to nobody and a signal handler may land on them -- but it does reserve x16 and x17 for a linker's veneers. A function that uses neither lends both for free: x16 takes the state, x17 the saved NZCV. SP never moves, nothing is stored, and every CFI rule the original FDE set stays true at every point in the flattened body.
//
// That is the whole of the extra eligibility test, and it is cheap: of 11212 bodies measured in seven real Android aarch64 libraries, 90.3% leave both registers free. binary_test/survey_aarch64.py prints that number.
[[nodiscard]] ElfArm64CffReport elf_arm64_flatten(const std::string& in_path,
                                                  const std::string& out_path,
                                                  const ElfArm64CffOptions& opts = {});

} // namespace ObfuGuard

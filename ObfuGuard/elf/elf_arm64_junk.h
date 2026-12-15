// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace ObfuGuard {

struct ElfArm64JunkOptions {
    std::size_t min_size = 16;      // four instructions
    std::size_t max_functions = 0;  // 0 = no limit
};

// Why each body that did not move was left where it was. Counted rather than
// summarised, because the decision to go further than this is a decision
// about which of these numbers is worth attacking next.
struct ElfArm64JunkReport {
    std::string error;
    std::size_t eligible = 0;
    std::size_t moved = 0;

    std::size_t rejected_handler = 0;        // personality routine or malformed CFI
    std::size_t rejected_encoding = 0;       // an FDE pointer form this cannot re-point
    std::size_t rejected_size = 0;           // too small to hold a trampoline, or overlapping
    std::size_t rejected_not_code = 0;       // outside the program's own code section
    std::size_t rejected_interior_entry = 0; // something enters it below the top
    std::size_t rejected_literal_pool = 0;   // the bytes are not all instructions
    std::size_t rejected_indirect = 0;       // br or blr with no table this can follow
    std::size_t rejected_reach = 0;          // a reference leaving the body cannot reach

    std::vector<std::pair<uint64_t, uint64_t>> moves;   // (old start, new start)
};

// Relocates aarch64 function bodies out of .text and leaves a branch behind.
//
// The same bargain as the x86-64 engine, and most of the same code: bodies
// are found through .eh_frame, described again by elf_unwind, and the image
// is grown by ElfWriter without moving a byte of what was already in it. What
// differs is the instruction layer, and the ways a body can be refused.
[[nodiscard]] ElfArm64JunkReport elf_arm64_inject_junk(const std::string& in_path,
                                                       const std::string& out_path,
                                                       const ElfArm64JunkOptions& opts = {});

} // namespace ObfuGuard

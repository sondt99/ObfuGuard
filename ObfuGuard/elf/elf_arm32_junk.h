// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "elf_arm32.h"
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "elf_arm_exidx.h"

namespace ObfuGuard {

struct ElfArm32JunkOptions {
    std::size_t min_size = arm32::short_trampoline_size();   // a body must hold the jump left behind
    std::size_t max_functions = 0;   // 0 means every eligible one
};

struct ElfArm32JunkReport {
    std::size_t eligible = 0;
    std::size_t moved = 0;
    // Why the rest were left alone. Counted separately because on ARM32 the reasons are not evenly distributed and the shape of the refusals is the useful part of the answer: a library whose bodies are nearly all refused for one reason is telling you something about the compiler that built it.
    std::size_t rejected_personality = 0;
    std::size_t rejected_mode = 0;
    std::size_t rejected_size = 0;
    std::size_t rejected_not_code = 0;
    std::size_t rejected_inner = 0;
    std::size_t rejected_interior_entry = 0;
    std::size_t rejected_undecodable = 0;
    std::size_t rejected_indirect = 0;
    std::size_t rejected_pcrel = 0;
    std::size_t rejected_pc_unresolved = 0;
    std::size_t rejected_branch_out = 0;    // a branch leaving the body would not re-encode and verify
    std::size_t rejected_alignment = 0;
    std::size_t thumb_moved = 0;
    std::size_t arm_moved = 0;
    std::vector<std::pair<uint64_t, uint64_t>> moves;
    std::string error;
};

// Relocates function bodies in a 32-bit ARM image and leaves a branch behind.
//
// The same shape as the x86-64 and aarch64 junk engines, over a machine that records its function boundaries somewhere else entirely. See elf_arm_exidx.h for why .eh_frame cannot be used here, and elf_arm32.h for how an instruction set is decided when the symbols that would say so have been stripped.
[[nodiscard]] ElfArm32JunkReport elf_arm32_inject_junk(const std::string& in_path,
                                                       const std::string& out_path,
                                                       const ElfArm32JunkOptions& opts);

} // namespace ObfuGuard

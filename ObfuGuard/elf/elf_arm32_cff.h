// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace ObfuGuard {

struct ElfArm32CffOptions {
    std::size_t max_functions = 0;   // 0 means every eligible body
    uint64_t min_size = 48;
    std::size_t min_blocks = 3;      // below this there is nothing to flatten
};

struct ElfArm32CffReport {
    std::size_t eligible = 0;
    std::size_t flattened = 0;
    std::size_t rejected_personality = 0;
    std::size_t rejected_mode = 0;
    std::size_t rejected_decode = 0;
    std::size_t rejected_state_register = 0;   // nowhere to keep the state without moving SP
    std::size_t rejected_pc_relative = 0;
    std::size_t rejected_indirect = 0;
    std::size_t rejected_it_block = 0;
    std::size_t rejected_flags = 0;            // one block tests what another one compared
    std::size_t rejected_blocks = 0;
    std::size_t rejected_shape = 0;
    std::size_t rejected_reach = 0;
    std::size_t rejected_interior_entry = 0;
    std::size_t rejected_small = 0;
    std::string error;
    std::vector<std::pair<uint64_t, uint64_t>> moves;
};

// Control-flow flattening for 32-bit ARM ELF.
//
// Same shape as the other three engines -- the body becomes a dispatcher loop over blocks whose order no longer says anything about the order they run in -- and it finds its functions the same way the ARM32 junk engine does, through .ARM.exidx, because that is the only place a 32-bit ARM image says where a function ends.
//
// Where a dispatcher keeps its state is the whole of the difference between the four. x86-64 has no free register and puts the state in the System V red zone. AAPCS64 has no red zone but reserves x16 and x17, and a function using neither lends both. AAPCS32 gives neither: r12 is call-clobbered, so a body that calls anything cannot keep state there, and there is no red zone to spill to. Growing the frame is not an option either, because ARM EHABI gives a function one unwind recipe with no PC dependence: there is no way to say "SP is four lower from here on", so a frame that moves part-way through a body cannot be described at all.
//
// So this engine takes the state from one of two places, and refuses the body when it can have neither. A body that calls nothing may use r12 for its whole length. A body that calls something may use a callee-saved register its own prologue already pushes and its code never touches: the push is already there, the recipe already accounts for it, and nothing about the frame changes.
//
// Measured over 1518 flattenable bodies in eight armeabi-v7a libraries: 219 call nothing, 301 have a pushed register they never use, and 477 have one or the other.
[[nodiscard]] ElfArm32CffReport elf_arm32_flatten(const std::string& in_path,
                                                  const std::string& out_path,
                                                  const ElfArm32CffOptions& opts = {});

} // namespace ObfuGuard

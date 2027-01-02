// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace ObfuGuard {

struct ElfArm32CffOptions {
    std::size_t max_functions = 0;   // 0 means every eligible body
    uint64_t min_size = 16;
    std::size_t min_blocks = 3;      // below this there is nothing to flatten
};

struct ElfArm32CffReport {
    std::size_t eligible = 0;
    std::size_t flattened = 0;
    std::size_t rejected_personality = 0;
    std::size_t rejected_mode = 0;
    std::size_t rejected_small = 0;
    std::size_t rejected_shape = 0;
    std::size_t rejected_interior_entry = 0;   // the jump at the top would go over something else's way in
    std::size_t rejected_indirect = 0;         // a switch whose table could not be measured
    std::size_t rejected_blocks = 0;
    std::size_t rejected_register = 0;         // every register is wanted by some block
    std::size_t rejected_flags = 0;            // fewer than two blocks can stand the compares of a dispatcher in front of them
    std::size_t rejected_reach = 0;            // could not be laid out where it goes
    std::string error;
    std::vector<std::pair<uint64_t, uint64_t>> moves;
};

// Control-flow flattening for 32-bit ARM ELF, Thumb and ARM code alike.
//
// The body becomes blocks in no particular order behind one dispatcher, as in the other engines, and functions are found through .ARM.exidx, the only place a 32-bit ARM image says where one ends.
//
// Nowhere is there room for a state that lasts. r12 does not survive a call, there is no red zone, and EHABI gives a function one unwind recipe with no pc in it, so a frame that grew on the way could not be described. So the state does not last: a block's last act is to put the number of the next into a register and go to the dispatcher, and after that the register is free again. What it takes is a register that no block reads before writing it, and that is nearly always there.
//
// The condition flags are the other thing that passes from block to block, and the dispatcher cannot avoid them, because r12 and lr cannot be tested any other way. A block that wants the flags of the one before is not put behind the dispatcher but written out again after every block that leads to it.
//
// Only what the entry provably reaches is taken apart. The old bytes stay, with a branch into the copy at the head of each block, so a switch keeps its table and anything that comes in below the top still arrives.
[[nodiscard]] ElfArm32CffReport elf_arm32_flatten(const std::string& in_path,
                                                  const std::string& out_path,
                                                  const ElfArm32CffOptions& opts = {});

} // namespace ObfuGuard

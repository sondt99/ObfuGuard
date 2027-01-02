// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace ObfuGuard {

struct ElfArm64CffOptions {
    std::size_t max_functions = 0;   // 0 means every eligible body
    uint64_t min_size = 16;          // four instructions: the jump left behind is one, and three blocks want about that much
    std::size_t min_blocks = 3;      // below this there is nothing to flatten
};

struct ElfArm64CffReport {
    std::size_t eligible = 0;
    std::size_t flattened = 0;
    std::size_t rejected_handler = 0;
    std::size_t rejected_small = 0;
    std::size_t rejected_blocks = 0;
    std::size_t rejected_register = 0;     // every register the state could travel in is live from some block into another
    std::size_t rejected_rules = 0;        // the unwind rules could not be read, or not written again
    std::size_t rejected_top = 0;          // something enters under the jump that replaces the top
    std::size_t rejected_data = 0;         // the body loads some of its own instructions as data
    std::size_t rejected_reach = 0;
    std::size_t rejected_shape = 0;
    std::string error;
    std::vector<std::pair<uint64_t, uint64_t>> moves;
};

// Control-flow flattening for aarch64 ELF64.
//
// Same shape as the x86-64 engine: the body becomes a dispatcher loop over blocks whose order no longer says anything about the order they run in. Three things make it reach as far as it does.
//
// The state travels in a register that only has to be free between the end of one block and the start of the next. See elf_arm64.h; nothing is stored, SP never moves, and the flags are left alone.
//
// Only what can be shown to run is taken apart: the walk starts at the entry and follows every branch whose target the instruction names. Everything else keeps running where it was, because the old bytes are left in place but for the jump at the top. So a switch is not a reason to refuse a body. Its table goes on naming the old addresses, the case found there runs, and as soon as it arrives at a block that was taken apart it meets a branch back into the new copy. The same goes for a cold part that jumps back into the function it was split from. And a call that never returns can be the last thing in a body, which is how every function with a stack protector ends.
//
// The blocks do not all have the same frame. The one that builds it starts without, and so does whatever runs after it has been taken down. A rule program is read by address and a dispatcher is one address, so blocks are dealt out by the frame they start with and each frame gets a dispatcher of its own. Every rule is then written again for where things ended up.
[[nodiscard]] ElfArm64CffReport elf_arm64_flatten(const std::string& in_path,
                                                  const std::string& out_path,
                                                  const ElfArm64CffOptions& opts = {});

} // namespace ObfuGuard

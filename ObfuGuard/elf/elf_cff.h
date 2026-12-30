// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace ObfuGuard {

struct ElfCffOptions {
    std::size_t max_functions = 0;   // 0 means every eligible body
    uint64_t min_size = 48;
    std::size_t min_blocks = 3;      // below this there is nothing to flatten
    // Whether each edge computes its next state instead of naming it. Off by default: it costs seventeen bytes and a multiply on every transition, and what it buys is one bit an edge, not secrecy. See emit_state for the shape and docs/control-flow-flattening.md for what reading the plain form gives an attacker.
    bool opaque_state = false;
};

struct ElfCffReport {
    std::size_t eligible = 0;
    std::size_t flattened = 0;
    std::size_t rejected_handler = 0;
    std::size_t rejected_cfi_depth = 0;
    // A body whose rules reach too far in to copy, and whose blocks then turned out not to agree about the frame, so a rule program could not be written for the shuffled layout either.
    std::size_t rejected_cfi_shape = 0;
    // And how many were taken only because their rules were written again for the new layout.
    std::size_t regenerated = 0;
    std::size_t rejected_prologue_branch = 0;
    std::size_t rejected_blocks = 0;
    std::size_t rejected_shape = 0;
    std::size_t rejected_indirect = 0;
    std::size_t rejected_rel8 = 0;
    std::size_t rejected_interior_entry = 0;
    std::size_t rejected_red_zone = 0;   // nowhere below RSP that is provably unused for the dispatcher's state
    std::size_t tables_rebuilt = 0;   // switch dispatches recovered
    std::size_t table_entries = 0;
    std::string error;
    std::vector<std::pair<uint64_t, uint64_t>> moves;
};

// Control-flow flattening for ELF64.
//
// The shape is the one the PE engine uses: the body becomes a dispatcher loop over blocks whose order no longer says anything about the order they run in. What differs is what it costs to stay honest about the frame.
//
// On Windows the dispatcher had to find somewhere to keep a saved register and the flags without moving RSP, because UNWIND_INFO describes the stack by a fixed allocation, and that meant widening the function's own allocation to borrow a slot from it. The x86-64 System V ABI hands the same thing over for free: the 128 bytes below RSP are the red zone, which signal delivery is required to leave alone, so the dispatcher saves there and RSP never moves at all.
//
// What still has to be respected is where the CFI rules sit. Flattening reorders everything it touches, so a rule that takes effect part-way through the body would end up applying at whatever instruction happened to land at that offset. The bytes up to and including the last rule are therefore kept verbatim at the front, and only what follows is flattened -- which for 38% of the functions measured is the whole body, their CFI having nothing to say past offset zero.
//
// A body with an LSDA is refused outright, and here the asymmetry with the junk engine is the point: relocating a body wholesale leaves its call-site table correct, because those offsets are relative to the function's start and every instruction keeps its place within it. Flattening moves the call sites, and nothing would be describing them any more.
[[nodiscard]] ElfCffReport elf_flatten(const std::string& in_path,
                                       const std::string& out_path,
                                       const ElfCffOptions& opts = {});

} // namespace ObfuGuard

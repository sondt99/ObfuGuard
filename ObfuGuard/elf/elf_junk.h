// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace ObfuGuard {

struct ElfJunkOptions {
    std::size_t max_functions = 0;   // 0 means every eligible body
    uint64_t min_size = 16;          // smaller than this is not worth a trampoline
};

struct ElfJunkReport {
    std::size_t eligible = 0;
    std::size_t moved = 0;
    std::size_t rejected_handler = 0;
    std::size_t rejected_encoding = 0;
    std::size_t rejected_short_branch = 0;
    std::size_t rejected_displacement = 0;
    std::size_t rejected_size = 0;
    std::size_t rejected_not_code = 0;
    std::size_t rejected_indirect = 0;
    std::size_t rejected_not_pure_code = 0;
    std::size_t rejected_interior_entry = 0;
    // i386 only. A position-independent i386 function that reaches global data calls a thunk that returns its own address, then adds `_GLOBAL_OFFSET_TABLE_ - .` to it. That immediate is computed from where the add sits, so the same bytes at a new address name a different place, and nothing in the instruction says it is anything but an ordinary add. 7% of the bodies in the corpus do this; refusing them is cheaper than guessing which adds are which.
    std::size_t rejected_got_thunk = 0;
    // MIPS only. The jump left behind has to build its destination out of sixteen-bit pieces, and this counts the bodies whose new address is past the top of the forty-eight bits the longest form carries, or too far from the original for the form that adds a distance.
    std::size_t rejected_unreachable = 0;
    std::size_t tables_rebuilt = 0;    // switch dispatches recovered
    std::size_t table_entries = 0;
    std::string error;
    // old -> new, for the gate and for diagnosing a move that goes wrong.
    std::vector<std::pair<uint64_t, uint64_t>> moves;
};

// Moves function bodies into appended executable memory, leaves a jump behind, and describes each body at its new address.
//
// The description is the part that cannot be skipped. A body with no FDE covering it is invisible to the unwinder: the first exception that crosses it walks into a frame nothing describes. DWARF makes this cheap in a way the PE side is not -- every CFI rule is an offset from the function's start, so the original FDE is copied verbatim and four bytes of initial_location are patched to point at the new address.
//
// What is refused, and why:
//   * a personality routine on the CIE   - its pointer is usually pcrel, so
//                                          the CIE cannot be copied elsewhere
//   * an FDE encoding that is not pcrel|sdata4 - unhandled, so not guessed at
//   * a short branch leaving the body    - rel8 reaches 127 bytes; after the
//                                          move the target is far away, and
//                                          widening it would change every
//                                          offset after it
//   * a displacement that no longer fits - a RIP-relative operand adjusted by
//                                          the move must still fit in int32
//   * anything outside the program's own - the PLT's single FDE covers a run
//     code section                          of stubs that callers enter at
//                                           every 16-byte offset, not just
//                                           the first
//   * an indirect jump this cannot account for - a switch dispatch is read
//                                           back out of the instructions
//                                           around it and its table rebuilt
//                                           beside the moved body; a jump
//                                           through a register that does not
//                                           come from one is still refused
[[nodiscard]] ElfJunkReport elf_inject_junk(const std::string& in_path,
                                            const std::string& out_path,
                                            const ElfJunkOptions& opts = {});

} // namespace ObfuGuard

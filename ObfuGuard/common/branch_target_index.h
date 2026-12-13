// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "function_info.h"
#include "../pe/pe.h"

#include <cstdint>
#include <vector>

namespace ObfuGuard {

// Index of every *direct* branch target in the known code of the image.
//
// Why this exists: both engines keep a trampoline/stub only at a function's
// entry RVA and destroy the rest of the original body (junk mode fills it with
// junk, CFF overwrites it with random padding). That is only sound if every
// inbound reference targets the entry.
//
// MSVC routinely violates that assumption:
//   * /OPT:ICF folds identical tails, so one function branches into the middle
//     of another,
//   * shared epilogues and tail-merged blocks are reached by `jmp rel32` from
//     a sibling function.
//
// A branch into a destroyed body executes junk. This index finds those cases so
// the affected function can be skipped instead of corrupted.
class BranchTargetIndex {
public:
    // Disassembles each supplied function body (PDB bounds, not a linear sweep,
    // so data-in-code does not desynchronise the decoder) and records every
    // direct call/jump target together with the entry RVA of the function the
    // branch was found in.
    BranchTargetIndex(pe64& pe, const std::vector<FunctionInfo>& functions);

    [[nodiscard]] bool available() const noexcept { return available_; }
    [[nodiscard]] std::size_t reference_count() const noexcept { return refs_.size(); }

    // True if this function body contains an indirect JMP (`jmp rax`,
    // `jmp qword ptr [r9+rax*8]`). Its destination is computed at runtime from
    // the ORIGINAL layout -- a switch jump table, or a tail call through a
    // register -- and nothing in either pipeline can rewrite it. Moving such a
    // function leaves the table entries pointing at the body that was just
    // filled with junk. Indirect CALL is deliberately not reported: it returns
    // to the following instruction, so relocation does not invalidate it.
    [[nodiscard]] bool has_indirect_jump(uint32_t func_rva) const;

    // True if some instruction branches to an address strictly inside
    // (func_rva, func_rva + func_size) from *outside* this function.
    // Targets equal to func_rva are fine: the trampoline/stub sits there.
    [[nodiscard]] bool has_external_inbound_target(uint32_t func_rva,
                                                   uint32_t func_size) const;

    // Entry RVA of one function that branches into the body, for diagnostics.
    // Returns 0 when there is none.
    [[nodiscard]] uint32_t first_external_source(uint32_t func_rva,
                                                 uint32_t func_size) const;

private:
    struct Ref {
        uint32_t target;  // branch destination RVA
        uint32_t source;  // entry RVA of the function containing the branch
    };

    std::vector<Ref> refs_;  // sorted by target, then source; duplicates removed
    std::vector<uint32_t> indirect_jump_funcs_;  // sorted entry RVAs
    bool available_ = false;
};

} // namespace ObfuGuard

// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "function_info.h"
#include "unwind_index.h"
#include "../pe/pe.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace ObfuGuard {

// Every place in the image's code that refers to another place in it, so that a function something reaches below its first instruction can be left alone.
//
// Why this exists: both engines keep a trampoline/stub only at a function's entry RVA and destroy the rest of the original body (junk mode fills it with junk, CFF overwrites it with random padding). That is only sound if every inbound reference targets the entry.
//
// MSVC routinely violates that assumption:
//   * /OPT:ICF folds identical tails, so one function branches into the middle
//     of another,
//   * shared epilogues and tail-merged blocks are reached by `jmp rel32` from
//     a sibling function.
//
// A reference this does not know about looks exactly like one that is not there, and the body it goes into is destroyed. So it reads all the code there is and not only the functions it will be asked about: the ones the name filter drops, the ones too small to move, the ranges of split functions, the leaf functions the exception directory does not mention, and every executable section, because a second pass finds the first one's copies in sections of their own. Where it cannot read, it says what those bytes might be.
class BranchTargetIndex {
public:
    enum class Kind : uint8_t {
        Branch,    // a direct call or jump
        Operand,   // a RIP-relative operand: something reads those bytes, or takes their address
        Possible,  // what a stretch that could not be read says if read from some byte of it
    };

    struct Reference {
        uint32_t target = 0;
        uint32_t source = 0;  // the instruction it is in
        Kind kind = Kind::Branch;
    };

    // `functions` is what discovery found, before anything is filtered out of it. Together with the exception directory it says where instructions are known to start.
    BranchTargetIndex(pe64& pe, const std::vector<FunctionInfo>& functions, const UnwindIndex& unwind);

    [[nodiscard]] bool available() const noexcept { return stretches_ != 0; }

    // True if the whole of [rva, rva + size) is in one executable section.
    [[nodiscard]] bool in_code(uint32_t rva, uint32_t size) const noexcept;

    // Runs of code read, and how many of those ended at bytes that are not an instruction.
    [[nodiscard]] std::size_t stretches() const noexcept { return stretches_; }
    [[nodiscard]] std::size_t unread_stretches() const noexcept { return unreadable_.size(); }

    // True if this body contains an indirect JMP (`jmp rax`, `jmp qword ptr [r9+rax*8]`). Its destination is computed at runtime from the ORIGINAL layout -- a switch jump table, or a tail call through a register -- and nothing in either pipeline can rewrite it. Moving such a function leaves the table entries pointing at the body that was just filled with junk. Indirect CALL is deliberately not reported: it returns to the following instruction, so relocation does not invalidate it.
    [[nodiscard]] bool has_indirect_jump(uint32_t func_rva, uint32_t func_size) const;

    // True if the instructions of this body could not be read to its end.
    [[nodiscard]] bool is_unreadable(uint32_t func_rva, uint32_t func_size) const;

    // Something that refers to an address strictly inside (func_rva, func_rva + func_size) and would not follow the body to a new place. A target equal to func_rva is fine, the trampoline/stub sits there, and so is a branch from the body into itself, which is moved with it. An operand is not: both engines keep it on the original address. One that is certain is returned before one that is only possible.
    [[nodiscard]] std::optional<Reference> reference_into(uint32_t func_rva, uint32_t func_size) const;

private:
    struct Range {
        uint32_t begin = 0;
        uint32_t end = 0;
    };

    void find_sections(pe64& pe);
    static std::vector<Range> lay_out(const Range& section, const std::vector<Range>& known,
                                      std::vector<uint32_t>& starts);

    std::vector<Range> sections_;             // the executable ones
    std::vector<Reference> refs_;             // sorted by target, then source, then kind
    std::vector<uint32_t> indirect_jumps_;    // sorted
    std::vector<uint32_t> unreadable_;        // where each unread stretch gave out, sorted
    std::size_t stretches_ = 0;
};

} // namespace ObfuGuard

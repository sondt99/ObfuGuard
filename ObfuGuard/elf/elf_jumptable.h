// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

#include <capstone/capstone.h>

namespace ObfuGuard {

class ElfWriter;

// One switch dispatch, recovered from the code around an indirect jump.
//
// The compiler leaves no record of where a jump table is or how long it runs, so both have to be read back out of the instructions that use it. What makes that safe here is not the pattern match -- it is that every address the table yields is checked against the body it is supposed to point into, and a single entry that does not fit disqualifies the whole body.
struct JumpTable {
    uint64_t base = 0;              // where the original table sits
    uint64_t lea_addr = 0;          // the instruction that loads `base`
    uint64_t lea_size = 0;
    std::size_t lea_disp_at = 0;    // its disp32, as an offset into the body
    uint64_t bound_at = 0;          // the compare whose immediate gave the entry count
    std::vector<uint64_t> targets;  // absolute, in table order
};

enum class JumpTableResult {
    Found,          // recovered, and every entry lands on an instruction
    NotRecognised,  // the idiom is not one this reads
    Rejected,       // it is that idiom, but an entry did not check out
};

// Reads the table feeding the indirect jump at `jmp_index`, if there is one.
//
// `insn` must be the whole body decoded at its ORIGINAL address, and `boundaries` the addresses that decode produced, sorted. `lo`/`hi` bound the body. On Found, `out` holds a table whose every target is inside the body and on an instruction boundary.
JumpTableResult recover_jump_table(csh cs, const ElfWriter& w,
                                   const cs_insn* insn, std::size_t n,
                                   std::size_t jmp_index, uint64_t lo, uint64_t hi,
                                   const std::vector<uint64_t>& boundaries,
                                   JumpTable& out);

} // namespace ObfuGuard

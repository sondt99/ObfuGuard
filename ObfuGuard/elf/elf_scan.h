// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

#include <capstone/capstone.h>

namespace ObfuGuard {

inline constexpr const char* kScanOutOfMemory =
    "capstone could not allocate one instruction, so the code could not be searched for branches";

// Hands `see` every instruction of a code section, one at a time, and keeps none of them.
//
// Asked for a section in one call, cs_disasm keeps every instruction it decodes, at over a kilobyte each with the detail on: an 80 MB library took 26 GB. And it answers a shortage of memory and a byte it cannot read the same way, by returning fewer instructions, which a caller looking for branches reads as code nothing branches into.
//
// A byte that is not an instruction does not end the search. Code sections hold tables and padding, and whatever follows them can branch as well as whatever came before. `step` is how far to move before trying again: one byte on x86, four where instructions are words.
//
// False only when there was no memory for the single instruction this works in.
template <class See>
[[nodiscard]] bool for_each_instruction(csh cs, const std::vector<uint8_t>& code, uint64_t address,
                                        std::size_t step, const See& see) {
    cs_insn* const one = cs_malloc(cs);
    if (!one) return false;
    const uint8_t* at = code.data();
    std::size_t left = code.size();
    while (left) {
        if (cs_disasm_iter(cs, &at, &left, &address, one)) {
            see(*one);
            continue;
        }
        if (left <= step) break;
        at += step;
        left -= step;
        address += step;
    }
    cs_free(one, 1);
    return true;
}

} // namespace ObfuGuard

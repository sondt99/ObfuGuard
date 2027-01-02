// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <vector>

#include "elf_arm32.h"

namespace ObfuGuard::arm32 {

// The instructions the flattener writes itself, one word each in the order the bytes go into the file: in Thumb the first halfword is the low one.
//
// Written out bit by bit and not handed to an assembler, which would pick lengths of its own. Everything here has one length, and it is decided before anything is placed.

// A condition as an instruction holds it, eq 0 to le 13. The opposite of one differs in the lowest bit.
constexpr unsigned kAlways = 14;

void append(std::vector<uint8_t>& out, uint32_t word);
void append_half(std::vector<uint8_t>& out, uint32_t half);
void replace(std::vector<uint8_t>& out, std::size_t at, uint32_t word);

// Whether one instruction of this set can hold a number, which is what a block's state has to be.
[[nodiscard]] bool holds(Mode mode, uint32_t number) noexcept;

// mov.w rR, #state. In ARM the condition is part of it; in Thumb an it in front carries it.
[[nodiscard]] uint32_t put_state(Mode mode, unsigned cond, unsigned reg, uint32_t state) noexcept;
// cmp.w rR, #state.
[[nodiscard]] uint32_t test_state(Mode mode, unsigned reg, uint32_t state) noexcept;
// it <cond>, covering one instruction.
[[nodiscard]] uint32_t it(unsigned cond) noexcept;
// cbz or cbnz rR, `by` bytes past the instruction after the next one. `by` is even and at most 126.
[[nodiscard]] uint32_t branch_on_zero(bool nonzero, unsigned reg, uint32_t by) noexcept;
// What a state no dispatcher knows runs into.
void append_trap(Mode mode, std::vector<uint8_t>& out);

// Each false when `to` is out of reach from `at`.
[[nodiscard]] bool jump(Mode mode, uint64_t at, uint64_t to, uint32_t& word) noexcept;
[[nodiscard]] bool jump_if(Mode mode, unsigned cond, uint64_t at, uint64_t to, uint32_t& word) noexcept;
// bl, or the blx that changes the instruction set on the way.
[[nodiscard]] bool call(Mode mode, unsigned cond, bool exchange, uint64_t at, uint64_t to, uint32_t& word) noexcept;

// The distance in an instruction that is already there, written again so that from `at` it leads to `to`. The form and the length stay. False when `to` is out of reach, and for a form this does not know.
[[nodiscard]] bool aim_branch(Mode mode, std::vector<uint8_t>& insn, uint64_t at, uint64_t to) noexcept;
// The same for an ldr of a whole word from beside the pc.
[[nodiscard]] bool aim_load(Mode mode, std::vector<uint8_t>& insn, uint64_t at, uint64_t to) noexcept;

// rD minus a distance, in as many instructions as it takes and without touching the flags. False past 256 MB in Thumb.
[[nodiscard]] bool append_subtract(Mode mode, unsigned cond, unsigned rd, uint32_t by, std::vector<uint8_t>& out);
// An address in rD, worked out from where this is placed. Only an address behind `at`.
[[nodiscard]] bool append_address(Mode mode, unsigned cond, unsigned rd, uint64_t at, uint64_t address, std::vector<uint8_t>& out);

} // namespace ObfuGuard::arm32

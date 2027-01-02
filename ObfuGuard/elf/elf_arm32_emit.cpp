// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm32_emit.h"

namespace ObfuGuard::arm32 {
namespace {

constexpr uint32_t wide(uint32_t first, uint32_t second) noexcept { return first | (second << 16); }

// Thumb's way of holding a number: eight bits anywhere with the top one set, or a byte repeated in one of three patterns.
bool thumb_number(uint32_t n, uint32_t& field) noexcept {
    const uint32_t b = n & 0xFF;
    if (n < 256) { field = n; return true; }
    if (n == (b | b << 16)) { field = 0x100 | b; return true; }
    if (n == (b | b << 8 | b << 16 | b << 24)) { field = 0x300 | b; return true; }
    const uint32_t h = (n >> 8) & 0xFF;
    if (n == (h << 8 | h << 24)) { field = 0x200 | h; return true; }
    unsigned top = 31;
    while (!(n >> top & 1)) --top;
    const unsigned low = top - 7;
    if (n & ((1u << low) - 1)) return false;
    field = (39 - top) << 7 | ((n >> low) & 0x7F);
    return true;
}

// ARM's: eight bits rotated by an even amount.
bool arm_number(uint32_t n, uint32_t& field) noexcept {
    for (unsigned turn = 0; turn < 32; turn += 2) {
        const uint32_t back = turn ? (n << turn | n >> (32 - turn)) : n;
        if (back < 256) { field = (turn / 2) << 8 | back; return true; }
    }
    return false;
}

// Where Thumb puts the twelve bits of a number: one in the first halfword, three and eight in the second.
constexpr uint32_t with_number(uint32_t first, uint32_t second, uint32_t field) noexcept {
    return wide(first | (field >> 11 & 1) << 10, second | (field >> 8 & 7) << 12 | (field & 0xFF));
}

// The twenty-five bits b.w, bl and blx have in common. The two below the sign are stored inverted against it.
constexpr uint32_t far(uint32_t second, int64_t off) noexcept {
    const uint32_t u = static_cast<uint32_t>(off);
    const uint32_t s = u >> 24 & 1, j1 = (~(u >> 23) ^ s) & 1, j2 = (~(u >> 22) ^ s) & 1;
    return wide(0xF000u | s << 10 | (u >> 12 & 0x3FF), second | j1 << 13 | j2 << 11 | (u >> 1 & 0x7FF));
}

constexpr bool within(int64_t off, int64_t reach, int64_t step) noexcept { return off >= -reach && off < reach && off % step == 0; }

int64_t from_to(uint64_t from, uint64_t to) noexcept { return static_cast<int64_t>(to) - static_cast<int64_t>(from); }

uint32_t half_at(const std::vector<uint8_t>& bytes, std::size_t at) noexcept { return bytes[at] | uint32_t{bytes[at + 1]} << 8; }

// sub rD, rN, #number. Thumb has a second form for twelve plain bits.
uint32_t subtract(Mode mode, unsigned cond, unsigned rd, unsigned rn, uint32_t number) noexcept {
    uint32_t field = 0;
    if (mode == Mode::Arm) {
        (void)arm_number(number, field);
        return cond << 28 | 0x02400000u | rn << 16 | rd << 12 | field;
    }
    if (number < 4096) return with_number(0xF2A0u | rn, rd << 8, number);
    (void)thumb_number(number, field);
    return with_number(0xF1A0u | rn, rd << 8, field);
}

} // namespace

void append_half(std::vector<uint8_t>& out, uint32_t half) {
    out.push_back(static_cast<uint8_t>(half));
    out.push_back(static_cast<uint8_t>(half >> 8));
}

void append(std::vector<uint8_t>& out, uint32_t word) {
    append_half(out, word);
    append_half(out, word >> 16);
}

void replace(std::vector<uint8_t>& out, std::size_t at, uint32_t word) {
    for (unsigned k = 0; k < 4; ++k) out[at + k] = static_cast<uint8_t>(word >> 8 * k);
}

bool holds(Mode mode, uint32_t number) noexcept {
    uint32_t field = 0;
    return mode == Mode::Thumb ? thumb_number(number, field) : arm_number(number, field);
}

uint32_t put_state(Mode mode, unsigned cond, unsigned reg, uint32_t state) noexcept {
    uint32_t field = 0;
    if (mode == Mode::Arm) {
        (void)arm_number(state, field);
        return cond << 28 | 0x03A00000u | reg << 12 | field;
    }
    (void)thumb_number(state, field);
    return with_number(0xF04Fu, reg << 8, field);
}

uint32_t test_state(Mode mode, unsigned reg, uint32_t state) noexcept {
    uint32_t field = 0;
    if (mode == Mode::Arm) {
        (void)arm_number(state, field);
        return kAlways << 28 | 0x03500000u | reg << 16 | field;
    }
    (void)thumb_number(state, field);
    return with_number(0xF1B0u | reg, 0x0F00u, field);
}

uint32_t it(unsigned cond) noexcept { return 0xBF08u | cond << 4; }

uint32_t branch_on_zero(bool nonzero, unsigned reg, uint32_t by) noexcept {
    return 0xB100u | (nonzero ? 0x0800u : 0u) | (by >> 6 & 1) << 9 | (by >> 1 & 0x1F) << 3 | reg;
}

void append_trap(Mode mode, std::vector<uint8_t>& out) {
    if (mode == Mode::Thumb) append_half(out, 0xDE00u);
    else append(out, 0xE7F000F0u);
}

bool jump(Mode mode, uint64_t at, uint64_t to, uint32_t& word) noexcept {
    if (mode == Mode::Thumb) {
        const int64_t off = from_to(at + 4, to);
        if (!within(off, int64_t{1} << 24, 2)) return false;
        word = far(0x9000u, off);
        return true;
    }
    return jump_if(mode, kAlways, at, to, word);
}

bool jump_if(Mode mode, unsigned cond, uint64_t at, uint64_t to, uint32_t& word) noexcept {
    if (mode == Mode::Thumb) {
        const int64_t off = from_to(at + 4, to);
        if (!within(off, int64_t{1} << 20, 2)) return false;
        const uint32_t u = static_cast<uint32_t>(off);
        word = wide(0xF000u | (u >> 20 & 1) << 10 | cond << 6 | (u >> 12 & 0x3F),
                    0x8000u | (u >> 18 & 1) << 13 | (u >> 19 & 1) << 11 | (u >> 1 & 0x7FF));
        return true;
    }
    const int64_t off = from_to(at + 8, to);
    if (!within(off, int64_t{1} << 25, 4)) return false;
    word = cond << 28 | 0x0A000000u | (static_cast<uint32_t>(off) >> 2 & 0x00FFFFFFu);
    return true;
}

bool call(Mode mode, unsigned cond, bool exchange, uint64_t at, uint64_t to, uint32_t& word) noexcept {
    if (mode == Mode::Thumb) {
        // The blx counts from the word it is in, since it lands on one.
        const int64_t off = from_to(exchange ? (at + 4) & ~uint64_t{3} : at + 4, to);
        if (!within(off, int64_t{1} << 24, exchange ? 4 : 2)) return false;
        word = far(exchange ? 0xC000u : 0xD000u, off);
        return true;
    }
    const int64_t off = from_to(at + 8, to);
    if (!within(off, int64_t{1} << 25, exchange ? 2 : 4)) return false;
    const uint32_t u = static_cast<uint32_t>(off);
    word = (exchange ? 0xFA000000u | (u >> 1 & 1) << 24 : cond << 28 | 0x0B000000u) | (u >> 2 & 0x00FFFFFFu);
    return true;
}

bool aim_branch(Mode mode, std::vector<uint8_t>& insn, uint64_t at, uint64_t to) noexcept {
    if (insn.size() == 2) {
        const int64_t off = from_to(at + 4, to);
        const uint32_t was = half_at(insn, 0), u = static_cast<uint32_t>(off);
        uint32_t now = 0;
        if ((was & 0xF800u) == 0xE000u && within(off, 2048, 2)) now = 0xE000u | (u >> 1 & 0x7FFu);
        else if ((was & 0xF000u) == 0xD000u && (was >> 8 & 15) < kAlways && within(off, 256, 2)) now = (was & 0xFF00u) | (u >> 1 & 0xFFu);
        // cbz and cbnz, which only go forwards.
        else if ((was & 0xF500u) == 0xB100u && off >= 0 && within(off, 128, 2)) now = (was & 0xFD07u) | (u >> 6 & 1) << 9 | (u >> 1 & 0x1Fu) << 3;
        else return false;
        insn[0] = static_cast<uint8_t>(now);
        insn[1] = static_cast<uint8_t>(now >> 8);
        return true;
    }
    if (insn.size() != 4) return false;
    uint32_t word = half_at(insn, 0) | half_at(insn, 2) << 16;
    bool reaches = false;
    if (mode == Mode::Arm) {
        const unsigned cond = word >> 28;
        if ((word >> 25 & 7) != 5) return false;
        if (cond == 15) reaches = call(mode, kAlways, /*exchange=*/true, at, to, word);
        else if (word >> 24 & 1) reaches = call(mode, cond, /*exchange=*/false, at, to, word);
        else reaches = jump_if(mode, cond, at, to, word);
    } else {
        if ((word & 0x8000F800u) != 0x8000F000u) return false;
        switch (word >> 28 & 5) {
            case 0: {
                const unsigned cond = word >> 6 & 15;
                reaches = cond < kAlways && jump_if(mode, cond, at, to, word);
                break;
            }
            case 1: reaches = jump(mode, at, to, word); break;
            case 4: reaches = call(mode, kAlways, /*exchange=*/true, at, to, word); break;
            default: reaches = call(mode, kAlways, /*exchange=*/false, at, to, word); break;
        }
    }
    if (reaches) replace(insn, 0, word);
    return reaches;
}

bool aim_load(Mode mode, std::vector<uint8_t>& insn, uint64_t at, uint64_t to) noexcept {
    const int64_t off = from_to((at + (mode == Mode::Thumb ? 4 : 8)) & ~uint64_t{3}, to);
    if (insn.size() == 2) {
        if ((half_at(insn, 0) & 0xF800u) != 0x4800u || off < 0 || !within(off, 1024, 4)) return false;
        insn[0] = static_cast<uint8_t>(off / 4);
        return true;
    }
    if (insn.size() != 4 || off <= -4096 || off >= 4096) return false;
    const uint32_t far_off = static_cast<uint32_t>(off < 0 ? -off : off), up = off < 0 ? 0u : 1u;
    uint32_t word = half_at(insn, 0) | half_at(insn, 2) << 16;
    if (mode == Mode::Thumb) {
        if ((word & 0xFF7Fu) != 0xF85Fu) return false;
        word = (word & 0xF000FF7Fu) | up << 7 | far_off << 16;
    } else {
        if ((word & 0x0F7F0000u) != 0x051F0000u) return false;
        word = (word & 0xFF7FF000u) | up << 23 | far_off;
    }
    replace(insn, 0, word);
    return true;
}

namespace {

// Take `by` off rN into rD, a piece that fits at a time.
bool take_off(Mode mode, unsigned cond, unsigned rd, unsigned rn, uint32_t by, std::vector<uint8_t>& out) {
    if (mode == Mode::Thumb && by >> 28) return false;
    const unsigned first = mode == Mode::Thumb ? 12 : 8;
    for (unsigned low = 0, width = first; low < 32 && by; low += width, width = 8) {
        const uint32_t piece = by & (((1u << width) - 1) << low);
        if (!piece) continue;
        append(out, subtract(mode, cond, rd, rn, piece));
        rn = rd;
        by -= piece;
    }
    return true;
}

} // namespace

bool append_subtract(Mode mode, unsigned cond, unsigned rd, uint32_t by, std::vector<uint8_t>& out) { return take_off(mode, cond, rd, rd, by, out); }

bool append_address(Mode mode, unsigned cond, unsigned rd, uint64_t at, uint64_t address, std::vector<uint8_t>& out) {
    const uint64_t pc = at + (mode == Mode::Thumb ? 4 : 8);
    if (address >= pc || pc - address > UINT32_MAX) return false;
    const uint32_t by = static_cast<uint32_t>(pc - address);
    if (mode == Mode::Arm) return take_off(mode, cond, rd, 15, by, out);
    append_half(out, 0x4678u | (rd & 8) << 4 | (rd & 7));        // mov rD, pc
    return take_off(mode, cond, rd, rd, by, out);
}

} // namespace ObfuGuard::arm32

// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstddef>
#include <cstdint>

namespace ObfuGuard {

// The unwind codes at the end of an UNWIND_INFO, as the x64 ABI defines them: an array of two-byte slots, in which one operation takes one, two or three.
//
// The count and the opcodes come out of the file, so a walk over them has to survive a file that lies. The two walks this replaces kept their place in a uint8_t. With CountOfCodes at 255 and a two-slot operation in the last slot, the next place was 256, which is 0 in eight bits, and they started again on the same bytes and never came back.
constexpr uint8_t UWOP_PUSH_NONVOL = 0;
constexpr uint8_t UWOP_ALLOC_LARGE = 1;
constexpr uint8_t UWOP_ALLOC_SMALL = 2;
constexpr uint8_t UWOP_SET_FPREG = 3;
constexpr uint8_t UWOP_SAVE_NONVOL = 4;
constexpr uint8_t UWOP_SAVE_NONVOL_FAR = 5;
// 6 and 7 changed meaning. In version 1 they saved the low half of an xmm register, near and far. Version 2 took 6 to say where the epilogues are and left 7 spare.
constexpr uint8_t UWOP_SAVE_XMM_OR_EPILOG = 6;
constexpr uint8_t UWOP_SAVE_XMM_FAR_OR_SPARE = 7;
constexpr uint8_t UWOP_SAVE_XMM128 = 8;
constexpr uint8_t UWOP_SAVE_XMM128_FAR = 9;
constexpr uint8_t UWOP_PUSH_MACHFRAME = 10;

constexpr std::size_t UNWIND_CODE_BYTES = 2;

struct UnwindCode {
    std::size_t slot = 0;  // its first slot; any others follow
    uint8_t slots = 0;
    uint8_t op = 0;
    uint8_t info = 0;
};

// How many slots an operation takes, or 0 for one the ABI does not define. Guessing one slot for an operation nobody has heard of reads its payload as further operations.
[[nodiscard]] constexpr uint8_t unwind_code_slots(uint8_t version, uint8_t op, uint8_t info) noexcept {
    switch (op) {
    case UWOP_PUSH_NONVOL:
    case UWOP_ALLOC_SMALL:
    case UWOP_SET_FPREG:
        return 1;
    case UWOP_ALLOC_LARGE:
        return info == 0 ? 2 : info == 1 ? 3 : 0;
    case UWOP_SAVE_NONVOL:
    case UWOP_SAVE_XMM128:
        return 2;
    case UWOP_SAVE_NONVOL_FAR:
    case UWOP_SAVE_XMM128_FAR:
    case UWOP_SAVE_XMM_FAR_OR_SPARE:
        return 3;
    case UWOP_SAVE_XMM_OR_EPILOG:
        return version == 1 ? 2 : 1;
    case UWOP_PUSH_MACHFRAME:
        return info <= 1 ? 1 : 0;
    default:
        return 0;
    }
}

// Hands `see` each operation in turn. False when the array cannot be read to its end: an operation the ABI does not define, or one whose slots run past the count. What `see` was given before that point is not to be trusted either, since the reading may have gone wrong earlier.
template <class See>
[[nodiscard]] bool for_each_unwind_code(const uint8_t* codes, std::size_t count, uint8_t version,
                                        const See& see) {
    std::size_t at = 0;
    while (at < count) {
        const uint8_t packed = codes[at * UNWIND_CODE_BYTES + 1];
        UnwindCode code;
        code.slot = at;
        code.op = static_cast<uint8_t>(packed & 0x0F);
        code.info = static_cast<uint8_t>(packed >> 4);
        code.slots = unwind_code_slots(version, code.op, code.info);
        if (code.slots == 0 || code.slots > count - at)
            return false;
        see(code);
        at += code.slots;
    }
    return true;
}

} // namespace ObfuGuard

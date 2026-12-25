// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <vector>

namespace ObfuGuard {

class ElfIndex;
class ElfWriter;
struct FdeEntry;

// One body that has been copied somewhere else and now needs describing.
struct MovedBody {
    const FdeEntry* fde = nullptr;
    uint64_t new_va = 0;
    // What the copy measures, when that is not what the original measured. Zero keeps the FDE's own range, which is what a body that was moved verbatim wants. Flattening makes a body longer, and the range has to say so or the unwinder stops describing it part-way through.
    uint64_t new_size = 0;
};

// Describes the moved bodies to the unwinder, and leaves the ones that did not move described as they were.
//
// This is the half of the ELF work that has nothing to do with the machine the code runs on. DWARF CFI is position-independent by construction: every rule in an FDE is an offset from the function's start, and so is the call-site table in an LSDA, so a body that moves is still described by the same FDE once its initial_location is re-pointed. What has to be rewritten is only the handful of pointers that are relative to where they themselves sit -- initial_location, the LSDA pointer, the CIE's personality routine -- because those bytes are the ones that moved.
//
// An aarch64 image carries all of it in exactly the same shape as an x86-64 one: "zR" augmentation, pointer encoding 0x1B, .eh_frame_hdr version 1 with a 0x3B search table. Measured across the Android NDK's own aarch64 libraries, those FDEs cover 99.7-100% of .text. So this is written once and both engines use it.
//
// Adds .0ehfrm and .0ehhdr to the writer and repoints PT_GNU_EH_FRAME at the new header. False means some body could not be described, and then the writer must not be saved: code that has moved and has no unwind rules is worse than no output.
[[nodiscard]] bool rebuild_unwind(ElfWriter& w, const ElfIndex& idx,
                                  const std::vector<MovedBody>& moves);

// How far into a body the last of its CFI rules applies, in bytes. Anything beyond that offset may be reordered; anything at or before it may not.
//
// `code_align` is the CIE's code alignment factor, and it is not optional: every advance_loc is in units of it, so reading the offset as bytes is right on x86-64, where it is 1, and wrong by a factor of four on every aarch64 image, where it is 4.
//
// False means the rules could not be read to the end, and the caller must treat the body as untouchable rather than guess.
[[nodiscard]] bool cfi_last_rule_offset(const std::vector<uint8_t>& fde, uint32_t cfi_at,
                                        uint64_t code_align, uint64_t& out);

} // namespace ObfuGuard

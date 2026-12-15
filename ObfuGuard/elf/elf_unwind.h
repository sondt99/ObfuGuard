// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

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
};

// Describes the moved bodies to the unwinder, and leaves the ones that did
// not move described as they were.
//
// This is the half of the ELF work that has nothing to do with the machine
// the code runs on. DWARF CFI is position-independent by construction: every
// rule in an FDE is an offset from the function's start, and so is the
// call-site table in an LSDA, so a body that moves is still described by the
// same FDE once its initial_location is re-pointed. What has to be rewritten
// is only the handful of pointers that are relative to where they themselves
// sit -- initial_location, the LSDA pointer, the CIE's personality routine --
// because those bytes are the ones that moved.
//
// An aarch64 image carries all of it in exactly the same shape as an x86-64
// one: "zR" augmentation, pointer encoding 0x1B, .eh_frame_hdr version 1 with
// a 0x3B search table. Measured across the Android NDK's own aarch64
// libraries, those FDEs cover 99.7-100% of .text. So this is written once and
// both engines use it.
//
// Adds .0ehfrm and .0ehhdr to the writer and repoints PT_GNU_EH_FRAME at the
// new header. False means nothing was written and the image is unchanged.
[[nodiscard]] bool rebuild_unwind(ElfWriter& w, const ElfIndex& idx,
                                  const std::vector<MovedBody>& moves);

} // namespace ObfuGuard

// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "../pe/pe.h"

#include <cstdint>
#include <vector>

namespace ObfuGuard {

// Index of every base-relocation site in the image.
//
// Why this exists: junk mode copies a function body byte-for-byte to a new
// address, but nothing clones the `.reloc` entries that describe absolute
// addresses inside that body. The loader's entry still points at the ORIGINAL
// site -- which create_trampoline has just filled with junk -- so under ASLR the
// junk gets "fixed up" while the live copy keeps a stale preferred-base address.
// ASLR is on for every modern MSVC link, so this is not an edge case.
//
// Cloning the entries (rebasing each one to new_rva + (site - old_rva)) is the
// complete fix and is tracked as future work. Until the rebuilt `.reloc` can be
// tested on Windows, the safe behaviour is to refuse to move a body that
// contains one: most x64 code addresses data RIP-relatively, so the coverage
// cost is small, while the failure mode this prevents is a wrong absolute
// address in running code.
class RelocIndex {
public:
    // Parses IMAGE_DIRECTORY_ENTRY_BASERELOC out of the VA-mapped image.
    // Never throws: a malformed table sets malformed() instead, and callers
    // fail closed on that.
    explicit RelocIndex(pe64& pe);

    [[nodiscard]] bool available() const noexcept { return available_; }
    [[nodiscard]] bool malformed() const noexcept { return malformed_; }
    [[nodiscard]] std::size_t size() const noexcept { return sites_.size(); }

    // True if any relocation site falls in [rva, rva + size).
    [[nodiscard]] bool covers(uint32_t rva, uint32_t size) const;

    // RVA of the first covering site, or 0 when there is none.
    [[nodiscard]] uint32_t first_site(uint32_t rva, uint32_t size) const;

private:
    std::vector<uint32_t> sites_;  // sorted ascending, IMAGE_REL_BASED_ABSOLUTE excluded
    bool available_ = false;
    bool malformed_ = false;
};

} // namespace ObfuGuard

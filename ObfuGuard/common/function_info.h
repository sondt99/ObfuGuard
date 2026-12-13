// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <string>
#include <cstdint>
#include <vector>

namespace ObfuGuard {

struct FunctionInfo {
    std::string name;
    uint32_t pdb_offset = 0;
    uint32_t rva = 0;
    uint32_t size = 0;

    // Set only when the CFF gate accepted this function on the strength of a
    // frame slot (see common/frame_slot.h). Zero means the ordinary rules
    // applied and the engine must not widen anything.
    uint32_t frame_slot_alloc = 0;   // N, the allocation the prologue makes
    uint32_t frame_slot_prolog = 0;  // SizeOfProlog: kept byte-identical
};

} // namespace ObfuGuard

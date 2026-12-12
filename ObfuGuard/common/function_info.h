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
};

} // namespace ObfuGuard

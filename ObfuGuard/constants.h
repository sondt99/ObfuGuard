// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>

namespace ObfuGuard {

    // PE format constants
    constexpr uint32_t PE_FILE_ALIGNMENT = 0x200;
    constexpr uint32_t PE_SECTION_ALIGNMENT = 0x1000;
    constexpr uint32_t PE_MAX_SECTIONS = 96;
    constexpr uint32_t PE_SECTION_SAFETY_MARGIN = 10;
    constexpr uint32_t PE_RESERVED_SYSTEM_SECTIONS = 5;
    // One slot kept free for the rebuilt exception directory (.0Pdata), which is appended after injection; see common/pdata_builder.h.
    constexpr uint32_t PE_RESERVED_PDATA_SECTIONS = 1;
    // Where pdata_builder writes the rebuilt exception directory. Also the marker that says an image is already this tool's output.
    constexpr const char* PDATA_REBUILD_SECTION_NAME = ".0Pdata";

// Worst-case growth of a function under Control Flow Flattening: a 14-byte dispatcher entry per basic block, a 12-byte transition per outgoing edge, and 4 bytes per rel8 conditional branch widened to rel32. A body made of 2-byte conditional branches approaches 19x; reserve for that rather than abort.
constexpr uint64_t CFF_EXPANSION_FACTOR = 20ull;
    constexpr uint32_t MAX_PE_IMAGE_SIZE = 512 * 1024 * 1024;

    // CFF obfuscation constants
    constexpr uint32_t CFF_SECTION_SIZE = 10'000'000;
    constexpr const char* CFF_SECTION_NAME = ".0Cff";
    constexpr const char* CFF_DEV_SECTION_NAME = ".0Dev";

    // Junk code injection constants
    // The section relocated bodies go in is this and the first number that is free: .og0, or .og1 over an image that has one.
    constexpr const char* JUNK_SECTION_PREFIX = ".og";
    // The five bytes of `jmp rel32`: the least a body must hold to be moved, and all that moving it overwrites.
    constexpr uint32_t MIN_TRAMPOLINE_PATCH_SIZE = 5;
    constexpr uint32_t MAX_FUNC_SCAN_SIZE = 8192;
    constexpr uint32_t DEFAULT_SECTION_SIZE = 0x1000;
    constexpr uint32_t LARGE_BINARY_SIZE_THRESHOLD = 350 * 1024;
    constexpr uint32_t MIN_FUNCTION_SIZE = 5;

    // PDB constants
    constexpr uint64_t SYM_LOAD_BASE_ADDRESS = 0x10000000;

    // Instruction format buffer
    constexpr size_t INSTRUCTION_FORMAT_BUFFER_SIZE = 256;

}

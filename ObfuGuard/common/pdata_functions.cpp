// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "pdata_functions.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

namespace ObfuGuard {
namespace {

constexpr uint32_t kRuntimeFunctionSize = 12;

struct RawRuntimeFunction {
    uint32_t begin;
    uint32_t end;
    uint32_t unwind;
};

std::string synthetic_name(uint32_t rva) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "sub_%X", rva);
    return std::string(buf);
}

} // namespace

std::vector<FunctionInfo> functions_from_pdata(pe64& pe) {
    std::vector<FunctionInfo> out;

    PIMAGE_NT_HEADERS nt = pe.get_nt();
    if (!nt)
        return out;
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION)
        return out;

    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (dir.VirtualAddress == 0 || dir.Size < kRuntimeFunctionSize)
        return out;

    std::vector<uint8_t>* buffer = pe.get_buffer();
    if (!buffer)
        return out;
    const uint8_t* image = buffer->data();
    const std::size_t image_size = buffer->size();
    if (static_cast<std::size_t>(dir.VirtualAddress) + dir.Size > image_size)
        return out;

    PIMAGE_SECTION_HEADER text = pe.get_section(".text");
    const uint32_t text_rva = text ? text->VirtualAddress : 0;

    const std::size_t count = dir.Size / kRuntimeFunctionSize;
    out.reserve(count);

    for (std::size_t i = 0; i < count; ++i) {
        RawRuntimeFunction raw{};
        std::memcpy(&raw, image + dir.VirtualAddress + i * kRuntimeFunctionSize, sizeof(raw));

        // The table is zero-padded to the section's raw size.
        if (raw.begin == 0 && raw.end == 0 && raw.unwind == 0)
            continue;
        if (raw.end <= raw.begin)
            continue;

        FunctionInfo info;
        info.rva = raw.begin;
        info.size = raw.end - raw.begin;
        // pdb_offset keeps the same meaning it has on the PDB path: an offset
        // relative to .text, so consumers that recompute rva from it agree.
        info.pdb_offset = raw.begin >= text_rva ? raw.begin - text_rva : 0;
        info.name = synthetic_name(raw.begin);
        out.push_back(std::move(info));
    }

    // MSVC emits separate entries for catch/finally funclets, and chained entries
    // can repeat a Begin. Keep one record per start address, the largest, so a
    // funclet never shadows the function that encloses it.
    std::sort(out.begin(), out.end(), [](const FunctionInfo& a, const FunctionInfo& b) {
        return a.rva != b.rva ? a.rva < b.rva : a.size > b.size;
    });
    out.erase(std::unique(out.begin(), out.end(),
                          [](const FunctionInfo& a, const FunctionInfo& b) {
                              return a.rva == b.rva;
                          }),
              out.end());
    return out;
}

} // namespace ObfuGuard

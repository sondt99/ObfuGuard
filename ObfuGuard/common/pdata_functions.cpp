// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "pdata_functions.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>

namespace ObfuGuard {
namespace {

constexpr uint32_t kRuntimeFunctionSize = 12;
constexpr uint8_t kUnwindFlagChainInfo = 0x4;
constexpr uint32_t kUnwindInfoHeaderSize = 4;
constexpr uint32_t kUnwindCodeSize = 2;
// Chained UNWIND_INFO may itself be chained. Microsoft does not bound the
// depth; this does, so a cyclic or hostile table cannot spin here.
constexpr int kMaxChainDepth = 8;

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

// Flags and unwind-code count from the UNWIND_INFO header, or false when the
// block is not mapped.
bool read_unwind_header(const uint8_t* image, std::size_t image_size,
                        uint32_t unwind_rva, uint8_t& flags, uint8_t& code_count) {
    if (unwind_rva == 0)
        return false;
    if (static_cast<std::size_t>(unwind_rva) + kUnwindInfoHeaderSize > image_size)
        return false;
    const uint8_t* ui = image + unwind_rva;
    flags = static_cast<uint8_t>(ui[0] >> 3);
    code_count = ui[2];
    return true;
}

// A chained UNWIND_INFO carries, after its unwind codes, the RUNTIME_FUNCTION
// of the range it continues. Follows that to the primary entry and reports its
// Begin RVA.
bool chain_primary(const uint8_t* image, std::size_t image_size,
                   uint32_t unwind_rva, uint32_t& primary_begin) {
    for (int depth = 0; depth < kMaxChainDepth; ++depth) {
        uint8_t flags = 0;
        uint8_t code_count = 0;
        if (!read_unwind_header(image, image_size, unwind_rva, flags, code_count))
            return false;
        if (!(flags & kUnwindFlagChainInfo))
            return true;   // primary_begin already holds the last link's Begin

        // Unwind codes are padded to an even count.
        const std::size_t padded = (static_cast<std::size_t>(code_count) + 1u) & ~static_cast<std::size_t>(1u);
        const std::size_t rf_off =
            static_cast<std::size_t>(unwind_rva) + kUnwindInfoHeaderSize + padded * kUnwindCodeSize;
        if (rf_off + kRuntimeFunctionSize > image_size)
            return false;

        RawRuntimeFunction parent{};
        std::memcpy(&parent, image + rf_off, sizeof(parent));
        primary_begin = parent.begin;
        unwind_rva = parent.unwind;
    }
    return false;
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

    // A RUNTIME_FUNCTION is a *range*, not a function, and MSVC routinely gives
    // one function several: the primary entry covers the first range and each
    // further range gets an entry whose UNWIND_INFO carries UNW_FLAG_CHAININFO
    // and points back at the primary. Reading the table one entry at a time, as
    // this did, gets two things wrong at once -- it offers each continuation as
    // a function in its own right, and it reports the primary as ending where
    // its first range ends.
    //
    // The second is what breaks programs. Junk mode moved such a primary,
    // believing it to be 0x248 bytes when the function really ran 0x48c, and
    // filled the original with junk; control flow that re-entered the body past
    // the copied range landed in filler and hung. Every structural check passed:
    // the copy was a faithful copy of what was copied, its branches resolved,
    // and the rebuilt .pdata covered it. Only running the program on Windows
    // showed it, which is why it survived this long -- 6 of 63 corpus programs
    // hung or fell silent, and the Windows build was never affected because its
    // function list comes from the PDB.
    //
    // A function split across ranges cannot be relocated as one block, so
    // neither a continuation nor a primary that has one is offered at all. That
    // is the same answer the tool already gives for handler and chained unwind
    // data elsewhere: not relocatable, left alone.
    std::vector<RawRuntimeFunction> raw_entries;
    raw_entries.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        RawRuntimeFunction raw{};
        std::memcpy(&raw, image + dir.VirtualAddress + i * kRuntimeFunctionSize, sizeof(raw));
        // The table is zero-padded to the section's raw size.
        if (raw.begin == 0 && raw.end == 0 && raw.unwind == 0)
            continue;
        if (raw.end <= raw.begin)
            continue;
        raw_entries.push_back(raw);
    }
    std::sort(raw_entries.begin(), raw_entries.end(),
              [](const RawRuntimeFunction& a, const RawRuntimeFunction& b) {
                  return a.begin < b.begin;
              });

    std::unordered_set<uint32_t> is_continuation;
    std::unordered_set<uint32_t> has_continuation;
    for (const RawRuntimeFunction& raw : raw_entries) {
        uint8_t flags = 0;
        uint8_t code_count = 0;
        if (!read_unwind_header(image, image_size, raw.unwind, flags, code_count)) {
            // Unreadable unwind data: it cannot be shown to be a standalone
            // function, and UnwindIndex already classifies this as Malformed and
            // refuses to move it. Drop it here too rather than offer a candidate
            // every gate downstream will reject.
            is_continuation.insert(raw.begin);
            continue;
        }
        if (!(flags & kUnwindFlagChainInfo))
            continue;

        is_continuation.insert(raw.begin);
        uint32_t primary = raw.begin;
        if (chain_primary(image, image_size, raw.unwind, primary)) {
            has_continuation.insert(primary);
            continue;
        }
        // The chain did not resolve -- truncated, or deeper than the cap. The
        // table is sorted, so the enclosing function is the last primary at or
        // before this range; excluding it is the fail-closed answer.
        for (auto it = raw_entries.rbegin(); it != raw_entries.rend(); ++it) {
            if (it->begin <= raw.begin && !is_continuation.count(it->begin)) {
                has_continuation.insert(it->begin);
                break;
            }
        }
    }

    for (const RawRuntimeFunction& raw : raw_entries) {
        if (is_continuation.count(raw.begin) || has_continuation.count(raw.begin))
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

// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "unwind_index.h"

#include <algorithm>
#include <cstring>
#include <tuple>

namespace ObfuGuard {
namespace {

// UNWIND_INFO is not declared in winnt.h; layout per the x64 ABI.
//
// The flag values, unlike the struct, *are* in winnt.h -- as the object-like macros UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER and UNW_FLAG_CHAININFO, which reach this translation unit through pe.h. Those spellings are therefore unusable as declarators: the preprocessor rewrites them to their values before the compiler sees them. Hence the distinct names below. Keeping our own definitions rather than using the macros also keeps this file building where winnt.h does not define them, since they sit behind an _AMD64_ guard.
constexpr uint8_t UNWIND_FLAG_EHANDLER = 0x1;
constexpr uint8_t UNWIND_FLAG_UHANDLER = 0x2;
constexpr uint8_t UNWIND_FLAG_CHAININFO = 0x4;

constexpr uint8_t UNWIND_INFO_HEADER_SIZE = 4;  // VersionFlags, SizeOfProlog, CountOfCodes, FrameRegisterOffset
constexpr uint8_t UNWIND_CODE_SIZE = 2;
constexpr uint8_t UNWIND_INFO_VERSION_MASK = 0x07;
constexpr uint8_t UNWIND_INFO_FLAGS_SHIFT = 3;

struct RuntimeFunctionEntry {
    uint32_t begin;
    uint32_t end;
    uint32_t unwind;
};

} // namespace

const char* to_string(UnwindClass c) noexcept {
    switch (c) {
    case UnwindClass::None:       return "no unwind entry";
    case UnwindClass::Trivial:    return "trivial (no handler, no prolog codes)";
    case UnwindClass::PrologOnly: return "prolog codes only";
    case UnwindClass::Handler:    return "exception/termination handler";
    case UnwindClass::Chained:    return "chained unwind info";
    case UnwindClass::Malformed:  return "malformed unwind info";
    }
    return "unknown";
}

UnwindIndex::UnwindIndex(pe64& pe) {
    PIMAGE_NT_HEADERS nt = pe.get_nt();
    if (!nt)
        return;

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        // The directory array is shorter than slot 3; reading it would be a header over-read, and we cannot tell whether unwind data exists.
        malformed_ = true;
        return;
    }

    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (dir.VirtualAddress == 0 || dir.Size == 0)
        return;  // genuinely no exception directory: nothing to invalidate
    if (dir.Size < sizeof(RuntimeFunctionEntry)) {
        malformed_ = true;
        return;
    }

    std::vector<uint8_t>* buffer = pe.get_buffer();
    if (!buffer) {
        malformed_ = true;
        return;
    }
    const uint8_t* image = buffer->data();
    const std::size_t image_size = buffer->size();

    // The directory itself must be fully mapped before we walk it. A truncated or packed .pdata is a malformed image, not an image without unwind data: leaving available_ false here let every function sail through the gate unchecked while the report said "image has no exception directory".
    if (static_cast<std::size_t>(dir.VirtualAddress) + dir.Size > image_size) {
        malformed_ = true;
        return;
    }

    available_ = true;

    const std::size_t count = dir.Size / sizeof(RuntimeFunctionEntry);
    entries_.reserve(count);

    for (std::size_t i = 0; i < count; ++i) {
        RuntimeFunctionEntry raw{};
        std::memcpy(&raw,
                    image + dir.VirtualAddress + i * sizeof(RuntimeFunctionEntry),
                    sizeof(raw));

        // The table is zero-padded up to the section's raw size.
        if (raw.begin == 0 && raw.end == 0 && raw.unwind == 0)
            continue;

        Entry e;
        e.begin = raw.begin;
        e.end = raw.end;
        e.unwind_rva = raw.unwind;
        e.cls = UnwindClass::Malformed;

        // An entry whose range is inverted, or runs off the end of the image, or whose UNWIND_INFO header falls outside the image is unusable; keep it classified Malformed so that callers reject the function instead of silently moving it.
        const bool range_ok = raw.end > raw.begin && raw.end <= image_size;
        const bool header_ok =
            raw.unwind != 0 &&
            static_cast<std::size_t>(raw.unwind) + UNWIND_INFO_HEADER_SIZE <= image_size;

        if (range_ok && header_ok) {
            const uint8_t* ui = image + raw.unwind;
            const uint8_t version = static_cast<uint8_t>(ui[0] & UNWIND_INFO_VERSION_MASK);
            const uint8_t flags = static_cast<uint8_t>(ui[0] >> UNWIND_INFO_FLAGS_SHIFT);
            const uint8_t code_count = ui[2];

            // Unwind codes are padded to an even count; the variable tail must also be mapped or we cannot trust the classification.
            const std::size_t padded_codes = (static_cast<std::size_t>(code_count) + 1u) & ~static_cast<std::size_t>(1u);
            const std::size_t body_size =
                UNWIND_INFO_HEADER_SIZE + padded_codes * UNWIND_CODE_SIZE;

            if (version != 1 && version != 2) {
                e.cls = UnwindClass::Malformed;
            } else if (static_cast<std::size_t>(raw.unwind) + body_size > image_size) {
                e.cls = UnwindClass::Malformed;
            } else if (flags & UNWIND_FLAG_CHAININFO) {
                e.cls = UnwindClass::Chained;
            } else if (flags & (UNWIND_FLAG_EHANDLER | UNWIND_FLAG_UHANDLER)) {
                e.cls = UnwindClass::Handler;
            } else if (code_count > 0) {
                e.cls = UnwindClass::PrologOnly;
            } else {
                e.cls = UnwindClass::Trivial;
            }
        }

        entries_.push_back(e);
    }

    const auto fields = [](const Entry& e) { return std::tie(e.begin, e.end, e.unwind_rva); };
    std::sort(entries_.begin(), entries_.end(),
              [&fields](const Entry& a, const Entry& b) { return fields(a) < fields(b); });
    entries_.erase(std::unique(entries_.begin(), entries_.end(),
                               [&fields](const Entry& a, const Entry& b) { return fields(a) == fields(b); }),
                   entries_.end());

    reach_.reserve(entries_.size());
    for (const Entry& e : entries_) {
        // An end outside the image is a wrong number and not a long function. Taking its word for it would put everything after it inside that one entry.
        const uint32_t end = e.end <= image_size ? e.end : 0;
        reach_.push_back(reach_.empty() ? end : (std::max)(reach_.back(), end));
    }
}

std::vector<UnwindIndex::Entry>::const_iterator UnwindIndex::starting_from(uint32_t rva) const {
    return std::lower_bound(entries_.begin(), entries_.end(), rva,
                            [](const Entry& e, uint32_t value) { return e.begin < value; });
}

const UnwindIndex::Entry* UnwindIndex::find(uint32_t func_rva) const {
    const auto it = starting_from(func_rva);
    return it != entries_.end() && it->begin == func_rva ? &*it : nullptr;
}

bool UnwindIndex::has_duplicate_entry(uint32_t func_rva) const {
    return find(func_rva) != nullptr && has_inner_entry(func_rva, 1);
}

UnwindClass UnwindIndex::classify(uint32_t func_rva) const {
    const Entry* e = find(func_rva);
    return e ? e->cls : UnwindClass::None;
}

bool UnwindIndex::has_inner_entry(uint32_t func_rva, uint32_t size) const {
    if (size == 0)
        return false;

    const uint64_t limit = static_cast<uint64_t>(func_rva) + size;

    auto it = starting_from(func_rva);
    if (it != entries_.end() && it->begin == func_rva)
        ++it;   // the one find() returns, and so the one the function is judged on

    return it != entries_.end() && static_cast<uint64_t>(it->begin) < limit;
}

bool UnwindIndex::is_inside_other_entry(uint32_t func_rva) const {
    // Not only the nearest one before it: a short entry may lie between this address and a long one that covers both.
    const auto before = starting_from(func_rva) - entries_.begin();
    return before > 0 && func_rva < reach_[static_cast<std::size_t>(before) - 1];
}

namespace {

// Shared gate: reject anything we cannot reason about, regardless of mode.
bool common_reject(const UnwindIndex& idx,
                   uint32_t func_rva,
                   uint32_t func_size,
                   std::string& reason) {
    if (idx.has_inner_entry(func_rva, func_size)) {
        reason = "another RUNTIME_FUNCTION starts inside this function "
                 "(catch/finally funclet would be stranded)";
        return true;
    }
    if (idx.classify(func_rva) == UnwindClass::Malformed) {
        reason = "malformed unwind info";
        return true;
    }
    if (idx.is_inside_other_entry(func_rva)) {
        reason = "this address lies inside another function's RUNTIME_FUNCTION range "
                 "(separated/cold code or an ICF-folded tail); the enclosing function "
                 "is still live";
        return true;
    }
    return false;
}

} // namespace

bool cff_unwind_allows(const UnwindIndex& idx,
                       uint32_t func_rva,
                       uint32_t func_size,
                       UnwindPolicy policy,
                       std::string& reason) {
    reason.clear();

    if (policy == UnwindPolicy::Permissive)
        return true;

    if (idx.malformed()) {
        reason = "exception directory is present but unreadable; cannot determine "
                 "what moving this function would break";
        return false;
    }

    // Without an exception directory there is nothing to invalidate.
    if (!idx.available())
        return true;

    if (common_reject(idx, func_rva, func_size, reason))
        return false;

    const UnwindClass cls = idx.classify(func_rva);
    switch (cls) {
    case UnwindClass::None:
    case UnwindClass::Trivial:
        return true;
    case UnwindClass::PrologOnly:
        // Flattening reorders the prolog and changes RSP at block boundaries, so the prolog unwind codes describe an instruction stream that no longer exists. There is no correct rewrite -- only skipping is safe.
        reason = "prolog unwind codes cannot describe flattened code";
        return false;
    default:
        reason = to_string(cls);
        return false;
    }
}

bool junk_unwind_allows(const UnwindIndex& idx,
                        uint32_t func_rva,
                        uint32_t func_size,
                        UnwindPolicy policy,
                        std::string& reason) {
    reason.clear();

    if (policy == UnwindPolicy::Permissive)
        return true;

    if (idx.malformed()) {
        reason = "exception directory is present but unreadable; cannot determine "
                 "what moving this function would break";
        return false;
    }

    if (!idx.available())
        return true;

    if (common_reject(idx, func_rva, func_size, reason))
        return false;

    const UnwindClass cls = idx.classify(func_rva);
    switch (cls) {
    case UnwindClass::None:
    case UnwindClass::Trivial:
    case UnwindClass::PrologOnly:
        // The body is copied byte-for-byte, so prolog codes stay valid for the copy; ObfuGuard::rebuild_exception_directory() emits a matching RUNTIME_FUNCTION for the new range (see common/pdata_builder.h).
        return true;
    default:
        reason = to_string(cls);
        return false;
    }
}

} // namespace ObfuGuard

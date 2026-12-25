// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "../pe/pe.h"

#include <cstdint>
#include <string>
#include <vector>

namespace ObfuGuard {

// Classification of the x64 unwind data (IMAGE_DIRECTORY_ENTRY_EXCEPTION -> RUNTIME_FUNCTION -> UNWIND_INFO) attached to one function.
//
// Why this matters: both obfuscation modes move code to a new RVA. The x64 unwinder resolves RIP -> RUNTIME_FUNCTION by binary search over .pdata. Code at an RVA with no entry is treated as a *leaf* frame, so RtlVirtualUnwind pops a return address that was never pushed. Any exception, SEH filter, or stack walk crossing such a frame corrupts the unwind state.
enum class UnwindClass : uint8_t {
    None = 0,    // no RUNTIME_FUNCTION starts at this RVA (true leaf, no frame)
    Trivial,     // entry exists but has no handler, no chaining and no prolog codes
    PrologOnly,  // prolog unwind codes only -- position independent, carries over
                 // to a byte-identical copy of the body at a different RVA
    Handler,     // UNW_FLAG_EHANDLER / UNW_FLAG_UHANDLER: the handler's scope
                 // table stores RVAs of try/catch ranges inside the old body
    Chained,     // UNW_FLAG_CHAININFO: references another RUNTIME_FUNCTION by RVA
    Malformed,   // out-of-bounds or unreadable unwind data -- always unsafe
};

[[nodiscard]] const char* to_string(UnwindClass c) noexcept;

// How aggressively the engines are allowed to ignore unwind constraints.
enum class UnwindPolicy : uint8_t {
    Safe = 0,    // default: never move a function whose unwind data cannot be honored
    Permissive,  // research escape hatch: move anyway (produces binaries that
                 // break on any exception crossing a moved frame)
};

class UnwindIndex {
public:
    struct Entry {
        uint32_t begin = 0;       // RVA, inclusive
        uint32_t end = 0;         // RVA, exclusive
        uint32_t unwind_rva = 0;  // RVA of the UNWIND_INFO block
        UnwindClass cls = UnwindClass::None;
    };

    // Parses the exception directory out of the VA-mapped image held by `pe`. Never throws for malformed tables: individual bad entries are recorded as UnwindClass::Malformed so callers fail closed on them.
    explicit UnwindIndex(pe64& pe);

    [[nodiscard]] bool available() const noexcept { return available_; }

    // True when an exception directory is present but could not be read (truncated or packed .pdata). Distinct from "no directory at all": with no directory there is nothing to invalidate, but an unreadable one means the gates have no idea what they would be breaking.
    [[nodiscard]] bool malformed() const noexcept { return malformed_; }
    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }
    [[nodiscard]] const std::vector<Entry>& entries() const noexcept { return entries_; }

    // Entry whose Begin == func_rva, or nullptr. The lowest of them in the order described at entries_ when there are several.
    [[nodiscard]] const Entry* find(uint32_t func_rva) const;

    // Classification of the entry starting exactly at func_rva.
    [[nodiscard]] UnwindClass classify(uint32_t func_rva) const;

    // True if the directory describes func_rva more than once, and not the same way each time. Whatever is decided about such a function is decided on one of its descriptions and goes against the other.
    [[nodiscard]] bool has_duplicate_entry(uint32_t func_rva) const;

    // True if any RUNTIME_FUNCTION but the one find() returns starts in [func_rva, func_rva + size). MSVC emits separate entries for catch/finally funclets that live inside the parent's PDB-reported range; moving the parent would strand them.
    [[nodiscard]] bool has_inner_entry(uint32_t func_rva, uint32_t size) const;

    // True if any entry that starts before func_rva reaches past it. find() only matches an exact Begin, so a PDB-reported chunk interior to a live function (separated/cold code, S_SEPCODE, an ICF-folded tail) classified as None -- "true leaf, nothing to preserve" -- and sailed through both gates.
    [[nodiscard]] bool is_inside_other_entry(uint32_t func_rva) const;

private:
    // The first entry that starts at or after `rva`.
    [[nodiscard]] std::vector<Entry>::const_iterator starting_from(uint32_t rva) const;

    // Ascending by begin, then end, then unwind_rva, without repetitions. The order has to be a total one: std::sort leaves entries it finds equal wherever the implementation likes, libstdc++ and MSVC like different places, and what the tool decided about two entries with one begin used to depend on which of them had built it.
    std::vector<Entry> entries_;
    std::vector<uint32_t> reach_;                     // reach_[i] is the highest end among entries_[0..i]
    bool available_ = false;
    bool malformed_ = false;
};

// Eligibility gates. `reason` receives a human-readable explanation when the function is rejected, so the CLI can tell the user *why* coverage dropped.

// Control Flow Flattening rewrites the instruction stream: block order changes, a dispatcher is inserted, and RSP moves at block boundaries. Prolog unwind codes are expressed as offsets into the original prolog, so they cannot be carried over at all. Only frames that need no unwind data may be flattened.
[[nodiscard]] bool cff_unwind_allows(const UnwindIndex& idx,
                                     uint32_t func_rva,
                                     uint32_t func_size,
                                     UnwindPolicy policy,
                                     std::string& reason);

// Junk/trampoline mode copies the body verbatim (instruction lengths preserved), so a PrologOnly UNWIND_INFO stays valid for the copy and a fresh RUNTIME_FUNCTION can be emitted for the new range. Handler and chained data embed RVAs of the original body and cannot be relocated this way.
[[nodiscard]] bool junk_unwind_allows(const UnwindIndex& idx,
                                      uint32_t func_rva,
                                      uint32_t func_size,
                                      UnwindPolicy policy,
                                      std::string& reason);

} // namespace ObfuGuard

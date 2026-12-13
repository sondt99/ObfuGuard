// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace ObfuGuard {

// One function body that was copied verbatim to a new address.
struct MovedFunction {
    uint32_t old_rva = 0;  // entry RVA in the original .text
    uint32_t new_rva = 0;  // entry RVA of the relocated copy
    uint32_t size = 0;     // bytes of the COPY (not of the original, when they differ)
    std::string name;      // diagnostics only

    // A replacement UNWIND_INFO block for the copy, when the original no
    // longer describes it. Empty means the original is still correct, which is
    // the case for any verbatim relocation.
    //
    // Flattening widens the prologue's allocation to make room for the
    // dispatcher's state, so its UWOP_ALLOC_SMALL has to be widened with it.
    // Pointing the copy at the original block instead describes every frame in
    // the function 16 bytes from where it is -- which verifies clean and hangs
    // the first time something unwinds through it.
    std::vector<uint8_t> unwind_override;
};

struct PdataRebuildStats {
    std::size_t original_entries = 0;
    std::size_t emitted = 0;        // new RUNTIME_FUNCTION entries written
    std::size_t skipped_handler = 0;  // handler/chained unwind data: not relocatable
    std::size_t skipped_no_entry = 0; // function had no unwind entry to copy
};

// Gives relocated code its own unwind coverage.
//
// The x64 unwinder resolves RIP through a binary search over the exception
// directory. A relocated body with no RUNTIME_FUNCTION entry is treated as a
// leaf frame, so RtlVirtualUnwind pops a return address that was never pushed
// and any exception or stack walk crossing it corrupts the unwind state.
//
// Because junk mode copies the body byte-for-byte with instruction lengths
// preserved, the original UNWIND_INFO stays valid for the copy: its prolog
// unwind codes are offsets *within* the function, not absolute addresses. So a
// new entry {new_rva, new_rva + length, original UnwindInfoAddress} describes
// the copy correctly.
//
// Functions whose UNWIND_INFO sets UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER or
// UNW_FLAG_CHAININFO are skipped: their handler scope tables and chained
// entries store RVAs of the original body, which this transformation cannot
// rewrite. Those functions should already have been rejected by the unwind
// safety gate (see unwind_index.h); skipping here is defence in depth.
//
// Operates on the finished file so it does not depend on any particular LIEF
// version's data-directory API. The combined table is written into a new
// read-only section and the directory is repointed at it.
//
// Fails closed: on any problem the file on disk is left exactly as it was and
// `error` explains why. A caller that cannot recover must treat the output as
// unsafe, because the relocated code then has no unwind coverage.
[[nodiscard]] bool rebuild_exception_directory(const std::string& pe_path,
                                               const std::vector<MovedFunction>& moved,
                                               PdataRebuildStats& stats,
                                               std::string& error);

} // namespace ObfuGuard

// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "function_info.h"
#include "unwind_index.h"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace ObfuGuard {

enum class EngineMode : uint8_t {
    ControlFlowFlattening,
    JunkTrampoline,
};

struct EligibilityReport {
    std::vector<FunctionInfo> eligible;

    std::size_t input_count = 0;
    std::size_t rejected_unwind = 0;    // unwind data cannot be honored at the new RVA
    std::size_t rejected_inbound = 0;   // branched into at a non-entry address
    std::size_t rejected_indirect = 0;  // contains an indirect JMP (jump table / tail call)
    std::size_t rejected_reloc = 0;     // body contains a base-relocation site
    std::size_t rejected_oversize = 0;  // junk: body larger than MAX_FUNC_SCAN_SIZE

    // CFF only: of the functions rejected for having prolog codes, how many could instead carry the dispatcher's state inside their own frame (see frame_slot.h), and how many of those need no displacement adjusted.
    std::size_t frame_slot_usable = 0;
    std::size_t frame_slot_no_fixups = 0;
    // CFF only: what the rejected_unwind functions were refused for, reason by reason. The samples below name the first few functions of a run; this accounts for all of them.
    std::map<std::string, std::size_t> unwind_reasons;

    // Up to a handful of "<name>: <reason>" lines for the operator.
    std::vector<std::string> samples;

    bool unwind_index_available = false;
    bool unwind_index_malformed = false;
    bool branch_index_available = false;
    bool reloc_index_available = false;
};

// Reads the unwind policy from the OBFUGUARD_UNWIND_POLICY environment variable. "permissive" selects UnwindPolicy::Permissive; anything else (including unset) selects UnwindPolicy::Safe.
[[nodiscard]] UnwindPolicy unwind_policy_from_env();

// Applies the structural safety gates that neither the blacklist nor the size filter can express:
//
//   1. x64 unwind data that would be stranded or invalidated by the move
//      (see unwind_index.h),
//   2. inbound direct branches that target a non-entry address inside the
//      function body (see branch_target_index.h).
//
// `binary_path` is re-opened internally for the analysis, so this can be called before the engine builds its own pe64/LIEF view of the image.
//
// On any failure to analyse the image the function fails *closed* under UnwindPolicy::Safe: it returns an empty eligible list rather than letting unchecked functions through.
[[nodiscard]] EligibilityReport apply_safety_gates(
    const std::vector<FunctionInfo>& candidates,
    const std::string& binary_path,
    EngineMode mode,
    UnwindPolicy policy);

// Prints a short human-readable summary of what the gates removed.
void print_eligibility_report(const EligibilityReport& report, EngineMode mode);

} // namespace ObfuGuard

// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "eligibility.h"

#include "../constants.h"
#include "frame_slot.h"
#include "branch_target_index.h"
#include "reloc_index.h"

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <stdexcept>

#include <cstdint>
#include <string>
#include <vector>
namespace ObfuGuard {
namespace {

constexpr std::size_t MAX_REPORT_SAMPLES = 8;

void add_sample(EligibilityReport& report, const std::string& name, const std::string& reason) {
    if (report.samples.size() < MAX_REPORT_SAMPLES)
        report.samples.push_back(name + ": " + reason);
}

[[nodiscard]] const char* mode_name(EngineMode mode) noexcept {
    return mode == EngineMode::ControlFlowFlattening ? "CFF" : "junk";
}

} // namespace

UnwindPolicy unwind_policy_from_env() {
#ifdef _MSC_VER
    // getenv is flagged by /sdl; the documented replacement returns the size.
    std::size_t required = 0;
    char value[32] = {};
    if (getenv_s(&required, value, sizeof(value), "OBFUGUARD_UNWIND_POLICY") != 0)
        return UnwindPolicy::Safe;
    if (required == 0)
        return UnwindPolicy::Safe;
    const std::string policy(value);
#else
    const char* raw = std::getenv("OBFUGUARD_UNWIND_POLICY");
    if (!raw)
        return UnwindPolicy::Safe;
    const std::string policy(raw);
#endif
    if (policy == "permissive")
        return UnwindPolicy::Permissive;
    return UnwindPolicy::Safe;
}

EligibilityReport apply_safety_gates(const std::vector<FunctionInfo>& candidates,
                                     const std::string& binary_path,
                                     EngineMode mode,
                                     UnwindPolicy policy) {
    EligibilityReport report;
    report.input_count = candidates.size();

    if (policy == UnwindPolicy::Permissive) {
        std::cerr << "Warning: OBFUGUARD_UNWIND_POLICY=permissive -- structural safety "
                     "gates are disabled. Output may crash on any exception or stack "
                     "walk crossing a moved frame.\n";
        report.eligible = candidates;
        return report;
    }

    // A second, short-lived view of the image purely for analysis. The engines
    // build their own view afterwards.
    try {
        pe64 analysis_pe(binary_path);

        UnwindIndex unwind(analysis_pe);
        BranchTargetIndex branches(analysis_pe, candidates);
        RelocIndex relocs(analysis_pe);

        report.unwind_index_available = unwind.available();
        report.unwind_index_malformed = unwind.malformed();
        report.branch_index_available = branches.available();
        report.reloc_index_available = relocs.available();

        if (relocs.malformed() && policy == UnwindPolicy::Safe) {
            std::cerr << "Error: base relocation table is present but unreadable; "
                         "refusing to move code. Set OBFUGUARD_UNWIND_POLICY=permissive "
                         "to override at your own risk.\n";
            report.eligible.clear();
            return report;
        }

        report.eligible.reserve(candidates.size());

        // Read once: the engine's behaviour must not change halfway through a run.
        const bool frame_slot = (mode == EngineMode::ControlFlowFlattening) &&
                                frame_slot_enabled();
        if (frame_slot) {
            std::cout << "  note: OBFUGUARD_CFF_FRAME=1 -- functions that can carry the "
                         "dispatcher's state in their own frame are eligible for "
                         "flattening.\n";
        }

        for (const auto& fn : candidates) {
            std::string reason;

            const bool unwind_ok =
                (mode == EngineMode::ControlFlowFlattening)
                    ? cff_unwind_allows(unwind, fn.rva, fn.size, policy, reason)
                    : junk_unwind_allows(unwind, fn.rva, fn.size, policy, reason);

            uint32_t frame_alloc = 0;
            uint32_t frame_prolog = 0;
            if (!unwind_ok) {
                ++report.rejected_unwind;
                // Count what a frame slot would buy, for the functions this is
                // about to drop. Measuring it on every run is how the claim
                // stays honest as the corpus changes, instead of being a number
                // somebody wrote down once.
                if (mode == EngineMode::ControlFlowFlattening) {
                    const FrameSlotPlan plan =
                        plan_frame_slot(analysis_pe, unwind, fn.rva, fn.size);
                    if (plan.usable) {
                        ++report.frame_slot_usable;
                        if (plan.fixup_offsets.empty())
                            ++report.frame_slot_no_fixups;

                        // Admitted on the strength of the frame slot, but only
                        // the subset that needs nothing adjusted. A function
                        // with displacements reaching above the old frame needs
                        // each of them moved with it, and that rewrite is not
                        // written yet; letting those through would ship code
                        // reading its own arguments 16 bytes off.
                        if (frame_slot && plan.fixup_offsets.empty()) {
                            // Admitted -- but NOT short-circuited. Everything
                            // below (base relocations, indirect jumps, inbound
                            // branches) applies to this function exactly as it
                            // applies to any other, and jumping straight to
                            // `eligible` skipped all of it. That is how a
                            // function whose body a chained RUNTIME_FUNCTION
                            // still describes came to be flattened: 64 of 75
                            // programs, on Windows only, because PDB discovery
                            // reports a function and its continuations as one
                            // range while .pdata keeps them apart.
                            --report.rejected_unwind;
                            frame_alloc = plan.alloc_size;
                            frame_prolog = plan.prolog_size;
                        }
                    }
                }
                if (frame_alloc == 0) {
                    add_sample(report, fn.name, reason);
                    continue;
                }
            }

            // The junk engine copies a whole body or none of it, and its
            // relocation scan is bounded by MAX_FUNC_SCAN_SIZE. Rejecting here
            // rather than deep inside the injector matters for two reasons: the
            // operator gets one counted line instead of one error per function,
            // and -- because candidates are tried largest first and the section
            // budget is finite -- a body that can never be moved no longer
            // occupies a slot that a smaller one could have used.
            if (mode == EngineMode::JunkTrampoline && fn.size > MAX_FUNC_SCAN_SIZE) {
                ++report.rejected_oversize;
                char buf[112];
                std::snprintf(buf, sizeof(buf),
                              "body is %u bytes, past the %u-byte relocation limit",
                              fn.size, MAX_FUNC_SCAN_SIZE);
                add_sample(report, fn.name, buf);
                continue;
            }

            // An indirect JMP resolves through the ORIGINAL layout: a switch
            // jump table in .rdata still holds RVAs of the blocks about to be
            // filled with junk, and a register tail call lands wherever the old
            // code computed. CFF catches these later in remove_jumptables();
            // junk mode had no equivalent guard at all, so any function with an
            // MSVC x64 `switch` was relocated and crashed the first time the
            // switch was taken.
            // A body carrying an absolute address needs its .reloc entries moved
            // with it. Nothing clones them, so the loader would fix up the
            // ORIGINAL site -- which is about to be filled with junk -- while the
            // live copy keeps a stale preferred-base value. ASLR is on for every
            // modern MSVC link, so this is the normal case, not an edge case.
            // Rejecting is the fail-closed answer until a rebuilt .reloc can be
            // tested on Windows.
            if (policy == UnwindPolicy::Safe && relocs.available() &&
                relocs.covers(fn.rva, fn.size)) {
                const uint32_t site = relocs.first_site(fn.rva, fn.size);
                ++report.rejected_reloc;
                char buf[112];
                std::snprintf(buf, sizeof(buf),
                              "body contains a base relocation at RVA 0x%X; moving it "
                              "would leave the fixup pointing at the original site",
                              site);
                add_sample(report, fn.name, buf);
                continue;
            }

            if (branches.available() && branches.has_indirect_jump(fn.rva)) {
                ++report.rejected_indirect;
                add_sample(report, fn.name,
                           "contains an indirect jmp (jump table or register tail "
                           "call); its destination cannot be rewritten");
                continue;
            }

            if (branches.available() && branches.has_external_inbound_target(fn.rva, fn.size)) {
                const uint32_t source = branches.first_external_source(fn.rva, fn.size);
                ++report.rejected_inbound;
                char buf[96];
                std::snprintf(buf, sizeof(buf),
                              "branched into at a non-entry address (e.g. from RVA 0x%X)",
                              source);
                add_sample(report, fn.name, buf);
                continue;
            }

            FunctionInfo admitted = fn;
            admitted.frame_slot_alloc = frame_alloc;
            admitted.frame_slot_prolog = frame_prolog;
            report.eligible.push_back(std::move(admitted));
        }
    }
    catch (const std::exception& e) {
        // Fail closed: if the image cannot be analysed we must not let the
        // engines move code blindly.
        std::cerr << "Error: safety-gate analysis failed (" << e.what()
                  << "). Refusing to obfuscate. Set OBFUGUARD_UNWIND_POLICY=permissive "
                     "to override at your own risk.\n";
        report.eligible.clear();
    }

    return report;
}

void print_eligibility_report(const EligibilityReport& report, EngineMode mode) {
    std::cout << "Safety gates (" << mode_name(mode) << "): "
              << report.eligible.size() << " of " << report.input_count
              << " function(s) remain.\n";

    if (report.unwind_index_malformed) {
        std::cout << "  note: exception directory is present but unreadable; "
                     "every function is rejected under the Safe policy.\n";
    } else if (!report.unwind_index_available) {
        std::cout << "  note: image has no exception directory; unwind gate inactive.\n";
    }

    if (!report.branch_index_available) {
        // An index that scanned nothing passes every function. Say so rather than
        // letting an empty rejection list read as "nothing to reject".
        std::cout << "  note: no function bodies could be scanned for inbound "
                     "branches; that gate is inactive.\n";
    }

    if (report.rejected_unwind > 0) {
        std::cout << "  - " << report.rejected_unwind
                  << " skipped: unwind data cannot be honored at the new address\n";
    }
    if (report.rejected_inbound > 0) {
        std::cout << "  - " << report.rejected_inbound
                  << " skipped: branched into at a non-entry address\n";
    }
    if (report.rejected_indirect > 0) {
        std::cout << "  - " << report.rejected_indirect
                  << " skipped: indirect jmp (jump table / register tail call)\n";
    }
    if (report.rejected_reloc > 0) {
        std::cout << "  - " << report.rejected_reloc
                  << " skipped: body contains a base relocation (absolute address)\n";
    }
    if (report.rejected_oversize > 0) {
        std::cout << "  - " << report.rejected_oversize
                  << " skipped: body larger than the " << MAX_FUNC_SCAN_SIZE
                  << "-byte relocation limit\n";
    }

    if (report.frame_slot_usable > 0) {
        std::cout << "  note: " << report.frame_slot_usable
                  << " function(s) can carry the dispatcher's state in their own frame ("
                  << report.frame_slot_no_fixups
                  << " with no displacement to adjust); see frame_slot.h\n";
    }

    for (const auto& sample : report.samples)
        std::cout << "      " << sample << "\n";

    const std::size_t rejected_total =
        report.rejected_unwind + report.rejected_inbound +
        report.rejected_indirect + report.rejected_reloc;
    if (rejected_total > report.samples.size()) {
        std::cout << "      ... (" << (rejected_total - report.samples.size())
                  << " more)\n";
    }
}

} // namespace ObfuGuard

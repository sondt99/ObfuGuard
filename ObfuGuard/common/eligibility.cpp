// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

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
                                     const std::vector<FunctionInfo>& discovered,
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

    // A second, short-lived view of the image purely for analysis. The engines build their own view afterwards.
    try {
        pe64 analysis_pe(binary_path);

        UnwindIndex unwind(analysis_pe);
        BranchTargetIndex branches(analysis_pe, discovered, unwind);
        RelocIndex relocs(analysis_pe);

        report.unwind_index_available = unwind.available();
        report.unwind_index_malformed = unwind.malformed();
        report.branch_index_available = branches.available();
        report.stretches = branches.stretches();
        report.unread_stretches = branches.unread_stretches();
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
        if (mode == EngineMode::ControlFlowFlattening && !frame_slot) {
            std::cout << "  note: OBFUGUARD_CFF_FRAME=0 -- only functions needing no "
                         "frame description at all are eligible for flattening.\n";
        }

        for (const auto& fn : candidates) {
            std::string reason;

            // First, because everything after it takes the bounds at their word. They come out of the file or its PDB, and the engines add up the sizes to decide how much room to make.
            if (!branches.in_code(fn.rva, fn.size)) {
                ++report.rejected_outside;
                add_sample(report, fn.name, "is not wholly inside a section that holds code");
                continue;
            }

            // The unwind gate below would turn it down too, for having an entry that starts inside it, and that is true and no help to anyone looking for the reason.
            if (unwind.has_duplicate_entry(fn.rva)) {
                ++report.rejected_duplicate;
                add_sample(report, fn.name, "the exception directory describes it more than once, and not the same way");
                continue;
            }

            const bool unwind_ok =
                (mode == EngineMode::ControlFlowFlattening)
                    ? cff_unwind_allows(unwind, fn.rva, fn.size, policy, reason)
                    : junk_unwind_allows(unwind, fn.rva, fn.size, policy, reason);

            bool widen_frame = false;
            if (!unwind_ok) {
                // Count what a frame slot would buy, for the functions this is about to drop. Measuring it on every run is how the claim stays honest as the corpus changes, instead of being a number somebody wrote down once.
                if (mode == EngineMode::ControlFlowFlattening) {
                    const FrameSlotPlan plan =
                        plan_frame_slot(analysis_pe, unwind, fn.rva, fn.size);
                    if (plan.usable) {
                        ++report.frame_slot_usable;
                        if (plan.displacements == 0)
                            ++report.frame_slot_no_fixups;
                        if (!frame_slot)
                            ++report.unwind_reasons["OBFUGUARD_CFF_FRAME=0"];
                        // Admitted -- but NOT short-circuited. Everything below (base relocations, indirect jumps, inbound branches) applies to this function exactly as it applies to any other, and jumping straight to `eligible` skipped all of it. That is how a function whose body a chained RUNTIME_FUNCTION still describes came to be flattened: 64 of 75 programs, on Windows only, because PDB discovery reports a function and its continuations as one range while .pdata keeps them apart.
                        widen_frame = frame_slot;
                    } else {
                        ++report.unwind_reasons[plan.reason];
                        if (unwind.classify(fn.rva) == UnwindClass::PrologOnly)
                            reason += ", and there is no room in its own frame: " + plan.reason;
                    }
                }
                if (!widen_frame) {
                    ++report.rejected_unwind;
                    add_sample(report, fn.name, reason);
                    continue;
                }
            }

            // The junk engine copies a whole body or none of it, and its relocation scan is bounded by MAX_FUNC_SCAN_SIZE. Rejecting here rather than deep inside the injector matters for two reasons: the operator gets one counted line instead of one error per function, and -- because candidates are tried largest first and the section budget is finite -- a body that can never be moved no longer occupies a slot that a smaller one could have used.
            if (mode == EngineMode::JunkTrampoline && fn.size > MAX_FUNC_SCAN_SIZE) {
                ++report.rejected_oversize;
                char buf[112];
                std::snprintf(buf, sizeof(buf),
                              "body is %u bytes, past the %u-byte relocation limit",
                              fn.size, MAX_FUNC_SCAN_SIZE);
                add_sample(report, fn.name, buf);
                continue;
            }

            // An indirect JMP resolves through the ORIGINAL layout: a switch jump table in .rdata still holds RVAs of the blocks about to be filled with junk, and a register tail call lands wherever the old code computed. CFF catches these later in remove_jumptables(); junk mode had no equivalent guard at all, so any function with an MSVC x64 `switch` was relocated and crashed the first time the switch was taken. A body carrying an absolute address needs its .reloc entries moved with it. Nothing clones them, so the loader would fix up the ORIGINAL site -- which is about to be filled with junk -- while the live copy keeps a stale preferred-base value. ASLR is on for every modern MSVC link, so this is the normal case, not an edge case. Rejecting is the fail-closed answer until a rebuilt .reloc can be tested on Windows.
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

            if (branches.is_unreadable(fn.rva, fn.size)) {
                ++report.rejected_unreadable;
                add_sample(report, fn.name,
                           "part of it is not instructions, so where it goes from there is not known");
                continue;
            }

            if (branches.has_indirect_jump(fn.rva, fn.size)) {
                ++report.rejected_indirect;
                add_sample(report, fn.name,
                           "contains an indirect jmp (jump table or register tail "
                           "call); its destination cannot be rewritten");
                continue;
            }

            if (const auto ref = branches.reference_into(fn.rva, fn.size)) {
                const char* what = "";
                switch (ref->kind) {
                case BranchTargetIndex::Kind::Branch:
                    ++report.rejected_inbound;
                    what = "branched into";
                    break;
                case BranchTargetIndex::Kind::Operand:
                    ++report.rejected_operand;
                    what = "read or pointed at";
                    break;
                case BranchTargetIndex::Kind::Possible:
                    ++report.rejected_possible;
                    what = "possibly branched into";
                    break;
                }
                char buf[96];
                std::snprintf(buf, sizeof(buf), "%s at a non-entry address (from RVA 0x%X)", what, ref->source);
                add_sample(report, fn.name, buf);
                continue;
            }

            FunctionInfo admitted = fn;
            admitted.frame_slot = widen_frame;
            report.eligible.push_back(std::move(admitted));
        }
    }
    catch (const std::exception& e) {
        // Fail closed: if the image cannot be analysed we must not let the engines move code blindly.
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

    if (report.unread_stretches > 0) {
        std::cout << "  note: " << report.unread_stretches << " of " << report.stretches
                  << " stretches of code could not be read to the end; what they might branch into is left alone.\n";
    }

    if (!report.branch_index_available) {
        // An index that scanned nothing passes every function. Say so rather than letting an empty rejection list read as "nothing to reject".
        std::cout << "  note: no function bodies could be scanned for inbound "
                     "branches; that gate is inactive.\n";
    }

    if (report.rejected_unwind > 0) {
        std::cout << "  - " << report.rejected_unwind
                  << " skipped: unwind data cannot be honored at the new address\n";
        // Empty under the junk engine, which has no frame to make room in.
        for (const auto& [reason, count] : report.unwind_reasons)
            std::cout << "      " << count << " of those: " << reason << "\n";
    }
    if (report.rejected_outside > 0) {
        std::cout << "  - " << report.rejected_outside
                  << " skipped: not wholly inside a section that holds code\n";
    }
    if (report.rejected_duplicate > 0) {
        std::cout << "  - " << report.rejected_duplicate
                  << " skipped: described more than once by the exception directory\n";
    }
    if (report.rejected_unreadable > 0) {
        std::cout << "  - " << report.rejected_unreadable
                  << " skipped: part of the body is not instructions\n";
    }
    if (report.rejected_inbound > 0) {
        std::cout << "  - " << report.rejected_inbound
                  << " skipped: branched into at a non-entry address\n";
    }
    if (report.rejected_operand > 0) {
        std::cout << "  - " << report.rejected_operand
                  << " skipped: read, or pointed at, at a non-entry address\n";
    }
    if (report.rejected_possible > 0) {
        std::cout << "  - " << report.rejected_possible
                  << " skipped: possibly branched into by code that could not be read\n";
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
        report.rejected_outside + report.rejected_duplicate + report.rejected_unwind + report.rejected_oversize +
        report.rejected_reloc + report.rejected_unreadable + report.rejected_indirect +
        report.rejected_inbound + report.rejected_operand + report.rejected_possible;
    if (rejected_total > report.samples.size()) {
        std::cout << "      ... (" << (rejected_total - report.samples.size())
                  << " more)\n";
    }
}

} // namespace ObfuGuard

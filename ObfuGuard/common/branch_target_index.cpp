// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "branch_target_index.h"
#include "../constants.h"

#include "Zydis/Zydis.h"

#include <algorithm>

#include <cstdint>
#include <vector>
namespace ObfuGuard {
namespace {

// A branch we can resolve statically: direct, relative, immediate operand.
[[nodiscard]] bool is_direct_relative_branch(const ZydisDecodedInstruction& info,
                                             const ZydisDecodedOperand& op) {
    if (info.meta.category != ZYDIS_CATEGORY_COND_BR &&
        info.meta.category != ZYDIS_CATEGORY_UNCOND_BR &&
        info.meta.category != ZYDIS_CATEGORY_CALL) {
        return false;
    }
    // Indirect forms (`jmp rax`, `call [rip+x]`) have register/memory operands
    // and cannot be resolved here -- they are handled by the jump-table guard.
    return op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative;
}

} // namespace

BranchTargetIndex::BranchTargetIndex(pe64& pe, const std::vector<FunctionInfo>& functions) {
    PIMAGE_NT_HEADERS nt = pe.get_nt();
    if (!nt)
        return;

    std::vector<uint8_t>* buffer = pe.get_buffer();
    if (!buffer)
        return;

    const uint8_t* image = buffer->data();
    const std::size_t image_size = buffer->size();

    PIMAGE_SECTION_HEADER text = pe.get_section(".text");
    if (!text)
        return;

    const uint64_t text_start = text->VirtualAddress;
    const uint64_t text_end =
        text_start + (std::max)(text->Misc.VirtualSize, text->SizeOfRawData);

    // available_ is set AFTER the scan, from whether anything was actually indexed.
    // Setting it up front meant that a run which skipped every function (a PDB with
    // only public symbols, code outside .text) still advertised itself as an active
    // gate: refs_ stayed empty, has_external_inbound_target() was always false, and
    // every function passed with no rejection shown in the report.
    std::size_t scanned = 0;

    for (const auto& fn : functions) {
        if (fn.size < ObfuGuard::MIN_FUNCTION_SIZE)
            continue;

        const uint64_t begin = fn.rva;
        const uint64_t end = begin + fn.size;

        // Fail closed on anything that is not fully inside mapped .text.
        if (end <= begin || begin < text_start || end > text_end || end > image_size)
            continue;

        ++scanned;
        uint32_t offset = 0;
        while (offset < fn.size) {
            ZydisDisassembledInstruction insn{};
            // The instruction address is passed as an RVA, so Zydis resolves
            // relative branch targets directly into RVA space.
            if (!ZYAN_SUCCESS(ZydisDisassembleIntel(
                    ZYDIS_MACHINE_MODE_LONG_64,
                    static_cast<ZyanU64>(begin + offset),
                    reinterpret_cast<const void*>(image + begin + offset),
                    fn.size - offset,
                    &insn))) {
                // Undecodable byte (padding, data in code): stop scanning this
                // function. Missing a few targets only costs coverage later,
                // because every consumer of this index fails closed.
                break;
            }

            // Indirect JMP: the destination is computed from the original
            // layout, so this function cannot be relocated at all.
            if (insn.info.mnemonic == ZYDIS_MNEMONIC_JMP &&
                insn.info.operand_count > 0 &&
                insn.operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                indirect_jump_funcs_.push_back(fn.rva);
            }

            if (insn.info.operand_count > 0 &&
                is_direct_relative_branch(insn.info, insn.operands[0])) {
                ZyanU64 absolute = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
                        &insn.info, &insn.operands[0],
                        static_cast<ZyanU64>(begin + offset), &absolute))) {
                    refs_.push_back(Ref{static_cast<uint32_t>(absolute), fn.rva});
                }
            }

            if (insn.info.length == 0)
                break;
            offset += insn.info.length;
        }
    }

    // An index that scanned nothing is not a gate, and must not claim to be one.
    available_ = scanned > 0;

    std::sort(indirect_jump_funcs_.begin(), indirect_jump_funcs_.end());
    indirect_jump_funcs_.erase(
        std::unique(indirect_jump_funcs_.begin(), indirect_jump_funcs_.end()),
        indirect_jump_funcs_.end());

    std::sort(refs_.begin(), refs_.end(), [](const Ref& a, const Ref& b) {
        return a.target != b.target ? a.target < b.target : a.source < b.source;
    });
    refs_.erase(std::unique(refs_.begin(), refs_.end(),
                            [](const Ref& a, const Ref& b) {
                                return a.target == b.target && a.source == b.source;
                            }),
                refs_.end());
}

uint32_t BranchTargetIndex::first_external_source(uint32_t func_rva,
                                                  uint32_t func_size) const {
    if (func_size <= 1 || refs_.empty())
        return 0;

    const uint64_t limit = static_cast<uint64_t>(func_rva) + func_size;

    // Entry targets are safe (the trampoline/stub lives there), so the range of
    // interest is (func_rva, func_rva + func_size).
    auto it = std::upper_bound(refs_.begin(), refs_.end(), func_rva,
                               [](uint32_t value, const Ref& r) { return value < r.target; });

    for (; it != refs_.end() && static_cast<uint64_t>(it->target) < limit; ++it) {
        if (it->source != func_rva)
            return it->source;
    }
    return 0;
}

bool BranchTargetIndex::has_external_inbound_target(uint32_t func_rva,
                                                    uint32_t func_size) const {
    return first_external_source(func_rva, func_size) != 0;
}

bool BranchTargetIndex::has_indirect_jump(uint32_t func_rva) const {
    return std::binary_search(indirect_jump_funcs_.begin(),
                              indirect_jump_funcs_.end(), func_rva);
}

} // namespace ObfuGuard

// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "branch_target_index.h"
#include "pe_format.h"

#include "Zydis/Zydis.h"

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <tuple>
#include <vector>

namespace ObfuGuard {
namespace {

// Does any of these sorted addresses fall in [begin, begin + size)?
bool any_in(const std::vector<uint32_t>& sorted, uint32_t begin, uint32_t size) {
    const auto it = std::lower_bound(sorted.begin(), sorted.end(), begin);
    return it != sorted.end() && *it - begin < size;
}

} // namespace

// The executable sections as far as the image goes. VirtualSize is what the loader maps; an image that leaves it at zero means the raw size.
void BranchTargetIndex::find_sections(pe64& pe) {
    const PIMAGE_NT_HEADERS nt = pe.get_nt();
    const PIMAGE_SECTION_HEADER headers = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const IMAGE_SECTION_HEADER& s = headers[i];
        if (!(s.Characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)))
            continue;
        const uint64_t size = s.Misc.VirtualSize ? s.Misc.VirtualSize : s.SizeOfRawData;
        const uint64_t end = (std::min)({ static_cast<uint64_t>(s.VirtualAddress) + size,
                                          static_cast<uint64_t>(pe.get_buffer()->size()),
                                          static_cast<uint64_t>(UINT32_MAX) });
        if (end > s.VirtualAddress)
            sections_.push_back(Range{ s.VirtualAddress, static_cast<uint32_t>(end) });
    }
}

// Cuts one section into the runs to read: each function or exception entry, with those that overlap joined, and each gap between them. `starts` receives every address where an instruction is known to begin, or is the best there is to go on: the top of each of those runs, and of each function inside one.
std::vector<BranchTargetIndex::Range> BranchTargetIndex::lay_out(const Range& section,
                                                                 const std::vector<Range>& known,
                                                                 std::vector<uint32_t>& starts) {
    std::vector<Range> stretches;
    const auto gap = [&](uint32_t begin, uint32_t end) {
        if (begin < end) {
            starts.push_back(begin);
            stretches.push_back(Range{ begin, end });
        }
    };
    uint32_t covered = section.begin;
    for (const Range& r : known) {   // sorted by begin
        if (r.begin < section.begin || r.begin >= section.end)
            continue;
        starts.push_back(r.begin);
        const uint32_t end = (std::min)(r.end, section.end);
        if (end <= r.begin)
            continue;                // a symbol with no size still says where something starts
        if (r.begin >= covered) {
            gap(covered, r.begin);
            stretches.push_back(Range{ r.begin, end });
        } else if (end > covered) {
            stretches.back().end = end;
        }
        covered = (std::max)(covered, end);
    }
    gap(covered, section.end);
    std::sort(starts.begin(), starts.end());
    starts.erase(std::unique(starts.begin(), starts.end()), starts.end());
    return stretches;
}

BranchTargetIndex::BranchTargetIndex(pe64& pe, const std::vector<FunctionInfo>& functions,
                                     const UnwindIndex& unwind) {
    const std::vector<uint8_t>* buffer = pe.get_buffer();
    if (!buffer || !pe.get_nt())
        return;
    const uint8_t* image = buffer->data();

    ZydisDecoder decoder;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
        throw std::runtime_error("failed to init decoder");

    std::vector<Range> known;
    known.reserve(functions.size() + unwind.size());
    for (const FunctionInfo& fn : functions)
        known.push_back(Range{ fn.rva, fn.size > UINT32_MAX - fn.rva ? UINT32_MAX : fn.rva + fn.size });
    for (const UnwindIndex::Entry& entry : unwind.entries())
        known.push_back(Range{ entry.begin, entry.end });
    std::sort(known.begin(), known.end(), [](const Range& a, const Range& b) {
        return std::tie(a.begin, a.end) < std::tie(b.begin, b.end);
    });

    find_sections(pe);

    ZydisDecodedInstruction info;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
    // Reads the instruction at `at`, which must end by `end`, and keeps whatever code it refers to. The address is an RVA, so what Zydis works out from it is one too.
    const auto read = [&](uint32_t at, uint32_t end, bool certain) {
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, image + at, end - at, &info, operands)))
            return false;
        for (uint8_t i = 0; i < info.operand_count_visible; ++i) {
            const ZydisDecodedOperand& op = operands[i];
            const bool branch = op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative;
            const bool memory = op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                                (op.mem.base == ZYDIS_REGISTER_RIP || op.mem.base == ZYDIS_REGISTER_EIP);
            ZyanU64 target = 0;
            if ((branch || memory) && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&info, &op, at, &target)) &&
                target <= UINT32_MAX && in_code(static_cast<uint32_t>(target), 1)) {
                refs_.push_back(Reference{ static_cast<uint32_t>(target), at,
                                           !certain ? Kind::Possible : branch ? Kind::Branch : Kind::Operand });
            }
        }
        return true;
    };

    for (const Range& section : sections_) {
        std::vector<uint32_t> starts;
        const std::vector<Range> stretches = lay_out(section, known, starts);
        stretches_ += stretches.size();

        // Instructions already read, so that code reached from two starts is read once. Without it a table of entries that all run to the end of the section would be read once for each.
        std::vector<bool> seen(section.end - section.begin);
        auto stretch = stretches.begin();
        for (std::size_t s = 0; s < starts.size(); ++s) {
            uint32_t at = starts[s];
            while (at >= stretch->end)
                ++stretch;

            bool readable = true;
            while (at < stretch->end && !seen[at - section.begin]) {
                seen[at - section.begin] = true;
                readable = read(at, stretch->end, true);
                if (!readable)
                    break;
                if (info.mnemonic == ZYDIS_MNEMONIC_JMP && operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
                    indirect_jumps_.push_back(at);
                at += info.length;
            }
            if (readable)
                continue;

            // There is data here: a table, or a constant somebody keeps beside the function that reads it. Code may well go on after it, and where that code starts is not written down anywhere, so every byte from here to the next known start is taken for the first of an instruction and asked where it would go. Nearly all of those are not instructions, and what they say is only possible. But the ones that are instructions are among them, whichever they are, and a body none of them reaches has nothing to fear from this stretch.
            //
            // The guessing starts where the reading did, and not at the byte that gave the data away. The data began somewhere before that byte, code may have begun again in between, and the instructions read so far may be made of the one and have stepped over the other.
            unreadable_.push_back(at);
            const uint32_t next = s + 1 < starts.size() ? starts[s + 1] : section.end;
            for (uint32_t guess = starts[s]; guess < (std::min)(next, stretch->end); ++guess)
                (void)read(guess, stretch->end, false);
        }
    }

    std::sort(refs_.begin(), refs_.end(), [](const Reference& a, const Reference& b) {
        return std::tie(a.target, a.source, a.kind) < std::tie(b.target, b.source, b.kind);
    });
    std::sort(indirect_jumps_.begin(), indirect_jumps_.end());
    std::sort(unreadable_.begin(), unreadable_.end());
}

bool BranchTargetIndex::in_code(uint32_t rva, uint32_t size) const noexcept {
    return std::any_of(sections_.begin(), sections_.end(), [rva, size](const Range& s) {
        return rva >= s.begin && rva < s.end && size <= s.end - rva;
    });
}

std::optional<BranchTargetIndex::Reference> BranchTargetIndex::reference_into(uint32_t func_rva,
                                                                              uint32_t func_size) const {
    // The entry is safe, so the search begins with the byte after it.
    auto it = std::upper_bound(refs_.begin(), refs_.end(), func_rva,
                               [](uint32_t rva, const Reference& r) { return rva < r.target; });
    std::optional<Reference> possible;
    for (; it != refs_.end() && it->target - func_rva < func_size; ++it) {
        const bool own = it->source >= func_rva && it->source - func_rva < func_size;
        if (own && it->kind != Kind::Operand)
            continue;
        if (it->kind != Kind::Possible)
            return *it;
        if (!possible)
            possible = *it;
    }
    return possible;
}

bool BranchTargetIndex::has_indirect_jump(uint32_t func_rva, uint32_t func_size) const {
    return any_in(indirect_jumps_, func_rva, func_size);
}

bool BranchTargetIndex::is_unreadable(uint32_t func_rva, uint32_t func_size) const {
    return any_in(unreadable_, func_rva, func_size);
}

} // namespace ObfuGuard

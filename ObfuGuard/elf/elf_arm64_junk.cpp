// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm64_junk.h"

#include "elf_arm64.h"
#include "elf_index.h"
#include "elf_unwind.h"
#include "elf_scan.h"
#include "elf_writer.h"

#include <algorithm>
#include <limits>

#include <capstone/capstone.h>

namespace ObfuGuard {
namespace {

constexpr uint8_t DW_EH_PE_pcrel_sdata4 = 0x1B;

} // namespace

ElfArm64JunkReport elf_arm64_inject_junk(const std::string& in_path,
                                         const std::string& out_path,
                                         const ElfArm64JunkOptions& opts) {
    ElfArm64JunkReport rep;

    ElfIndex idx(in_path);
    if (!idx.ok()) { rep.error = idx.error(); return rep; }
    if (idx.machine() != EM_AARCH64) {
        rep.error = "this engine reads aarch64, and this image is not aarch64";
        return rep;
    }
    ElfWriter w(in_path);
    if (!w.ok()) { rep.error = w.error(); return rep; }

    // Asked first, because everything below is wasted without it. The unwinder reaches the search table through PT_GNU_EH_FRAME and nothing else, so an image with no such segment cannot be given a description for code that has moved -- a statically linked program is the case that matters, and it finds .eh_frame through linker symbols instead.
    if (!w.has_eh_frame_hdr()) {
        rep.error = "this image has no PT_GNU_EH_FRAME, so a rebuilt unwind table "
                    "would be read by nothing: statically linked programs find "
                    ".eh_frame through linker symbols instead";
        return rep;
    }

    csh cs = 0;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &cs) != CS_ERR_OK) {
        rep.error = "capstone would not open for aarch64: this build has no arm64 support";
        return rep;
    }
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);

    // Every direct branch target in the program's code, with where it came from, so a body something enters below its first byte can be left alone. A compiler's cold fragment gets an FDE of its own and looks exactly like a small function; it is not one, because control arrives by a branch from the hot half at whatever offset that branch names, and a trampoline at the top of it would be reached by almost none of them.
    std::vector<std::pair<uint64_t, uint64_t>> targets;
    {
        uint64_t code_addr = 0;
        std::vector<uint8_t> code;
        if (w.primary_code(code_addr, code)) {
            const bool searched = for_each_instruction(cs, code, code_addr, 4, [&](const cs_insn& in) {
                if (!cs_insn_group(cs, &in, ARM64_GRP_JUMP) &&
                    !cs_insn_group(cs, &in, ARM64_GRP_CALL))
                    return;
                const cs_arm64& a = in.detail->arm64;
                // The last immediate, never the first: tbz and tbnz carry the bit number ahead of the label.
                for (int k = a.op_count - 1; k >= 0; --k) {
                    if (a.operands[k].type != ARM64_OP_IMM) continue;
                    targets.emplace_back(static_cast<uint64_t>(a.operands[k].imm),
                                         in.address);
                    break;
                }
            });
            if (!searched) {
                cs_close(&cs);
                rep.error = kScanOutOfMemory;
                return rep;
            }
        }
        std::sort(targets.begin(), targets.end());
        targets.erase(std::unique(targets.begin(), targets.end()), targets.end());
    }
    auto entered_below_the_top = [&](uint64_t start, uint64_t size) {
        auto it = std::upper_bound(targets.begin(), targets.end(),
                                   std::make_pair(start, std::numeric_limits<uint64_t>::max()));
        for (; it != targets.end() && it->first < start + size; ++it) {
            const uint64_t from = it->second;
            if (from < start || from >= start + size) return true;
        }
        return false;
    };

    struct Move {
        const FdeEntry* fde;
        std::vector<uint8_t> body;
        uint64_t new_va = 0;
        std::vector<uint8_t> jump;
    };
    std::vector<Move> moves;
    std::vector<uint8_t> region;

    // Lay the bodies out first: each needs its own new address before it can be repaired, and that address depends on what came before it.
    const uint64_t code_va = w.next_section_vaddr(16);
    for (const FdeEntry& e : idx.entries()) {
        if (opts.max_functions && moves.size() >= opts.max_functions) break;
        if (e.cls == CfiClass::Malformed) { ++rep.rejected_handler; continue; }
        // The pointer reaching the personality routine is rewritten when the CIE is copied, so its width has to be one the rewriter writes: sdata4, which gcc emits, or sdata8, which clang does and therefore so does every library the Android NDK built.
        if (e.cie_has_personality &&
            (e.personality_at == 0 ||
             ((e.personality_enc & 0x0F) != 0x0B && (e.personality_enc & 0x0F) != 0x0C)))
            { ++rep.rejected_handler; continue; }
        if (e.cls == CfiClass::HasLsda &&
            (e.lsda_at == 0 ||
             ((e.lsda_enc & 0x0F) != 0x0B && (e.lsda_enc & 0x0F) != 0x0C)))
            { ++rep.rejected_handler; continue; }
        if (e.fde_enc != DW_EH_PE_pcrel_sdata4) { ++rep.rejected_encoding; continue; }
        if (e.size < opts.min_size || e.size % 4) { ++rep.rejected_size; continue; }
        if (idx.has_inner_entry(e.start, e.size)) { ++rep.rejected_size; continue; }
        if (!w.in_primary_code(e.start, e.size)) { ++rep.rejected_not_code; continue; }
        if (entered_below_the_top(e.start, e.size)) { ++rep.rejected_interior_entry; continue; }

        std::vector<uint8_t> body = w.read(e.start, e.size);
        if (body.size() != e.size) { ++rep.rejected_size; continue; }

        // A function reached by an indirect branch begins with a BTI landing pad, and the branch that replaces it has to keep that exact one, or a processor with BTI enabled faults on the way in.
        const uint32_t bti = arm64::leading_bti(body);
        if (e.size < arm64::trampoline_size(bti)) { ++rep.rejected_size; continue; }
        ++rep.eligible;

        const uint64_t new_va = code_va + region.size();
        const int64_t delta = static_cast<int64_t>(new_va) - static_cast<int64_t>(e.start);
        const arm64::FixResult fr = arm64::fix_body(cs, w, body, e.start, delta);
        switch (fr) {
        case arm64::FixResult::Ok: break;
        case arm64::FixResult::Undecodable:    ++rep.rejected_literal_pool; continue;
        case arm64::FixResult::IndirectBranch: ++rep.rejected_indirect; continue;
        case arm64::FixResult::OutOfRange:     ++rep.rejected_reach; continue;
        case arm64::FixResult::NotCode:        ++rep.rejected_not_code; continue;
        }

        // A branch carries a hundred and twenty-eight megabytes. Asked here and not when the jumps are written, because by then the copy and its unwind entry are in the image, and a body nothing jumps to is a body that was not moved, however the image has grown.
        std::vector<uint8_t> jump;
        if (!arm64::trampoline(e.start, new_va, bti, jump)) { ++rep.rejected_reach; continue; }

        region.insert(region.end(), body.begin(), body.end());
        region.resize((region.size() + 15) & ~std::size_t{15}, 0x00);
        moves.push_back({&e, std::move(body), new_va, std::move(jump)});
    }
    cs_close(&cs);

    if (moves.empty()) {
        rep.error = "no body was eligible";
        return rep;
    }
    w.add_section(kSectionRelocated, region, /*executable=*/true);

    std::vector<MovedBody> described;
    described.reserve(moves.size());
    for (const Move& m : moves) described.push_back({m.fde, m.new_va});
    if (!rebuild_unwind(w, idx, described)) {
        rep.error = "the unwind description could not be rebuilt";
        return rep;
    }

    // Only now the trampolines, so a failure above leaves the image whole.
    //
    // Only the bytes the branch occupies are overwritten. Filling the rest of the body looks tidier and is wrong: an FDE's range is not a promise that it holds one function. glibc's aarch64 _start is described by a single FDE covering 0x400940..0x40097c, and __wrap_main sits at 0x400974 inside it with no FDE of its own -- so has_inner_entry cannot see it, filling the range erases it, and the indirect call that __libc_start_main makes to it lands on the fill. Leaving those bytes alone costs nothing that matters: they are unreachable when the FDE really did describe one function, and still correct when it did not.
    for (const Move& m : moves) {
        if (w.patch(m.fde->start, m.jump)) {
            ++rep.moved;
            rep.moves.emplace_back(m.fde->start, m.new_va);
        }
    }

    if (!w.save(out_path)) { rep.error = w.error(); return rep; }
    return rep;
}

} // namespace ObfuGuard

// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm32_junk.h"

#include <algorithm>
#include <limits>
#include <utility>

#include <capstone/capstone.h>

#include "elf_arm32.h"
#include "elf_arm_exidx.h"
#include "elf_writer.h"

namespace ObfuGuard {

ElfArm32JunkReport elf_arm32_inject_junk(const std::string& in_path,
                                         const std::string& out_path,
                                         const ElfArm32JunkOptions& opts) {
    ElfArm32JunkReport rep;

    ArmExidxIndex idx(in_path);
    if (!idx.ok()) { rep.error = idx.error(); return rep; }
    if (idx.machine() != EM_ARM) {
        rep.error = "this engine reads 32-bit ARM, and this image is not";
        return rep;
    }

    ElfWriter w(in_path);
    if (!w.ok()) { rep.error = w.error(); return rep; }
    if (w.is_elf64()) {
        rep.error = "this engine reads ELF32, and this image is ELF64";
        return rep;
    }
    // Asked before any work, the way the other engines ask about PT_GNU_EH_FRAME. The unwinder reaches .ARM.exidx through this segment and nothing else, so an image without one cannot be given a description for code that has moved.
    if (!w.arm_exidx_size()) {
        rep.error = "this image has no PT_ARM_EXIDX, so a rebuilt unwind index "
                    "would be read by nothing";
        return rep;
    }

    arm32::Decoders dec;
    if (!arm32::open_decoders(dec)) {
        rep.error = "capstone would not open for ARM: this build has no arm support";
        return rep;
    }

    // Every direct branch target in the program's own code, with where it came from, so a body something enters below its first byte is left alone. Same reasoning as the aarch64 engine: a compiler's cold fragment gets an index entry of its own and looks exactly like a small function, but control arrives by a branch at whatever offset that branch names, and a trampoline at the top would be reached by almost none of them.
    //
    // Only the eight bytes of the trampoline are overwritten, so a branch landing past them still runs the original instructions at their original addresses and every relative reference in them still resolves. What does not survive is the unwinding: this body's index entry becomes EXIDX_CANTUNWIND, and a frame executing those surviving bytes would be unwound by an entry that says it cannot be. That, not the control flow, is why an interior entry is refused outright instead of only when it lands inside the trampoline.
    //
    // Collected in both instruction sets and merged. Which one a given run of bytes is cannot be known before the bodies are classified, and a target missed because the wrong decoder was used is a body wrongly judged safe.
    std::vector<std::pair<uint64_t, uint64_t>> targets;
    {
        uint64_t code_addr = 0;
        std::vector<uint8_t> code;
        if (w.primary_code(code_addr, code)) {
            // Restarted after every stop, which is the difference between scanning a section and scanning its first few instructions. A code section holds literal pools, label tables and bytes of the other instruction set, and cs_disasm stops dead at the first of them: run once over conscrypt's .text it returned 25 instructions out of two hundred kilobytes. A branch this scan does not see is a branch the check below cannot know about.
            for (const auto& [cs, step] : {std::make_pair(dec.thumb, std::size_t{2}),
                                           std::make_pair(dec.arm, std::size_t{4})}) {
                for (std::size_t off = 0; off + step <= code.size();) {
                    cs_insn* all = nullptr;
                    const std::size_t n = cs_disasm(cs, code.data() + off, code.size() - off,
                                                    code_addr + off, 0, &all);
                    for (std::size_t i = 0; i < n; ++i) {
                        if (!cs_insn_group(cs, &all[i], ARM_GRP_JUMP) &&
                            !cs_insn_group(cs, &all[i], ARM_GRP_CALL))
                            continue;
                        const cs_arm& a = all[i].detail->arm;
                        for (uint8_t k = 0; k < a.op_count; ++k) {
                            if (a.operands[k].type != ARM_OP_IMM) continue;
                            targets.emplace_back(static_cast<uint64_t>(a.operands[k].imm),
                                                 all[i].address);
                            break;
                        }
                    }
                    std::size_t consumed = 0;
                    if (n) {
                        consumed = static_cast<std::size_t>(all[n - 1].address + all[n - 1].size)
                                   - (code_addr + off);
                        cs_free(all, n);
                    }
                    // Past whatever decoded, then one step past the byte that stopped it.
                    off += consumed + step;
                }
            }
        }
        std::sort(targets.begin(), targets.end());
        targets.erase(std::unique(targets.begin(), targets.end()), targets.end());
    }
    // A branch from outside landing on the bytes the trampoline will overwrite is fatal however the body is described: what it jumps to is half a jump. Twelve is the worst case, because which trampoline a body gets is not known until its new address is.
    const auto entered_into_the_head = [&](uint64_t start, uint64_t size) {
        const uint64_t head = std::min<uint64_t>(size, arm32::trampoline_size());
        auto it = std::upper_bound(targets.begin(), targets.end(),
                                   std::make_pair(start, std::numeric_limits<uint64_t>::max()));
        for (; it != targets.end() && it->first < start + head; ++it) {
            const uint64_t from = it->second;
            if (from < start || from >= start + size) return true;
        }
        return false;
    };
    const auto entered_below_the_top = [&](uint64_t start, uint64_t size) {
        auto it = std::upper_bound(targets.begin(), targets.end(),
                                   std::make_pair(start, std::numeric_limits<uint64_t>::max()));
        for (; it != targets.end() && it->first < start + size; ++it) {
            const uint64_t from = it->second;
            if (from < start || from >= start + size) return true;
        }
        return false;
    };

    struct Move {
        const ExidxEntry* entry = nullptr;
        std::vector<uint8_t> body;
        uint64_t new_va = 0;
        arm32::Mode mode = arm32::Mode::Unknown;
        uint64_t new_size = 0;
    };
    std::vector<Move> moves;
    std::vector<uint8_t> region;

    const uint64_t code_va = w.next_section_vaddr(16);
    for (const ExidxEntry& e : idx.entries()) {
        if (opts.max_functions && moves.size() >= opts.max_functions) break;
        // A personality routine is named by a prel31 pointer that travels with the index entry rather than with the body, so moving the body would leave that pointer meaning a different address.
        // An entry the reader could not make sense of, and only that. A body naming a personality routine of its own used to be refused here as well, on the grounds that the pointer reaching the routine is prel31 and would change meaning if the bytes holding it moved. Those bytes are in .ARM.extab and .ARM.extab does not move: what moves is the body, the rebuilt index recomputes the word reaching the extab entry, and the scope table beside the routine holds offsets from the start of the function, which a whole-body move keeps true. Measured over 23 armeabi-v7a libraries that refusal cost 1,316 bodies, and sweep_arm32.py now throws three frames deep through 25 programs' worth of moved bodies described exactly this way.
        if (e.cls == ExidxClass::Malformed) {
            ++rep.rejected_personality;
            continue;
        }
        // The short trampoline is four bytes, so that is the floor here; which form a body actually gets depends on its new address, which is not known yet. The pass below drops anything that turns out not to fit, before the index is rebuilt.
        if (e.size < opts.min_size || e.size < arm32::short_trampoline_size()) {
            ++rep.rejected_size;
            continue;
        }
        // A Thumb literal load reads from Align(PC, 4), so what a literal offset means depends on the body's address modulo four. Nothing here re-encodes one -- a body may move only while its PC-relative references stay inside it, and those keep their meaning because the distance did not change, which for a Thumb literal holds only while the rounding lands the same way. Every copy goes to a sixteen-byte boundary, so requiring the original to be word-aligned is what makes that true.
        //
        // It was worth asking what this costs, because a Thumb function may start on any halfword and 33734 of the 410280 index entries across the 32-bit ARM corpus do, 8.2% of them. The answer, measured, is nothing. Placing each copy at the original's residue instead admits them all and relocates no more: librealm-jni goes from 2134 eligible to 2641 and stays at 871 moved, libpytorch_jni_lite from 5117 to 6252 and stays at 783. They are refused a step later for reasons of their own -- a label table, an entry below the top, a branch leaving the body -- so the alignment was never the binding constraint.
        if (e.start % 4) { ++rep.rejected_alignment; continue; }
        if (idx.has_inner_entry(e.start, e.size)) { ++rep.rejected_inner; continue; }
        if (!w.in_primary_code(e.start, e.size)) { ++rep.rejected_not_code; continue; }
        // Everything past the trampoline is left exactly as it was, so a branch from outside into the middle of a vacated body still runs the code it always ran. What it loses is the unwind table: the rebuilt index says EXIDX_CANTUNWIND over the range the body left, because what sits there now is a jump with no frame. For a body that already said EXIDX_CANTUNWIND that takes nothing away, and it may be entered from anywhere. For a body with real rules it does, and an exception raised in the old copy would reach the unwinder with nothing to read and terminate, so that one is still refused.
        if (entered_into_the_head(e.start, e.size) ||
            (e.cls != ExidxClass::CantUnwind && entered_below_the_top(e.start, e.size))) {
            ++rep.rejected_interior_entry;
            continue;
        }
        // A pointer into the middle of this body is a table of labels, and moving the body would leave the table naming the old addresses.
        if (w.relative_pointer_inside(e.start, e.start + e.size)) {
            ++rep.rejected_indirect;
            continue;
        }

        std::vector<uint8_t> body = w.read(e.start, e.size);
        if (body.size() != e.size) { ++rep.rejected_size; continue; }

        const arm32::Mode stated = e.mode_known
                                       ? (e.thumb ? arm32::Mode::Thumb : arm32::Mode::Arm)
                                       : arm32::Mode::Unknown;
        const arm32::Mode mode = arm32::decide_mode(dec, body, e.start, stated);
        if (mode == arm32::Mode::Unknown) { ++rep.rejected_mode; continue; }
        ++rep.eligible;

        const uint64_t new_va = code_va + region.size();
        switch (arm32::fix_body(dec, w, mode, body, e.start, new_va)) {
        case arm32::FixResult::Ok: break;
        case arm32::FixResult::Undecodable:    ++rep.rejected_undecodable; continue;
        case arm32::FixResult::IndirectBranch: ++rep.rejected_indirect; continue;
        case arm32::FixResult::PcRelative:     ++rep.rejected_pcrel; continue;
        case arm32::FixResult::PcUnresolved:   ++rep.rejected_pc_unresolved; continue;
        case arm32::FixResult::OutOfRange:     ++rep.rejected_branch_out; continue;
        case arm32::FixResult::ModeUnknown:    ++rep.rejected_mode; continue;
        }

        // The body may have grown by the pool words fix_body copied onto it, so the extent the index will describe is the body's own size and not the entry's.
        const uint64_t new_size = body.size();
        region.insert(region.end(), body.begin(), body.end());
        region.resize((region.size() + 15) & ~std::size_t{15}, 0x00);
        moves.push_back({&e, std::move(body), new_va, mode, new_size});
    }
    arm32::close_decoders(dec);

    // Now that every body has an address, the trampoline each one needs is known. A body that cannot hold it must be dropped here and not after the index is rebuilt: describing a body at its new address and then failing to put a jump at its old one leaves the original running with its unwind entry replaced by one that says it cannot be unwound.
    {
        const std::size_t before = moves.size();
        moves.erase(std::remove_if(moves.begin(), moves.end(), [](const Move& m) {
                        return arm32::trampoline_size_for(m.entry->start, m.new_va,
                                                          m.mode) > m.entry->size;
                    }),
                    moves.end());
        rep.rejected_size += before - moves.size();
    }

    if (moves.empty()) {
        rep.error = "no body was eligible";
        return rep;
    }
    w.add_section(".0junk", region, /*executable=*/true);

    std::vector<arm32::MovedBody> described;
    described.reserve(moves.size());
    for (const Move& m : moves)
        described.push_back({m.entry, m.new_va, m.new_size});
    if (!arm32::rebuild_exidx(w, idx, described)) {
        rep.error = "the unwind index could not be rebuilt";
        return rep;
    }

    // Only now the trampolines, so a failure above leaves the image whole. Only the twelve bytes the jump occupies are overwritten: an index entry's extent is not a promise that it holds exactly one function, and filling the rest would erase code nothing here can see.
    for (const Move& m : moves) {
        std::vector<uint8_t> tramp;
        if (!arm32::trampoline(m.entry->start, m.new_va, m.mode, tramp)) continue;
        if (tramp.size() > m.entry->size) continue;
        if (w.patch(m.entry->start, tramp)) {
            ++rep.moved;
            if (m.mode == arm32::Mode::Thumb) ++rep.thumb_moved; else ++rep.arm_moved;
            rep.moves.emplace_back(m.entry->start, m.new_va);
        }
    }

    if (!w.save(out_path)) { rep.error = w.error(); return rep; }
    return rep;
}

} // namespace ObfuGuard

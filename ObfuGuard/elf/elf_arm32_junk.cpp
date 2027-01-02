// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm32_junk.h"

#include <algorithm>
#include <utility>

#include <capstone/capstone.h>

#include "elf_arm32.h"
#include "elf_arm32_functions.h"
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
    if (w.statically_linked()) {
        rep.error = "this image is statically linked, so a rebuilt unwind index would be read by "
                    "nothing: such a program finds .ARM.exidx through linker symbols instead";
        return rep;
    }

    arm32::Decoders dec;
    if (!arm32::open_decoders(dec)) {
        rep.error = "capstone would not open for ARM: this build has no arm support";
        return rep;
    }

    const arm32::Functions program = arm32::find_functions(dec, w, idx);
    const arm32::Entrances entrances(dec, w, program.all);
    arm32::Wants wants_thumb(dec, w, arm32::Mode::Thumb, program.known), wants_arm(dec, w, arm32::Mode::Arm, program.known);
    arm32::Reading read_thumb(dec, w, arm32::Mode::Thumb), read_arm(dec, w, arm32::Mode::Arm);

    struct Move {
        arm32::Function from;
        std::vector<uint8_t> body;
        uint64_t new_va = 0;
        uint64_t new_size = 0;
    };
    std::vector<Move> moves;
    std::vector<uint8_t> region;

    const uint64_t code_va = w.next_section_vaddr(16);
    for (const arm32::Function& f : program.all) {
        const arm32::Mode mode = f.mode;
        if (opts.max_functions && moves.size() >= opts.max_functions) break;
        // A personality routine is named by a prel31 pointer that travels with the index entry rather than with the body, so moving the body would leave that pointer meaning a different address.
        // An entry the reader could not make sense of, and only that. A body naming a personality routine of its own used to be refused here as well, on the grounds that the pointer reaching the routine is prel31 and would change meaning if the bytes holding it moved. Those bytes are in .ARM.extab and .ARM.extab does not move: what moves is the body, the rebuilt index recomputes the word reaching the extab entry, and the scope table beside the routine holds offsets from the start of the function, which a whole-body move keeps true. Measured over 23 armeabi-v7a libraries that refusal cost 1,316 bodies, and sweep_arm32.py now throws three frames deep through 25 programs' worth of moved bodies described exactly this way.
        if (f.entry->cls == ExidxClass::Malformed) {
            ++rep.rejected_personality;
            continue;
        }
        // The short trampoline is four bytes, so that is the floor here; which form a body actually gets depends on its new address, which is not known yet. The pass below drops anything that turns out not to fit, before the index is rebuilt.
        if (f.size < opts.min_size || f.size < arm32::short_trampoline_size()) {
            ++rep.rejected_size;
            continue;
        }
        // A pointer into the middle of this body is a table of labels, and moving the body would leave the table naming the old addresses.
        if (w.relative_pointer_inside(f.start, f.start + f.size)) {
            ++rep.rejected_indirect;
            continue;
        }

        std::vector<uint8_t> body = w.read(f.start, f.size);
        if (body.size() != f.size) { ++rep.rejected_size; continue; }

        if (mode == arm32::Mode::Unknown) { ++rep.rejected_mode; continue; }

        // A Thumb literal load reads from Align(PC, 4), so what the distance in it means depends on the address modulo four, and the copy goes to an address that leaves the same remainder.
        const std::size_t odd = static_cast<std::size_t>(f.start % 4);
        const uint64_t new_va = code_va + region.size() + odd;
        const std::size_t top = arm32::trampoline_size_for(f.start, new_va, mode);
        if (arm32::head_is_shared(dec, idx, entrances, mode, body, f.start, top)) {
            ++rep.rejected_interior_entry;
            continue;
        }
        // The jump that reaches further goes through r12, which a caller may do to any function but not to a label in a table.
        arm32::Wants& wants = mode == arm32::Mode::Thumb ? wants_thumb : wants_arm;
        wants.rest();
        if (top > arm32::short_trampoline_size() && wants.from(f.start, 12)) {
            ++rep.rejected_register;
            continue;
        }
        // A function with two ways in is two here, and the first runs on into the second. The copy of it would run on into whatever was put behind it.
        arm32::Reading& code = mode == arm32::Mode::Thumb ? read_thumb : read_arm;
        if (code.remembered() > 20000) code.forget();
        const arm32::Walk walk = arm32::walk_from(code, w, mode, f.start, f.start + f.size, program.known);
        if (program.known.starts.count(f.start + f.size) && std::any_of(walk.runs.begin(), walk.runs.end(), [&](const auto& s) { return s.second->falls && s.second->end() == f.start + f.size && !s.second->calls(); })) {
            ++rep.rejected_branch_out;
            continue;
        }
        ++rep.eligible;

        switch (arm32::fix_body(dec, w, mode, body, f.start, new_va)) {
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
        region.resize(region.size() + odd, 0x00);
        region.insert(region.end(), body.begin(), body.end());
        region.resize((region.size() + 15) & ~std::size_t{15}, 0x00);
        moves.push_back({f, std::move(body), new_va, new_size});
    }
    arm32::close_decoders(dec);

    // Now that every body has an address, the trampoline each one needs is known. A body that cannot hold it must be dropped here and not after the index is rebuilt: describing a body at its new address and then failing to put a jump at its old one leaves the original running with its unwind entry replaced by one that says it cannot be unwound.
    {
        const std::size_t before = moves.size();
        moves.erase(std::remove_if(moves.begin(), moves.end(), [](const Move& m) {
                        return arm32::trampoline_size_for(m.from.start, m.new_va,
                                                          m.from.mode) > m.from.size;
                    }),
                    moves.end());
        rep.rejected_size += before - moves.size();
    }

    if (moves.empty()) {
        rep.error = "no body was eligible";
        return rep;
    }
    w.add_section(kSectionRelocated, region, /*executable=*/true);

    std::vector<arm32::MovedBody> described;
    described.reserve(moves.size());
    for (const Move& m : moves)
        described.push_back({m.from.entry, m.new_va, m.new_size});
    if (!arm32::rebuild_exidx(w, idx, described)) {
        rep.error = "the unwind index could not be rebuilt";
        return rep;
    }

    // Only now the trampolines, so a failure above leaves the image whole. Only the twelve bytes the jump occupies are overwritten: an index entry's extent is not a promise that it holds exactly one function, and filling the rest would erase code nothing here can see.
    for (const Move& m : moves) {
        std::vector<uint8_t> tramp;
        if (!arm32::trampoline(m.from.start, m.new_va, m.from.mode, tramp)) continue;
        if (tramp.size() > m.from.size) continue;
        if (w.patch(m.from.start, tramp)) {
            ++rep.moved;
            if (m.from.mode == arm32::Mode::Thumb) ++rep.thumb_moved; else ++rep.arm_moved;
            rep.moves.emplace_back(m.from.start, m.new_va);
        }
    }

    if (!w.save(out_path)) { rep.error = w.error(); return rep; }
    return rep;
}

} // namespace ObfuGuard

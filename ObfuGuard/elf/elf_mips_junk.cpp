// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_mips_junk.h"

#include "elf_index.h"
#include "elf_unwind.h"
#include "elf_scan.h"
#include "elf_writer.h"

#include <capstone/capstone.h>

#include <algorithm>
#include <limits>

namespace ObfuGuard {
namespace {

// The only FDE pointer encoding either x86-64 or this engine rewrites: pcrel, signed, four bytes. Spelled out here rather than shared with elf_junk.cpp, because the two engines agree by coincidence of what the linker emits and not by design.
constexpr uint8_t DW_EH_PE_pcrel_sdata4 = 0x1B;
constexpr uint8_t DW_EH_PE_pcrel_sdata8 = 0x1C;

constexpr std::size_t kInsn = 4;              // every MIPS instruction is a word
// Two trampolines, because there are two right answers and which one applies is a property of the image.
//
// In an ET_EXEC the addresses in the file are the addresses at run time, so the jump can name its destination outright: lui, ori, jr, delay slot.
//
// In an ET_DYN -- every shared library, which is what this engine is for -- the loader adds a bias to everything, and a jump naming a link-time address lands in whatever happens to be mapped there. It has to compute the destination instead, and the one thing it can compute from is $t9: position-independent MIPS requires the caller to put the callee's address there, which after the move is still the original address, so the new body is exactly a fixed distance away. lui, ori, addu $at $t9, jr, delay slot.
//
// $t9 itself is left alone by both, because the body's first three instructions build $gp out of it.
constexpr std::size_t kTrampolineFixed = 16;
constexpr std::size_t kTrampolineRelocatable = 20;

[[nodiscard]] uint32_t rd32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

void wr32le(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

enum class FixResult { Ok, Undecodable, IndirectJump, OutOfRange, RegionChanged };

// The top four bits the hardware takes from the program counter when it expands a 26-bit jump. Measured from the delay slot, because that is the instruction whose address the expansion uses.
[[nodiscard]] uint64_t jump_region(uint64_t delay_slot_addr) {
    return delay_slot_addr & ~uint64_t{0x0FFFFFFF};
}

[[nodiscard]] bool is_absolute_jump(unsigned id) {
    return id == MIPS_INS_J || id == MIPS_INS_JAL;
}

[[nodiscard]] bool is_indirect_jump(unsigned id) {
    return id == MIPS_INS_JR || id == MIPS_INS_JALR || id == MIPS_INS_JALRS ||
           id == MIPS_INS_JRADDIUSP || id == MIPS_INS_JR16 || id == MIPS_INS_JALRC;
}

// $ra returns, $t9 is how position-independent code calls and tail-calls through the GOT. Both name an address that does not depend on where this body sits. Anything else is a dispatch whose table this engine cannot see.
[[nodiscard]] bool indirect_is_safe(const cs_insn& in) {
    const cs_mips& m = in.detail->mips;
    if (m.op_count < 1 || m.operands[0].type != MIPS_OP_REG) return false;
    const unsigned r = m.operands[0].reg;
    return r == MIPS_REG_RA || r == MIPS_REG_T9;
}

[[nodiscard]] FixResult fix_body(csh cs, std::vector<uint8_t>& body,
                                 uint64_t old_va, uint64_t new_va) {
    cs_insn* insn = nullptr;
    const std::size_t n = cs_disasm(cs, body.data(), body.size(), old_va, 0, &insn);
    if (n == 0) return FixResult::Undecodable;

    std::size_t covered = 0;
    for (std::size_t i = 0; i < n; ++i) covered += insn[i].size;
    if (covered != body.size()) { cs_free(insn, n); return FixResult::Undecodable; }

    const uint64_t body_end = old_va + body.size();
    FixResult out = FixResult::Ok;
    for (std::size_t i = 0; i < n && out == FixResult::Ok; ++i) {
        const cs_insn& in = insn[i];
        if (is_indirect_jump(in.id)) {
            if (!indirect_is_safe(in)) out = FixResult::IndirectJump;
            continue;
        }
        if (!cs_insn_group(cs, &in, MIPS_GRP_JUMP) &&
            !cs_insn_group(cs, &in, MIPS_GRP_CALL))
            continue;

        const cs_mips& m = in.detail->mips;
        if (m.op_count < 1) continue;
        const cs_mips_op& last = m.operands[m.op_count - 1];
        if (last.type != MIPS_OP_IMM) continue;
        const uint64_t target = static_cast<uint64_t>(last.imm);
        const std::size_t at = in.address - old_va;

        if (is_absolute_jump(in.id)) {
            // Not relative, so the encoded word still names the same place -- as long as the four bits it does not carry are the same four bits.
            if (jump_region(new_va + at + kInsn) != jump_region(in.address + kInsn))
                out = FixResult::RegionChanged;
            continue;
        }

        // A conditional branch, or an unconditional one that is still PC-relative. Inside the body the distance did not change and the word is right as it stands.
        if (target >= old_va && target < body_end) continue;

        const int64_t rel = static_cast<int64_t>(target) -
                            (static_cast<int64_t>(new_va + at) + static_cast<int64_t>(kInsn));
        if (rel % 4 != 0) { out = FixResult::OutOfRange; continue; }
        const int64_t words = rel / 4;
        if (words < std::numeric_limits<int16_t>::min() ||
            words > std::numeric_limits<int16_t>::max()) {
            out = FixResult::OutOfRange;
            continue;
        }
        if (at + kInsn > body.size()) { out = FixResult::Undecodable; continue; }
        uint32_t word = rd32le(body.data() + at);
        word = (word & 0xFFFF0000u) | (static_cast<uint32_t>(words) & 0xFFFFu);
        wr32le(body.data() + at, word);
    }
    cs_free(insn, n);
    return out;
}

// lui $at, hi; ori $at, $at, lo; jr $at; nop. $at is the assembler's scratch and is dead at a function entry; $t9 is deliberately untouched, because the body about to run builds $gp out of it.
[[nodiscard]] std::vector<uint8_t> trampoline(uint64_t from, uint64_t to, bool relocatable,
                                             bool wide) {
    constexpr uint32_t kAt = 1;
    constexpr uint32_t kT9 = 25;
    // In the relocatable form this is a distance, taken modulo 2^32 so a body placed below the original still comes out right: ori zero-extends and addu wraps, so the two together add the distance whatever its sign.
    const uint32_t value = relocatable
                               ? static_cast<uint32_t>((to - from) & 0xFFFFFFFFu)
                               : static_cast<uint32_t>(to & 0xFFFFFFFFu);
    const uint32_t hi = (value >> 16) & 0xFFFF;
    const uint32_t lo = value & 0xFFFF;
    std::vector<uint8_t> t(relocatable ? kTrampolineRelocatable : kTrampolineFixed, 0);
    std::size_t at = 0;
    wr32le(t.data() + at, (0x0Fu << 26) | (0u << 21) | (kAt << 16) | hi);       // lui   $at, hi
    at += 4;
    wr32le(t.data() + at, (0x0Du << 26) | (kAt << 21) | (kAt << 16) | lo);      // ori   $at, $at, lo
    at += 4;
    if (relocatable) {
        // addu, or daddu where the registers are 64 bits wide. lui sign-extends and ori sets the low half, so the pair builds a correctly sign-extended 64-bit distance and the add needs no further care about which way the body moved.
        const uint32_t add_funct = wide ? 0x2Du : 0x21u;
        wr32le(t.data() + at, (kAt << 21) | (kT9 << 16) | (kAt << 11) | add_funct);
        at += 4;
    }
    wr32le(t.data() + at, (kAt << 21) | 0x08u);                                 // jr    $at
    at += 4;
    wr32le(t.data() + at, 0u);                                                  // nop
    return t;
}

} // namespace

ElfJunkReport elf_mips_inject_junk(const std::string& in_path, const std::string& out_path,
                                   const ElfJunkOptions& opts) {
    ElfJunkReport rep;

    ElfIndex idx(in_path);
    if (!idx.ok()) { rep.error = idx.error(); return rep; }
    if (idx.machine() != EM_MIPS) {
        rep.error = std::string("this engine reads MIPS, and this image is ") +
                    machine_name(idx.machine());
        return rep;
    }
    const bool wide = idx.is_elf64();
    ElfWriter w(in_path);
    if (!w.ok()) { rep.error = w.error(); return rep; }
    if (!w.has_eh_frame_hdr()) {
        rep.error = "this image has no PT_GNU_EH_FRAME, so a rebuilt unwind table "
                    "would be read by nothing";
        return rep;
    }
    // Big-endian MIPS exists and ships; this reads words one way only, so it says so instead of reading them wrong.
    if (!w.little_endian()) {
        rep.error = "this is a big-endian MIPS image, and this engine reads "
                    "little-endian words";
        return rep;
    }

    csh cs = 0;
    const cs_mode width = wide ? CS_MODE_MIPS64 : CS_MODE_MIPS32;
    if (cs_open(CS_ARCH_MIPS,
                static_cast<cs_mode>(width | CS_MODE_LITTLE_ENDIAN),
                &cs) != CS_ERR_OK) {
        rep.error = wide ? "capstone would not open for 64-bit MIPS"
                         : "capstone would not open for 32-bit MIPS";
        return rep;
    }
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);

    const std::size_t tramp_size = w.relocatable() ? kTrampolineRelocatable : kTrampolineFixed;
    // n64 adds the load bias to a 64-bit register, so the trampoline's add has to be the doubleword form: addu would add the low 32 bits and sign-extend the result, which is the right answer only while every address fits in 32 bits and silently the wrong one when it does not.
    const bool wide_add = wide;

    // Every direct branch target in the primary code section, so a body something enters below its first byte can be left alone. Same reasoning as the other engines: a trampoline at the top is reached only by what targets the top.
    std::vector<std::pair<uint64_t, uint64_t>> targets;
    {
        uint64_t code_addr = 0;
        std::vector<uint8_t> code;
        if (w.primary_code(code_addr, code)) {
            const bool searched = for_each_instruction(cs, code, code_addr, 4, [&](const cs_insn& in) {
                if (!cs_insn_group(cs, &in, MIPS_GRP_JUMP) &&
                    !cs_insn_group(cs, &in, MIPS_GRP_CALL))
                    return;
                const cs_mips& m = in.detail->mips;
                if (m.op_count < 1) return;
                const cs_mips_op& last = m.operands[m.op_count - 1];
                if (last.type == MIPS_OP_IMM)
                    targets.emplace_back(static_cast<uint64_t>(last.imm), in.address);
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
    // In a relocatable image the trampoline computes its destination from $t9, so it is only right for a body entered the way position-independent MIPS enters one: through the GOT, with $t9 holding the callee's address. A PC-relative call or tail-call -- `bal`, or a plain branch into another function's first byte -- sets no $t9 and would arrive at a trampoline that adds a distance to whatever was left in it.
    //
    // This is not theoretical and it is also not common: the one 32-bit MIPS library in the corpus has 1,576 PC-relative branches that stay inside their own body and exactly 1 that leaves one. Refusing the bodies anything branches into directly costs that, and buys an image that survives being loaded somewhere other than where it was linked.
    auto entered_by_a_direct_branch = [&](uint64_t start, uint64_t size) {
        auto it = std::lower_bound(targets.begin(), targets.end(),
                                   std::make_pair(start, uint64_t{0}));
        for (; it != targets.end() && it->first == start; ++it) {
            const uint64_t from = it->second;
            if (from < start || from >= start + size) return true;
        }
        return false;
    };

    auto entered_below_the_top = [&](uint64_t start, uint64_t size) {
        auto it = std::upper_bound(targets.begin(), targets.end(),
                                   std::make_pair(start, std::numeric_limits<uint64_t>::max()));
        for (; it != targets.end() && it->first < start + size; ++it) {
            const uint64_t from = it->second;
            if (from < start || from >= start + size) return true;
        }
        return false;
    };

    struct Move { const FdeEntry* fde; uint64_t new_va = 0; };
    std::vector<Move> moves;
    std::vector<uint8_t> region;

    const uint64_t code_va = w.next_section_vaddr(16);
    for (const FdeEntry& e : idx.entries()) {
        if (opts.max_functions && moves.size() >= opts.max_functions) break;
        if (e.cls == CfiClass::Malformed) { ++rep.rejected_handler; continue; }
        if (e.cie_has_personality &&
            (e.personality_at == 0 || (e.personality_enc & 0x0F) != 0x0B))
            { ++rep.rejected_handler; continue; }
        if (e.cls == CfiClass::HasLsda &&
            (e.lsda_at == 0 || (e.lsda_enc & 0x0F) != 0x0B))
            { ++rep.rejected_handler; continue; }
        // A 64-bit MIPS linker writes the FDE's initial_location as eight signed bytes where the 32-bit one writes four. rebuild_unwind handles both; what neither handles is any other encoding.
        if (e.fde_enc != DW_EH_PE_pcrel_sdata4 && e.fde_enc != DW_EH_PE_pcrel_sdata8) {
            ++rep.rejected_encoding;
            continue;
        }
        if (e.size < opts.min_size || e.size < tramp_size) { ++rep.rejected_size; continue; }
        if (e.start % kInsn || e.size % kInsn) { ++rep.rejected_encoding; continue; }
        if (idx.has_inner_entry(e.start, e.size)) { ++rep.rejected_size; continue; }
        if (!w.in_primary_code(e.start, e.size)) { ++rep.rejected_not_code; continue; }
        if (entered_below_the_top(e.start, e.size)) { ++rep.rejected_interior_entry; continue; }
        if (w.relocatable() && entered_by_a_direct_branch(e.start, e.size)) {
            ++rep.rejected_interior_entry;
            continue;
        }
        // A pointer into the middle of this body is a table of labels, and moving the body would leave it naming the old addresses.
        if (w.relative_pointer_inside(e.start, e.start + e.size)) {
            ++rep.rejected_indirect;
            continue;
        }
        std::vector<uint8_t> body = w.read(e.start, e.size);
        if (body.size() != e.size) { ++rep.rejected_size; continue; }
        ++rep.eligible;

        const uint64_t new_va = code_va + region.size();
        switch (fix_body(cs, body, e.start, new_va)) {
        case FixResult::Ok: break;
        case FixResult::Undecodable:    ++rep.rejected_encoding; continue;
        case FixResult::IndirectJump:   ++rep.rejected_indirect; continue;
        case FixResult::OutOfRange:     ++rep.rejected_short_branch; continue;
        case FixResult::RegionChanged:  ++rep.rejected_displacement; continue;
        }

        region.insert(region.end(), body.begin(), body.end());
        region.resize((region.size() + 15) & ~std::size_t{15}, 0x00);
        moves.push_back({&e, new_va});
    }
    cs_close(&cs);

    if (moves.empty()) {
        rep.error = "no body was eligible";
        return rep;
    }
    w.add_section(".0junk", region, /*executable=*/true);

    std::vector<MovedBody> described;
    described.reserve(moves.size());
    for (const Move& m : moves) described.push_back({m.fde, m.new_va});
    if (!rebuild_unwind(w, idx, described)) {
        rep.error = "the unwind description could not be rebuilt";
        return rep;
    }

    // Only now the trampolines, so a failure above leaves the image whole. Exactly as many bytes as the jump needs and no more: an FDE's range is not a promise that it holds exactly one function, and filling the rest would erase code nothing here can see.
    for (const Move& m : moves) {
        if (m.fde->size < tramp_size) continue;
        if (w.patch(m.fde->start,
                    trampoline(m.fde->start, m.new_va, w.relocatable(), wide_add))) {
            ++rep.moved;
            rep.moves.emplace_back(m.fde->start, m.new_va);
        }
    }

    if (!w.save(out_path)) { rep.error = w.error(); return rep; }
    return rep;
}

} // namespace ObfuGuard

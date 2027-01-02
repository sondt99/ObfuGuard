// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_mips_cff.h"

#include "elf_index.h"
#include "elf_mips.h"
#include "elf_scan.h"
#include "elf_unwind.h"
#include "elf_writer.h"

#include <capstone/capstone.h>

#include <algorithm>
#include <cstdlib>
#include <limits>
#include <map>
#include <random>
#include <set>
#include <vector>

namespace ObfuGuard {
namespace {

constexpr uint8_t DW_EH_PE_pcrel_sdata4 = 0x1B;
constexpr uint8_t DW_EH_PE_pcrel_sdata8 = 0x1C;

// How many blocks one body may be cut into. The arms are a chain of subtractions and every state has to be a distinct number the chain can step through with a signed 16-bit immediate, so the ceiling is where the states would stop fitting -- see state_ids below -- rather than anything about the dispatcher's shape.
constexpr std::size_t kMaxBlocks = 1000;

// The instructions this engine writes. MIPS has one instruction length and three formats, so these are built rather than assembled: keystone is not needed and neither is a check that what came back is what was asked for.
[[nodiscard]] uint32_t op_ori(unsigned rt, unsigned rs, uint16_t imm) {
    return (0x0Du << 26) | (rs << 21) | (rt << 16) | imm;
}
[[nodiscard]] uint32_t op_addiu(unsigned rt, unsigned rs, int16_t imm) {
    return (0x09u << 26) | (rs << 21) | (rt << 16) | (static_cast<uint32_t>(imm) & 0xFFFFu);
}
// beq rs, rt, offset. With rt = $zero it is beqz; with both $zero it is the unconditional b.
[[nodiscard]] uint32_t op_beq(unsigned rs, unsigned rt, int16_t off) {
    return (0x04u << 26) | (rs << 21) | (rt << 16) | (static_cast<uint32_t>(off) & 0xFFFFu);
}
constexpr uint32_t kNop = 0u;
// SPECIAL/BREAK. A state that matches no arm is a bug in this engine, and a dispatcher that ran off the end of its chain would fall into whichever block the shuffle put first and corrupt whatever that block assumes. Trapping says so at the first step instead.
constexpr uint32_t kBreak = 0x0000000Du;

[[nodiscard]] bool is_call(csh cs, const cs_insn& in) {
    return mips_is_call(in.id) || cs_insn_group(cs, &in, MIPS_GRP_CALL);
}

[[nodiscard]] bool transfers(csh cs, const cs_insn& in) { return mips_transfers(cs, in); }

// Where a branch says it goes. Every MIPS branch and jump that names a place puts it last: beq has two registers before it, bgtz one, j and b none.
[[nodiscard]] bool imm_target(const cs_insn& in, uint64_t& out) {
    const cs_mips& m = in.detail->mips;
    if (m.op_count < 1) return false;
    const cs_mips_op& last = m.operands[m.op_count - 1];
    if (last.type != MIPS_OP_IMM) return false;
    out = static_cast<uint64_t>(last.imm);
    return true;
}

[[nodiscard]] bool fits_i16(int64_t v) {
    return v >= std::numeric_limits<int16_t>::min() && v <= std::numeric_limits<int16_t>::max();
}

// The offset field of a PC-relative branch sitting at `at` and going to `to`, or false when the distance is not one the field can hold.
[[nodiscard]] bool branch_offset(uint64_t at, uint64_t to, int16_t& out) {
    const int64_t rel = static_cast<int64_t>(to) - (static_cast<int64_t>(at) + static_cast<int64_t>(kMipsInsn));
    if (rel % static_cast<int64_t>(kMipsInsn) != 0) return false;
    const int64_t words = rel / static_cast<int64_t>(kMipsInsn);
    if (!fits_i16(words)) return false;
    out = static_cast<int16_t>(words);
    return true;
}

// Whether an instruction's first register operand is a source rather than a destination. A branch compares what it names and a jump through a register reads it, so for those the first operand is read, not written.
[[nodiscard]] bool first_operand_is_read(const cs_insn& in) {
    switch (in.id) {
    case MIPS_INS_BEQ: case MIPS_INS_BNE: case MIPS_INS_BEQZ: case MIPS_INS_BNEZ:
    case MIPS_INS_BGTZ: case MIPS_INS_BLEZ: case MIPS_INS_BLTZ: case MIPS_INS_BGEZ:
    case MIPS_INS_J: case MIPS_INS_B: case MIPS_INS_JR: case MIPS_INS_JALR: case MIPS_INS_JAL:
        return true;
    default:
        return false;
    }
}

// Whether the run of instructions reads $at before it writes it, and so carries a value in it across the edge that reaches this block.
//
// Read off the operands rather than cs_regs_access, which answers CS_ERR_ARCH for MIPS: an operand that names $at is a read unless it is the destination, and the destination is operand zero for everything that has one. A memory operand's base register is always a read.
[[nodiscard]] bool wants_scratch(const cs_insn* insn, std::size_t count) {
    for (std::size_t i = 0; i < count; ++i) {
        const cs_mips& m = insn[i].detail->mips;
        bool writes_at = false;
        for (uint8_t k = 0; k < m.op_count; ++k) {
            const cs_mips_op& op = m.operands[k];
            if (op.type == MIPS_OP_MEM) {
                if (op.mem.base == MIPS_REG_AT) return true;
                continue;
            }
            if (op.type != MIPS_OP_REG || op.reg != MIPS_REG_AT) continue;
            // Operand zero is the destination of every instruction that has one, and a store is the exception: sw's first operand is the value it reads.
            const bool store = insn[i].id == MIPS_INS_SW || insn[i].id == MIPS_INS_SD ||
                               insn[i].id == MIPS_INS_SB || insn[i].id == MIPS_INS_SH ||
                               insn[i].id == MIPS_INS_SWL || insn[i].id == MIPS_INS_SWR ||
                               insn[i].id == MIPS_INS_SDL || insn[i].id == MIPS_INS_SDR ||
                               insn[i].id == MIPS_INS_SWC1 || insn[i].id == MIPS_INS_SDC1;
            if (k == 0 && !store && !first_operand_is_read(insn[i])) writes_at = true;
            else return true;
        }
        if (writes_at) return false;
    }
    return false;
}

// What a block does when it ends.
enum class End {
    Fallthrough,   // no branch: the next instruction in the original is a leader
    Uncond,        // an unconditional branch to another block, and its delay slot
    Conditional,   // a conditional branch to another block, and its delay slot
    Terminal,      // a return, or a jump that leaves the body
};

struct Block {
    std::size_t first = 0;        // index of its first instruction
    std::size_t count = 0;
    uint64_t start = 0;
    End end = End::Terminal;
    uint64_t taken = 0;           // where the branch goes, when it goes inside
    std::size_t taken_block = 0;
    std::size_t next_block = 0;
    uint32_t state = 0;
    std::size_t at = 0;           // where it lands, as a word offset into the new body
    std::size_t words = 0;
};

// A strictly increasing state for each block, spread far enough apart that the chain of subtractions is not a chain of ones, and close enough that every step fits the signed 16-bit immediate an addiu carries.
[[nodiscard]] std::vector<uint32_t> state_ids(std::size_t n, std::mt19937& rng) {
    std::vector<uint32_t> ids;
    ids.reserve(n);
    std::uniform_int_distribution<uint32_t> step(1, 31);
    uint32_t at = step(rng);
    for (std::size_t i = 0; i < n; ++i) {
        ids.push_back(at);
        at += step(rng);
    }
    return ids;
}

enum class Fix { Ok, Indirect, OutOfRange, RegionChanged, PcRelative };

// One instruction copied to a new address. Everything MIPS keeps in an instruction is either a register, a constant, or a distance -- there is no counterpart to a RIP-relative operand -- so only the distances have to be touched.
//
// `head` is the run of instructions kept verbatim at the front, given as the original range and the address it was copied to. A branch inside that run still goes where it went -- every instruction in it keeps its place relative to the others -- but it has to be re-pointed all the same, because the offset is measured from the branch and the branch has moved along with its target. Doing both at once is what keeps the arithmetic to one place.
struct Head { uint64_t old_lo, old_hi, new_lo; };

[[nodiscard]] Fix fix_word(csh cs, const cs_insn& in, uint64_t new_addr, const Head& head, uint32_t& word) {
    word = mips_read_word(in.bytes);
    if (mips_reads_pc(in)) return Fix::PcRelative;
    if (mips_is_indirect_jump(in.id))
        return mips_indirect_is_safe(in) ? Fix::Ok : Fix::Indirect;
    if (!transfers(cs, in)) return Fix::Ok;

    uint64_t target = 0;
    if (!imm_target(in, target)) return Fix::Ok;          // nothing that names a place
    if (target >= head.old_lo && target < head.old_hi)
        target = head.new_lo + (target - head.old_lo);

    if (mips_is_absolute_jump(in.id)) {
        // Not relative, so the encoded word still names the same place -- as long as the four bits it does not carry are the same four bits.
        return mips_jump_region(new_addr + kMipsInsn) == mips_jump_region(in.address + kMipsInsn)
                   ? Fix::Ok : Fix::RegionChanged;
    }
    int16_t off = 0;
    if (!branch_offset(new_addr, target, off)) return Fix::OutOfRange;
    word = (word & 0xFFFF0000u) | (static_cast<uint32_t>(off) & 0xFFFFu);
    return Fix::Ok;
}

} // namespace

ElfMipsCffReport elf_mips_flatten(const std::string& in_path, const std::string& out_path,
                                  const ElfMipsCffOptions& opts) {
    ElfMipsCffReport rep;

    ElfIndex idx(in_path);
    if (!idx.ok()) { rep.error = idx.error(); return rep; }
    if (idx.machine() != EM_MIPS) {
        rep.error = std::string("this engine flattens MIPS, and this image is ") +
                    machine_name(idx.machine());
        return rep;
    }
    const bool wide = idx.is_elf64();
    ElfWriter w(in_path);
    if (!w.ok()) { rep.error = w.error(); return rep; }
    if (!w.has_eh_frame_hdr()) {
        rep.error = "this image has no PT_GNU_EH_FRAME, so a rebuilt unwind table "
                    "would be read by nothing: statically linked programs find "
                    ".eh_frame through linker symbols instead";
        return rep;
    }
    if (!w.little_endian()) {
        rep.error = "this is a big-endian MIPS image, and this engine reads "
                    "little-endian words";
        return rep;
    }

    csh cs = 0;
    const cs_mode width = wide ? CS_MODE_MIPS64 : CS_MODE_MIPS32;
    if (cs_open(CS_ARCH_MIPS, static_cast<cs_mode>(width | CS_MODE_LITTLE_ENDIAN), &cs) != CS_ERR_OK) {
        rep.error = wide ? "capstone would not open for 64-bit MIPS"
                         : "capstone would not open for 32-bit MIPS";
        return rep;
    }
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);

    // Every direct branch target in the primary code, so a body something enters below its first byte, or reaches without setting $t9, can be left alone. Both are the junk engine's rules and for the same reasons: the trampoline is only reached through the top, and in a relocatable image it computes its destination from $t9.
    std::vector<std::pair<uint64_t, uint64_t>> targets;
    {
        uint64_t code_addr = 0;
        std::vector<uint8_t> code;
        if (w.primary_code(code_addr, code)) {
            const bool searched = for_each_instruction(cs, code, code_addr, kMipsInsn, [&](const cs_insn& in) {
                if (!cs_insn_group(cs, &in, MIPS_GRP_JUMP) && !cs_insn_group(cs, &in, MIPS_GRP_CALL)) return;
                uint64_t t = 0;
                if (imm_target(in, t)) targets.emplace_back(t, in.address);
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
    auto entered_by_a_direct_branch = [&](uint64_t start, uint64_t size) {
        auto it = std::lower_bound(targets.begin(), targets.end(), std::make_pair(start, uint64_t{0}));
        for (; it != targets.end() && it->first == start; ++it)
            if (it->second < start || it->second >= start + size) return true;
        return false;
    };
    auto entered_below_the_top = [&](uint64_t start, uint64_t size) {
        auto it = std::upper_bound(targets.begin(), targets.end(),
                                   std::make_pair(start, std::numeric_limits<uint64_t>::max()));
        for (; it != targets.end() && it->first < start + size; ++it)
            if (it->second < start || it->second >= start + size) return true;
        return false;
    };

    uint32_t seed = 0x5EED;
    if (const char* s = std::getenv("OBFUGUARD_SEED")) seed = static_cast<uint32_t>(std::atoi(s));
    std::mt19937 rng(seed);

    std::vector<uint8_t> region;
    const uint64_t code_va = w.next_section_vaddr(16);
    struct Flat { const FdeEntry* fde; uint64_t new_va; uint64_t new_size; std::vector<uint8_t> jump;
                  std::vector<uint8_t> cfi; };
    std::vector<Flat> done;

    for (const FdeEntry& e : idx.entries()) {
        if (opts.max_functions && done.size() >= opts.max_functions) break;
        if (e.cls != CfiClass::PlainCfi) { ++rep.rejected_handler; continue; }
        if (e.fde_enc != DW_EH_PE_pcrel_sdata4 && e.fde_enc != DW_EH_PE_pcrel_sdata8) {
            ++rep.rejected_encoding;
            continue;
        }
        if (e.cfi_at == 0) { ++rep.rejected_encoding; continue; }
        if (e.size < opts.min_size) { ++rep.rejected_size; continue; }
        if (e.start % kMipsInsn || e.size % kMipsInsn) { ++rep.rejected_encoding; continue; }
        if (idx.has_inner_entry(e.start, e.size)) { ++rep.rejected_shape; continue; }
        if (!w.in_primary_code(e.start, e.size)) { ++rep.rejected_shape; continue; }
        if (entered_below_the_top(e.start, e.size)) { ++rep.rejected_interior_entry; continue; }
        if (w.relocatable() && entered_by_a_direct_branch(e.start, e.size)) {
            ++rep.rejected_interior_entry;
            continue;
        }
        // A pointer into the middle of this body is a table of labels, and flattening moves every one of them.
        if (w.relative_pointer_inside(e.start, e.start + e.size)) { ++rep.rejected_indirect; continue; }

        const std::vector<uint8_t> fde_bytes = w.read(e.fde_vaddr, e.fde_bytes);
        uint64_t last_rule = 0;
        if (fde_bytes.size() != e.fde_bytes ||
            !cfi_last_rule_offset(fde_bytes, e.cfi_at, e.cie_code_align, last_rule)) {
            ++rep.rejected_shape;
            continue;
        }
        // A body whose rules stop early keeps them. One whose rules reach too far in would be refused outright, and is given the other chance first: read the rules into the states they describe, keep only as much head as it takes to reach the state the body spends most of itself in, and write them again for wherever the blocks land. Whether that is describable at all is a question about the blocks, asked once they exist.
        std::vector<CfiRow> rows;
        bool regen = false;
        if (last_rule + opts.min_size > e.size) {
            const std::vector<uint8_t> cie_bytes = w.read(e.cie_vaddr, e.cie_bytes);
            uint64_t shallow = 0;
            if (cie_bytes.size() != e.cie_bytes ||
                !cfi_read_rows(cie_bytes, e.cie_cfi_at, fde_bytes, e.cfi_at,
                               e.cie_code_align, e.cie_data_align, rows) ||
                !cfi_settled_from(rows, e.size, shallow) || shallow % kMipsInsn ||
                shallow + opts.min_size > e.size) {
                ++rep.rejected_cfi_depth;
                continue;
            }
            last_rule = shallow;
            regen = true;
        }

        std::vector<uint8_t> body = w.read(e.start, e.size);
        if (body.size() != e.size) { ++rep.rejected_size; continue; }

        cs_insn* insn = nullptr;
        const std::size_t n = cs_disasm(cs, body.data(), body.size(), e.start, 0, &insn);
        if (n == 0) { ++rep.rejected_encoding; continue; }
        auto drop = [&](std::size_t& counter) { ++counter; cs_free(insn, n); };
        {
            std::size_t covered = 0;
            for (std::size_t i = 0; i < n; ++i) covered += insn[i].size;
            if (covered != body.size()) { drop(rep.rejected_encoding); continue; }
        }
        ++rep.eligible;

        // The head keeps its bytes where they are, so the unwind rules keep meaning what they meant. It runs to the first instruction boundary past the last rule, and nothing in it may transfer control: a branch there would be a branch into code that is about to be reordered, and its delay slot would be the first instruction of the flattened part.
        std::size_t head = 0;
        for (std::size_t i = 0; i < n; ++i)
            if (insn[i].address + insn[i].size - e.start > last_rule) { head = i + 1; break; }
        if (head == 0 || head >= n) { drop(rep.rejected_shape); continue; }
        // A branch takes its delay slot with it, so the head cannot end between the two.
        while (head < n && transfers(cs, insn[head - 1])) ++head;
        if (head >= n) { drop(rep.rejected_shape); continue; }

        const uint64_t hi = e.start + e.size;

        // A branch in the head that goes into the part about to be reordered is not a reason to refuse the body: growing the head until the target is inside it makes the branch head-internal, and the head is copied whole and in order, so a head-internal branch still reaches what it reached. What it costs is the instructions swallowed, which is why the size and block floors are checked again afterwards.
        {
            std::map<uint64_t, std::size_t> at_index;
            for (std::size_t i = 0; i < n; ++i) at_index[insn[i].address] = i;
            bool grew = true;
            while (grew && head < n) {
                grew = false;
                const uint64_t edge = insn[head].address;
                for (std::size_t i = 0; i < head && head < n; ++i) {
                    uint64_t t = 0;
                    if (!transfers(cs, insn[i]) || !imm_target(insn[i], t)) continue;
                    if (t < edge || t >= hi) continue;
                    const auto it = at_index.find(t);
                    if (it == at_index.end()) { head = n; break; }
                    if (it->second + 1 > head) { head = it->second + 1; grew = true; }
                }
                // Growing it may have stopped between a branch and its delay slot again.
                while (head < n && transfers(cs, insn[head - 1])) { ++head; grew = true; }
            }
        }
        if (head >= n) { drop(rep.rejected_prologue_branch); continue; }

        const uint64_t lo = insn[head].address;

        // The head is copied whole and in order, so a branch inside it still reaches what it reached and one leaving the body is re-encoded in place -- a MIPS instruction cannot change length, so neither moves a single unwind rule. What the head may not do is branch into the part that is about to be reordered.
        bool head_ok = true, head_indirect = false;
        for (std::size_t i = 0; i < head && head_ok; ++i) {
            const cs_insn& in = insn[i];
            if (!transfers(cs, in)) {
                if (mips_reads_pc(in)) head_ok = false;
                continue;
            }
            if (mips_is_branch_likely(in.id)) { head_ok = false; break; }
            if (mips_is_indirect_jump(in.id) && !mips_indirect_is_safe(in)) {
                head_ok = false;
                head_indirect = true;
                break;
            }
            uint64_t t = 0;
            if (imm_target(in, t) && t >= lo && t < hi) head_ok = false;
        }
        if (!head_ok) { drop(head_indirect ? rep.rejected_indirect : rep.rejected_prologue_branch); continue; }

        // Every delay slot, and every place a block may begin. A branch and the instruction after it are one unit: the second runs whether or not the first branches, so nothing may be laid out between them and no block may start on the second.
        std::set<uint64_t> delay_slots;
        std::set<uint64_t> leaders{lo};
        bool usable = true, indirect = false, pc_relative = false, likely_branch = false;
        for (std::size_t i = head; i < n && usable; ++i) {
            const cs_insn& in = insn[i];
            if (mips_is_branch_likely(in.id)) { likely_branch = true; usable = false; break; }
            if (mips_reads_pc(in)) { pc_relative = true; usable = false; break; }
            if (!transfers(cs, in)) continue;
            if (i + 1 >= n) { usable = false; break; }        // a branch with no delay slot in the body
            delay_slots.insert(insn[i + 1].address);
            if (mips_is_indirect_jump(in.id)) {
                if (!mips_indirect_is_safe(in)) { indirect = true; usable = false; break; }
            }
            uint64_t t = 0;
            const bool named = imm_target(in, t);
            if (named && t >= lo && t < hi) {
                if (is_call(cs, in)) { usable = false; break; }   // a call to a label in its own body: the return address would be a block that moved
                leaders.insert(t);
            }
            if (!is_call(cs, in) && i + 2 < n) leaders.insert(insn[i + 2].address);
        }
        if (!usable) {
            drop(indirect ? rep.rejected_indirect
                          : pc_relative ? rep.rejected_pc_relative
                          : likely_branch ? rep.rejected_delay_slot
                                          : rep.rejected_shape);
            continue;
        }
        for (uint64_t l : leaders)
            if (delay_slots.count(l)) { usable = false; break; }
        if (!usable) { drop(rep.rejected_delay_slot); continue; }

        std::map<uint64_t, std::size_t> index_of;
        for (std::size_t i = head; i < n; ++i) index_of[insn[i].address] = i;
        for (uint64_t l : leaders)
            if (!index_of.count(l)) { usable = false; break; }
        if (!usable) { drop(rep.rejected_shape); continue; }
        if (leaders.size() < opts.min_blocks) { drop(rep.rejected_blocks); continue; }
        if (leaders.size() > kMaxBlocks) { drop(rep.rejected_blocks); continue; }

        const std::vector<uint64_t> starts(leaders.begin(), leaders.end());
        std::map<uint64_t, std::size_t> block_of;
        for (std::size_t b = 0; b < starts.size(); ++b) block_of[starts[b]] = b;

        std::vector<Block> blocks(starts.size());
        for (std::size_t b = 0; b < starts.size() && usable; ++b) {
            Block& blk = blocks[b];
            blk.start = starts[b];
            blk.first = index_of[starts[b]];
            const uint64_t end = (b + 1 < starts.size()) ? starts[b + 1] : hi;
            blk.count = index_of.count(end) ? index_of[end] - blk.first
                                            : n - blk.first;
            if (blk.count == 0) { usable = false; break; }
            blk.next_block = b + 1;

            // The only control transfer a block may hold other than a call is the one it ends with, sitting one place from the end with its delay slot behind it.
            for (std::size_t k = 0; k + 2 < blk.count; ++k)
                if (transfers(cs, insn[blk.first + k]) && !is_call(cs, insn[blk.first + k])) { usable = false; break; }
            if (!usable) break;
            const cs_insn& last = insn[blk.first + blk.count - 1];
            const cs_insn* term = blk.count >= 2 ? &insn[blk.first + blk.count - 2] : nullptr;
            if (transfers(cs, last) && !is_call(cs, last)) { usable = false; break; }   // a branch with its delay slot in the next block
            if (term && transfers(cs, *term) && !is_call(cs, *term)) {
                uint64_t t = 0;
                const bool named = imm_target(*term, t);
                const bool inside = named && t >= lo && t < hi;
                const bool unconditional =
                    term->id == MIPS_INS_J || term->id == MIPS_INS_B ||
                    (term->id == MIPS_INS_BEQ && term->detail->mips.op_count == 3 &&
                     term->detail->mips.operands[0].type == MIPS_OP_REG &&
                     term->detail->mips.operands[1].type == MIPS_OP_REG &&
                     term->detail->mips.operands[0].reg == MIPS_REG_ZERO &&
                     term->detail->mips.operands[1].reg == MIPS_REG_ZERO);
                if (mips_is_indirect_jump(term->id)) {
                    blk.end = End::Terminal;                     // jr $ra, or a tail call through $t9
                } else if (!inside) {
                    // Leaving the body unconditionally is a tail call: the instruction keeps its own target and the block ends there. A conditional branch out of a body would need a transition on one side and a re-encoded branch on the other, which milestone one does not write.
                    if (!unconditional) { usable = false; break; }
                    blk.end = End::Terminal;
                } else if (unconditional) {
                    blk.end = End::Uncond;
                    blk.taken = t;
                } else {
                    blk.end = End::Conditional;
                    blk.taken = t;
                    if (b + 1 >= starts.size()) { usable = false; break; }
                }
            } else if (b + 1 < starts.size()) {
                blk.end = End::Fallthrough;
            } else {
                usable = false;                                  // the body runs off its own end
                break;
            }
            if ((blk.end == End::Uncond || blk.end == End::Conditional) && !block_of.count(blk.taken)) {
                usable = false;
                break;
            }
            if (blk.end == End::Uncond || blk.end == End::Conditional) blk.taken_block = block_of[blk.taken];
        }
        if (!usable) { drop(rep.rejected_shape); continue; }

        // No block may need $at on arrival: the transition that brought it there put a state in $at and the chain of subtractions left the distance to the last arm behind.
        bool scratch_live = false;
        for (const Block& blk : blocks)
            if (wants_scratch(insn + blk.first, blk.count)) { scratch_live = true; break; }
        if (scratch_live) { drop(rep.rejected_scratch_live); continue; }

        // States, and the order the blocks are written in. The states climb so the chain can step through them; which block gets which, and which block is written where, are both the shuffle's business.
        // Whether a shuffled layout can be described at all. Every block leaves through the same arms and a rule program is read by address, so the arms need one frame that every block reaching them agrees on. Where a block begins is not asked, because a block is written out with its own frame stated in full; nor is a block that ends the function, which arrives nowhere -- and that exclusion is what lets an epilogue put the frame back on its way out, which is the rule whose depth refused this body. A block's last original instruction is its delay slot either way, so every one of these points sits at the end of the block's own words.
        CfiState shared;
        if (regen) {
            std::vector<uint64_t> points{static_cast<uint64_t>(head) * kMipsInsn};
            points.reserve(blocks.size() + 1);
            for (const Block& b : blocks) {
                if (b.end == End::Terminal) continue;
                points.push_back(b.start - e.start + b.count * kMipsInsn);
            }
            if (!cfi_uniform_at(rows, points, shared)) { drop(rep.rejected_cfi_shape); continue; }
        }

        std::vector<std::size_t> order(blocks.size());
        for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::shuffle(order.begin(), order.end(), rng);
        {
            const std::vector<uint32_t> ids = state_ids(blocks.size(), rng);
            for (std::size_t i = 0; i < order.size(); ++i) blocks[order[i]].state = ids[i];
        }

        const std::size_t head_words = head;
        const std::size_t arms_at = head_words + 1;              // the ori that enters the chain comes first
        const std::size_t arms_words = 3 * blocks.size() + 1;    // three per arm, and the break the chain ends on
        std::size_t cursor = arms_at + arms_words;
        for (std::size_t oi : order) {
            Block& blk = blocks[oi];
            blk.at = cursor;
            switch (blk.end) {
            case End::Terminal:    blk.words = blk.count; break;
            case End::Fallthrough: blk.words = blk.count + 2; break;
            case End::Uncond:      blk.words = blk.count + 1; break;      // the branch goes, its delay slot stays, two words of transition arrive
            case End::Conditional: blk.words = blk.count + 4; break;
            }
            cursor += blk.words;
        }
        const std::size_t total_words = cursor;

        // Which bytes of the copy came from which bytes of the original. The engine's own -- the ori that enters the chain, the arms, the break they end on, every transition -- came from no instruction and are given the offset where the head ends, which is one of the points just shown to carry the shared frame. An unconditional branch is the one case where a block's words are not one run: the branch goes and its delay slot stays, so the slot is a piece of its own naming the instruction it really was.
        std::vector<CfiPiece> pieces;
        const uint64_t shared_from = static_cast<uint64_t>(head) * kMipsInsn;
        if (regen) {
            pieces.reserve(blocks.size() * 3 + 2);
            if (head) pieces.push_back({0, 0, shared_from});
            pieces.push_back({shared_from, shared_from,
                              static_cast<uint64_t>(1 + arms_words) * kMipsInsn, true});
            for (std::size_t oi : order) {
                const Block& b = blocks[oi];
                const uint64_t at = static_cast<uint64_t>(b.at) * kMipsInsn;
                const uint64_t from = b.start - e.start;
                if (b.end == End::Uncond) {
                    if (b.count > 2) pieces.push_back({at, from, (b.count - 2) * kMipsInsn});
                    pieces.push_back({at + (b.count - 2) * kMipsInsn,
                                      from + (b.count - 1) * kMipsInsn, kMipsInsn});
                } else {
                    pieces.push_back({at, from, b.count * kMipsInsn});
                }
                const uint64_t own = (b.end == End::Uncond ? b.count - 1 : b.count) * kMipsInsn;
                if (b.words * kMipsInsn > own)
                    pieces.push_back({at + own, shared_from, b.words * kMipsInsn - own, true});
            }
        }

        const uint64_t new_va = code_va + region.size();
        std::vector<uint32_t> out(total_words, kNop);
        bool emitted = true;

        const Head head_range{e.start, lo, new_va};
        auto place = [&](std::size_t word_at, const cs_insn& in) {
            uint32_t word = 0;
            const Fix f = fix_word(cs, in, new_va + word_at * kMipsInsn, head_range, word);
            if (f != Fix::Ok) {
                if (f == Fix::Indirect) indirect = true;
                else if (f == Fix::PcRelative) pc_relative = true;
                emitted = false;
                return;
            }
            out[word_at] = word;
        };

        for (std::size_t i = 0; i < head && emitted; ++i) place(i, insn[i]);

        // The chain. Arm k steps the state down by the distance from the state before it, so $at holds zero exactly at the arm whose block was asked for.
        std::vector<std::size_t> by_state(blocks.size());
        for (std::size_t i = 0; i < blocks.size(); ++i) by_state[i] = i;
        std::sort(by_state.begin(), by_state.end(),
                  [&](std::size_t a, std::size_t b) { return blocks[a].state < blocks[b].state; });

        out[head_words] = op_ori(kMipsRegAt, 0, static_cast<uint16_t>(blocks.front().state));
        {
            uint32_t carried = 0;
            for (std::size_t k = 0; k < by_state.size() && emitted; ++k) {
                const Block& blk = blocks[by_state[k]];
                const int64_t step = static_cast<int64_t>(blk.state) - static_cast<int64_t>(carried);
                if (!fits_i16(-step)) { emitted = false; break; }
                carried = blk.state;
                const std::size_t arm = arms_at + 3 * k;
                out[arm] = op_addiu(kMipsRegAt, kMipsRegAt, static_cast<int16_t>(-step));
                int16_t off = 0;
                if (!branch_offset(new_va + (arm + 1) * kMipsInsn, new_va + blk.at * kMipsInsn, off)) {
                    emitted = false;
                    break;
                }
                out[arm + 1] = op_beq(kMipsRegAt, 0, off);
                out[arm + 2] = kNop;
            }
            out[arms_at + 3 * blocks.size()] = kBreak;
        }
        if (!emitted) { drop(rep.rejected_reach); continue; }

        // A transition: set the state and go back to the chain, with the ori in the branch's delay slot so it costs two words rather than three.
        auto transition = [&](std::size_t word_at, uint32_t state) {
            int16_t off = 0;
            if (!branch_offset(new_va + word_at * kMipsInsn, new_va + arms_at * kMipsInsn, off)) {
                emitted = false;
                return;
            }
            out[word_at] = op_beq(0, 0, off);
            out[word_at + 1] = op_ori(kMipsRegAt, 0, static_cast<uint16_t>(state));
        };

        for (std::size_t oi : order) {
            if (!emitted) break;
            const Block& blk = blocks[oi];
            const std::size_t keep = (blk.end == End::Terminal || blk.end == End::Fallthrough)
                                         ? blk.count : blk.count - 2;
            for (std::size_t k = 0; k < keep && emitted; ++k)
                place(blk.at + k, insn[blk.first + k]);
            if (!emitted) break;
            std::size_t at = blk.at + keep;
            if (blk.end == End::Fallthrough) {
                transition(at, blocks[blk.next_block].state);
            } else if (blk.end == End::Uncond) {
                // The branch goes and its delay slot stays, written as an ordinary instruction because nothing branches over it any more.
                place(at, insn[blk.first + blk.count - 1]);
                transition(at + 1, blocks[blk.taken_block].state);
            } else if (blk.end == End::Conditional) {
                // The branch keeps its condition and is re-pointed three words on, over the delay slot and the transition that was not taken.
                const cs_insn& term = insn[blk.first + blk.count - 2];
                uint32_t word = mips_read_word(term.bytes);
                out[at] = (word & 0xFFFF0000u) | 3u;
                place(at + 1, insn[blk.first + blk.count - 1]);
                transition(at + 2, blocks[blk.next_block].state);
                transition(at + 4, blocks[blk.taken_block].state);
            }
        }
        if (!emitted) { drop(rep.rejected_reach); continue; }

        std::vector<uint8_t> jump = mips_trampoline(e.start, new_va, w.relocatable(), wide);
        if (jump.empty()) { drop(rep.rejected_unreachable); continue; }
        if (e.size < jump.size()) { drop(rep.rejected_size); continue; }

        std::vector<uint8_t> bytes(total_words * kMipsInsn);
        for (std::size_t i = 0; i < total_words; ++i) mips_write_word(bytes.data() + i * kMipsInsn, out[i]);
        region.insert(region.end(), bytes.begin(), bytes.end());
        region.resize((region.size() + 15) & ~std::size_t{15}, 0x00);
        // The rules for the layout just written. A body that got this far and cannot be described is dropped rather than moved: code that has moved, described by rules written for where it used to be, unwinds into whatever is at that address now.
        std::vector<uint8_t> new_cfi;
        if (regen && !cfi_for_layout(rows, pieces, e.cie_code_align, e.cie_data_align, new_cfi)) {
            drop(rep.rejected_cfi_shape);
            continue;
        }
        if (regen) ++rep.regenerated;

        done.push_back({&e, new_va, static_cast<uint64_t>(bytes.size()), std::move(jump),
                        std::move(new_cfi)});
        cs_free(insn, n);
    }
    cs_close(&cs);

    if (done.empty()) { rep.error = "no body was eligible"; return rep; }
    w.add_section(kSectionFlattened, region, /*executable=*/true);

    std::vector<MovedBody> described;
    described.reserve(done.size());
    for (Flat& m : done) described.push_back({m.fde, m.new_va, m.new_size, std::move(m.cfi)});
    if (!rebuild_unwind(w, idx, described)) {
        rep.error = "the unwind description could not be rebuilt";
        return rep;
    }

    // Only now the trampolines, so a failure above leaves the image whole. Exactly as many bytes as the jump needs: an FDE's range is not a promise that it holds one function, and filling the rest would erase code nothing here can see.
    for (const Flat& m : done) {
        if (w.patch(m.fde->start, m.jump)) {
            ++rep.flattened;
            rep.moves.emplace_back(m.fde->start, m.new_va);
        }
    }

    if (!w.save(out_path)) { rep.error = w.error(); return rep; }
    return rep;
}

} // namespace ObfuGuard

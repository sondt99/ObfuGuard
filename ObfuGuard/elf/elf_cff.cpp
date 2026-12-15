// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_cff.h"

#include "elf_index.h"
#include "elf_jumptable.h"
#include "elf_writer.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <map>
#include <set>
#include <random>

#include <capstone/capstone.h>

namespace ObfuGuard {
namespace {

constexpr uint8_t DW_EH_PE_pcrel_sdata4 = 0x1B;

void put32(std::vector<uint8_t>& v, std::size_t at, int32_t value) {
    std::memcpy(v.data() + at, &value, 4);
}
void push32(std::vector<uint8_t>& v, int32_t value) {
    const std::size_t at = v.size();
    v.resize(at + 4);
    put32(v, at, value);
}
bool fits_i32(int64_t v) { return v >= INT32_MIN && v <= INT32_MAX; }

// The dispatcher's save and restore, written into the red zone. The System V
// ABI reserves the 128 bytes below RSP from signal delivery, so these stores
// survive anything that can happen between them and RSP never moves -- which
// is what keeps the CFI rules true while the body is being reordered.
//
//   mov [rsp-16], rax     48 89 44 24 F0
//   lahf                  9F                 SF ZF AF PF CF, but not OF
//   seto al               0F 90 C0           so OF is carried separately
//   mov [rsp-24], rax     48 89 44 24 E8
const uint8_t kSave[] = {0x48, 0x89, 0x44, 0x24, 0xF0,
                         0x9F, 0x0F, 0x90, 0xC0,
                         0x48, 0x89, 0x44, 0x24, 0xE8};
//   mov rax, [rsp-24]     48 8B 44 24 E8
//   add al, 0x7F          04 7F              turns OF back into the flag
//   sahf                  9E
//   mov rax, [rsp-16]     48 8B 44 24 F0
const uint8_t kRestore[] = {0x48, 0x8B, 0x44, 0x24, 0xE8,
                            0x04, 0x7F, 0x9E,
                            0x48, 0x8B, 0x44, 0x24, 0xF0};

constexpr std::size_t kSaveLen = sizeof(kSave);
constexpr std::size_t kRestoreLen = sizeof(kRestore);
constexpr std::size_t kMovEaxLen = 5;              // B8 imm32
constexpr std::size_t kJmpLen = 5;                 // E9 rel32
constexpr std::size_t kCmpLen = 5;                 // 3D imm32
constexpr std::size_t kJneLen = 6;                 // 0F 85 rel32
constexpr std::size_t kArmLen = kCmpLen + kJneLen + kRestoreLen + kJmpLen;
constexpr std::size_t kTransitionLen = kSaveLen + kMovEaxLen + kJmpLen;

void emit(std::vector<uint8_t>& v, const uint8_t* p, std::size_t n) {
    v.insert(v.end(), p, p + n);
}

// How far into the body the last CFI rule applies. Anything beyond that
// offset may be reordered; anything at or before it may not.
bool last_rule_offset(const std::vector<uint8_t>& fde, uint32_t cfi_at, uint64_t& out) {
    if (cfi_at == 0 || cfi_at >= fde.size()) return false;
    std::size_t i = cfi_at;
    uint64_t loc = 0, last = 0;
    auto uleb = [&](uint64_t& v) {
        v = 0; unsigned shift = 0;
        while (i < fde.size()) {
            const uint8_t b = fde[i++];
            v |= static_cast<uint64_t>(b & 0x7F) << shift;
            if (!(b & 0x80)) return true;
            shift += 7;
            if (shift > 63) return false;
        }
        return false;
    };
    while (i < fde.size()) {
        const uint8_t op = fde[i++];
        const uint8_t high = op & 0xC0;
        if (high == 0x40) { loc += (op & 0x3F); continue; }         // advance_loc
        if (high == 0x80) { uint64_t t; if (!uleb(t)) return false; last = loc; continue; }
        if (high == 0xC0) { last = loc; continue; }                 // restore
        switch (op) {
        case 0x00: break;                                           // nop
        case 0x01: i += 8; last = loc; break;                       // set_loc
        case 0x02: if (i >= fde.size()) return false; loc += fde[i++]; break;
        case 0x03: if (i + 1 >= fde.size()) return false;
                   loc += static_cast<uint64_t>(fde[i]) | (static_cast<uint64_t>(fde[i + 1]) << 8);
                   i += 2; break;
        case 0x04: if (i + 3 >= fde.size()) return false;
                   loc += static_cast<uint64_t>(fde[i]) | (static_cast<uint64_t>(fde[i + 1]) << 8) |
                          (static_cast<uint64_t>(fde[i + 2]) << 16) |
                          (static_cast<uint64_t>(fde[i + 3]) << 24);
                   i += 4; break;
        case 0x0A: case 0x0B:                                       // remember/restore_state
            last = loc; break;
        case 0x06: case 0x07: case 0x08: case 0x0D: case 0x0E: case 0x13: case 0x2E: {
            uint64_t a; if (!uleb(a)) return false; last = loc; break;
        }
        case 0x05: case 0x09: case 0x0C: case 0x11: case 0x12: case 0x14: case 0x15: {
            uint64_t a, b; if (!uleb(a) || !uleb(b)) return false; last = loc; break;
        }
        case 0x0F: case 0x10: case 0x16: {                          // expressions
            uint64_t a, len;
            if (op == 0x0F) { if (!uleb(len)) return false; }
            else { if (!uleb(a) || !uleb(len)) return false; }
            i += static_cast<std::size_t>(len);
            last = loc;
            break;
        }
        default:
            return false;                                           // unknown: fail closed
        }
    }
    out = last;
    return true;
}

struct Block {
    uint64_t start = 0;          // original address of the first instruction
    uint64_t end = 0;            // one past the last
    uint32_t id = 0;
    std::size_t offset = 0;      // where it lands in the emitted region
    // What the block does when it ends.
    enum class Exit { Fallthrough, Jump, Conditional, Terminal } exit = Exit::Terminal;
    uint64_t taken = 0, not_taken = 0;
    std::size_t terminator_at = 0, terminator_len = 0;
    uint8_t cond_opcode = 0;     // the jcc's condition, 0x80..0x8F form
};

} // namespace

ElfCffReport elf_flatten(const std::string& in_path, const std::string& out_path,
                         const ElfCffOptions& opts) {
    ElfCffReport rep;

    ElfIndex idx(in_path);
    if (!idx.ok()) { rep.error = idx.error(); return rep; }
    if (idx.machine() != EM_X86_64) {
        rep.error = "flattening emits x86-64 instructions, and this image is not "
                    "x86-64; the junk/trampoline engine is the one that reads aarch64";
        return rep;
    }
    ElfWriter w(in_path);
    if (!w.ok()) { rep.error = w.error(); return rep; }

    // The unwinder reaches the search table through PT_GNU_EH_FRAME and
    // nothing else, so an image with no such segment cannot be given a
    // description for code that has moved. A statically linked program is
    // the case that matters: it has none, and finds .eh_frame through
    // linker symbols instead.
    if (!w.has_eh_frame_hdr()) {
        rep.error = "this image has no PT_GNU_EH_FRAME, so a rebuilt unwind table "
                    "would be read by nothing: statically linked programs find "
                    ".eh_frame through linker symbols instead";
        return rep;
    }

    csh cs = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) {
        rep.error = "capstone would not open";
        return rep;
    }
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);

    std::vector<std::pair<uint64_t, uint64_t>> targets;      // (target, from)
    {
        uint64_t code_addr = 0;
        std::vector<uint8_t> code;
        if (w.primary_code(code_addr, code)) {
            cs_insn* all = nullptr;
            const std::size_t count = cs_disasm(cs, code.data(), code.size(), code_addr, 0, &all);
            for (std::size_t i = 0; i < count; ++i) {
                const cs_x86& x = all[i].detail->x86;
                const bool br = cs_insn_group(cs, &all[i], X86_GRP_JUMP) ||
                                cs_insn_group(cs, &all[i], X86_GRP_CALL);
                if (br && x.op_count == 1 && x.operands[0].type == X86_OP_IMM)
                    targets.emplace_back(static_cast<uint64_t>(x.operands[0].imm), all[i].address);
            }
            if (count) cs_free(all, count);
        }
        std::sort(targets.begin(), targets.end());
    }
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
    struct Flat { const FdeEntry* fde; uint64_t new_va; uint64_t new_size; };
    std::vector<Flat> done;

    for (const FdeEntry& e : idx.entries()) {
        if (opts.max_functions && done.size() >= opts.max_functions) break;
        if (e.cls != CfiClass::PlainCfi) { ++rep.rejected_handler; continue; }
        if (e.fde_enc != DW_EH_PE_pcrel_sdata4 || e.cfi_at == 0) { ++rep.rejected_shape; continue; }
        if (e.size < opts.min_size) { ++rep.rejected_shape; continue; }
        if (idx.has_inner_entry(e.start, e.size)) { ++rep.rejected_shape; continue; }
        if (!w.in_primary_code(e.start, e.size)) { ++rep.rejected_shape; continue; }
        if (entered_below_the_top(e.start, e.size)) { ++rep.rejected_interior_entry; continue; }

        const std::vector<uint8_t> fde_bytes = w.read(e.fde_vaddr, e.fde_bytes);
        uint64_t last_rule = 0;
        if (fde_bytes.size() != e.fde_bytes || !last_rule_offset(fde_bytes, e.cfi_at, last_rule)) {
            ++rep.rejected_shape;
            continue;
        }
        if (last_rule + opts.min_size > e.size) { ++rep.rejected_cfi_depth; continue; }

        std::vector<uint8_t> body = w.read(e.start, e.size);
        if (body.size() != e.size) { ++rep.rejected_shape; continue; }

        cs_insn* insn = nullptr;
        const std::size_t n = cs_disasm(cs, body.data(), body.size(), e.start, 0, &insn);
        if (n == 0) { ++rep.rejected_shape; continue; }
        ++rep.eligible;

        auto give_up = [&](std::size_t& counter) { ++counter; cs_free(insn, n); };

        // The preserved prefix runs to the first instruction boundary at or
        // past the last rule. Its bytes keep their original offsets, so the
        // rules keep meaning what they meant.
        std::size_t split = 0;
        uint64_t covered = 0;
        bool shape_ok = true;
        for (std::size_t i = 0; i < n; ++i) {
            covered += insn[i].size;
            if (insn[i].address + insn[i].size - e.start > last_rule) {
                split = i + 1;
                break;
            }
        }
        for (std::size_t i = 0; i < n; ++i) covered += 0;
        if (split == 0 || split >= n) shape_ok = false;
        {
            uint64_t total = 0;
            for (std::size_t i = 0; i < n; ++i) total += insn[i].size;
            if (total != body.size()) shape_ok = false;
        }
        if (!shape_ok) { give_up(rep.rejected_shape); continue; }

        // Nothing in the prefix may branch: it is a prologue, and a branch out
        // of it would be a branch into code that is about to be reordered.
        for (std::size_t i = 0; i < split; ++i) {
            if (cs_insn_group(cs, &insn[i], X86_GRP_JUMP)) { shape_ok = false; break; }
        }
        if (!shape_ok) { give_up(rep.rejected_prologue_branch); continue; }

        const uint64_t body_start = insn[split].address;
        const uint64_t body_end = e.start + e.size;
        // Indirect jumps the engine has accounted for: the block they end
        // keeps the instruction and gets no transition appended, because
        // control leaves through the table rather than off the end.
        std::set<uint64_t> blocks_terminal_indirect;

        // Every address this decode produced, so a recovered table entry can
        // be held to landing on one.
        std::vector<uint64_t> boundaries;
        boundaries.reserve(n);
        for (std::size_t i = 0; i < n; ++i) boundaries.push_back(insn[i].address);

        // Leaders: the first instruction after the prefix, every branch target
        // inside the flattened part, every case of a switch, and whatever
        // follows a transfer.
        std::vector<uint64_t> leaders{body_start};
        std::vector<JumpTable> tables;
        bool usable = true;
        bool indirect = false;
        for (std::size_t i = split; i < n && usable; ++i) {
            const cs_insn& in = insn[i];
            const cs_x86& x = in.detail->x86;
            const bool jump = cs_insn_group(cs, &in, X86_GRP_JUMP);
            if (jump && (x.op_count != 1 || x.operands[0].type != X86_OP_IMM)) {
                // A switch table holds addresses inside the body, and
                // flattening moves every one of them. Where the dispatch can
                // be read back, each case becomes a block of its own and the
                // table is rebuilt pointing at the dispatcher, so a case
                // arrives the same way every other edge does.
                JumpTable jt;
                if (x.op_count == 1 && x.operands[0].type == X86_OP_MEM &&
                    x.operands[0].mem.base == X86_REG_RIP &&
                    x.operands[0].mem.index == X86_REG_INVALID) {
                    // Reads its destination out of data the body does not own.
                    blocks_terminal_indirect.insert(in.address);
                    if (i + 1 < n) leaders.push_back(insn[i + 1].address);
                    continue;
                }
                if (x.op_count != 1 || x.operands[0].type != X86_OP_REG ||
                    recover_jump_table(cs, w, insn, n, i, e.start, e.start + e.size,
                                       boundaries, jt) != JumpTableResult::Found) {
                    usable = false;
                    indirect = true;
                    break;
                }
                for (uint64_t t : jt.targets) {
                    if (t < body_start || t >= body_end) { usable = false; break; }
                    leaders.push_back(t);
                }
                if (!usable) { indirect = true; break; }
                blocks_terminal_indirect.insert(in.address);
                tables.push_back(std::move(jt));
                if (i + 1 < n) leaders.push_back(insn[i + 1].address);
                continue;
            }
            if (jump) {
                const uint64_t t = static_cast<uint64_t>(x.operands[0].imm);
                if (t >= body_start && t < body_end) leaders.push_back(t);
                if (i + 1 < n) leaders.push_back(insn[i + 1].address);
            } else if (cs_insn_group(cs, &in, X86_GRP_RET) && i + 1 < n) {
                leaders.push_back(insn[i + 1].address);
            }
        }
        if (!usable) { give_up(indirect ? rep.rejected_indirect : rep.rejected_shape); continue; }

        std::sort(leaders.begin(), leaders.end());
        leaders.erase(std::unique(leaders.begin(), leaders.end()), leaders.end());
        // Every leader must be an instruction boundary, or the decode drifted.
        for (uint64_t l : leaders) {
            bool found = false;
            for (std::size_t i = split; i < n; ++i)
                if (insn[i].address == l) { found = true; break; }
            if (!found) { usable = false; break; }
        }
        if (!usable) { give_up(rep.rejected_shape); continue; }
        if (leaders.size() < opts.min_blocks) { give_up(rep.rejected_blocks); continue; }

        std::vector<Block> blocks;
        for (std::size_t b = 0; b < leaders.size(); ++b) {
            Block blk;
            blk.start = leaders[b];
            blk.end = (b + 1 < leaders.size()) ? leaders[b + 1] : body_end;
            blk.id = static_cast<uint32_t>(b + 1);
            blocks.push_back(blk);
        }
        // Classify each block by what its last instruction does.
        for (Block& blk : blocks) {
            std::size_t last_i = n;
            for (std::size_t i = split; i < n; ++i)
                if (insn[i].address >= blk.start && insn[i].address < blk.end) last_i = i;
            if (last_i == n) { usable = false; break; }
            const cs_insn& in = insn[last_i];
            const cs_x86& x = in.detail->x86;
            blk.terminator_at = static_cast<std::size_t>(in.address - e.start);
            blk.terminator_len = in.size;
            if (cs_insn_group(cs, &in, X86_GRP_RET)) {
                blk.exit = Block::Exit::Terminal;
            } else if (cs_insn_group(cs, &in, X86_GRP_JUMP) &&
                       blocks_terminal_indirect.count(in.address)) {
                blk.exit = Block::Exit::Terminal;
            } else if (cs_insn_group(cs, &in, X86_GRP_JUMP)) {
                const uint64_t t = static_cast<uint64_t>(x.operands[0].imm);
                const bool conditional = in.id != X86_INS_JMP;
                if (t < body_start || t >= body_end) {
                    // A tail call or a jump out of the body: leave the
                    // instruction alone and let it keep its own target.
                    blk.exit = conditional ? Block::Exit::Conditional : Block::Exit::Terminal;
                    if (conditional) { usable = false; break; }
                } else if (conditional) {
                    blk.exit = Block::Exit::Conditional;
                    blk.taken = t;
                    blk.not_taken = in.address + in.size;
                    if (blk.not_taken >= body_end) { usable = false; break; }
                    // Short form is 7x rel8, near form 0F 8x rel32. Anything
                    // else -- a prefixed or otherwise unusual encoding -- is
                    // not re-emitted, because guessing the condition wrong
                    // inverts a branch silently.
                    if (in.size == 2 && (in.bytes[0] & 0xF0) == 0x70)
                        blk.cond_opcode = static_cast<uint8_t>(0x80 | (in.bytes[0] & 0x0F));
                    else if (in.size == 6 && in.bytes[0] == 0x0F && (in.bytes[1] & 0xF0) == 0x80)
                        blk.cond_opcode = static_cast<uint8_t>(in.bytes[1]);
                    else { usable = false; break; }
                } else {
                    blk.exit = Block::Exit::Jump;
                    blk.taken = t;
                }
            } else {
                blk.exit = Block::Exit::Fallthrough;
                blk.taken = blk.end;
                if (blk.end >= body_end) blk.exit = Block::Exit::Terminal;
            }
        }
        if (!usable) { give_up(rep.rejected_shape); continue; }

        std::vector<std::size_t> order(blocks.size());
        for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::shuffle(order.begin(), order.end(), rng);

        // Lay the function out: prefix, dispatcher, blocks in shuffled order.
        const std::size_t prefix_len = static_cast<std::size_t>(body_start - e.start);
        std::map<uint64_t, uint32_t> id_of;
        for (const Block& b : blocks) id_of[b.start] = b.id;

        std::size_t cursor = prefix_len + kSaveLen + kMovEaxLen + blocks.size() * kArmLen;
        for (std::size_t oi : order) {
            Block& b = blocks[oi];
            b.offset = cursor;
            std::size_t keep = static_cast<std::size_t>(b.end - b.start);
            if (b.exit == Block::Exit::Jump || b.exit == Block::Exit::Fallthrough)
                keep -= (b.exit == Block::Exit::Jump) ? b.terminator_len : 0;
            cursor += keep;
            if (b.exit == Block::Exit::Jump || b.exit == Block::Exit::Fallthrough)
                cursor += kTransitionLen;
            else if (b.exit == Block::Exit::Conditional)
                cursor += kTransitionLen * 2 - b.terminator_len + 6;
        }
        // One stub per case. A table entry cannot point straight at a block:
        // every other edge reaches a block through the dispatcher, which
        // restores the flags the transition saved, and a case that jumped
        // directly would arrive with whatever the switch left in them. The
        // stub is the ordinary transition, so a case is just another edge.
        std::vector<std::pair<uint64_t, std::size_t>> stubs;   // target -> offset in f
        std::map<uint64_t, std::size_t> stub_of;
        for (const JumpTable& jt : tables)
            for (uint64_t t : jt.targets)
                if (!stub_of.count(t)) {
                    stub_of[t] = cursor;
                    stubs.emplace_back(t, cursor);
                    cursor += kTransitionLen;
                }

        const std::size_t total = cursor;
        if (!fits_i32(static_cast<int64_t>(total))) { give_up(rep.rejected_shape); continue; }

        // The rebuilt tables sit past the code, outside the range the FDE
        // describes, on a four-byte boundary. Each keeps its own base,
        // because an entry is a delta from the table that was loaded.
        const std::size_t tables_at = (total + 3) & ~std::size_t{3};
        std::map<uint64_t, std::size_t> table_of;              // lea address -> offset
        {
            std::size_t off = 0;
            for (const JumpTable& jt : tables) {
                table_of[jt.lea_addr] = off;
                off += 4 * jt.targets.size();
            }
        }

        const uint64_t new_va = code_va + region.size();
        const uint64_t tables_va = new_va + tables_at;
        std::vector<uint8_t> f;
        f.reserve(total);
        f.insert(f.end(), body.begin(), body.begin() + static_cast<std::ptrdiff_t>(prefix_len));

        const std::size_t dispatcher_at = f.size();
        emit(f, kSave, kSaveLen);
        f.push_back(0xB8);
        push32(f, static_cast<int32_t>(blocks.front().id));   // first block after the prefix
        const std::size_t arms_at = f.size();
        for (std::size_t k = 0; k < blocks.size(); ++k) {
            f.push_back(0x3D);
            push32(f, 0);                                     // id, patched below
            f.push_back(0x0F); f.push_back(0x85);
            push32(f, 0);                                     // jne, patched below
            emit(f, kRestore, kRestoreLen);
            f.push_back(0xE9);
            push32(f, 0);                                     // jmp block, patched below
        }

        auto transition = [&](uint32_t to_id) {
            emit(f, kSave, kSaveLen);
            f.push_back(0xB8);
            push32(f, static_cast<int32_t>(to_id));
            f.push_back(0xE9);
            const std::size_t at = f.size();
            push32(f, 0);
            const int64_t rel = static_cast<int64_t>(arms_at) - static_cast<int64_t>(at + 4);
            put32(f, at, static_cast<int32_t>(rel));
        };

        // Copying a block to a new address is the junk engine's problem again:
        // a RIP-relative operand and a direct call both name where they are,
        // and both have just moved. Instruction by instruction, so the two
        // fields can be found by their own offsets rather than searched for.
        auto emit_insn = [&](const cs_insn& in) {
            const std::size_t at = f.size();
            f.insert(f.end(), in.bytes, in.bytes + in.size);
            const int64_t moved = static_cast<int64_t>(new_va + at) -
                                  static_cast<int64_t>(in.address);
            const cs_x86& x = in.detail->x86;
            bool rip = false;
            for (uint8_t k = 0; k < x.op_count; ++k)
                if (x.operands[k].type == X86_OP_MEM && x.operands[k].mem.base == X86_REG_RIP)
                    rip = true;
            if (rip) {
                if (x.encoding.disp_offset == 0) return false;
                const auto lt = table_of.find(in.address);
                if (lt != table_of.end()) {
                    // This is the lea that loads a switch table. It names the
                    // rebuilt copy, so the displacement is computed fresh
                    // rather than carried over.
                    const int64_t rel = static_cast<int64_t>(tables_va + lt->second) -
                                        static_cast<int64_t>(new_va + at + in.size);
                    if (!fits_i32(rel)) return false;
                    put32(f, at + x.encoding.disp_offset, static_cast<int32_t>(rel));
                    return true;
                }
                const uint64_t t = in.address + in.size + static_cast<uint64_t>(x.disp);
                if (!w.is_mapped(t)) return false;
                const int64_t adj = static_cast<int64_t>(x.disp) - moved;
                if (!fits_i32(adj)) return false;
                put32(f, at + x.encoding.disp_offset, static_cast<int32_t>(adj));
            }
            const bool transfer = cs_insn_group(cs, &in, X86_GRP_CALL) ||
                                  cs_insn_group(cs, &in, X86_GRP_JUMP);
            if (transfer && x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
                if (x.encoding.imm_size != 4) return false;      // rel8 cannot be widened here
                const int64_t rel = x.operands[0].imm -
                                    static_cast<int64_t>(new_va + at + in.size);
                if (!fits_i32(rel)) return false;
                put32(f, at + x.encoding.imm_offset, static_cast<int32_t>(rel));
            }
            return true;
        };

        bool emitted_ok = true;
        for (std::size_t oi : order) {
            const Block& b = blocks[oi];
            const bool drop_terminator = b.exit == Block::Exit::Jump ||
                                         b.exit == Block::Exit::Conditional;
            for (std::size_t i = split; i < n && emitted_ok; ++i) {
                if (insn[i].address < b.start || insn[i].address >= b.end) continue;
                if (drop_terminator &&
                    insn[i].address - e.start == blocks[oi].terminator_at) continue;
                if (!emit_insn(insn[i])) emitted_ok = false;
            }
            if (!emitted_ok) break;
            if (b.exit == Block::Exit::Conditional) {
                // jcc over the fall-through transition, into the taken one.
                f.push_back(0x0F);
                f.push_back(b.cond_opcode);
                const std::size_t at = f.size();
                push32(f, 0);
                transition(id_of.count(b.not_taken) ? id_of[b.not_taken] : 0);
                put32(f, at, static_cast<int32_t>(f.size() - (at + 4)));
                transition(id_of.count(b.taken) ? id_of[b.taken] : 0);
            } else if (b.exit == Block::Exit::Jump) {
                transition(id_of.count(b.taken) ? id_of[b.taken] : 0);
            } else if (b.exit == Block::Exit::Fallthrough) {
                transition(id_of.count(b.taken) ? id_of[b.taken] : 0);
            }
        }
        for (const auto& st : stubs) {
            // Both of these are invariants, not expectations. A stub that
            // lands anywhere but where the layout put it would leave the
            // table pointing into the middle of an instruction, and an id of
            // zero matches no arm, so the dispatcher would spin forever on
            // the case nobody tested.
            const auto it = id_of.find(st.first);
            if (f.size() != st.second || it == id_of.end()) { emitted_ok = false; break; }
            transition(it->second);
        }
        if (emitted_ok && f.size() != total) emitted_ok = false;
        if (!emitted_ok) { give_up(rep.rejected_rel8); continue; }

        // Patch the arms now that every block has an offset.
        {
            std::size_t at = arms_at;
            for (std::size_t k = 0; k < blocks.size(); ++k) {
                const Block& b = blocks[k];
                put32(f, at + 1, static_cast<int32_t>(b.id));
                const std::size_t jne_imm = at + kCmpLen + 2;
                const std::size_t next_arm = at + kArmLen;
                const std::size_t jne_end = jne_imm + 4;
                const std::size_t jne_target = (k + 1 < blocks.size()) ? next_arm : arms_at;
                put32(f, jne_imm, static_cast<int32_t>(jne_target - jne_end));
                const std::size_t jmp_imm = at + kCmpLen + kJneLen + kRestoreLen + 1;
                put32(f, jmp_imm, static_cast<int32_t>(b.offset - (jmp_imm + 4)));
                at = next_arm;
            }
        }

        // Finally the instruction-level fixups: everything that named an
        // address relative to where it used to sit now sits somewhere else.
        // The rebuilt tables, with every entry measured from the copy and
        // pointing at the stub that enters the dispatcher.
        std::vector<uint8_t> tbytes;
        bool tables_ok = true;
        for (const JumpTable& jt : tables) {
            const uint64_t own_base = tables_va + table_of[jt.lea_addr];
            for (uint64_t t : jt.targets) {
                const auto it = stub_of.find(t);
                if (it == stub_of.end()) { tables_ok = false; break; }
                const int64_t entry = static_cast<int64_t>(new_va + it->second) -
                                      static_cast<int64_t>(own_base);
                if (!fits_i32(entry)) { tables_ok = false; break; }
                push32(tbytes, static_cast<int32_t>(entry));
            }
            if (!tables_ok) break;
        }
        if (!tables_ok) { give_up(rep.rejected_shape); continue; }

        bool fixed = true;
        {
            cs_insn* after = nullptr;
            const std::size_t m = cs_disasm(cs, f.data(), f.size(), new_va, 0, &after);
            if (m == 0) fixed = false;
            for (std::size_t i = 0; i < m && fixed; ++i) {
                const cs_x86& x = after[i].detail->x86;
                for (uint8_t k = 0; k < x.op_count; ++k) {
                    if (x.operands[k].type == X86_OP_MEM && x.operands[k].mem.base == X86_REG_RIP) {
                        const uint64_t t = after[i].address + after[i].size +
                                           static_cast<uint64_t>(x.disp);
                        // A rebuilt table is not mapped yet: the section that
                        // holds it is added once every function is placed.
                        const bool in_tables = t >= tables_va && t < tables_va + tbytes.size();
                        if (!in_tables && !w.is_mapped(t)) fixed = false;
                    }
                }
            }
            if (m) cs_free(after, m);
        }
        (void)dispatcher_at;
        if (!fixed) { give_up(rep.rejected_shape); continue; }

        region.insert(region.end(), f.begin(), f.end());
        if (!tbytes.empty()) {
            region.resize((region.size() + 3) & ~std::size_t{3}, 0xCC);
            region.insert(region.end(), tbytes.begin(), tbytes.end());
            rep.tables_rebuilt += tables.size();
            rep.table_entries += tbytes.size() / 4;
        }
        region.resize((region.size() + 15) & ~std::size_t{15}, 0xCC);
        done.push_back({&e, new_va, static_cast<uint64_t>(f.size())});
        cs_free(insn, n);
    }
    cs_close(&cs);

    if (done.empty()) { rep.error = "no body was eligible"; return rep; }
    w.add_section(".0cff", region, /*executable=*/true);

    const uint64_t eh_va = w.next_section_vaddr(16);
    std::vector<uint8_t> eh;
    std::map<uint64_t, uint64_t> cie_at;
    for (const Flat& m : done) {
        if (cie_at.count(m.fde->cie_vaddr)) continue;
        const std::vector<uint8_t> cie = w.read(m.fde->cie_vaddr, m.fde->cie_bytes);
        if (cie.size() != m.fde->cie_bytes) continue;
        cie_at[m.fde->cie_vaddr] = eh.size();
        eh.insert(eh.end(), cie.begin(), cie.end());
    }
    struct TableEntry { int64_t pc, fde; };
    std::vector<TableEntry> table;
    for (const Flat& m : done) {
        auto it = cie_at.find(m.fde->cie_vaddr);
        if (it == cie_at.end()) continue;
        std::vector<uint8_t> fde = w.read(m.fde->fde_vaddr, m.fde->fde_bytes);
        if (fde.size() != m.fde->fde_bytes) continue;
        const uint64_t off = eh.size();
        put32(fde, 4, static_cast<int32_t>((off + 4) - it->second));
        const int64_t rel = static_cast<int64_t>(m.new_va) -
                            static_cast<int64_t>(eh_va + off + m.fde->initial_loc_at);
        if (!fits_i32(rel)) continue;
        put32(fde, m.fde->initial_loc_at, static_cast<int32_t>(rel));
        // The flattened body is longer than the one it replaces, and the
        // range has to say so or the unwinder stops describing it part-way.
        put32(fde, m.fde->initial_loc_at + 4, static_cast<int32_t>(m.new_size));
        eh.insert(eh.end(), fde.begin(), fde.end());
        table.push_back({static_cast<int64_t>(m.new_va), static_cast<int64_t>(eh_va + off)});
    }
    w.add_section(".0ehfrm", eh, /*executable=*/false);

    for (const FdeEntry& e : idx.entries())
        table.push_back({static_cast<int64_t>(e.start), static_cast<int64_t>(e.fde_vaddr)});
    std::sort(table.begin(), table.end(),
              [](const TableEntry& a, const TableEntry& b) { return a.pc < b.pc; });

    const uint64_t hdr_va = w.next_section_vaddr(16);
    // Sized first, then filled: built from a four-element initialiser list and
    // resized afterwards, the compiler keeps reasoning about the original
    // bounds and warns about every write past them.
    std::vector<uint8_t> hdr(12, 0);
    hdr[0] = 1;                            // version
    hdr[1] = DW_EH_PE_pcrel_sdata4;        // eh_frame_ptr encoding
    hdr[2] = 0x03;                         // fde_count: udata4
    hdr[3] = 0x3B;                         // table: datarel | sdata4
    put32(hdr, 4, static_cast<int32_t>(static_cast<int64_t>(eh_va) - static_cast<int64_t>(hdr_va + 4)));
    const uint32_t count = static_cast<uint32_t>(table.size());
    std::memcpy(hdr.data() + 8, &count, 4);
    for (const TableEntry& t : table) {
        const std::size_t at = hdr.size();
        hdr.resize(at + 8);
        put32(hdr, at, static_cast<int32_t>(t.pc - static_cast<int64_t>(hdr_va)));
        put32(hdr, at + 4, static_cast<int32_t>(t.fde - static_cast<int64_t>(hdr_va)));
    }
    w.add_section(".0ehhdr", hdr, /*executable=*/false);
    if (!w.retarget_eh_frame_hdr(hdr_va)) {
        rep.error = "the rebuilt unwind table could not be pointed at";
        return rep;
    }

    // Only the five bytes the jump occupies are overwritten. Filling the rest
    // of the body used to seem free, because an FDE's range was taken to hold
    // one function -- it does not. In a static glibc binary the FDE at
    // 0x4637f9 covers _dl_tlsdesc_undefweak at 0x463800, which has no FDE of
    // its own, so nothing here can see it and the fill erased a function the
    // TLS machinery calls through a pointer. The tail is unreachable when the
    // FDE really did describe one function, and still correct when it did not.
    for (const Flat& m : done) {
        if (m.fde->size < 5) continue;
        std::vector<uint8_t> tramp(5, 0);
        tramp[0] = 0xE9;
        const int64_t rel = static_cast<int64_t>(m.new_va) -
                            (static_cast<int64_t>(m.fde->start) + 5);
        if (!fits_i32(rel)) continue;
        put32(tramp, 1, static_cast<int32_t>(rel));
        if (w.patch(m.fde->start, tramp)) {
            ++rep.flattened;
            rep.moves.emplace_back(m.fde->start, m.new_va);
        }
    }

    if (!w.save(out_path)) { rep.error = w.error(); return rep; }
    return rep;
}

} // namespace ObfuGuard

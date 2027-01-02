// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_i386_cff.h"

#include "elf_i386.h"
#include "elf_index.h"
#include "elf_scan.h"
#include "elf_unwind.h"
#include "elf_writer.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <map>
#include <random>
#include <vector>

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

constexpr std::size_t kMaxBlocks = 1000;

constexpr std::size_t kMovLen = 5;          // B8+r imm32
constexpr std::size_t kJmpLen = 5;          // E9 rel32
constexpr std::size_t kJneLen = 6;          // 0F 85 rel32
constexpr std::size_t kJccLen = 6;          // 0F 8x rel32
constexpr std::size_t kTransitionLen = kMovLen + kJmpLen;

// The eight things the dispatcher may not destroy without asking, as one bitmask: seven general registers and the condition flags.
//
// esp is not among them. The dispatcher never writes it and never reads it, and a register holding a copy of it is still just a register as far as liveness is concerned.
enum : unsigned {
    kEax = 1u << 0, kEcx = 1u << 1, kEdx = 1u << 2, kEbx = 1u << 3,
    kEsi = 1u << 4, kEdi = 1u << 5, kEbp = 1u << 6, kFlags = 1u << 7,
};
constexpr unsigned kGeneral = kEax | kEcx | kEdx | kEbx | kEsi | kEdi | kEbp;
// What a return hands over.
constexpr unsigned kCalleeSaved = kEbx | kEsi | kEdi | kEbp;
constexpr unsigned kReturned = kEax | kEdx;

// Which of the eight a capstone register belongs to, and whether naming it that way writes the whole of it. Writing al leaves the top twenty-four bits of eax alive, so a partial write is counted as a read as well, and only the full-width name kills.
struct RegBit { unsigned bit; bool whole; };
[[nodiscard]] RegBit reg_bit(unsigned r) {
    switch (r) {
    case X86_REG_EAX: return {kEax, true};
    case X86_REG_AX: case X86_REG_AL: case X86_REG_AH: return {kEax, false};
    case X86_REG_ECX: return {kEcx, true};
    case X86_REG_CX: case X86_REG_CL: case X86_REG_CH: return {kEcx, false};
    case X86_REG_EDX: return {kEdx, true};
    case X86_REG_DX: case X86_REG_DL: case X86_REG_DH: return {kEdx, false};
    case X86_REG_EBX: return {kEbx, true};
    case X86_REG_BX: case X86_REG_BL: case X86_REG_BH: return {kEbx, false};
    case X86_REG_ESI: return {kEsi, true};
    case X86_REG_SI: case X86_REG_SIL: return {kEsi, false};
    case X86_REG_EDI: return {kEdi, true};
    case X86_REG_DI: case X86_REG_DIL: return {kEdi, false};
    case X86_REG_EBP: return {kEbp, true};
    case X86_REG_BP: case X86_REG_BPL: return {kEbp, false};
    case X86_REG_EFLAGS: return {kFlags, true};
    default: return {0, false};
    }
}

// The number i386 gives a register in an opcode byte, which is not the number capstone gives it.
[[nodiscard]] int encoding_of(unsigned bit) {
    switch (bit) {
    case kEax: return 0;
    case kEcx: return 1;
    case kEdx: return 2;
    case kEbx: return 3;
    case kEbp: return 5;
    case kEsi: return 6;
    case kEdi: return 7;
    default: return -1;
    }
}

struct Flow { unsigned use = 0; unsigned def = 0; };

// What one instruction reads before anything has had a chance to write it, and what it overwrites whole.
//
// One thing capstone does not put in the operand lists has to be added by hand, and it is an ABI fact rather than an encoding one: a return hands its caller the return value and every callee-saved register. What an edge out of the body hands over is the block's own exit_live, applied where the walk starts.
//
// What is deliberately *not* added is the other half of that ABI fact, that a call may destroy eax, ecx and edx. It is true of the call and false of this walk. gcc has had -fipa-ra on at -O2 for a decade: it reads what a local callee actually touches and keeps values in caller-saved registers across the call to it. Compiled with the i686 toolchain here, `int driver(int n) { int keep = n * 7; return helper(n) + keep; }` becomes `mov 0x4(%esp),%edx; mov %edx,%eax; call helper; mov %eax,%ecx; lea 0x0(,%edx,8),%eax` -- edx carries n straight through the call. Marking the call as writing edx would make a block that begins at the call report edx dead on arrival, and the dispatcher would then write the state over it between the call and the read.
[[nodiscard]] bool flow_of(csh cs, const cs_insn& in, Flow& out) {
    cs_regs reads{}, writes{};
    uint8_t nr = 0, nw = 0;
    if (cs_regs_access(cs, &in, reads, &nr, writes, &nw) != CS_ERR_OK) return false;
    for (uint8_t k = 0; k < nr; ++k) out.use |= reg_bit(reads[k]).bit;
    for (uint8_t k = 0; k < nw; ++k) {
        const RegBit rb = reg_bit(writes[k]);
        if (rb.whole) out.def |= rb.bit;
        else out.use |= rb.bit;
    }
    if (cs_insn_group(cs, &in, X86_GRP_RET)) out.use |= kReturned | kCalleeSaved;
    out.def &= ~out.use;
    return true;
}

struct Block {
    uint64_t start = 0;
    uint64_t end = 0;
    uint32_t id = 0;
    std::size_t offset = 0;
    enum class Exit { Fallthrough, Jump, Conditional, CondOut, Terminal, RunsOff } exit = Exit::Terminal;
    uint64_t taken = 0, not_taken = 0;
    std::size_t terminator_at = 0, terminator_len = 0;
    uint8_t cond_opcode = 0;
    uint64_t out_target = 0;     // where a branch that leaves the flattened part goes
    bool into_head = false;      // and whether that is the head rather than another function
    unsigned exit_live = 0;      // what has to survive an edge the block graph cannot see
    std::size_t first = 0, past = 0;   // the instructions it holds, as indices
    unsigned live_in = 0;
    std::vector<std::size_t> succ;
};

} // namespace

ElfI386CffReport elf_i386_flatten(const std::string& in_path, const std::string& out_path,
                                  const ElfI386CffOptions& opts) {
    ElfI386CffReport rep;

    ElfIndex idx(in_path);
    if (!idx.ok()) { rep.error = idx.error(); return rep; }
    if (idx.machine() != EM_386) {
        rep.error = std::string("this engine flattens i386, and this image is ") +
                    machine_name(idx.machine());
        return rep;
    }
    if (idx.is_elf64()) {
        rep.error = "the machine and the class disagree: an i386 image must be ELF32";
        return rep;
    }
    ElfWriter w(in_path);
    if (!w.ok()) { rep.error = w.error(); return rep; }
    if (!w.has_eh_frame_hdr()) {
        rep.error = "this image has no PT_GNU_EH_FRAME, so a rebuilt unwind table "
                    "would be read by nothing: statically linked programs find "
                    ".eh_frame through linker symbols instead";
        return rep;
    }

    csh cs = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_32, &cs) != CS_ERR_OK) {
        rep.error = "capstone would not open for 32-bit x86";
        return rep;
    }
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);

    std::vector<std::pair<uint64_t, uint64_t>> targets;
    {
        uint64_t code_addr = 0;
        std::vector<uint8_t> code;
        if (w.primary_code(code_addr, code)) {
            const bool searched = for_each_instruction(cs, code, code_addr, 1, [&](const cs_insn& in) {
                const cs_x86& x = in.detail->x86;
                if (x86_transfers(cs, in) && x.op_count == 1 && x.operands[0].type == X86_OP_IMM)
                    targets.emplace_back(static_cast<uint64_t>(x.operands[0].imm), in.address);
            });
            if (!searched) {
                cs_close(&cs);
                rep.error = kScanOutOfMemory;
                return rep;
            }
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
    struct Flat { const FdeEntry* fde; uint64_t new_va; uint64_t new_size; std::vector<uint8_t> cfi; };
    std::vector<Flat> done;

    for (const FdeEntry& e : idx.entries()) {
        if (opts.max_functions && done.size() >= opts.max_functions) break;
        if (e.cls != CfiClass::PlainCfi) { ++rep.rejected_handler; continue; }
        if (e.fde_enc != DW_EH_PE_pcrel_sdata4 || e.cfi_at == 0) { ++rep.rejected_encoding; continue; }
        if (e.size < opts.min_size) { ++rep.rejected_size; continue; }
        if (idx.has_inner_entry(e.start, e.size)) { ++rep.rejected_shape; continue; }
        if (!w.in_primary_code(e.start, e.size)) { ++rep.rejected_shape; continue; }
        if (entered_below_the_top(e.start, e.size)) { ++rep.rejected_interior_entry; continue; }

        const std::vector<uint8_t> fde_bytes = w.read(e.fde_vaddr, e.fde_bytes);
        uint64_t last_rule = 0;
        if (fde_bytes.size() != e.fde_bytes ||
            !cfi_last_rule_offset(fde_bytes, e.cfi_at, e.cie_code_align, last_rule)) {
            ++rep.rejected_encoding;
            continue;
        }
        // A body whose rules stop early is copied with the rules it has: its head is short, the reordered part is described by the same offsets it always was, and nothing below needs to run.
        //
        // One whose rules reach too far in would be refused outright. Before refusing it, the rules are read into the states they describe and a shorter head is looked for: on a frame-pointer function the depth comes from a single epilogue rule at the very last byte, while everything from the end of the prologue to there is one unchanging state. Keeping only the prologue and writing the rules again for the shuffled layout describes that correctly -- as long as the blocks agree about the frame, which is checked once the blocks exist, below.
        std::vector<CfiRow> rows;
        bool regen = false;
        if (last_rule + opts.min_size > e.size) {
            const std::vector<uint8_t> cie_bytes = w.read(e.cie_vaddr, e.cie_bytes);
            uint64_t shallow = 0;
            if (cie_bytes.size() != e.cie_bytes ||
                !cfi_read_rows(cie_bytes, e.cie_cfi_at, fde_bytes, e.cfi_at,
                               e.cie_code_align, e.cie_data_align, rows) ||
                !cfi_settled_from(rows, e.size, shallow) ||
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
            uint64_t total = 0;
            for (std::size_t i = 0; i < n; ++i) total += insn[i].size;
            if (total != body.size()) { drop(rep.rejected_encoding); continue; }
        }
        ++rep.eligible;

        std::size_t split = 0;
        for (std::size_t i = 0; i < n; ++i)
            if (insn[i].address + insn[i].size - e.start > last_rule) { split = i + 1; break; }
        if (split == 0 || split >= n) { drop(rep.rejected_shape); continue; }

        const uint64_t body_end = e.start + e.size;

        // A branch in the head that goes into the part about to be reordered is not a reason to refuse the body: the head is copied whole and in order, so growing it until the target is inside it makes the branch head-internal, and a head-internal branch still reaches what it reached. What it costs is the bytes swallowed, which is why the size and block floors are checked again afterwards.
        //
        // Measured on libc++_shared.so for Android x86, this is the difference between 1 body flattened and 1 in 31 bodies refused for a prologue branch alone.
        const std::size_t head_was = split;
        {
            std::map<uint64_t, std::size_t> at_index;
            for (std::size_t i = 0; i < n; ++i) at_index[insn[i].address] = i;
            bool grew = true;
            while (grew && split < n) {
                grew = false;
                const uint64_t edge = insn[split].address;
                for (std::size_t i = 0; i < split && split < n; ++i) {
                    const cs_insn& in = insn[i];
                    if (!x86_jumps(cs, in)) continue;
                    const cs_x86& x = in.detail->x86;
                    if (x.op_count != 1 || x.operands[0].type != X86_OP_IMM) continue;
                    const uint64_t t = static_cast<uint64_t>(x.operands[0].imm);
                    if (t < edge || t >= body_end) continue;
                    const auto it = at_index.find(t);
                    if (it == at_index.end()) { split = n; break; }
                    if (it->second + 1 > split) { split = it->second + 1; grew = true; }
                }
            }
        }
        if (split >= n) { drop(rep.rejected_prologue_branch); continue; }
        // Control reaches the dispatcher by running off the end of the head and no other way, so an instruction that cannot run on would leave every block unreachable. This only has to be asked where the head was grown: a head that ends where the unwind rules end, which is inside a prologue, ends on an instruction that runs on.
        if (split != head_was && !x86_runs_on(cs, insn[split - 1])) {
            drop(rep.rejected_prologue_branch);
            continue;
        }

        const uint64_t body_start = insn[split].address;

        // The head keeps its bytes at their own offsets, so the unwind rules keep meaning what they meant, and it is copied whole and in order. A branch inside it therefore still reaches what it reached; one leaving the body is re-encoded, which keeps its length only while the displacement is already four bytes wide. What the head may not do is branch into the part that is about to be reordered, or branch to an address it computed.
        bool head_ok = true, head_indirect = false, head_rel8 = false;
        for (std::size_t i = 0; i < split && head_ok; ++i) {
            const cs_insn& in = insn[i];
            if (!x86_jumps(cs, in)) continue;
            const cs_x86& x = in.detail->x86;
            if (x.op_count != 1 || x.operands[0].type != X86_OP_IMM) {
                head_ok = false;
                head_indirect = true;
                break;
            }
            const uint64_t t = static_cast<uint64_t>(x.operands[0].imm);
            if (t >= body_start && t < body_end) { head_ok = false; break; }
            const bool inside_head = t >= e.start && t < body_start;
            if (!inside_head && x.encoding.imm_size != 4) { head_ok = false; head_rel8 = true; break; }
        }
        if (!head_ok) {
            drop(head_indirect ? rep.rejected_indirect
                               : head_rel8 ? rep.rejected_rel8 : rep.rejected_prologue_branch);
            continue;
        }

        // How a body learns its own address, and where the immediate that turns it into the global offset table sits. The add has to be adjacent to the call, or to the pop that follows it, because that window is the whole of the exposure: a leader falling inside it would put the two in different blocks and the add would be correcting a program counter the dispatcher had already left behind.
        std::map<uint64_t, uint64_t> got_add;          // address of the add -> address it must not be split from
        bool got_ok = true;
        for (std::size_t i = 0; i < n && got_ok; ++i) {
            if (insn[i].id != X86_INS_CALL) continue;
            const cs_x86& call = insn[i].detail->x86;
            if (call.op_count != 1 || call.operands[0].type != X86_OP_IMM) continue;
            const uint64_t target = static_cast<uint64_t>(call.operands[0].imm);
            const bool inline_form = target == insn[i].address + insn[i].size;
            const unsigned thunk_reg = inline_form ? unsigned{X86_REG_INVALID}
                                                   : i386_pc_thunk_register(w, target);
            if (!inline_form && thunk_reg == X86_REG_INVALID) continue;

            std::size_t j = i + 1;
            unsigned pc_reg = thunk_reg;
            if (inline_form) {
                if (j >= n || insn[j].id != X86_INS_POP) { got_ok = false; break; }
                const cs_x86& pop = insn[j].detail->x86;
                if (pop.op_count != 1 || pop.operands[0].type != X86_OP_REG) { got_ok = false; break; }
                pc_reg = pop.operands[0].reg;
                ++j;
            }
            if (j >= n || insn[j].id != X86_INS_ADD) { got_ok = false; break; }
            const cs_x86& add = insn[j].detail->x86;
            if (add.op_count != 2 || add.operands[0].type != X86_OP_REG ||
                add.operands[1].type != X86_OP_IMM || add.encoding.imm_size != 4) { got_ok = false; break; }
            if (pc_reg != X86_REG_INVALID && add.operands[0].reg != pc_reg) { got_ok = false; break; }
            // An add whose result lands inside the body is not the global offset table idiom at all: it names a position within the function, and after a shuffle no one correction is right for it, because the blocks it could name did not all move by the same amount.
            const uint64_t pc = insn[i].address + insn[i].size;
            const uint64_t names = pc + static_cast<uint64_t>(add.operands[1].imm);
            if (names >= e.start && names < body_end) { got_ok = false; break; }
            if ((i < split) != (j < split)) { got_ok = false; break; }   // the pair straddles the head
            got_add[insn[j].address] = insn[i].address;
        }
        if (!got_ok) { drop(rep.rejected_got_setup); continue; }

        std::vector<uint64_t> leaders{body_start};
        bool usable = true, indirect = false;
        for (std::size_t i = split; i < n && usable; ++i) {
            const cs_insn& in = insn[i];
            const cs_x86& x = in.detail->x86;
            if (!x86_jumps(cs, in)) {
                if (cs_insn_group(cs, &in, X86_GRP_RET) && i + 1 < n) leaders.push_back(insn[i + 1].address);
                continue;
            }
            // Milestone one does not recover an i386 switch table: it lives in read-only data, holds absolute addresses or offsets from a register the body built itself, and every entry names a byte that is about to move.
            if (x.op_count != 1 || x.operands[0].type != X86_OP_IMM) { usable = false; indirect = true; break; }
            const uint64_t t = static_cast<uint64_t>(x.operands[0].imm);
            if (t >= body_start && t < body_end) leaders.push_back(t);
            if (i + 1 < n) leaders.push_back(insn[i + 1].address);
        }
        if (!usable) { drop(indirect ? rep.rejected_indirect : rep.rejected_shape); continue; }

        std::sort(leaders.begin(), leaders.end());
        leaders.erase(std::unique(leaders.begin(), leaders.end()), leaders.end());
        std::map<uint64_t, std::size_t> index_of;
        for (std::size_t i = split; i < n; ++i) index_of[insn[i].address] = i;
        for (uint64_t l : leaders)
            if (!index_of.count(l)) { usable = false; break; }
        if (!usable) { drop(rep.rejected_shape); continue; }
        for (const auto& [add_at, call_at] : got_add) {
            // The add and whatever produced the program counter must stay in one block, and a leader anywhere between them would separate the two.
            auto it = std::lower_bound(leaders.begin(), leaders.end(), call_at + 1);
            if (it != leaders.end() && *it <= add_at) { usable = false; break; }
        }
        if (!usable) { drop(rep.rejected_got_setup); continue; }
        if (leaders.size() < opts.min_blocks) { drop(rep.rejected_blocks); continue; }
        // The liveness walk is a fixed point over the block graph, so its cost grows with the square of the block count, and the dispatcher it would build grows with it too. A body in four figures of blocks is a generated state machine, not something a reader was going to follow anyway.
        if (leaders.size() > kMaxBlocks) { drop(rep.rejected_blocks); continue; }

        std::vector<Block> blocks(leaders.size());
        for (std::size_t b = 0; b < leaders.size(); ++b) {
            blocks[b].start = leaders[b];
            blocks[b].end = (b + 1 < leaders.size()) ? leaders[b + 1] : body_end;
            blocks[b].id = static_cast<uint32_t>(b + 1);
            blocks[b].first = index_of[blocks[b].start];
            blocks[b].past = index_of.count(blocks[b].end) ? index_of[blocks[b].end] : n;
        }
        std::map<uint64_t, std::size_t> block_of;
        for (std::size_t b = 0; b < blocks.size(); ++b) block_of[blocks[b].start] = b;

        bool tail_branch = false;
        uint64_t head_back_from = body_start;
        for (std::size_t b = 0; b < blocks.size() && usable; ++b) {
            Block& blk = blocks[b];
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
            } else if (x86_jumps(cs, in)) {
                const uint64_t t = static_cast<uint64_t>(x.operands[0].imm);
                const bool conditional = in.id != X86_INS_JMP;
                if (t < body_start || t >= body_end) {
                    // Two edges the block graph does not describe. One leaves the body: a tail call, which keeps its own target and hands over every register. The other goes back into the head, which is where a loop whose top sits among the unwind rules comes back to; the head is a verbatim copy that falls into the dispatcher's first write, so re-entering it starts the body again from its first block, exactly as the original re-entered it. What the head reads on the way is accounted for separately, because no block holds those instructions.
                    const bool into_head = t >= e.start && t < body_start;
                    if (into_head) head_back_from = std::min(head_back_from, t);
                    else if (t > e.start && t < e.start + kJmpLen) { usable = false; break; }
                    blk.out_target = t;
                    blk.exit_live = into_head ? 0 : kGeneral;   // the head's share is added once it is known
                    blk.into_head = into_head;
                    if (conditional) {
                        blk.exit = Block::Exit::CondOut;
                        blk.not_taken = in.address + in.size;
                        if (blk.not_taken >= body_end || !block_of.count(blk.not_taken)) {
                            usable = false; tail_branch = true; break;
                        }
                        if (in.size == 2 && (in.bytes[0] & 0xF0) == 0x70)
                            blk.cond_opcode = static_cast<uint8_t>(0x80 | (in.bytes[0] & 0x0F));
                        else if (in.size == 6 && in.bytes[0] == 0x0F && (in.bytes[1] & 0xF0) == 0x80)
                            blk.cond_opcode = in.bytes[1];
                        else { usable = false; tail_branch = true; break; }
                        blk.succ = {block_of[blk.not_taken]};
                    } else {
                        // Keeps its own instruction, which emit_insn re-encodes where it now sits.
                        blk.exit = Block::Exit::Terminal;
                    }
                } else if (conditional) {
                    blk.exit = Block::Exit::Conditional;
                    blk.taken = t;
                    blk.not_taken = in.address + in.size;
                    if (!block_of.count(blk.taken) || !block_of.count(blk.not_taken)) { usable = false; break; }
                    // Short form is 7x rel8, near form 0F 8x rel32. Anything else is not re-emitted, because guessing the condition wrong inverts a branch silently.
                    if (in.size == 2 && (in.bytes[0] & 0xF0) == 0x70)
                        blk.cond_opcode = static_cast<uint8_t>(0x80 | (in.bytes[0] & 0x0F));
                    else if (in.size == 6 && in.bytes[0] == 0x0F && (in.bytes[1] & 0xF0) == 0x80)
                        blk.cond_opcode = in.bytes[1];
                    else { usable = false; break; }
                    blk.succ = {block_of[blk.taken], block_of[blk.not_taken]};
                } else {
                    blk.exit = Block::Exit::Jump;
                    blk.taken = t;
                    if (!block_of.count(t)) { usable = false; break; }
                    blk.succ = {block_of[t]};
                    blk.out_target = 0;
                }
            } else if (blk.end < body_end) {
                blk.exit = Block::Exit::Fallthrough;
                blk.taken = blk.end;
                blk.succ = {block_of[blk.end]};
            } else {
                blk.exit = x86_runs_on(cs, in) && w.is_mapped(body_end)
                               ? Block::Exit::RunsOff : Block::Exit::Terminal;
                if (blk.exit == Block::Exit::RunsOff) blk.exit_live = kGeneral;
            }
        }
        if (!usable) { drop(tail_branch ? rep.rejected_tail_branch : rep.rejected_shape); continue; }

        // What a branch back into the head leaves running there. The head is not in the block graph, so nothing above has looked at it; reading every register it names from the earliest such target onwards is coarser than a liveness walk and needs no second graph, and the head is a prologue, which is short.
        unsigned head_live = 0;
        if (head_back_from < body_start) {
            bool readable = true;
            for (std::size_t i = 0; i < split; ++i) {
                if (insn[i].address < head_back_from) continue;
                Flow f;
                if (!flow_of(cs, insn[i], f)) { readable = false; break; }
                head_live |= f.use;
            }
            if (!readable) { drop(rep.rejected_encoding); continue; }
        }
        for (Block& blk : blocks)
            if (blk.into_head) blk.exit_live |= head_live;

        // Backward liveness, to the fixed point. What the dispatcher may clobber is exactly what no block needs on arrival, and that is not a property of any one instruction: a block that neither reads nor writes a register passes it along to whatever runs next.
        {
            bool changed = true, readable = true;
            while (changed && readable) {
                changed = false;
                for (std::size_t b = blocks.size(); b-- > 0 && readable;) {
                    Block& blk = blocks[b];
                    unsigned live = blk.exit_live;
                    for (std::size_t s : blk.succ) live |= blocks[s].live_in;
                    for (std::size_t i = blk.past; i-- > blk.first;) {
                        Flow f;
                        if (!flow_of(cs, insn[i], f)) { readable = false; break; }
                        live = (live & ~f.def) | f.use;
                    }
                    if (!readable) break;
                    if (live != blk.live_in) { blk.live_in = live; changed = true; }
                }
            }
            if (!readable) { drop(rep.rejected_encoding); continue; }
        }
        unsigned needed = 0;
        for (const Block& blk : blocks) needed |= blk.live_in;
        if (needed & kFlags) { drop(rep.rejected_flags); continue; }
        const unsigned free_regs = kGeneral & ~needed;
        if (!free_regs) { drop(rep.rejected_state_register); continue; }
        unsigned state_bit = 0;
        for (unsigned bit = 1; bit <= kEbp; bit <<= 1)
            if (free_regs & bit) { state_bit = bit; break; }
        const int state_reg = encoding_of(state_bit);
        if (state_reg < 0) { drop(rep.rejected_state_register); continue; }
        const std::size_t kCmpLen = state_bit == kEax ? 5 : 6;      // 3D id for eax, 81 /7 id otherwise
        const std::size_t kArmLen = kCmpLen + kJneLen + kJmpLen;

        // Where a shuffled body's rules can be written at all. Every block leaves through the same arms, and a rule program is read by address, so the arms can only be described if the blocks reaching them agree about the frame. A block that ends the function does not reach them and is not asked: that is what lets an epilogue change the frame on its way out, and the epilogue is exactly where the depth that refused this body came from.
        CfiState shared;
        if (regen) {
            // Where a block begins is not one of these. A block is written out with its own state stated in full, so it may begin in any frame it likes; it is only the stretch they share that has to be one frame. Nor is a block that ends the function, which leaves through its own return and arrives nowhere -- and that is what lets an epilogue put the frame back on its way out, which is the very rule whose depth refused this body.
            std::vector<uint64_t> points{body_start - e.start};
            points.reserve(blocks.size() + 1);
            for (const Block& b : blocks) {
                if (b.exit == Block::Exit::Terminal) continue;
                const bool drops = b.exit == Block::Exit::Jump ||
                                   b.exit == Block::Exit::Conditional ||
                                   b.exit == Block::Exit::CondOut;
                points.push_back(drops ? b.terminator_at : b.end - e.start);
            }
            if (!cfi_uniform_at(rows, points, shared)) { drop(rep.rejected_cfi_shape); continue; }
        }

        std::vector<std::size_t> order(blocks.size());
        for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::shuffle(order.begin(), order.end(), rng);

        const std::size_t prefix_len = static_cast<std::size_t>(body_start - e.start);
        std::size_t cursor = prefix_len + kMovLen + blocks.size() * kArmLen;
        for (std::size_t oi : order) {
            Block& b = blocks[oi];
            std::size_t keep = static_cast<std::size_t>(b.end - b.start);
            if (b.exit == Block::Exit::Jump || b.exit == Block::Exit::Conditional ||
                b.exit == Block::Exit::CondOut) keep -= b.terminator_len;
            b.offset = cursor;
            cursor += keep;
            if (b.exit == Block::Exit::Jump || b.exit == Block::Exit::Fallthrough) cursor += kTransitionLen;
            else if (b.exit == Block::Exit::Conditional) cursor += kJccLen + 2 * kTransitionLen;
            else if (b.exit == Block::Exit::CondOut) cursor += kJccLen + kTransitionLen;
            else if (b.exit == Block::Exit::RunsOff) cursor += kJmpLen;
        }
        const std::size_t total = cursor;
        if (!fits_i32(static_cast<int64_t>(total))) { drop(rep.rejected_shape); continue; }

        const uint64_t new_va = code_va + region.size();
        std::vector<uint8_t> f;
        f.reserve(total);

        // Which of the three ways re-encoding can fail happened, so the report names the one that did: a displacement already too wide for the field it has, one that is the right width and still does not reach, or a target inside the part that is being reordered.
        bool short_branch = false, interior_call = false;

        // One instruction copied to a new address. i386 has no counterpart to a RIP-relative operand, so the only fields that move are the displacement of a direct branch or call, and the immediate of the add that completes a global offset table pointer.
        auto emit_insn = [&](const cs_insn& in) {
            const std::size_t at = f.size();
            f.insert(f.end(), in.bytes, in.bytes + in.size);
            const cs_x86& x = in.detail->x86;
            const int64_t moved = static_cast<int64_t>(new_va + at) - static_cast<int64_t>(in.address);
            const auto g = got_add.find(in.address);
            if (g != got_add.end()) {
                const int64_t fixed = x.operands[1].imm - moved;
                if (!fits_i32(fixed)) return false;   // reach, not width: the field is already four bytes
                put32(f, at + x.encoding.imm_offset, static_cast<int32_t>(fixed));
                return true;
            }
            if (x86_transfers(cs, in) && x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
                uint64_t target = static_cast<uint64_t>(x.operands[0].imm);
                const bool into_head = target >= e.start && target < body_start;
                // A branch from the head into the head needs nothing done to it. The head is copied whole and in order, so the branch and its target moved by the same amount and the distance between them is the one already encoded -- which is the only way a two-byte branch survives at all, since there is nowhere to put a wider one.
                if (into_head && at < prefix_len) return true;
                if (into_head) {
                    target = new_va + (target - e.start);
                } else if (target >= body_start && target < body_end) {
                    // A target inside the part being reordered, which every jump between blocks has already had taken away from it and replaced by a transition. What is left is a call, and the only one of those this emits is the idiom that reads the program counter: `call .+0` names the instruction behind it, that instruction is still behind it here, and the displacement of zero it already carries is the right one. Anything else names a byte that moved, and no fixed distance from here reaches where it went.
                    if (target == in.address + in.size) return true;
                    interior_call = true;
                    return false;
                }
                if (x.encoding.imm_size != 4) { short_branch = true; return false; }
                const int64_t rel = static_cast<int64_t>(target) -
                                    static_cast<int64_t>(new_va + at + in.size);
                if (!fits_i32(rel)) return false;
                put32(f, at + x.encoding.imm_offset, static_cast<int32_t>(rel));
            }
            return true;
        };

        bool ok = true;
        for (std::size_t i = 0; i < split && ok; ++i) ok = emit_insn(insn[i]);
        if (!ok || f.size() != prefix_len) {
            drop(interior_call ? rep.rejected_interior_call
                               : short_branch ? rep.rejected_rel8 : rep.rejected_reach);
            continue;
        }

        // Which bytes of the copy came from which bytes of the original, so the rules can be written again against where they ended up. The engine's own bytes -- the state register's first write, the arms, every transition -- came from no instruction, and are given the offset of a block start instead: they run in the frame every block agreed on, which is what was just checked.
        std::vector<CfiPiece> pieces;
        const uint64_t shared_from = blocks.front().start - e.start;
        if (regen && prefix_len) pieces.push_back({0, 0, prefix_len});
        const std::size_t engine_at = f.size();

        f.push_back(static_cast<uint8_t>(0xB8 + state_reg));
        push32(f, static_cast<int32_t>(blocks.front().id));
        const std::size_t arms_at = f.size();
        for (std::size_t k = 0; k < blocks.size(); ++k) {
            if (state_bit == kEax) f.push_back(0x3D);
            else { f.push_back(0x81); f.push_back(static_cast<uint8_t>(0xF8 + state_reg)); }
            push32(f, 0);
            f.push_back(0x0F); f.push_back(0x85);
            push32(f, 0);
            f.push_back(0xE9);
            push32(f, 0);
        }

        if (regen) pieces.push_back({engine_at, shared_from, f.size() - engine_at, true});

        auto transition = [&](uint32_t to_id) {
            f.push_back(static_cast<uint8_t>(0xB8 + state_reg));
            push32(f, static_cast<int32_t>(to_id));
            f.push_back(0xE9);
            const std::size_t at = f.size();
            push32(f, 0);
            put32(f, at, static_cast<int32_t>(static_cast<int64_t>(arms_at) - static_cast<int64_t>(at + 4)));
        };

        for (std::size_t oi : order) {
            if (!ok) break;
            const Block& b = blocks[oi];
            const bool drop_terminator = b.exit == Block::Exit::Jump ||
                                         b.exit == Block::Exit::Conditional ||
                                         b.exit == Block::Exit::CondOut;
            const std::size_t block_at = f.size();
            for (std::size_t i = split; i < n && ok; ++i) {
                if (insn[i].address < b.start || insn[i].address >= b.end) continue;
                if (drop_terminator &&
                    static_cast<std::size_t>(insn[i].address - e.start) == b.terminator_at) continue;
                ok = emit_insn(insn[i]);
            }
            if (!ok) break;
            if (regen) {
                // The kept instructions of a block are a run that held its contents and changed its address, which is what a piece is. An instruction is never re-encoded to a different width here -- a displacement that would have to grow is a refusal, not a rewrite -- so the run is as long as the bytes it came from and the rules inside it still land where they did.
                if (f.size() > block_at)
                    pieces.push_back({block_at, b.start - e.start, f.size() - block_at});
                pieces.push_back({f.size(), shared_from, 0, true});     // filled in once the block's way out has been written
            }
            if (b.exit == Block::Exit::CondOut) {
                // The condition keeps its own target, which is either another function or the head's new copy; the other way out is an ordinary transition.
                const uint64_t to = b.into_head ? new_va + (b.out_target - e.start) : b.out_target;
                f.push_back(0x0F);
                f.push_back(b.cond_opcode);
                const std::size_t at = f.size();
                push32(f, 0);
                const int64_t rel = static_cast<int64_t>(to) - static_cast<int64_t>(new_va + at + 4);
                if (!fits_i32(rel)) { ok = false; break; }
                put32(f, at, static_cast<int32_t>(rel));
                transition(blocks[block_of[b.not_taken]].id);
            } else if (b.exit == Block::Exit::Conditional) {
                f.push_back(0x0F);
                f.push_back(b.cond_opcode);
                const std::size_t at = f.size();
                push32(f, 0);
                transition(blocks[block_of[b.not_taken]].id);
                put32(f, at, static_cast<int32_t>(f.size() - (at + 4)));
                transition(blocks[block_of[b.taken]].id);
            } else if (b.exit == Block::Exit::Jump) {
                transition(blocks[block_of[b.taken]].id);
            } else if (b.exit == Block::Exit::Fallthrough) {
                transition(blocks[block_of[b.taken]].id);
            } else if (b.exit == Block::Exit::RunsOff) {
                const int64_t rel = static_cast<int64_t>(body_end) -
                                    static_cast<int64_t>(new_va + f.size() + kJmpLen);
                if (!fits_i32(rel)) { ok = false; break; }
                f.push_back(0xE9);
                push32(f, static_cast<int32_t>(rel));
            }
            if (regen) {
                // A block that ends the function writes no way out, and then there is no piece to close.
                if (f.size() > pieces.back().at) pieces.back().bytes = f.size() - pieces.back().at;
                else pieces.pop_back();
            }
        }
        if (ok && f.size() != total) { ok = false; short_branch = false; interior_call = false; }
        if (!ok) {
            drop(interior_call ? rep.rejected_interior_call
                               : short_branch ? rep.rejected_rel8 : rep.rejected_reach);
            continue;
        }

        {
            std::size_t at = arms_at;
            for (std::size_t k = 0; k < blocks.size(); ++k) {
                const Block& b = blocks[k];
                put32(f, at + kCmpLen - 4, static_cast<int32_t>(b.id));
                const std::size_t jne_imm = at + kCmpLen + 2;
                const std::size_t next_arm = at + kArmLen;
                const std::size_t jne_target = (k + 1 < blocks.size()) ? next_arm : arms_at;
                put32(f, jne_imm, static_cast<int32_t>(jne_target - (jne_imm + 4)));
                const std::size_t jmp_imm = at + kCmpLen + kJneLen + 1;
                put32(f, jmp_imm, static_cast<int32_t>(b.offset - (jmp_imm + 4)));
                at = next_arm;
            }
        }

        // The rules for the layout that was just written. A body that got this far and cannot be described is dropped rather than moved: code that has moved and is described by rules written for where it used to be unwinds into whatever is at that address now.
        std::vector<uint8_t> new_cfi;
        if (regen && !cfi_for_layout(rows, pieces, e.cie_code_align, e.cie_data_align, new_cfi)) {
            drop(rep.rejected_cfi_shape);
            continue;
        }
        if (regen) ++rep.regenerated;

        region.insert(region.end(), f.begin(), f.end());
        region.resize((region.size() + 15) & ~std::size_t{15}, 0xCC);
        done.push_back({&e, new_va, static_cast<uint64_t>(f.size()), std::move(new_cfi)});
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

    for (const Flat& m : done) {
        if (m.fde->size < kJmpLen) continue;
        std::vector<uint8_t> tramp(kJmpLen, 0);
        tramp[0] = 0xE9;
        const int64_t rel = static_cast<int64_t>(m.new_va) -
                            (static_cast<int64_t>(m.fde->start) + static_cast<int64_t>(kJmpLen));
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

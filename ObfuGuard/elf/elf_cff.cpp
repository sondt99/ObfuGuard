// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_cff.h"

#include "elf_index.h"
#include "elf_jumptable.h"
#include "elf_unwind.h"
#include "elf_scan.h"
#include "elf_writer.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <map>
#include <optional>
#include <random>
#include <set>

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

// The dispatcher's save and restore, written into the red zone. The System V ABI reserves the 128 bytes below RSP from signal delivery, so these stores survive anything that can happen between them and RSP never moves -- which is what keeps the CFI rules true while the body is being reordered.
//
// Reserved from signals is not the same as free. The bytes belong to the function, and a leaf keeps its own locals there, so where these sixteen go is decided body by body by state_slot().
constexpr std::size_t kSaveLen = 14;
constexpr std::size_t kRestoreLen = 13;
constexpr std::size_t kMovEaxLen = 5;              // B8 imm32
constexpr std::size_t kOpaqueLen = 26;             // the computed form of the same thing, below
constexpr std::size_t kJmpLen = 5;                 // E9 rel32
constexpr std::size_t kCmpLen = 5;                 // 3D imm32
constexpr std::size_t kJneLen = 6;                 // 0F 85 rel32
constexpr std::size_t kArmLen = kCmpLen + kJneLen + kRestoreLen + kJmpLen;
constexpr std::size_t kTransitionLen = kSaveLen + kMovEaxLen + kJmpLen;
constexpr std::size_t kOpaqueTransitionLen = kSaveLen + kOpaqueLen + kJmpLen;

// Puts the next state in eax, either by naming it or by working it out.
//
// Naming it is five bytes and is what an attacker reads: `attack_elf_cff.py` recovers every edge of every body this engine produces, because the state is an immediate in the instruction stream and so is the arm that matches it. Working it out does not hide the state -- the value still has to be produced, so it is still in the bytes -- but it stops the bytes from saying WHICH of two values an edge yields.
//
// The predicate is the parity of two consecutive integers, which is always even, over a value the reader has to find for itself. Nothing but eax is touched and the flags are already saved by the time this runs, so the dispatcher needs no register it did not already have.
//
// Where the value comes from is the whole of whether this works, and the first choice was wrong. The stack pointer looked unknowable and is not: the ABI fixes its low bits, so an analysis that tracks alignment knows the parity, and Ghidra duly decompiled the whole of such an edge down to `return param_1` -- the real state, folded, as though none of this were here. Three other sources were put to the same decompiler and all three survived it: an untouched red-zone slot, a `.bss` global, and a word read out of the program's own text. The slot is taken here because the engine has already proved nothing else writes it, so it costs no storage, no relocation and no assumption.
//
// GCC at -O2 folds `v & 0` and `(v * 2) & 1` on sight and keeps this one as arithmetic, and Capibara's simplifier makes no progress on it either. A known-bits analysis is left with eax in {0, -1} and so with the edge in {id, decoy}, and has to decide the predicate or run the program to say which.
void emit_state(std::vector<uint8_t>& f, uint32_t id, uint32_t decoy, bool opaque, int slot) {
    if (!opaque) {
        f.push_back(0xB8);                                   // mov eax, id
        push32(f, static_cast<int32_t>(id));
        return;
    }
    const uint8_t rax = static_cast<uint8_t>(slot + 8);      // where emit_save has just put it
    f.push_back(0x8B); f.push_back(0x44); f.push_back(0x24); f.push_back(rax);  // mov eax, [rsp+slot+8]
    f.push_back(0x0F); f.push_back(0xAF); f.push_back(0xC0); // imul eax, eax
    f.push_back(0x03); f.push_back(0x44); f.push_back(0x24); f.push_back(rax);  // add eax, [rsp+slot+8]
    f.push_back(0x83); f.push_back(0xE0); f.push_back(0x01); // and eax, 1     -- always zero, v*(v+1) being even
    f.push_back(0xF7); f.push_back(0xD8);                    // neg eax        -- zero, or all ones
    f.push_back(0x25); push32(f, static_cast<int32_t>(id ^ decoy));
    f.push_back(0x35); push32(f, static_cast<int32_t>(id));
}

// Sixteen bytes at [rsp+slot]: the flags in the lower eight and rax in the upper.
void emit_save(std::vector<uint8_t>& v, int slot) {
    const uint8_t flags = static_cast<uint8_t>(slot), rax = static_cast<uint8_t>(slot + 8);
    v.insert(v.end(), {0x48, 0x89, 0x44, 0x24, rax,       // mov [rsp+slot+8], rax
                       0x9F,                              // lahf: SF ZF AF PF CF, but not OF
                       0x0F, 0x90, 0xC0,                  // seto al, so OF is carried separately
                       0x48, 0x89, 0x44, 0x24, flags});   // mov [rsp+slot], rax
}
void emit_restore(std::vector<uint8_t>& v, int slot) {
    const uint8_t flags = static_cast<uint8_t>(slot), rax = static_cast<uint8_t>(slot + 8);
    v.insert(v.end(), {0x48, 0x8B, 0x44, 0x24, flags,     // mov rax, [rsp+slot]
                       0x04, 0x7F,                        // add al, 0x7F turns OF back into the flag
                       0x9E,                              // sahf
                       0x48, 0x8B, 0x44, 0x24, rax});     // mov rax, [rsp+slot+8]
}

bool is_rsp(x86_reg r) { return r == X86_REG_RSP || r == X86_REG_ESP || r == X86_REG_SP || r == X86_REG_SPL; }

constexpr int kRedZone = 128;
constexpr int kStateLen = 16;
constexpr int kUsualSlot = -24;

// Where below RSP the dispatcher can keep its sixteen bytes without touching anything the body keeps there, or nothing when that cannot be shown.
//
// The state is written on every edge, so whatever the body has below RSP at any edge has to be somewhere else. That is only knowable while every access to it is an instruction naming RSP and a constant. Once a pointer into the stack is in another register, the accesses go through that register and nothing here can follow them: gcc addresses an array in the red zone as `lea -0x48(%rsp), %rcx` and then only through rcx. The engine used to ask none of this. Of the 10,273 bodies it had taken over the corpus, 298 name bytes the dispatcher was writing to, and every one passed the structural check.
//
// A body with a call is held to less. A call writes its return address at [rsp-8] and hands everything under that to the callee, so no compiler puts a local below RSP in a function that makes one, and a pointer into its stack points at or above RSP.
std::optional<int> state_slot(const cs_insn* insn, std::size_t n, std::size_t split) {
    const bool leaf = std::none_of(insn, insn + n, [](const cs_insn& in) { return in.id == X86_INS_CALL || in.id == X86_INS_LCALL; });

    struct Use { int64_t at; int64_t len; };       // measured from RSP where the instruction runs, then from RSP after the prologue
    std::vector<Use> below;
    std::vector<std::pair<std::size_t, int64_t>> in_prologue;   // index into below, and how far RSP had moved by then
    int64_t moved = 0;
    bool lost = false;                             // RSP is not a constant distance from the entry at every edge
    bool lost_in_prologue = false;

    for (std::size_t i = 0; i < n; ++i) {
        const cs_insn& in = insn[i];
        const cs_x86& x = in.detail->x86;
        const bool stack = in.id == X86_INS_PUSH || in.id == X86_INS_POP || in.id == X86_INS_PUSHFQ || in.id == X86_INS_POPFQ;
        const bool lea = in.id == X86_INS_LEA;

        // What the instruction does to RSP. A call puts it back, and nothing after a ret or a jump out of the body is this body's.
        bool moves = stack || in.id == X86_INS_LEAVE;
        std::optional<int64_t> step;
        if (stack) {
            const int64_t width = x.op_count && x.operands[0].size == 2 ? 2 : 8;
            step = in.id == X86_INS_PUSH || in.id == X86_INS_PUSHFQ ? -width : width;
        }
        uint8_t from = 0;                          // the first operand that is not RSP being moved
        if (x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_RSP) {
            const cs_x86_op& by = x.operands[1];
            if (by.type == X86_OP_IMM && (in.id == X86_INS_SUB || in.id == X86_INS_ADD || in.id == X86_INS_AND)) {
                moves = true;
                from = 2;
                if (in.id == X86_INS_SUB) step = -by.imm;
                if (in.id == X86_INS_ADD) step = by.imm;
            } else if (lea && by.mem.base == X86_REG_RSP && by.mem.index == X86_REG_INVALID) {
                moves = true;
                from = 2;
                step = by.mem.disp;
            } else if (!leaf && (lea || (in.id == X86_INS_MOV && by.type == X86_OP_REG))) {
                moves = true;                      // an epilogue taking RSP back from the frame pointer
                from = 2;
            }
        }
        const bool expected = moves || in.id == X86_INS_CALL || in.id == X86_INS_LCALL || in.id == X86_INS_RET;
        if (!expected)
            for (uint8_t k = 0; k < in.detail->regs_write_count; ++k)
                if (is_rsp(static_cast<x86_reg>(in.detail->regs_write[k]))) return std::nullopt;

        for (uint8_t k = from; k < x.op_count; ++k) {
            const cs_x86_op& op = x.operands[k];
            if (op.type == X86_OP_REG && is_rsp(op.reg)) {
                // A copy of RSP, a comparison with a pointer that has to have come from one, or a switch to another stack.
                if (leaf || k == 0) return std::nullopt;
                continue;
            }
            if (op.type != X86_OP_MEM || !(is_rsp(op.mem.base) || is_rsp(op.mem.index))) continue;
            if (lea || op.mem.index != X86_REG_INVALID) {
                if (leaf || op.mem.disp < 0) return std::nullopt;
                continue;
            }
            if (op.mem.disp >= 0) continue;
            // The widest operand, because the size given for the memory side of some vector instructions is that of one element. The state-saving instructions write more than any operand says: capstone reports eight bytes for the memory side of every one of them and each writes hundreds, so a width read off the operand would leave the rest of the area looking free. They are refused rather than measured. The compacted and supervisor forms are here for completeness -- a leaf that saves processor state below RSP has already overrun the 128 bytes the ABI protects, so this is a guard against hand-written assembly and not against a compiler.
            int64_t len = 0;
            for (uint8_t j = 0; j < x.op_count; ++j) len = std::max<int64_t>(len, x.operands[j].size);
            const bool block = in.id == X86_INS_FXSAVE || in.id == X86_INS_FXSAVE64 || in.id == X86_INS_FXRSTOR || in.id == X86_INS_FXRSTOR64 || in.id == X86_INS_XSAVE || in.id == X86_INS_XSAVE64 ||
                               in.id == X86_INS_XSAVEOPT || in.id == X86_INS_XSAVEOPT64 || in.id == X86_INS_XRSTOR || in.id == X86_INS_XRSTOR64 ||
                               in.id == X86_INS_XSAVEC || in.id == X86_INS_XSAVEC64 || in.id == X86_INS_XSAVES || in.id == X86_INS_XSAVES64 || in.id == X86_INS_XRSTORS || in.id == X86_INS_XRSTORS64 ||
                               in.id == X86_INS_FNSTENV || in.id == X86_INS_FLDENV || in.id == X86_INS_FNSAVE || in.id == X86_INS_FRSTOR;
            if (!leaf || stack || block || op.size == 0) return std::nullopt;
            if (i < split) in_prologue.emplace_back(below.size(), moved);
            below.push_back({op.mem.disp, len});
        }

        if (moves) {
            if (i < split && step) moved += *step;
            else lost = true;
            if (i < split && !step) lost_in_prologue = true;
        }
    }

    // The prologue runs before the first edge, so what it wrote is judged from where RSP is once it is done. gcc saves registers below RSP and then makes the frame over them, which leaves them above it.
    //
    // Belt and braces: when the prologue moves RSP by an amount only known at run time, nothing here can say where those saves ended up. Breaking this line alone changes no output and no test notices, because a function reached by a call cannot come out of its prologue with RSP above where it went in -- raising it discards the return address -- so an unmeasured move can only carry a save further from the slots, never onto them. It is kept because that argument is about the caller's ABI, which is not what the rest of this function reasons about.
    if (!in_prologue.empty() && lost_in_prologue) return std::nullopt;
    for (const auto& [use, then] : in_prologue) below[use].at += then - moved;
    std::erase_if(below, [](const Use& u) { return u.at >= 0; });
    if (below.empty()) return kUsualSlot;
    if (lost) return std::nullopt;
    const auto clear = [&](int slot) {
        return std::none_of(below.begin(), below.end(), [&](const Use& u) { return u.at < slot + kStateLen && slot < u.at + u.len; });
    };
    if (clear(kUsualSlot)) return kUsualSlot;
    for (int slot = -kStateLen; slot >= -kRedZone; slot -= 8)
        if (clear(slot)) return slot;
    return std::nullopt;
}

struct Block {
    uint64_t start = 0;          // original address of the first instruction
    uint64_t end = 0;            // one past the last
    uint32_t id = 0;
    std::size_t offset = 0;      // where it lands in the emitted region
    // What the block does when it ends.
    enum class Exit { Fallthrough, Jump, Conditional, Terminal, RunsOff } exit = Exit::Terminal;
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

    // The unwinder reaches the search table through PT_GNU_EH_FRAME and nothing else, so an image with no such segment cannot be given a description for code that has moved. A statically linked program is the case that matters: it has none, and finds .eh_frame through linker symbols instead.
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
            const bool searched = for_each_instruction(cs, code, code_addr, 1, [&](const cs_insn& in) {
                const cs_x86& x = in.detail->x86;
                const bool br = x86_transfers(cs, in);
                if (br && x.op_count == 1 && x.operands[0].type == X86_OP_IMM)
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
        if (e.fde_enc != DW_EH_PE_pcrel_sdata4 || e.cfi_at == 0) { ++rep.rejected_shape; continue; }
        if (e.size < opts.min_size) { ++rep.rejected_shape; continue; }
        if (idx.has_inner_entry(e.start, e.size)) { ++rep.rejected_shape; continue; }
        if (!w.in_primary_code(e.start, e.size)) { ++rep.rejected_shape; continue; }
        if (entered_below_the_top(e.start, e.size)) { ++rep.rejected_interior_entry; continue; }

        const std::vector<uint8_t> fde_bytes = w.read(e.fde_vaddr, e.fde_bytes);
        uint64_t last_rule = 0;
        if (fde_bytes.size() != e.fde_bytes || !cfi_last_rule_offset(fde_bytes, e.cfi_at, e.cie_code_align, last_rule)) {
            ++rep.rejected_shape;
            continue;
        }
        // A body whose rules stop early keeps them and needs none of what follows. One whose rules reach too far in would be refused outright, and is given the other chance first: read the rules into the states they describe, keep only as much head as it takes to reach the state the body spends most of itself in, and write the rules again for wherever the blocks land. Whether that is describable at all is a question about the blocks, asked once they exist.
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
        if (body.size() != e.size) { ++rep.rejected_shape; continue; }

        cs_insn* insn = nullptr;
        const std::size_t n = cs_disasm(cs, body.data(), body.size(), e.start, 0, &insn);
        if (n == 0) { ++rep.rejected_shape; continue; }
        ++rep.eligible;

        auto give_up = [&](std::size_t& counter) { ++counter; cs_free(insn, n); };

        // The preserved prefix runs to the first instruction boundary at or past the last rule. Its bytes keep their original offsets, so the rules keep meaning what they meant.
        std::size_t split = 0;
        bool shape_ok = true;
        for (std::size_t i = 0; i < n; ++i) {
            if (insn[i].address + insn[i].size - e.start > last_rule) {
                split = i + 1;
                break;
            }
        }
        if (split == 0 || split >= n) shape_ok = false;
        {
            uint64_t total = 0;
            for (std::size_t i = 0; i < n; ++i) total += insn[i].size;
            if (total != body.size()) shape_ok = false;
        }
        if (!shape_ok) { give_up(rep.rejected_shape); continue; }

        // Nothing in the prefix may branch: it is a prologue, and a branch out of it would be a branch into code that is about to be reordered.
        for (std::size_t i = 0; i < split; ++i) {
            if (x86_jumps(cs, insn[i])) { shape_ok = false; break; }
        }
        if (!shape_ok) { give_up(rep.rejected_prologue_branch); continue; }

        const std::optional<int> slot = state_slot(insn, n, split);
        if (!slot) { give_up(rep.rejected_red_zone); continue; }

        const uint64_t body_start = insn[split].address;
        const uint64_t body_end = e.start + e.size;
        // Indirect jumps the engine has accounted for: the block they end keeps the instruction and gets no transition appended, because control leaves through the table rather than off the end.
        std::set<uint64_t> blocks_terminal_indirect;

        // Every address this decode produced, so a recovered table entry can be held to landing on one.
        std::vector<uint64_t> boundaries;
        boundaries.reserve(n);
        for (std::size_t i = 0; i < n; ++i) boundaries.push_back(insn[i].address);

        // Leaders: the first instruction after the prefix, every branch target inside the flattened part, every case of a switch, and whatever follows a transfer.
        std::vector<uint64_t> leaders{body_start};
        std::vector<JumpTable> tables;
        bool usable = true;
        bool indirect = false;
        for (std::size_t i = split; i < n && usable; ++i) {
            const cs_insn& in = insn[i];
            const cs_x86& x = in.detail->x86;
            const bool jump = x86_jumps(cs, in);
            if (jump && (x.op_count != 1 || x.operands[0].type != X86_OP_IMM)) {
                // A switch table holds addresses inside the body, and flattening moves every one of them. Where the dispatch can be read back, each case becomes a block of its own and the table is rebuilt pointing at the dispatcher, so a case arrives the same way every other edge does.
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

        // The same bound ambiguity the junk engine refuses, refused here for the same reason. A
        // table's length is read back from the range check before its dispatch by scanning back
        // from the lea, and in a body with two dispatches that scan can settle on the compare
        // belonging to the other one. Here a short bound means the cases past it never become
        // blocks and the rebuilt table is short by the same amount, so the dispatch reaches past
        // its own table. Two dispatches resting on one compare, or two tables whose extents cross,
        // cannot both be right; the body is left alone rather than flattened on a guess. Two
        // tables agreeing in base and length are one table reached twice.
        for (std::size_t a = 0; a + 1 < tables.size() && usable; ++a) {
            for (std::size_t b = a + 1; b < tables.size(); ++b) {
                if (tables[a].base == tables[b].base &&
                    tables[a].targets.size() == tables[b].targets.size()) continue;
                if (tables[a].bound_at != 0 && tables[a].bound_at == tables[b].bound_at) {
                    usable = false; break;
                }
                const uint64_t a_lo = tables[a].base, a_hi = a_lo + 4 * tables[a].targets.size();
                const uint64_t b_lo = tables[b].base, b_hi = b_lo + 4 * tables[b].targets.size();
                if (a_lo < b_hi && b_lo < a_hi) { usable = false; break; }
            }
        }
        if (!usable) { give_up(rep.rejected_indirect); continue; }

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
            } else if (x86_jumps(cs, in) &&
                       blocks_terminal_indirect.count(in.address)) {
                blk.exit = Block::Exit::Terminal;
            } else if (x86_jumps(cs, in)) {
                const uint64_t t = static_cast<uint64_t>(x.operands[0].imm);
                const bool conditional = in.id != X86_INS_JMP;
                if (t < body_start || t >= body_end) {
                    // A tail call or a jump out of the body: leave the instruction alone and let it keep its own target. Back to the function's own top is a tail call to itself, through the jump written there. Into the rest of that jump is into the middle of an instruction.
                    blk.exit = conditional ? Block::Exit::Conditional : Block::Exit::Terminal;
                    if (conditional || (t > e.start && t < e.start + kJmpLen)) { usable = false; break; }
                } else if (conditional) {
                    blk.exit = Block::Exit::Conditional;
                    blk.taken = t;
                    blk.not_taken = in.address + in.size;
                    if (blk.not_taken >= body_end) { usable = false; break; }
                    // Short form is 7x rel8, near form 0F 8x rel32. Anything else -- a prefixed or otherwise unusual encoding -- is not re-emitted, because guessing the condition wrong inverts a branch silently.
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
                // Off the end of the body and into whatever follows it. The copy has something else after it, so it is sent back to where the original would have gone on.
                if (blk.end >= body_end) blk.exit = x86_runs_on(cs, in) && w.is_mapped(body_end) ? Block::Exit::RunsOff : Block::Exit::Terminal;
            }
        }
        if (!usable) { give_up(rep.rejected_shape); continue; }

        // Whether a shuffled layout can be described at all. Every block leaves through the same arms and a rule program is read by address, so the arms need one frame that every block reaching them agrees on. Where a block begins is not asked, because a block is written out with its own frame stated in full; nor is a block that ends the function, which arrives nowhere -- and that exclusion is what lets an epilogue put the frame back on its way out, which is the rule whose depth refused this body.
        CfiState shared;
        if (regen) {
            std::vector<uint64_t> points{body_start - e.start};
            points.reserve(blocks.size() + 1);
            for (const Block& b : blocks) {
                if (b.exit == Block::Exit::Terminal) continue;
                const bool drops = b.exit == Block::Exit::Jump || b.exit == Block::Exit::Conditional;
                points.push_back(drops ? b.terminator_at : b.end - e.start);
            }
            if (!cfi_uniform_at(rows, points, shared)) { give_up(rep.rejected_cfi_shape); continue; }
        }

        std::vector<std::size_t> order(blocks.size());
        for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::shuffle(order.begin(), order.end(), rng);

        // Lay the function out: prefix, dispatcher, blocks in shuffled order.
        const std::size_t prefix_len = static_cast<std::size_t>(body_start - e.start);
        std::map<uint64_t, uint32_t> id_of;
        for (const Block& b : blocks) id_of[b.start] = b.id;

        const std::size_t state_len = opts.opaque_state ? kOpaqueLen : kMovEaxLen;
        const std::size_t trans_len = opts.opaque_state ? kOpaqueTransitionLen : kTransitionLen;
        std::size_t cursor = prefix_len + kSaveLen + state_len + blocks.size() * kArmLen;
        for (std::size_t oi : order) {
            Block& b = blocks[oi];
            b.offset = cursor;
            std::size_t keep = static_cast<std::size_t>(b.end - b.start);
            if (b.exit == Block::Exit::Jump || b.exit == Block::Exit::Fallthrough)
                keep -= (b.exit == Block::Exit::Jump) ? b.terminator_len : 0;
            cursor += keep;
            if (b.exit == Block::Exit::Jump || b.exit == Block::Exit::Fallthrough)
                cursor += trans_len;
            else if (b.exit == Block::Exit::Conditional)
                cursor += trans_len * 2 - b.terminator_len + 6;
            else if (b.exit == Block::Exit::RunsOff)
                cursor += kJmpLen;
        }
        // One stub per case. A table entry cannot point straight at a block: every other edge reaches a block through the dispatcher, which restores the flags the transition saved, and a case that jumped directly would arrive with whatever the switch left in them. The stub is the ordinary transition, so a case is just another edge.
        std::vector<std::pair<uint64_t, std::size_t>> stubs;   // target -> offset in f
        std::map<uint64_t, std::size_t> stub_of;
        for (const JumpTable& jt : tables)
            for (uint64_t t : jt.targets)
                if (!stub_of.count(t)) {
                    stub_of[t] = cursor;
                    stubs.emplace_back(t, cursor);
                    cursor += trans_len;
                }

        const std::size_t total = cursor;
        if (!fits_i32(static_cast<int64_t>(total))) { give_up(rep.rejected_shape); continue; }

        // The rebuilt tables sit past the code, outside the range the FDE describes, on a four-byte boundary. Each keeps its own base, because an entry is a delta from the table that was loaded.
        //
        // A zero word ends each one. Nothing in the entries says how many there are -- the count lives in the guard branch the dispatcher moved elsewhere -- so packed back to back the tables are not self-delimiting, and a reader walking one runs into the next and measures its first entry from the wrong base. That is not hypothetical: in libopencv_java490 it made entry 8 of a correct eight-entry table resolve 0x20 short of the stub it names, and the structural check reported the function as sending one case of nine somewhere other than the dispatcher. A delta of zero points at the table itself, which is never inside the function, so every such walk now stops where the table does.
        constexpr std::size_t kTableTerminator = 4;
        const std::size_t tables_at = (total + 3) & ~std::size_t{3};
        std::map<uint64_t, std::size_t> table_of;              // lea address -> offset
        {
            std::size_t off = 0;
            for (const JumpTable& jt : tables) {
                table_of[jt.lea_addr] = off;
                off += 4 * jt.targets.size() + kTableTerminator;
            }
        }

        const uint64_t new_va = code_va + region.size();
        const uint64_t tables_va = new_va + tables_at;
        std::vector<uint8_t> f;
        f.reserve(total);

        // Copying a block to a new address is the junk engine's problem again: a RIP-relative operand and a direct call both name where they are, and both have just moved. Instruction by instruction, so the two fields can be found by their own offsets rather than searched for.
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
                    // This is the lea that loads a switch table. It names the rebuilt copy, so the displacement is computed fresh rather than carried over.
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
            const bool transfer = x86_transfers(cs, in);
            if (transfer && x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
                if (x.encoding.imm_size != 4) return false;      // rel8 cannot be widened here
                const int64_t rel = x.operands[0].imm -
                                    static_cast<int64_t>(new_va + at + in.size);
                if (!fits_i32(rel)) return false;
                put32(f, at + x.encoding.imm_offset, static_cast<int32_t>(rel));
            }
            return true;
        };


        // The prologue goes through the same repair as every other block, and used to be copied straight in. It moves exactly as far as the rest of the function does, so a direct call in it named a target that was no longer there: in librealm-jni the prologue of one function ends `call 0x8d7e30`, and those five bytes at their new address mean `call 0xce2550`, three megabytes past the last PT_LOAD. The structural check caught it only because the address happened to be unmapped; a displacement that landed on some other function would have been silent.
        //
        // Its length does not change -- a rel32 stays a rel32, a displacement stays four bytes -- so the CFI rules, which is why the prologue is preserved at all, keep meaning what they meant.
        {
            bool prologue_ok = true;
            for (std::size_t i = 0; i < split && prologue_ok; ++i)
                prologue_ok = emit_insn(insn[i]);
            if (!prologue_ok || f.size() != prefix_len) {
                give_up(rep.rejected_prologue_branch);
                continue;
            }
        }

        // Which bytes of the copy came from which bytes of the original. The engine's own -- the dispatcher, its arms, every transition, every jump-table stub -- came from no instruction and are given a block's offset instead, because they run in the frame every block agreed on.
        std::vector<CfiPiece> pieces;
        const uint64_t shared_from = blocks.front().start - e.start;
        if (regen && prefix_len) pieces.push_back({0, 0, prefix_len});

        // A decoy is another of this body's own states, so that the pair an attacker is left holding are both states this very dispatcher matches on and neither can be ruled out by shape alone.
        const auto decoy_for = [&](uint32_t id) {
            // Drawn only when it will be used, so that turning the option off leaves the generator where it was and a seed still reproduces exactly what it reproduced before this existed.
            if (!opts.opaque_state || blocks.size() < 2) return id;
            uint32_t d = id;
            for (int tries = 0; tries < 8 && d == id; ++tries)
                d = blocks[std::uniform_int_distribution<std::size_t>(0, blocks.size() - 1)(rng)].id;
            return d;
        };

        const std::size_t dispatcher_at = f.size();
        emit_save(f, *slot);
        emit_state(f, blocks.front().id, decoy_for(blocks.front().id), opts.opaque_state, *slot);
        const std::size_t arms_at = f.size();
        for (std::size_t k = 0; k < blocks.size(); ++k) {
            f.push_back(0x3D);
            push32(f, 0);                                     // id, patched below
            f.push_back(0x0F); f.push_back(0x85);
            push32(f, 0);                                     // jne, patched below
            emit_restore(f, *slot);
            f.push_back(0xE9);
            push32(f, 0);                                     // jmp block, patched below
        }

        auto transition = [&](uint32_t to_id) {
            emit_save(f, *slot);
            emit_state(f, to_id, decoy_for(to_id), opts.opaque_state, *slot);
            f.push_back(0xE9);
            const std::size_t at = f.size();
            push32(f, 0);
            const int64_t rel = static_cast<int64_t>(arms_at) - static_cast<int64_t>(at + 4);
            put32(f, at, static_cast<int32_t>(rel));
        };

        bool emitted_ok = true;
        if (regen) pieces.push_back({dispatcher_at, shared_from, f.size() - dispatcher_at, true});

        for (std::size_t oi : order) {
            const Block& b = blocks[oi];
            const bool drop_terminator = b.exit == Block::Exit::Jump ||
                                         b.exit == Block::Exit::Conditional;
            const std::size_t block_at = f.size();
            for (std::size_t i = split; i < n && emitted_ok; ++i) {
                if (insn[i].address < b.start || insn[i].address >= b.end) continue;
                if (drop_terminator &&
                    insn[i].address - e.start == blocks[oi].terminator_at) continue;
                if (!emit_insn(insn[i])) emitted_ok = false;
            }
            if (!emitted_ok) break;
            if (regen) {
                // An instruction is never re-encoded to a different width here, so a block's kept instructions are as long as the bytes they came from and any rule inside them still lands where it did.
                if (f.size() > block_at) pieces.push_back({block_at, b.start - e.start, f.size() - block_at});
                pieces.push_back({f.size(), shared_from, 0, true});     // closed once the way out is written
            }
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
            } else if (b.exit == Block::Exit::RunsOff) {
                const int64_t rel = static_cast<int64_t>(body_end) - static_cast<int64_t>(new_va + f.size() + kJmpLen);
                if (!fits_i32(rel)) { emitted_ok = false; break; }
                f.push_back(0xE9);
                push32(f, static_cast<int32_t>(rel));
            }
            if (regen) {
                // A block that ends the function writes no way out, and then there is no piece to close.
                if (f.size() > pieces.back().at) pieces.back().bytes = f.size() - pieces.back().at;
                else pieces.pop_back();
            }
        }
        const std::size_t stubs_at = f.size();
        for (const auto& st : stubs) {
            // Both of these are invariants, not expectations. A stub that lands anywhere but where the layout put it would leave the table pointing into the middle of an instruction, and an id of zero matches no arm, so the dispatcher would spin forever on the case nobody tested.
            const auto it = id_of.find(st.first);
            if (f.size() != st.second || it == id_of.end()) { emitted_ok = false; break; }
            transition(it->second);
        }
        if (emitted_ok && f.size() != total) emitted_ok = false;
        if (!emitted_ok) { give_up(rep.rejected_rel8); continue; }
        if (regen && f.size() > stubs_at) pieces.push_back({stubs_at, shared_from, f.size() - stubs_at, true});

        // The rules for the layout just written. A body that got this far and cannot be described is dropped rather than moved: code that has moved, described by rules written for where it used to be, unwinds into whatever is at that address now.
        std::vector<uint8_t> new_cfi;
        if (regen && !cfi_for_layout(rows, pieces, e.cie_code_align, e.cie_data_align, new_cfi)) {
            give_up(rep.rejected_cfi_shape);
            continue;
        }
        if (regen) ++rep.regenerated;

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

        // Finally the instruction-level fixups: everything that named an address relative to where it used to sit now sits somewhere else. The rebuilt tables, with every entry measured from the copy and pointing at the stub that enters the dispatcher.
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
            push32(tbytes, 0);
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
                        // A rebuilt table is not mapped yet: the section that holds it is added once every function is placed.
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
        done.push_back({&e, new_va, static_cast<uint64_t>(f.size()), std::move(new_cfi)});
        cs_free(insn, n);
    }
    cs_close(&cs);

    if (done.empty()) { rep.error = "no body was eligible"; return rep; }
    w.add_section(kSectionFlattened, region, /*executable=*/true);

    // The same rebuilding the junk engine needs, with one difference: a flattened body is longer than the one it replaces, so its FDE has to be told the new range or the unwinder stops describing it part-way.
    std::vector<MovedBody> described;
    described.reserve(done.size());
    for (Flat& m : done) described.push_back({m.fde, m.new_va, m.new_size, std::move(m.cfi)});
    if (!rebuild_unwind(w, idx, described)) {
        rep.error = "the unwind description could not be rebuilt";
        return rep;
    }


    // Only the five bytes the jump occupies are overwritten. Filling the rest of the body used to seem free, because an FDE's range was taken to hold one function -- it does not. In a static glibc binary the FDE at 0x4637f9 covers _dl_tlsdesc_undefweak at 0x463800, which has no FDE of its own, so nothing here can see it and the fill erased a function the TLS machinery calls through a pointer. The tail is unreachable when the FDE really did describe one function, and still correct when it did not.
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

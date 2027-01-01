// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_jumptable.h"

#include "elf_writer.h"

#include <algorithm>
#include <cstring>

namespace ObfuGuard {
namespace {

// How far back from the jump the idiom is allowed to be spread. GCC and clang both emit it as a run of five or six instructions; the slack is for the register shuffling that -O2 sometimes leaves in the middle of it.
constexpr std::size_t kWindow = 12;

// A table with one entry is not a switch, and a compiler does not emit one. The upper bound is a sanity rail, not a limit anything real runs into.
constexpr std::size_t kMinEntries = 2;
constexpr std::size_t kMaxEntries = 8192;

// eax and rax are the same register as far as the dataflow below cares, and capstone reports whichever width the instruction used.
x86_reg widen(x86_reg r) {
    switch (r) {
        case X86_REG_AL: case X86_REG_AH: case X86_REG_AX: case X86_REG_EAX: return X86_REG_RAX;
        case X86_REG_BL: case X86_REG_BH: case X86_REG_BX: case X86_REG_EBX: return X86_REG_RBX;
        case X86_REG_CL: case X86_REG_CH: case X86_REG_CX: case X86_REG_ECX: return X86_REG_RCX;
        case X86_REG_DL: case X86_REG_DH: case X86_REG_DX: case X86_REG_EDX: return X86_REG_RDX;
        case X86_REG_SIL: case X86_REG_SI: case X86_REG_ESI: return X86_REG_RSI;
        case X86_REG_DIL: case X86_REG_DI: case X86_REG_EDI: return X86_REG_RDI;
        case X86_REG_BPL: case X86_REG_BP: case X86_REG_EBP: return X86_REG_RBP;
        case X86_REG_SPL: case X86_REG_SP: case X86_REG_ESP: return X86_REG_RSP;
        case X86_REG_R8B: case X86_REG_R8W: case X86_REG_R8D: return X86_REG_R8;
        case X86_REG_R9B: case X86_REG_R9W: case X86_REG_R9D: return X86_REG_R9;
        case X86_REG_R10B: case X86_REG_R10W: case X86_REG_R10D: return X86_REG_R10;
        case X86_REG_R11B: case X86_REG_R11W: case X86_REG_R11D: return X86_REG_R11;
        case X86_REG_R12B: case X86_REG_R12W: case X86_REG_R12D: return X86_REG_R12;
        case X86_REG_R13B: case X86_REG_R13W: case X86_REG_R13D: return X86_REG_R13;
        case X86_REG_R14B: case X86_REG_R14W: case X86_REG_R14D: return X86_REG_R14;
        case X86_REG_R15B: case X86_REG_R15W: case X86_REG_R15D: return X86_REG_R15;
        default: return r;
    }
}

bool is_reg(const cs_x86_op& op) { return op.type == X86_OP_REG; }
bool is_mem(const cs_x86_op& op) { return op.type == X86_OP_MEM; }

} // namespace

JumpTableResult recover_jump_table(csh cs, const ElfWriter& w,
                                   const cs_insn* insn, std::size_t n,
                                   std::size_t jmp_index, uint64_t lo, uint64_t hi,
                                   const std::vector<uint64_t>& boundaries,
                                   JumpTable& out) {
    (void)cs;
    if (jmp_index >= n) return JumpTableResult::NotRecognised;
    const cs_x86& jx = insn[jmp_index].detail->x86;
    if (jx.op_count != 1 || !is_reg(jx.operands[0])) return JumpTableResult::NotRecognised;

    // Walk back through
    //
    //     cmp   $N, %idx            <- how many entries there are
    //     ja    default
    //     lea   table(%rip), %tab   <- where they are
    //     movslq (%tab,%idx,4), %jmp
    //     add   %tab, %jmp          <- entry is a delta from the table itself
    //     jmp   *%jmp
    //
    // which is what both GCC and clang emit for a dense switch in position- independent code. Each step names the register the next one must use, so a run of unrelated instructions cannot be mistaken for it.
    const x86_reg jreg = widen(jx.operands[0].reg);
    x86_reg treg = X86_REG_INVALID, ireg = X86_REG_INVALID;
    std::size_t lea_index = n;
    bool saw_add = false, saw_load = false;

    const std::size_t first = jmp_index > kWindow ? jmp_index - kWindow : 0;
    for (std::size_t k = jmp_index; k-- > first;) {
        const cs_x86& x = insn[k].detail->x86;
        if (!saw_add) {
            if (insn[k].id == X86_INS_ADD && x.op_count == 2 &&
                is_reg(x.operands[0]) && widen(x.operands[0].reg) == jreg &&
                is_reg(x.operands[1])) {
                treg = widen(x.operands[1].reg);
                saw_add = true;
            }
            continue;
        }
        if (!saw_load) {
            if (insn[k].id == X86_INS_MOVSXD && x.op_count == 2 &&
                is_reg(x.operands[0]) && widen(x.operands[0].reg) == jreg &&
                is_mem(x.operands[1]) && widen(x.operands[1].mem.base) == treg &&
                x.operands[1].mem.scale == 4 && x.operands[1].mem.disp == 0 &&
                x.operands[1].mem.index != X86_REG_INVALID) {
                ireg = widen(x.operands[1].mem.index);
                saw_load = true;
            }
            continue;
        }
        if (insn[k].id == X86_INS_LEA && x.op_count == 2 &&
            is_reg(x.operands[0]) && widen(x.operands[0].reg) == treg &&
            is_mem(x.operands[1]) && x.operands[1].mem.base == X86_REG_RIP) {
            lea_index = k;
            break;
        }
    }
    if (lea_index == n || !saw_load) return JumpTableResult::NotRecognised;

    // The bound is the only thing that says where the table stops. Reading entries until one stops making sense would silently truncate a table whose tail happens to point somewhere plausible, so the count has to come from the range check the compiler already wrote down.
    std::size_t entries = 0;
    uint64_t bound_at = 0;
    {
        const std::size_t lo_k = lea_index > kWindow ? lea_index - kWindow : 0;
        for (std::size_t k = lea_index; k-- > lo_k;) {
            const cs_x86& x = insn[k].detail->x86;
            if (insn[k].id != X86_INS_CMP || x.op_count != 2) continue;
            if (!is_reg(x.operands[0]) || widen(x.operands[0].reg) != ireg) continue;
            if (x.operands[1].type != X86_OP_IMM) continue;
            // The guard branch has to be the unsigned one, and has to be the next instruction: a signed or distant compare is describing something else.
            if (k + 1 >= n || (insn[k + 1].id != X86_INS_JA && insn[k + 1].id != X86_INS_JAE))
                break;
            const int64_t imm = x.operands[1].imm;
            if (imm < 0 || static_cast<uint64_t>(imm) + 1 > kMaxEntries) break;
            entries = static_cast<std::size_t>(imm) + (insn[k + 1].id == X86_INS_JA ? 1 : 0);
            bound_at = insn[k].address;
            break;
        }
    }
    if (entries < kMinEntries) return JumpTableResult::NotRecognised;

    const cs_insn& lea = insn[lea_index];
    const cs_x86& lx = lea.detail->x86;
    const uint64_t base = lea.address + lea.size + static_cast<uint64_t>(lx.operands[1].mem.disp);

    // From here on the idiom has been recognised, so anything that fails is a refusal rather than a miss: the body does have a table, and if it cannot be read in full it cannot be moved.
    if (w.in_primary_code(base, 4 * entries)) return JumpTableResult::Rejected;
    const std::vector<uint8_t> raw = w.read(base, 4 * entries);
    if (raw.size() != 4 * entries) return JumpTableResult::Rejected;

    out.targets.clear();
    out.targets.reserve(entries);
    for (std::size_t i = 0; i < entries; ++i) {
        int32_t d = 0;
        std::memcpy(&d, raw.data() + 4 * i, 4);
        const uint64_t target = static_cast<uint64_t>(static_cast<int64_t>(base) + d);
        if (target < lo || target >= hi) return JumpTableResult::Rejected;
        if (!std::binary_search(boundaries.begin(), boundaries.end(), target))
            return JumpTableResult::Rejected;
        out.targets.push_back(target);
    }

    if (lx.encoding.disp_offset == 0) return JumpTableResult::Rejected;
    out.base = base;
    out.bound_at = bound_at;
    out.lea_addr = lea.address;
    out.lea_size = lea.size;
    out.lea_disp_at = static_cast<std::size_t>(lea.address - lo) + lx.encoding.disp_offset;
    return JumpTableResult::Found;
}

} // namespace ObfuGuard

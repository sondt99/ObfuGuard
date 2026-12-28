// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_mips.h"

#include <cstring>

namespace ObfuGuard {

uint32_t mips_read_word(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

void mips_write_word(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

uint64_t mips_jump_region(uint64_t delay_slot_addr) {
    return delay_slot_addr & ~uint64_t{0x0FFFFFFF};
}

bool mips_is_absolute_jump(unsigned id) {
    return id == MIPS_INS_J || id == MIPS_INS_JAL;
}

bool mips_is_indirect_jump(unsigned id) {
    return id == MIPS_INS_JR || id == MIPS_INS_JALR || id == MIPS_INS_JALRS ||
           id == MIPS_INS_JRADDIUSP || id == MIPS_INS_JR16 || id == MIPS_INS_JALRC;
}

bool mips_is_call(unsigned id) {
    switch (id) {
    case MIPS_INS_JAL: case MIPS_INS_JALX: case MIPS_INS_JALR: case MIPS_INS_JALRC:
    case MIPS_INS_JALRS: case MIPS_INS_BAL: case MIPS_INS_BGEZAL: case MIPS_INS_BLTZAL:
    case MIPS_INS_BGEZALL: case MIPS_INS_BLTZALL:
        return true;
    default:
        return false;
    }
}

bool mips_transfers(csh cs, const cs_insn& in) {
    switch (in.id) {
    case MIPS_INS_B: case MIPS_INS_BEQ: case MIPS_INS_BNE: case MIPS_INS_BEQZ:
    case MIPS_INS_BNEZ: case MIPS_INS_BGTZ: case MIPS_INS_BGEZ: case MIPS_INS_BLTZ:
    case MIPS_INS_BLEZ: case MIPS_INS_BC1T: case MIPS_INS_BC1F:
        return true;
    default:
        break;
    }
    if (mips_is_call(in.id) || mips_is_absolute_jump(in.id) ||
        mips_is_indirect_jump(in.id) || mips_is_branch_likely(in.id))
        return true;
    return cs_insn_group(cs, &in, MIPS_GRP_JUMP) || cs_insn_group(cs, &in, MIPS_GRP_CALL);
}

bool mips_indirect_is_safe(const cs_insn& in) {
    const cs_mips& m = in.detail->mips;
    if (m.op_count < 1 || m.operands[0].type != MIPS_OP_REG) return false;
    const unsigned r = m.operands[0].reg;
    return r == MIPS_REG_RA || r == MIPS_REG_T9;
}

bool mips_is_branch_likely(unsigned id) {
    switch (id) {
    case MIPS_INS_BEQL: case MIPS_INS_BNEL: case MIPS_INS_BLEZL: case MIPS_INS_BGTZL:
    case MIPS_INS_BLTZL: case MIPS_INS_BGEZL: case MIPS_INS_BLTZALL: case MIPS_INS_BGEZALL:
    case MIPS_INS_BC1TL: case MIPS_INS_BC1FL:
        return true;
    default:
        return false;
    }
}

bool mips_reads_pc(const cs_insn& in) {
    const cs_mips& m = in.detail->mips;
    for (uint8_t k = 0; k < m.op_count; ++k) {
        if (m.operands[k].type == MIPS_OP_REG && m.operands[k].reg == MIPS_REG_PC) return true;
        if (m.operands[k].type == MIPS_OP_MEM && m.operands[k].mem.base == MIPS_REG_PC) return true;
    }
    // Capstone spells the release-6 program-counter forms with a "pc" suffix and gives some of them no PC operand at all, so the mnemonic is read as well as the operands.
    const char* mn = in.mnemonic;
    std::size_t len = std::strlen(mn);
    return len > 2 && mn[len - 2] == 'p' && mn[len - 1] == 'c';
}

std::vector<uint32_t> mips_load_at(uint64_t value, bool wide) {
    const auto piece = [value](unsigned shift) { return static_cast<uint32_t>((value >> shift) & 0xFFFF); };
    const auto lui = [&](unsigned shift) { return (0x0Fu << 26) | (kMipsRegAt << 16) | piece(shift); };
    const auto ori = [&](unsigned shift) { return (0x0Du << 26) | (kMipsRegAt << 21) | (kMipsRegAt << 16) | piece(shift); };
    const uint32_t shift_up = (kMipsRegAt << 16) | (kMipsRegAt << 11) | (16u << 6) | 0x38u;     // dsll $at, $at, 16

    const int64_t number = static_cast<int64_t>(value);
    if (!wide || (number >= INT32_MIN && number <= INT32_MAX)) return {lui(16), ori(0)};
    if (number >= -(int64_t{1} << 47) && number < (int64_t{1} << 47)) return {lui(32), ori(16), shift_up, ori(0)};
    return {};
}

std::vector<uint8_t> mips_trampoline(uint64_t from, uint64_t to, bool relocatable, bool wide) {
    // In the relocatable form this is a distance, taken modulo the width of a register so a body placed below the original still comes out right.
    std::vector<uint32_t> code = mips_load_at(relocatable ? to - from : to, wide);
    if (code.empty()) return {};
    // addu, or daddu where the registers are 64 bits wide: addu would add the low 32 bits and sign-extend the result, which is the right answer only while every address fits in 32 bits and silently the wrong one when it does not.
    if (relocatable) code.push_back((kMipsRegAt << 21) | (kMipsRegT9 << 16) | (kMipsRegAt << 11) | (wide ? 0x2Du : 0x21u));
    code.push_back((kMipsRegAt << 21) | 0x08u);                                   // jr   $at
    code.push_back(0u);                                                           // nop

    std::vector<uint8_t> bytes(code.size() * kMipsInsn);
    for (std::size_t i = 0; i < code.size(); ++i) mips_write_word(bytes.data() + i * kMipsInsn, code[i]);
    return bytes;
}

} // namespace ObfuGuard

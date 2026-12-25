// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm32.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <set>
#include <unordered_map>

#include "elf_bounds.h"
#include "elf_writer.h"

namespace ObfuGuard {
namespace arm32 {
namespace {

void put16(std::vector<uint8_t>& v, std::size_t at, uint16_t h) {
    if (at + 2 > v.size()) return;
    v[at] = static_cast<uint8_t>(h & 0xFF);
    v[at + 1] = static_cast<uint8_t>(h >> 8);
}

uint32_t rd32le(const std::vector<uint8_t>& v, std::size_t at) {
    return static_cast<uint32_t>(v[at]) | (static_cast<uint32_t>(v[at + 1]) << 8) |
           (static_cast<uint32_t>(v[at + 2]) << 16) |
           (static_cast<uint32_t>(v[at + 3]) << 24);
}

void put32(std::vector<uint8_t>& v, std::size_t at, uint32_t word) {
    v[at] = static_cast<uint8_t>(word);
    v[at + 1] = static_cast<uint8_t>(word >> 8);
    v[at + 2] = static_cast<uint8_t>(word >> 16);
    v[at + 3] = static_cast<uint8_t>(word >> 24);
}

void append32(std::vector<uint8_t>& v, uint32_t word) {
    v.push_back(static_cast<uint8_t>(word));
    v.push_back(static_cast<uint8_t>(word >> 8));
    v.push_back(static_cast<uint8_t>(word >> 16));
    v.push_back(static_cast<uint8_t>(word >> 24));
}

// Does capstone read every byte of this body, in this mode, with nothing left over and no instruction it cannot name?
//
// "Nothing left over" is the part that does the work. A wrong mode usually decodes a few instructions before it runs into a byte pattern that is not one, and stops short; the right mode reaches the last byte exactly.
// How many of the body's bytes a reading gets through before it meets one it cannot decode. The whole length means it read to the end.
std::size_t decoded_extent(csh cs, const std::vector<uint8_t>& body, uint64_t addr) {
    if (body.empty()) return 0;
    cs_insn* insns = nullptr;
    const std::size_t n = cs_disasm(cs, body.data(), body.size(), addr, 0, &insns);
    if (n == 0) return 0;
    const std::size_t got = static_cast<std::size_t>(insns[n - 1].address + insns[n - 1].size -
                                                     addr);
    cs_free(insns, n);
    return got;
}

bool decodes_cleanly(csh cs, const std::vector<uint8_t>& body, uint64_t addr) {
    return decoded_extent(cs, body, addr) == body.size();
}

// True when this instruction's control flow leaves through something other than a label: a register, a pop into PC, a table branch. A return, not a branch. BX LR and MOV PC, LR go back to whoever called the function, and the caller's return address is not something a move touches -- so a body that ends in one is as movable as a body that ends in POP {..., PC}, which capstone does not call a branch and which this engine has always let through.
//
// Treating BX LR as an indirect branch is the same mistake as treating RET as one, and it is a costly one on this machine: it is how a leaf function returns, so it refuses most of them.
bool is_return(const cs_insn& in) {
    if (in.id != ARM_INS_BX && in.id != ARM_INS_BXJ && in.id != ARM_INS_MOV)
        return false;
    const cs_arm& a = in.detail->arm;
    if (in.id == ARM_INS_MOV) {
        // MOV PC, LR and nothing else: two register operands, PC written, LR read.
        if (a.op_count != 2) return false;
        return a.operands[0].type == ARM_OP_REG && a.operands[0].reg == ARM_REG_PC &&
               a.operands[1].type == ARM_OP_REG && a.operands[1].reg == ARM_REG_LR;
    }
    return a.op_count == 1 && a.operands[0].type == ARM_OP_REG &&
           a.operands[0].reg == ARM_REG_LR;
}

bool is_indirect_transfer(csh cs, const cs_insn& in) {
    if (!cs_insn_group(cs, &in, ARM_GRP_JUMP) && !cs_insn_group(cs, &in, ARM_GRP_CALL) &&
        in.id != ARM_INS_TBB && in.id != ARM_INS_TBH)
        return false;
    // A label table is refused whatever else it looks like: its entries are data sitting in the instruction stream, so the decode that said this body was clean read some of that data as code.
    if (in.id == ARM_INS_TBB || in.id == ARM_INS_TBH) return true;
    if (is_return(in)) return false;
    const cs_arm& a = in.detail->arm;
    for (uint8_t i = 0; i < a.op_count; ++i)
        if (a.operands[i].type == ARM_OP_IMM) return false;
    return true;
}

// An instruction the next one is never reached from: a return, a jump through a register, a branch with no condition on it, a load that writes the pc.
bool never_falls_through(csh cs, const cs_insn& in) {
    const cs_arm& a = in.detail->arm;
    if (a.cc != ARM_CC_AL && a.cc != ARM_CC_INVALID) return false;
    if (in.id == ARM_INS_CBZ || in.id == ARM_INS_CBNZ) return false;
    if (cs_insn_group(cs, &in, ARM_GRP_CALL)) return false;
    if (cs_insn_group(cs, &in, ARM_GRP_JUMP)) return true;
    for (uint8_t k = 0; k < a.op_count; ++k)
        if (a.operands[k].type == ARM_OP_REG && a.operands[k].reg == ARM_REG_PC &&
            (a.operands[k].access & CS_AC_WRITE))
            return true;
    return false;
}

// What an assembler or a linker puts between functions, a halfword at a time: nop, mov r8, r8, zeros, and lld's trap.
bool is_padding(const std::vector<uint8_t>& v, std::size_t at) {
    const unsigned half = static_cast<unsigned>(v[at]) | (static_cast<unsigned>(v[at + 1]) << 8);
    return half == 0xBF00 || half == 0x46C0 || half == 0 || half == 0xD4D4;
}

// Reads PC as data: a literal load, an ADR, an ADD of PC. These are how ARM32 names an address, and whether one survives a move depends on where it points.
//
// The architectural value of PC is not the instruction's address. It is the address plus eight in ARM and plus four in Thumb, and for a literal load it is then rounded down to a word boundary. Getting that wrong by four is not a cosmetic error: the target decides whether a reference points inside the body, which decides whether the body may move, and a target computed four bytes high can place a reference that actually sits just below the body inside it. That accepts a body that must be refused.
//
// Anything that reads PC without a computable target returns true with no target, and the caller refuses it. That is deliberate: ADR and arithmetic on PC name addresses too, and a conservative refusal costs a body while a wrong answer costs a program.
bool reads_pc(const cs_insn& in, Mode mode, uint64_t& target, bool& have_target) {
    const cs_arm& a = in.detail->arm;
    have_target = false;
    bool uses = false;
    const uint64_t pc = in.address + (mode == Mode::Thumb ? 4u : 8u);
    // The two-byte Thumb adr. Every other form of it capstone gives as an add or a subtract with the pc among its operands; this one it gives as a register and a number, and says nowhere that the pc is read.
    if (in.id == ARM_INS_ADR) {
        for (uint8_t i = 0; i < a.op_count; ++i) {
            if (a.operands[i].type != ARM_OP_IMM) continue;
            target = (pc & ~uint64_t{3}) + static_cast<uint64_t>(int64_t{a.operands[i].imm});
            have_target = true;
        }
        return true;
    }
    for (uint8_t i = 0; i < a.op_count; ++i) {
        const cs_arm_op& op = a.operands[i];
        if (op.type == ARM_OP_REG && op.reg == ARM_REG_PC && (op.access & CS_AC_READ))
            uses = true;
        if (op.type == ARM_OP_MEM && op.mem.base == ARM_REG_PC) {
            uses = true;
            // Only a plain immediate displacement can be resolved here. A register index means the address is computed at run time and nothing static can say where it lands.
            if (op.mem.index != ARM_REG_INVALID) continue;
            target = (pc & ~uint64_t{3}) + static_cast<uint64_t>(static_cast<int64_t>(op.mem.disp));
            have_target = true;
        }
    }
    return uses;
}

// How many bytes a pc-relative load reads. The operand is the same for all of them, a pc and a displacement, so it is the instruction that says: a doubleword and a double are eight, and taking them for four leaves the second half of a constant looking like code. Anything not named here is taken for the widest.
uint64_t literal_width(const cs_insn& in) {
    const cs_arm& a = in.detail->arm;
    switch (in.id) {
        case ARM_INS_LDR: return 4;
        case ARM_INS_LDRH: case ARM_INS_LDRSH: return 2;
        case ARM_INS_LDRB: case ARM_INS_LDRSB: return 1;
        case ARM_INS_VLDR:
            return a.op_count && a.operands[0].type == ARM_OP_REG && a.operands[0].reg >= ARM_REG_S0 &&
                           a.operands[0].reg <= ARM_REG_S31 ? 4 : 8;
        default: return 8;
    }
}

// The register an add puts the pc on top of, or zero when it is not an add of the pc and one whole register. Which of the operands that is depends on the form: `add r3, pc` reads what it writes, `add r3, pc, r4` reads something else, and correcting whatever constant r3 was last loaded with would leave r4's as it was and spoil another. A shifted register is a constant this cannot put right by subtracting from it, and an add that writes the pc is a jump.
int pic_base(const cs_insn& in) {
    const cs_arm& a = in.detail->arm;
    if (in.id != ARM_INS_ADD || a.op_count < 2 || a.op_count > 3) return 0;
    if (a.operands[0].type != ARM_OP_REG || a.operands[0].reg == ARM_REG_PC) return 0;
    int other = 0, pcs = 0;
    for (uint8_t i = a.op_count == 2 ? 0 : 1; i < a.op_count; ++i) {
        const cs_arm_op& op = a.operands[i];
        if (op.type != ARM_OP_REG || op.shift.type != ARM_SFT_INVALID) return 0;
        if (op.reg == ARM_REG_PC) ++pcs;
        else other = op.reg;
    }
    return pcs == 1 ? other : 0;
}

// Puts one direct branch back together for a new address.
//
// keystone is asked for `<mnemonic> #<target>` assembled at `at`, and the answer is only accepted when it is exactly as many bytes as the instruction it replaces -- a narrow branch that grew into a wide one would run off the end of the slot and over whatever follows.
//
// Then it is disassembled again and the immediate compared against the target it was asked for. That second step is the one that matters: it does not trust that capstone's text and keystone's parser agree about syntax, about which encoding to pick, or about what PC means for this instruction. They nearly always do. When they do not, this returns false and the body is refused, which is the difference between an engine that is right and one that has been lucky.
bool reencode_branch(const Decoders& d, Mode mode, const cs_insn& in, uint64_t at,
                     uint64_t target, std::vector<uint8_t>& out) {
    ks_engine* ks = (mode == Mode::Thumb) ? d.ks_thumb : d.ks_arm;
    const csh cs = (mode == Mode::Thumb) ? d.thumb : d.arm;

    char text[64];
    const int written = std::snprintf(text, sizeof(text), "%s #0x%llx", in.mnemonic,
                                      static_cast<unsigned long long>(target));
    if (written <= 0 || static_cast<std::size_t>(written) >= sizeof(text)) return false;

    unsigned char* enc = nullptr;
    std::size_t len = 0, count = 0;
    if (ks_asm(ks, text, at, &enc, &len, &count) != KS_ERR_OK) return false;
    const bool right_size = (count == 1) && (len == in.size);
    if (!right_size) { ks_free(enc); return false; }

    // Read it back and insist it points where it was asked to.
    cs_insn* check = nullptr;
    const std::size_t n = cs_disasm(cs, enc, len, at, 0, &check);
    bool good = false;
    if (n == 1 && check[0].size == in.size && check[0].id == in.id) {
        const cs_arm& a = check[0].detail->arm;
        for (uint8_t k = 0; k < a.op_count; ++k) {
            if (a.operands[k].type != ARM_OP_IMM) continue;
            good = static_cast<uint64_t>(a.operands[k].imm) == target;
            break;
        }
    }
    if (n) cs_free(check, n);
    if (good) out.assign(enc, enc + len);
    ks_free(enc);
    return good;
}

} // namespace

const char* to_string(Mode m) noexcept {
    switch (m) {
        case Mode::Arm:   return "arm";
        case Mode::Thumb: return "thumb";
        case Mode::Unknown: break;
    }
    return "unknown";
}

const char* to_string(FixResult r) noexcept {
    switch (r) {
        case FixResult::Ok:             return "ok";
        case FixResult::Undecodable:    return "undecodable";
        case FixResult::IndirectBranch: return "indirect branch";
        case FixResult::PcRelative:     return "a literal outside the body that would not copy";
        case FixResult::PcUnresolved:   return "the pc read as a plain register";
        case FixResult::OutOfRange:     return "branch out of range from the new address";
        case FixResult::ModeUnknown:    return "instruction set not established";
    }
    return "unknown";
}

bool open_decoders(Decoders& d) {
    if (cs_open(CS_ARCH_ARM, CS_MODE_ARM, &d.arm) != CS_ERR_OK) { d.arm = 0; return false; }
    if (cs_open(CS_ARCH_ARM, CS_MODE_THUMB, &d.thumb) != CS_ERR_OK) {
        cs_close(&d.arm);
        d.arm = 0;
        d.thumb = 0;
        return false;
    }
    cs_option(d.arm, CS_OPT_DETAIL, CS_OPT_ON);
    cs_option(d.thumb, CS_OPT_DETAIL, CS_OPT_ON);
    if (ks_open(KS_ARCH_ARM, KS_MODE_ARM, &d.ks_arm) != KS_ERR_OK) { d.ks_arm = nullptr; }
    if (ks_open(KS_ARCH_ARM, KS_MODE_THUMB, &d.ks_thumb) != KS_ERR_OK) { d.ks_thumb = nullptr; }
    if (!d.ks_arm || !d.ks_thumb) { close_decoders(d); return false; }
    return true;
}

void close_decoders(Decoders& d) {
    if (d.arm) cs_close(&d.arm);
    if (d.thumb) cs_close(&d.thumb);
    if (d.ks_arm) ks_close(d.ks_arm);
    if (d.ks_thumb) ks_close(d.ks_thumb);
    d.arm = d.thumb = 0;
    d.ks_arm = d.ks_thumb = nullptr;
}

// True when a straight walk from the body's first byte reaches an instruction the one after it is never reached from.
//
// This is the evidence a clean decode does not give. A function in either instruction set returns, or branches away, somewhere inside its own extent; four bytes of a literal pool read as ARM do not.
bool reaches_an_exit(csh cs, const std::vector<uint8_t>& body, uint64_t addr) {
    cs_insn* insns = nullptr;
    const std::size_t n = cs_disasm(cs, body.data(), body.size(), addr, 0, &insns);
    bool found = false;
    for (std::size_t i = 0; i < n && !found; ++i) found = never_falls_through(cs, insns[i]);
    if (n) cs_free(insns, n);
    return found;
}

Mode decide_mode(const Decoders& d, const std::vector<uint8_t>& body, uint64_t addr,
                 Mode stated) {
    // A symbol that says so is believed, but still has to decode: a body .dynsym calls Thumb that does not read as Thumb is a body this engine has misidentified the extent of, not one to write a trampoline into.
    if (stated == Mode::Thumb)
        return decodes_cleanly(d.thumb, body, addr) ? Mode::Thumb : Mode::Unknown;
    if (stated == Mode::Arm)
        return decodes_cleanly(d.arm, body, addr) ? Mode::Arm : Mode::Unknown;

    const bool aligned = (addr % 4 == 0) && (body.size() % 4 == 0);
    const bool as_thumb = decodes_cleanly(d.thumb, body, addr);
    const bool as_arm = aligned && decodes_cleanly(d.arm, body, addr);
    if (as_thumb == as_arm) return Mode::Unknown;   // both, or neither: no answer

    // Which of them decodes to the end is not on its own an answer, because the test leans towards ARM. Thumb code keeps its constants in a pool at the end of the body, a pool is not Thumb, so the Thumb reading of an ordinary function stops short of the end and loses; meanwhile almost any four aligned bytes are some valid ARM instruction, conditions and all, so the ARM reading of that same Thumb body runs clean to the end and wins. On libpytorch_jni_lite.so armeabi-v7a that happened to 806 of the 40,192 bodies no symbol names, and one of them was moved as ARM with an ARM branch written over a Thumb function: anything calling it switched to ARM and ran the branch as Thumb.
    //
    // So the loser has to have failed for a reason, and where it failed says which. A reading that cannot get past the first few bytes has met the other set's instructions and lost outright; a reading that gets most of the way and then stops has met a pool at the end of a body that is very likely its own. Only the first of those is an answer, so the loser has to stop inside the first half of the body.
    //
    // Then a second reading, for the bytes that pass that: the winner has to show a way out of the body -- a return, a branch with no condition on it, a load into the pc -- wherever the loser shows one and it does not.
    //
    // The two together are what one of them alone could not do. The half rule keeps the bodies whose other reading decodes nothing, which is most of what moves and includes every entry point no symbol names; the way-out rule catches what the half rule lets through. On libpytorch_jni.so armeabi-v7a a Thumb body's ARM reading held an unconditional branch, so it did show a way out, and the Thumb reading stopping four bytes from the end is what says that reading means nothing.
    const std::size_t lost_extent = as_thumb ? (aligned ? decoded_extent(d.arm, body, addr) : 0)
                                             : decoded_extent(d.thumb, body, addr);
    if (lost_extent * 2 >= body.size()) return Mode::Unknown;

    const csh won = as_thumb ? d.thumb : d.arm;
    const csh lost = as_thumb ? d.arm : d.thumb;
    if (!reaches_an_exit(won, body, addr) && reaches_an_exit(lost, body, addr))
        return Mode::Unknown;
    return as_thumb ? Mode::Thumb : Mode::Arm;
}

// Puts one literal load back together so it reads a word at a new place.
//
// Same bargain as reencode_branch, and the same reason for the second step: keystone is asked for `ldr <rd>, [pc, #<disp>]` at the instruction's new address, the answer is accepted only at exactly the length it replaces, and then it is disassembled again and the address it actually computes is compared against the one it was asked for. A narrow Thumb literal load reaches 1020 bytes forward and a wide one 4095 either way, so the length test is what refuses a body whose pool copy landed out of reach instead of silently widening the instruction over the one after it.
bool reencode_literal_load(const Decoders& d, Mode mode, const cs_insn& in, uint64_t at,
                           uint64_t target, std::vector<uint8_t>& out) {
    ks_engine* ks = (mode == Mode::Thumb) ? d.ks_thumb : d.ks_arm;
    const csh cs = (mode == Mode::Thumb) ? d.thumb : d.arm;

    const cs_arm& a = in.detail->arm;
    if (a.op_count < 1 || a.operands[0].type != ARM_OP_REG) return false;
    const char* rd = cs_reg_name(cs, static_cast<unsigned>(a.operands[0].reg));
    if (!rd) return false;

    const uint64_t pc = (at + (mode == Mode::Thumb ? 4u : 8u)) & ~uint64_t{3};
    const int64_t disp = static_cast<int64_t>(target) - static_cast<int64_t>(pc);

    char text[64];
    const int written = std::snprintf(text, sizeof(text), "ldr %s, [pc, #%lld]", rd,
                                      static_cast<long long>(disp));
    if (written <= 0 || static_cast<std::size_t>(written) >= sizeof(text)) return false;

    unsigned char* enc = nullptr;
    std::size_t len = 0, count = 0;
    if (ks_asm(ks, text, at, &enc, &len, &count) != KS_ERR_OK) return false;
    if (count != 1 || len != in.size) { ks_free(enc); return false; }

    cs_insn* check = nullptr;
    const std::size_t n = cs_disasm(cs, enc, len, at, 0, &check);
    bool good = false;
    if (n == 1 && check[0].size == in.size && check[0].id == in.id) {
        uint64_t got = 0;
        bool have = false;
        if (reads_pc(check[0], mode, got, have) && have) good = got == target;
    }
    if (n) cs_free(check, n);
    if (good) out.assign(enc, enc + len);
    ks_free(enc);
    return good;
}

// Where a direct call or tail call from a body in this instruction set lands, and in which set it lands.
//
// BL and B keep the set they were fetched in; BLX with a label is there to change it. That is the processor's own rule, so a target it names is not a guess about the body that starts there -- it is how that body will be entered.
void calls_from(const Decoders& d, Mode mode, const std::vector<uint8_t>& body, uint64_t addr,
                std::vector<std::pair<uint64_t, Mode>>& out) {
    const csh cs = mode == Mode::Thumb ? d.thumb : d.arm;
    const Mode other = mode == Mode::Thumb ? Mode::Arm : Mode::Thumb;
    cs_insn* insns = nullptr;
    const std::size_t n = cs_disasm(cs, body.data(), body.size(), addr, 0, &insns);
    for (std::size_t i = 0; i < n; ++i) {
        if (insns[i].id != ARM_INS_BL && insns[i].id != ARM_INS_BLX && insns[i].id != ARM_INS_B)
            continue;
        const cs_arm& a = insns[i].detail->arm;
        for (uint8_t k = 0; k < a.op_count; ++k) {
            if (a.operands[k].type != ARM_OP_IMM) continue;
            out.emplace_back(static_cast<uint64_t>(a.operands[k].imm) & ~uint64_t{1},
                             insns[i].id == ARM_INS_BLX ? other : mode);
            break;
        }
    }
    if (n) cs_free(insns, n);
}

// Which instruction set each index entry's body is in.
//
// Three sources, in order of how much they are worth. A .dynsym function value carries the interworking bit, and that states the set outright; in a stripped C++ library it covers about a quarter of the entries. A direct call from a body whose set is already settled states the set of the body it reaches, and spreading that from the symbols to a fixed point covers about another fifth, with no entry ever reached two ways that disagree on a shipping library. What is left falls to decide_mode, which reads the bytes and is told nothing.
std::vector<Mode> settle_modes(const Decoders& d, const ElfWriter& w, const ArmExidxIndex& idx) {
    const std::vector<ExidxEntry>& entries = idx.entries();
    const std::size_t count = entries.size();
    std::vector<Mode> modes(count, Mode::Unknown);

    std::vector<std::vector<uint8_t>> bodies(count);
    std::vector<Mode> told(count, Mode::Unknown);
    std::unordered_map<uint64_t, std::size_t> by_start;
    by_start.reserve(count * 2);
    for (std::size_t i = 0; i < count; ++i) {
        const ExidxEntry& e = entries[i];
        if (!e.size || !w.in_primary_code(e.start, e.size)) continue;
        std::vector<uint8_t> body = w.read(e.start, e.size);
        if (body.size() != e.size) continue;
        bodies[i] = std::move(body);
        by_start.emplace(e.start, i);
        if (e.mode_known) told[i] = e.thumb ? Mode::Thumb : Mode::Arm;
    }

    // What a symbol states still has to decode as what it says, so the first round is already a filter and not a copy.
    for (std::size_t i = 0; i < count; ++i)
        if (!bodies[i].empty())
            modes[i] = decide_mode(d, bodies[i], entries[i].start, told[i]);

    // Then the calls. A body only speaks once its own set is settled, and only about an entry nothing has settled yet; two settled bodies that disagree about a third silence each other, and it is left to the bytes. Four rounds reach every body a shipping library puts within reach of its symbols -- the fifth found 728 of 72,254 on libpytorch_jni_lite.so armeabi-v7a and the numbers only fall -- and the bound is what keeps a cycle of mutual tail calls from spinning.
    std::vector<char> spoken(count, 0);
    std::vector<std::pair<uint64_t, Mode>> reached;
    for (int round = 0; round < 6; ++round) {
        reached.clear();
        for (std::size_t i = 0; i < count; ++i) {
            if (modes[i] == Mode::Unknown || spoken[i] || bodies[i].empty()) continue;
            spoken[i] = 1;
            calls_from(d, modes[i], bodies[i], entries[i].start, reached);
        }
        if (reached.empty()) break;

        std::vector<std::size_t> settled;
        for (const auto& [target, mode] : reached) {
            const auto it = by_start.find(target);
            if (it == by_start.end()) continue;
            const std::size_t j = it->second;
            if (modes[j] != Mode::Unknown || told[j] != Mode::Unknown) continue;
            told[j] = mode;
            settled.push_back(j);
        }
        // A second reader of the same entry that wants the other set takes the entry away from both of them.
        for (const auto& [target, mode] : reached) {
            const auto it = by_start.find(target);
            if (it == by_start.end()) continue;
            const std::size_t j = it->second;
            if (modes[j] == Mode::Unknown && told[j] != Mode::Unknown && told[j] != mode)
                told[j] = Mode::Unknown;
        }
        bool moved = false;
        for (const std::size_t j : settled) {
            if (modes[j] != Mode::Unknown || told[j] == Mode::Unknown) continue;
            modes[j] = decide_mode(d, bodies[j], entries[j].start, told[j]);
            moved = moved || modes[j] != Mode::Unknown;
        }
        if (!moved) break;
    }
    return modes;
}

Entrances::Entrances(const Decoders& d, const ElfWriter& w, const ArmExidxIndex& idx,
                     const std::vector<Mode>& modes) {
    uint64_t code_addr = 0;
    std::vector<uint8_t> code;
    if (!w.primary_code(code_addr, code)) return;

    // Restarted after every stop, which is the difference between scanning a section and scanning its first few instructions. A code section holds literal pools, label tables and bytes of the other instruction set, and cs_disasm stops dead at the first of them: run once over conscrypt's .text it returned 25 instructions out of two hundred kilobytes. A branch this scan does not see is a branch nothing downstream can know about.
    const auto read_as = [&](Mode mode, std::size_t from, std::size_t to) {
        const csh cs = mode == Mode::Thumb ? d.thumb : d.arm;
        const std::size_t step = mode == Mode::Thumb ? 2 : 4;
        for (std::size_t off = from; off + step <= to;) {
            cs_insn* all = nullptr;
            const std::size_t n = cs_disasm(cs, code.data() + off, to - off, code_addr + off, 0,
                                            &all);
            for (std::size_t i = 0; i < n; ++i) {
                if (!cs_insn_group(cs, &all[i], ARM_GRP_JUMP) &&
                    !cs_insn_group(cs, &all[i], ARM_GRP_CALL))
                    continue;
                const cs_arm& a = all[i].detail->arm;
                for (uint8_t k = 0; k < a.op_count; ++k) {
                    if (a.operands[k].type != ARM_OP_IMM) continue;
                    targets_.emplace_back(static_cast<uint64_t>(a.operands[k].imm),
                                          all[i].address);
                    break;
                }
            }
            std::size_t consumed = 0;
            if (n) {
                consumed = static_cast<std::size_t>(all[n - 1].address + all[n - 1].size -
                                                    (code_addr + off));
                cs_free(all, n);
            }
            // Past whatever decoded, then one step past the byte that stopped it.
            off += consumed + step;
        }
    };

    // A body whose set was settled is read in that set alone. Whatever no entry covers is read both ways: a PLT stub or any code the index does not describe can branch into a body, and a target missed there is a body moved out from under a live reference.
    std::vector<std::pair<std::size_t, std::size_t>> settled;
    std::size_t at = 0;
    for (const ExidxEntry& e : idx.entries()) {
        const Mode mode = modes[at++];
        if (mode == Mode::Unknown || e.start < code_addr) continue;
        const std::size_t from = static_cast<std::size_t>(e.start - code_addr);
        if (from >= code.size()) continue;
        const std::size_t to = std::min(code.size(), from + static_cast<std::size_t>(e.size));
        if (to <= from) continue;
        read_as(mode, from, to);
        settled.emplace_back(from, to);
    }
    std::sort(settled.begin(), settled.end());
    settled.emplace_back(code.size(), code.size());
    std::size_t gap = 0;
    for (const auto& [from, to] : settled) {
        if (from > gap) {
            read_as(Mode::Thumb, gap, from);
            read_as(Mode::Arm, gap, from);
        }
        gap = std::max(gap, to);
    }
    std::sort(targets_.begin(), targets_.end());
    targets_.erase(std::unique(targets_.begin(), targets_.end()), targets_.end());
}

bool Entrances::from_outside(uint64_t start, uint64_t size, uint64_t reach) const {
    auto it = std::lower_bound(targets_.begin(), targets_.end(),
                               std::make_pair(start + 1, uint64_t{0}));
    for (; it != targets_.end() && it->first < start + reach; ++it)
        if (it->second < start || it->second >= start + size) return true;
    return false;
}

bool Entrances::from_within(uint64_t start, uint64_t size, uint64_t at) const {
    auto it = std::lower_bound(targets_.begin(), targets_.end(), std::make_pair(at, start));
    return it != targets_.end() && it->first == at && it->second < start + size;
}

bool head_is_shared(const Decoders& d, const ArmExidxIndex& idx, const Entrances& in, Mode mode,
                    const std::vector<uint8_t>& body, uint64_t start, std::size_t jump) {
    if (in.from_outside(start, body.size(), jump)) return true;
    if (idx.names_a_function_inside(start, start + jump)) return true;

    const std::size_t head = std::min(jump, body.size());
    const csh cs = mode == Mode::Thumb ? d.thumb : d.arm;
    cs_insn* insn = nullptr;
    const std::size_t n = cs_disasm(cs, body.data(), head, start, 0, &insn);
    std::size_t left_at = head;
    for (std::size_t i = 0; i < n; ++i) {
        // Under an it block nothing here says whether the next instruction runs.
        if (insn[i].id == ARM_INS_IT) break;
        if (!never_falls_through(cs, insn[i])) continue;
        left_at = static_cast<std::size_t>(insn[i].address - start) + insn[i].size;
        break;
    }
    if (n) cs_free(insn, n);

    for (std::size_t at = left_at; at + 2 <= head; at += 2) {
        // A loop whose test is at the bottom opens with a branch to it, and the bytes after that branch are the loop's own.
        if (in.from_within(start, body.size(), start + at)) return false;
        if (!is_padding(body, at)) return true;
    }
    return false;
}

namespace {

// How many of the instructions after an it take their condition from it: one for each letter of the mnemonic past the first two, and one more.
int covered_by_it(const cs_insn& in) { return in.id == ARM_INS_IT ? static_cast<int>(std::strlen(in.mnemonic)) - 1 : 0; }

// Whether the body can run an instruction that reading it straight through did not come across, and that a move would break.
//
// A constant pool in the middle of a body is read along with the code. When its last halfword is the first half of a longer instruction, that instruction takes the first half of the code behind the pool with it, and the reading is out of step until the lengths happen to agree again. The code in between is only known for code because something branches to it, so the body is followed from its first instruction the way the processor goes. Most of what turns up means the same wherever it sits, and is copied with everything else; an instruction that reaches anything through the pc had to be put right and was never looked at.
bool steps_over_a_reference(csh cs, Mode mode, const std::vector<uint8_t>& body, uint64_t start, const cs_insn* insns,
                            std::size_t n, const std::vector<uint64_t>& targets) {
    const auto was_read = [&](uint64_t at) {
        const cs_insn* const past = insns + n;
        const cs_insn* const it = std::lower_bound(insns, past, at, [](const cs_insn& in, uint64_t a) { return in.address < a; });
        return it != past && it->address == at;
    };
    if (std::all_of(targets.begin(), targets.end(), was_read)) return false;     // nearly every body there is

    std::set<uint64_t> seen;
    std::vector<uint64_t> todo{start};
    bool found = false;
    while (!todo.empty() && !found) {
        uint64_t at = todo.back();
        todo.pop_back();
        int covered = 0;
        while (!found && at < start + body.size() && seen.insert(at).second) {
            cs_insn* one = nullptr;
            const std::size_t off = static_cast<std::size_t>(at - start);
            if (!cs_disasm(cs, body.data() + off, body.size() - off, at, 1, &one)) break;
            const bool missed = !was_read(at);
            uint64_t target = 0;
            bool have_target = false;
            found = missed && reads_pc(*one, mode, target, have_target);
            const cs_arm& a = one->detail->arm;
            if (cs_insn_group(cs, one, ARM_GRP_JUMP) || cs_insn_group(cs, one, ARM_GRP_CALL))
                for (uint8_t k = 0; k < a.op_count; ++k) {
                    if (a.operands[k].type != ARM_OP_IMM) continue;
                    target = static_cast<uint64_t>(a.operands[k].imm);
                    if (target >= start && target < start + body.size()) todo.push_back(target);
                    else if (missed) found = true;
                }
            const bool ends = !covered && never_falls_through(cs, *one);
            covered = covered ? covered - 1 : covered_by_it(*one);
            at += one->size;
            cs_free(one, 1);
            if (ends) break;
        }
    }
    return found;
}

} // namespace

std::size_t padding_after(const Decoders& d, Mode mode, const std::vector<uint8_t>& body,
                          uint64_t start) {
    // ARM code is padded a word at a time and has to be cut there.
    const std::size_t step = mode == Mode::Thumb ? 2 : 4;
    std::size_t end = body.size() - body.size() % step;
    if (end != body.size()) return 0;
    const auto padded = [&](std::size_t at) {
        return is_padding(body, at) && (step == 2 || is_padding(body, at + 2));
    };
    while (end > step && padded(end - step)) end -= step;
    if (end == body.size()) return 0;

    // Only what follows an instruction that has already left. Zeros after anything else are a literal pool, or instructions.
    const csh cs = mode == Mode::Thumb ? d.thumb : d.arm;
    cs_insn* insn = nullptr;
    const std::size_t n = cs_disasm(cs, body.data(), end, start, 0, &insn);
    if (!n) return 0;
    const cs_insn& last = insn[n - 1];
    const bool left = last.address + last.size == start + end && never_falls_through(cs, last) &&
                      (n < 2 || insn[n - 2].id != ARM_INS_IT);
    cs_free(insn, n);
    return left ? body.size() - end : 0;
}

FixResult fix_body(const Decoders& d, const ElfWriter& w, Mode mode,
                   std::vector<uint8_t>& body, uint64_t old_addr, uint64_t new_addr) {
    if (mode == Mode::Unknown) return FixResult::ModeUnknown;
    const csh cs = (mode == Mode::Thumb) ? d.thumb : d.arm;

    cs_insn* insns = nullptr;
    const std::size_t n = cs_disasm(cs, body.data(), body.size(), old_addr, 0, &insns);
    if (n == 0) return FixResult::Undecodable;
    const uint64_t end = insns[n - 1].address + insns[n - 1].size;
    if (end != old_addr + body.size()) { cs_free(insns, n); return FixResult::Undecodable; }

    const uint64_t lo = old_addr, hi = old_addr + body.size();
    FixResult result = FixResult::Ok;
    // A literal this body reads from a pool outside itself, and which instruction read it. The pool is shared between the functions the compiler emitted around it, so the body cannot take it along; a copy of the word goes on the end of the body instead and the load is pointed at that. Collected first and appended once, because two loads of the same constant should not get two copies, and because nothing may be appended until the body is known to be worth moving at all.
    std::vector<std::pair<std::size_t, uint64_t>> loads;   // instruction index, target
    // Where this body reads its own words. A constant pool is data, but a pool word is four bytes that may decode as a perfectly good instruction -- 0x474e4c43, four bytes of a string in libsqlcipher, reads in Thumb as `ldr r4, [pc, #0x10c]` -- and cs_disasm walks straight through it. Nothing can tell code from data here, so the rule is narrower and provable: a byte some instruction in this body loads as a literal is never written to. Re-encoding one is how a copy of that string came out with its first byte replaced.
    struct OwnRead { uint64_t at, width; std::size_t by; };
    std::vector<OwnRead> own_literals;
    std::vector<std::pair<std::size_t, uint64_t>> named;   // every two-byte adr, and the address it names
    // Patches are gathered and applied at the end, because a patch site can only be checked against that set once the whole body has been read.
    std::vector<std::pair<std::size_t, uint64_t>> branch_patches;

    // The PIC pair. ARM has no adrp, so a compiler reaches anything outside the function by loading a constant and adding the pc to it: `ldr r3, .LC0` then `add r3, pc`. The constant is an offset measured from that add, so it stays right only while the add stays put, and moving the body by delta makes every such address wrong by delta.
    //
    // It is repaired by changing the constant rather than the code: the body gets its own copy of the word holding `V - delta`, and the add is left exactly as it was. What that needs is certainty about which load fed which add, so each literal is classified by how its value is used, and a word wanted both as a PIC base and as a plain constant is refused rather than guessed at.
    constexpr std::size_t kNoDef = static_cast<std::size_t>(-1);
    std::vector<std::size_t> def_of(ARM_REG_ENDING, kNoDef);   // register -> the literal load that last wrote it
    // capstone numbers registers in a signed enum, and a register it does not know is not a register this can track.
    const auto slot = [](int reg) -> std::size_t {
        return (reg > 0 && reg < ARM_REG_ENDING) ? static_cast<std::size_t>(reg)
                                                 : static_cast<std::size_t>(0);
    };
    std::vector<uint64_t> lit_target(n, 0);
    std::vector<bool> lit_pic(n, false), lit_plain(n, false);
    std::vector<std::pair<std::size_t, std::size_t>> pic_pairs;   // a literal load, and an add that consumes it
    std::vector<uint64_t> inner_branch_targets;
    // How many instructions an IT still covers.
    int it_left = 0;

    for (std::size_t i = 0; i < n && result == FixResult::Ok; ++i) {
        const cs_insn& in = insns[i];
        const bool in_it_block = it_left > 0;
        if (it_left) --it_left;
        if (in.id == ARM_INS_IT) it_left = covered_by_it(in);
        // Returns are let through. POP {..., PC} and BX LR both jump to an address the caller put there, and a move does not touch it; is_indirect_transfer knows the second of those, and capstone never calls the first a branch.
        if (is_indirect_transfer(cs, in)) { result = FixResult::IndirectBranch; break; }

        cs_regs reads{}, writes{};
        uint8_t n_read = 0, n_write = 0;
        if (cs_regs_access(cs, &in, reads, &n_read, writes, &n_write) != CS_ERR_OK) {
            result = FixResult::Undecodable;
            break;
        }

        uint64_t pc_target = 0;
        bool have_target = false;
        bool is_pic_add = false;
        if (reads_pc(in, mode, pc_target, have_target)) {
            // Inside its own body, a PC-relative reference keeps its meaning because the distance did not change.
            if (!have_target) {
                // PC read as a plain register. The one shape that can be put right is the second half of the PIC pair: an add whose other input came from a literal load in this same body, where correcting the constant corrects the address. Anything else -- the pc read into an arithmetic chain, a pc-relative address this cannot follow -- is refused.
                const int base = in_it_block ? 0 : pic_base(in);
                if (base) {
                    const std::size_t def = def_of[slot(base)];
                    if (def != kNoDef) {
                        lit_pic[def] = true;
                        pic_pairs.emplace_back(def, i);
                        is_pic_add = true;
                    }
                }
                if (!is_pic_add) { result = FixResult::PcUnresolved; break; }
            }
            const bool names_only = in.id == ARM_INS_ADR;
            const uint64_t width = names_only ? 0 : literal_width(in);
            // All of it or none: a constant that begins on the last bytes of the body and ends past them is not one the body can take along.
            const bool inside = have_target && span_inside(pc_target, width, lo, hi - lo);
            if (have_target && names_only) named.emplace_back(i, pc_target);
            else if (inside) own_literals.push_back({pc_target, width, i});
            if (have_target && !names_only && !inside) {
                // Outside. A plain word load can be given a copy of that word; anything else -- a halfword or byte load, a doubleword, a VFP load, or a load whose condition comes from an IT -- is refused rather than guessed at.
                if (in.id != ARM_INS_LDR || in_it_block) {
                    result = FixResult::PcRelative;
                    break;
                }
                loads.emplace_back(i, pc_target);
            }
        }

        // Every other read of a register a literal load wrote is a plain use of that constant, and a constant wanted plain cannot also be shifted for a PIC add.
        if (!is_pic_add)
            for (uint8_t k = 0; k < n_read; ++k) {
                const std::size_t def = def_of[reads[k]];
                if (def != kNoDef) lit_plain[def] = true;
            }

        const bool this_is_a_literal_load =
            have_target && in.id == ARM_INS_LDR && !in_it_block &&
            in.detail->arm.op_count >= 1 && in.detail->arm.operands[0].type == ARM_OP_REG;
        for (uint8_t k = 0; k < n_write; ++k) def_of[writes[k]] = kNoDef;
        if (this_is_a_literal_load) {
            lit_target[i] = pc_target;
            def_of[slot(in.detail->arm.operands[0].reg)] = i;
        }

        // A direct branch that leaves the body is written again for the new address.
        //
        // The immediate in a B or a BL is relative to PC, so the same bytes at a new address name a different place: the old target plus the distance moved. An earlier version of this checked that the new address could still reach the old target and then copied the bytes anyway -- a check that proves the branch could be re-encoded and does not re-encode it. On busybox built for armhf that moved a body whose BL then landed about 790 KB from the function it meant to call, and the program segfaulted on everything except `echo`. Structural verification passed on that image, which is exactly what structural verification is worth on its own.
        //
        // A branch that stays inside the body is left alone: the whole body moves as one piece, so the distance between the two ends of it did not change.
        if (cs_insn_group(cs, &in, ARM_GRP_JUMP) || cs_insn_group(cs, &in, ARM_GRP_CALL)) {
            const cs_arm& a = in.detail->arm;
            for (uint8_t k = 0; k < a.op_count; ++k) {
                if (a.operands[k].type != ARM_OP_IMM) continue;
                const uint64_t target = static_cast<uint64_t>(a.operands[k].imm);
                if (target >= lo && target < hi) {
                    inner_branch_targets.push_back(target);
                    break;                                   // stays inside, moves with it
                }
                // A conditional branch inside an IT block takes its condition from the IT, and writing it again from capstone's text would re-encode it as a standalone conditional. The whole body is refused rather than work out which branches are covered.
                if (in_it_block) { result = FixResult::OutOfRange; break; }
                branch_patches.emplace_back(i, target);
                break;
            }
        }
    }

    if (result == FixResult::Ok && steps_over_a_reference(cs, mode, body, old_addr, insns, n, inner_branch_targets))
        result = FixResult::Undecodable;

    // Whether these are bytes this body reads as a literal, however many of them the load takes. No patch may land on one.
    const auto is_literal = [&](const cs_insn& in) {
        for (const OwnRead& r : own_literals)
            if (in.address < r.at + r.width && r.at < in.address + in.size) return true;
        return false;
    };
    // An address handed to an instruction this cannot follow. Outside the body it would go on being computed from where the body is, and there is nothing in two bytes to correct. Inside, it moves with the body, but how much is read through it is not written anywhere, so past it no branch can be told from data and none is rewritten. Four bytes of a constant can look like an adr as well as anything else, and those are neither.
    uint64_t named_from = hi;
    for (const auto& [idx, target] : named) {
        if (result != FixResult::Ok) break;
        if (is_literal(insns[idx])) continue;
        if (target < lo || target >= hi) result = FixResult::PcRelative;
        else named_from = std::min(named_from, target);
    }
    const auto writes_into_data = [&](const cs_insn& in) {
        return in.address + in.size > named_from || is_literal(in);
    };
    for (const auto& [idx, target] : branch_patches) {
        if (result != FixResult::Ok) break;
        const cs_insn& in = insns[idx];
        std::vector<uint8_t> patch;
        if (writes_into_data(in) ||
            !reencode_branch(d, mode, in, in.address - old_addr + new_addr, target, patch)) {
            result = FixResult::OutOfRange;
            break;
        }
        std::copy(patch.begin(), patch.end(),
                  body.begin() + static_cast<std::ptrdiff_t>(in.address - old_addr));
    }

    const uint32_t delta = static_cast<uint32_t>(new_addr - old_addr);

    // A constant feeding an add of the pc has to move with the body; the same constant wanted plain must not. One load cannot serve both, and neither can one in-body word read by two loads that disagree.
    for (const auto& [load, add] : pic_pairs) {
        if (result != FixResult::Ok) break;
        if (lit_plain[load]) { result = FixResult::PcUnresolved; break; }
        // The add has to follow the load with nothing branching in between it, or the register may hold something else by the time it runs.
        const uint64_t from = insns[load].address, to = insns[add].address;
        if (to <= from) { result = FixResult::PcUnresolved; break; }
        for (const uint64_t t : inner_branch_targets)
            if (t > from && t <= to) { result = FixResult::PcUnresolved; break; }
    }
    // And a word that is corrected where it lies belongs to loads that feed an add and to nothing else, whatever width the other reads it at.
    for (const auto& [load, add] : pic_pairs) {
        const uint64_t word = lit_target[load];
        if (result != FixResult::Ok) break;
        if (!span_inside(word, 4, lo, hi - lo)) continue;
        for (const OwnRead& r : own_literals) {
            const bool same_use = lit_pic[r.by] && lit_target[r.by] == word;
            if (!same_use && word < r.at + r.width && r.at < word + 4) {
                result = FixResult::PcUnresolved;
                break;
            }
        }
    }

    // What the pair computes decides whether its constant moves at all. The offset is measured from the add, so an address inside this same body keeps its meaning -- both ends travel together and the distance between them does not change -- while an address outside does not travel, and the constant has to come back by delta to still name it. Subtracting unconditionally would break every local jump of this shape.
    //
    // One constant may serve several adds, from one load of it or from more, and it is corrected once. That is right for all of them only when all of their addresses move or none does. A constant from outside is copied for each load, so there it is only the adds under one load that have to agree.
    std::map<std::pair<uint64_t, std::size_t>, uint32_t> adjustment;   // where a constant was, for which load -> how much comes off it
    constexpr std::size_t kEveryLoad = kNoDef;
    for (const auto& [load, add] : pic_pairs) {
        if (result != FixResult::Ok) break;
        const uint64_t word = lit_target[load];
        const std::vector<uint8_t> value = w.read(word, 4);
        if (value.size() != 4) { result = FixResult::PcRelative; break; }
        const uint64_t add_pc = insns[add].address + (mode == Mode::Thumb ? 4u : 8u);
        const uint64_t computed = (rd32le(value, 0) + add_pc) & 0xFFFFFFFFu;
        const uint32_t off = (computed >= lo && computed < hi) ? 0u : delta;
        const std::size_t whose = span_inside(word, 4, lo, hi - lo) ? kEveryLoad : load;
        if (adjustment.try_emplace({word, whose}, off).first->second != off)
            result = FixResult::PcUnresolved;
    }

    // A PIC base the body already carries is corrected where it lies: the word travels with the body, so at most its value is wrong.
    if (result == FixResult::Ok)
        for (const auto& [constant, off] : adjustment) {
            if (constant.second != kEveryLoad) continue;
            const std::size_t at = static_cast<std::size_t>(constant.first - old_addr);
            put32(body, at, rd32le(body, at) - off);
        }

    // The pool copies go on last. After the loop, so that a body refused for any other reason never grows; past the final instruction, so that nothing executable is displaced. Each load gets its own copy rather than sharing one, because two loads of the same address may want it two different ways and a copy each costs four bytes.
    if (result == FixResult::Ok && !loads.empty()) {
        body.resize((body.size() + 3) & ~std::size_t{3}, 0);
        for (const auto& [idx, target] : loads) {
            const std::vector<uint8_t> word = w.read(target, 4);
            const cs_insn& in = insns[idx];
            if (word.size() != 4 || writes_into_data(in)) {
                result = FixResult::PcRelative;
                break;
            }
            const uint64_t to = new_addr + body.size();
            const std::size_t at = body.size();
            body.insert(body.end(), word.begin(), word.end());
            if (lit_pic[idx]) {
                put32(body, at, rd32le(body, at) - adjustment.at({target, idx}));
            }
            std::vector<uint8_t> patch;
            if (!reencode_literal_load(d, mode, in, in.address - old_addr + new_addr,
                                       to, patch)) {
                result = FixResult::PcRelative;
                break;
            }
            std::copy(patch.begin(), patch.end(),
                      body.begin() + static_cast<std::ptrdiff_t>(in.address - old_addr));
        }
    }

    cs_free(insns, n);
    // Every byte is as it was except inside a branch that had to leave the body, and that branch has been re-encoded and read back. Everything else that would have needed rewriting was refused above, which is the bargain this engine makes on a machine whose constants live inside its functions.
    //
    // A body refused partway through is left partly patched. The caller throws it away and reads the original bytes again for the next one, so nothing partly repaired is ever written.
    return result;
}


bool trampoline(uint64_t at, uint64_t to, Mode mode, std::vector<uint8_t>& out) {
    if (mode == Mode::Unknown) return false;
    if (at % 4 != 0) return false;
    // The short form first: a branch that reaches needs no literal and no scratch register, and it keeps the instruction set it is already in, which is the set the body is in. It is also what nearly every body gets -- the appended region sits a few megabytes past the original code, and these branches span sixteen and thirty-two.
    if (mode == Mode::Thumb) {
        // B.W reaches an even address and stays in Thumb, so the destination's interworking bit is not encoded, it is implied.
        const int64_t off = static_cast<int64_t>(to & ~uint64_t{1}) -
                            (static_cast<int64_t>(at) + 4);
        if (off >= -0x1000000 && off < 0x1000000 && (off % 2) == 0) {
            // T4: the same split immediate as BL, with bit 12 of the second halfword set and bit 14 clear. J1 and J2 are stored inverted against the sign, so a short forward branch encodes as 1 and sign extension still works.
            const uint32_t u = static_cast<uint32_t>(off);
            const uint32_t s_bit = (u >> 24) & 1;
            const uint32_t i1 = (u >> 23) & 1, i2 = (u >> 22) & 1;
            const uint32_t j1 = (~i1 ^ s_bit) & 1, j2 = (~i2 ^ s_bit) & 1;
            out.assign(short_trampoline_size(), 0);
            put16(out, 0, static_cast<uint16_t>(0xF000u | (s_bit << 10) |
                                                ((u >> 12) & 0x3FF)));
            put16(out, 2, static_cast<uint16_t>(0x9000u | (j1 << 13) | (j2 << 11) |
                                                ((u >> 1) & 0x7FF)));
            return true;
        }
    } else {
        const int64_t rel = static_cast<int64_t>(to) - (static_cast<int64_t>(at) + 8);
        if (rel >= -0x2000000 && rel < 0x2000000 && (rel % 4) == 0) {
            out.assign(short_trampoline_size(), 0);
            put32(out, 0,
                  0xEA000000u | ((static_cast<uint32_t>(rel) >> 2) & 0x00FFFFFFu));
            return true;
        }
    }

    out.assign(trampoline_size(), 0);
    if (mode == Mode::Thumb) {
        // LDR.W IP, [PC, #4] -- the literal load's PC is Align(at + 4, 4), which is at + 4 because `at` is word-aligned, so the word read is the one at at + 8.
        out[0] = 0xDF; out[1] = 0xF8; out[2] = 0x04; out[3] = 0xC0;
        // ADD IP, PC -- this instruction sits at at + 4, and PC reads as its address plus four, so IP becomes at + 8 plus the literal.
        out[4] = 0xFC; out[5] = 0x44;
        // BX IP.
        out[6] = 0x60; out[7] = 0x47;
        // Bit 0 set so BX stays in Thumb. IP is the intra-procedure scratch register: AAPCS lets a veneer destroy it, which is exactly what this is.
        put32(out, 8, static_cast<uint32_t>((to | 1u) - (at + 8)));
    } else {
        put32(out, 0, 0xE59FC000u);                      // LDR IP, [PC, #0]  -> the word at at + 8
        put32(out, 4, 0xE08FF00Cu);                      // ADD PC, PC, IP    -> PC reads as at + 12
        put32(out, 8, static_cast<uint32_t>(to - (at + 12)));
    }
    return true;
}

std::size_t trampoline_size_for(uint64_t at, uint64_t to, Mode mode) noexcept {
    std::vector<uint8_t> probe;
    if (!trampoline(at, to, mode, probe)) return trampoline_size();
    return probe.size();
}

bool rebuild_exidx(ElfWriter& w, const ArmExidxIndex& idx,
                   const std::vector<MovedBody>& moved) {
    if (!idx.table_size()) return false;

    // Appended in address order, which keeps the rebuilt table sorted: every new address is above every address the image already had.
    std::vector<MovedBody> tail = moved;
    std::sort(tail.begin(), tail.end(),
              [](const MovedBody& a, const MovedBody& b) { return a.new_start < b.new_start; });

    const std::size_t count = idx.entries().size() + tail.size();
    const uint64_t table_va = w.next_section_vaddr(4);

    std::vector<uint8_t> table;
    table.reserve(count * 8);

    // prel31 from the word about to be written, or false when the distance does not fit in thirty-one bits. Masked down to them without asking, an address a gigabyte away becomes one two gigabytes from where it was, and the unwinder looks for the function there.
    const auto prel31 = [&](uint64_t to) {
        const int64_t off = static_cast<int64_t>(to) - static_cast<int64_t>(table_va + table.size());
        if (off < -(int64_t{1} << 30) || off >= (int64_t{1} << 30)) return false;
        append32(table, static_cast<uint32_t>(off) & 0x7FFFFFFFu);
        return true;
    };
    const auto emit = [&](uint64_t func, uint32_t word1, uint64_t extab) {
        if (!prel31(func)) return false;
        if (extab) return prel31(extab);
        append32(table, word1);
        return true;
    };

    for (const ExidxEntry& e : idx.entries()) {
        // Every original entry is emitted unchanged, the ones whose body moved included. A moved body leaves its own instructions behind, all but the few bytes the jump occupies, and something may still branch into them: the rules describe the frame those instructions run with, and they ran with it before any copy was made. Writing EXIDX_CANTUNWIND over a vacated range instead -- on the grounds that a jump establishes no frame -- throws the rules away for every byte past the jump, and nothing can unwind out of a jump anyway, because it calls nothing.
        if (!emit(e.start, e.word1, e.extab_vaddr)) return false;
    }
    for (const MovedBody& m : tail) {
        if (!emit(m.new_start, m.entry->word1, m.entry->extab_vaddr)) return false;
    }

    const uint64_t placed = w.add_section(".ARM.exidx.0", table, /*executable=*/false);
    if (placed != table_va) return false;
    return w.retarget_arm_exidx(table_va, table.size());
}

} // namespace arm32
} // namespace ObfuGuard

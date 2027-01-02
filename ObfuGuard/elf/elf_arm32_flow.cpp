// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm32_flow.h"

#include <algorithm>
#include <cstring>
#include <set>

#include "elf_writer.h"

namespace ObfuGuard::arm32 {
namespace {

constexpr unsigned kPc = 15;

// Capstone's register numbers are in no order; these are the machine's.
unsigned number_of(unsigned reg) noexcept {
    if (reg >= ARM_REG_R0 && reg <= ARM_REG_R12) return reg - ARM_REG_R0;
    if (reg == ARM_REG_SP) return 13;
    if (reg == ARM_REG_LR) return kLr;
    if (reg == ARM_REG_PC) return kPc;
    return 255;
}

unsigned condition_of(const cs_insn& in) noexcept {
    const arm_cc cc = in.detail->arm.cc;
    return cc == ARM_CC_INVALID || cc == ARM_CC_AL ? 14 : static_cast<unsigned>(cc) - static_cast<unsigned>(ARM_CC_EQ);
}

bool names_register(const cs_arm_op& op, unsigned reg) noexcept {
    switch (op.type) {
    case ARM_OP_REG:
        return number_of(static_cast<unsigned>(op.reg)) == reg ||
               (op.shift.type >= ARM_SFT_ASR_REG && op.shift.type <= ARM_SFT_RRX_REG && number_of(op.shift.value) == reg);
    case ARM_OP_MEM:
        return number_of(static_cast<unsigned>(op.mem.base)) == reg || number_of(static_cast<unsigned>(op.mem.index)) == reg;
    default:
        return false;
    }
}

// The long multiplies that add to what is already there. Capstone gives the pair they add to as written and not as read.
bool adds_to_its_result(const cs_insn& in) noexcept {
    return std::strncmp(in.mnemonic, "umlal", 5) == 0 || std::strncmp(in.mnemonic, "umaal", 5) == 0 || std::strncmp(in.mnemonic, "smlal", 5) == 0 || std::strncmp(in.mnemonic, "smlsl", 5) == 0;
}

// Anything not said to be written only is read. Capstone leaves the last operand of a few instructions without saying either.
bool reads(const cs_insn& in, unsigned reg) noexcept {
    const cs_arm& a = in.detail->arm;
    for (uint8_t k = 0; k < a.op_count; ++k) {
        const cs_arm_op& op = a.operands[k];
        if (!names_register(op, reg)) continue;
        if (op.type != ARM_OP_REG || number_of(static_cast<unsigned>(op.reg)) != reg || op.access != CS_AC_WRITE || adds_to_its_result(in)) return true;
    }
    return false;
}

bool writes(const cs_insn& in, unsigned reg) noexcept {
    const cs_arm& a = in.detail->arm;
    return std::any_of(a.operands, a.operands + a.op_count, [&](const cs_arm_op& op) {
        return op.type == ARM_OP_REG && number_of(static_cast<unsigned>(op.reg)) == reg && (op.access & CS_AC_WRITE);
    });
}

bool reads_flags(const cs_insn& in) noexcept {
    if (condition_of(in) != 14) return true;
    const char* const m = in.mnemonic;
    for (const char* const with : {"adc", "sbc", "rsc", "rrx", "mrs", "vsel", "sel"})
        if (std::strncmp(m, with, std::strlen(with)) == 0) return true;
    const cs_arm& a = in.detail->arm;
    return std::any_of(a.operands, a.operands + a.op_count, [](const cs_arm_op& op) { return op.type == ARM_OP_REG && op.shift.type == ARM_SFT_RRX; });
}

bool sets_flags(const cs_insn& in) noexcept {
    for (const char* const only : {"cmp", "cmn", "tst", "teq"})
        if (std::strncmp(in.mnemonic, only, 3) == 0) return true;
    return in.detail->arm.update_flags || (std::strncmp(in.mnemonic, "vmrs", 4) == 0 && std::strstr(in.op_str, "apsr") != nullptr);
}

constexpr uint32_t number_in(uint32_t w) noexcept { return (w >> 10 & 1) << 11 | (w >> 28 & 7) << 8 | (w >> 16 & 0xFF); }

uint64_t immediate(const cs_insn& in) noexcept {
    const cs_arm& a = in.detail->arm;
    for (uint8_t k = 0; k < a.op_count; ++k)
        if (a.operands[k].type == ARM_OP_IMM) return static_cast<uint32_t>(a.operands[k].imm);
    return 0;
}

uint64_t moved(uint64_t from, bool up, uint32_t by) noexcept { return static_cast<uint32_t>(up ? from + by : from - by); }

// What a Thumb instruction has to do with the pc, by its bits. False when it is none of the forms that can be written again.
bool describe_thumb(Insn& i) noexcept {
    const uint32_t w = i.word, first = w & 0xFFFF, second = w >> 16;
    const uint64_t at = i.in->address, pc = (at + 4) & ~uint64_t{3};
    const auto literal = [&](uint64_t from, uint8_t width) {
        i.carry = Carry::Literal;
        i.names = from;
        i.width = width;
        return true;
    };
    const auto address = [&](unsigned rd, uint64_t of) {
        i.carry = Carry::Address;
        i.rd = rd;
        i.names = of;
        return rd < 13 || rd == kLr;
    };
    if (i.in->size == 2) {
        if ((first & 0xF800) == 0x4800) return literal(pc + (first & 0xFF) * 4, 4);
        if ((first & 0xF800) == 0xA000) return address(first >> 8 & 7, pc + (first & 0xFF) * 4);
        const unsigned rd = (first & 7) | (first >> 4 & 8);
        if ((first & 0xFF78) == 0x4678 && rd != kLr) return address(rd, at + 4);
        if ((first & 0xFF78) == 0x4478 && rd < 13) {
            i.carry = Carry::PcSum;
            i.rd = rd;
            return true;
        }
        return false;
    }
    const bool up = first >> 7 & 1;
    if ((first & 0xFBFF) == 0xF20F && !(second & 0x8000)) return address(second >> 8 & 15, pc + number_in(w));
    if ((first & 0xFBFF) == 0xF2AF && !(second & 0x8000)) return address(second >> 8 & 15, pc - number_in(w));
    if ((first & 0xFE1F) == 0xF81F && (first >> 5 & 3) != 3 && second >> 12 != kPc) return literal(moved(pc, up, second & 0xFFF), static_cast<uint8_t>(1u << (first >> 5 & 3)));
    if ((first & 0xFF7F) == 0xE95F) return literal(moved(pc, up, (second & 0xFF) * 4), 8);
    if ((first & 0xFF3F) == 0xED1F && (second & 0x0E00) == 0x0A00) return literal(moved(pc, up, (second & 0xFF) * 4), second & 0x0100 ? 8 : 4);
    return false;
}

bool describe_arm(Insn& i) noexcept {
    const uint32_t w = i.word;
    const uint64_t pc = i.in->address + 8;
    const unsigned rd = w >> 12 & 15, rn = w >> 16 & 15, rm = w & 15;
    const bool up = w >> 23 & 1;
    if (w >> 28 == 15) return false;
    const auto literal = [&](uint32_t by, uint8_t width) {
        i.carry = Carry::Literal;
        i.names = moved(pc, up, by);
        i.width = width;
        return true;
    };
    const auto address = [&](uint64_t of) {
        i.carry = Carry::Address;
        i.rd = rd;
        i.names = of;
        return rd < 13;
    };
    if ((w & 0x0F3F0000) == 0x051F0000) return rd != kPc && literal(w & 0xFFF, w >> 22 & 1 ? 1 : 4);
    if ((w & 0x0F6F0090) == 0x014F0090) {
        constexpr uint8_t loaded[] = {0, 2, 1, 2};
        const unsigned kind = w >> 5 & 3;
        const uint8_t width = w >> 20 & 1 ? loaded[kind] : kind == 2 ? 8 : 0;
        return width && literal((w >> 4 & 0xF0) | (w & 15), width);
    }
    if ((w & 0x0F3F0E00) == 0x0D1F0A00) return literal((w & 0xFF) * 4, w & 0x0100 ? 8 : 4);
    const unsigned turn = (w >> 8 & 15) * 2;
    const uint32_t number = turn ? ((w & 0xFF) >> turn | (w & 0xFF) << (32 - turn)) : w & 0xFF;
    if ((w & 0x0FFF0000) == 0x028F0000) return address(pc + number);
    if ((w & 0x0FFF0000) == 0x024F0000) return address(pc - number);
    if ((w & 0x0FFF0FFF) == 0x01A0000F) return address(pc);
    if (((w & 0x0FFF0010) == 0x008F0000 && rm != kPc) || ((w & 0x0FF00FFF) == 0x0080000F && rn != kPc)) {
        i.carry = Carry::PcSum;
        i.rd = rd;
        return rd < 13;
    }
    if ((w & 0x0FBF0010) == 0x079F0000 && rm != kPc) {
        i.carry = Carry::PcLoad;
        i.rd = rd;
        return rd < 13;
    }
    return false;
}

bool is_table(const Insn& i, Mode mode) noexcept {
    // Where a tbb or a tbh goes is measured from itself, whichever register says where its table is.
    if (mode == Mode::Thumb) return (i.word & 0xFFE0FFF0u) == 0xF000E8D0u;
    return (i.word & 0x0FFFFFF0u) == 0x008FF100u || (i.word & 0x0FFFFFF0u) == 0x079FF100u;
}

bool is_call(const cs_insn& in) noexcept { return in.id == ARM_INS_BL || in.id == ARM_INS_BLX; }

Insn describe(const cs_insn& in, Mode mode) {
    Insn i;
    i.in = &in;
    std::memcpy(&i.word, in.bytes, in.size);
    i.cond = condition_of(in);
    const cs_arm& a = in.detail->arm;
    const bool through_register = a.op_count && a.operands[0].type == ARM_OP_REG;
    if (is_call(in) || in.id == ARM_INS_B) {
        if (!through_register) {
            i.carry = Carry::Branch;
            i.names = immediate(in);
        }
        return i;
    }
    if (in.id == ARM_INS_CBZ || in.id == ARM_INS_CBNZ) {
        i.names = immediate(in);
        return i;
    }
    i.leaves = in.id == ARM_INS_BX || in.id == ARM_INS_BXJ || in.id == ARM_INS_TBB || in.id == ARM_INS_TBH || in.id == ARM_INS_UDF || in.id == ARM_INS_TRAP || writes(in, kPc);
    const bool about_pc = reads(in, kPc) || in.id == ARM_INS_ADR;
    if (about_pc && !(mode == Mode::Thumb ? describe_thumb(i) : describe_arm(i))) i.carry = Carry::Stays;
    return i;
}

} // namespace

Reading::Reading(const Decoders& d, const ElfWriter& w, Mode mode) : cs_(mode == Mode::Thumb ? d.thumb : d.arm), w_(w), mode_(mode) {}

const Step* Reading::at(uint64_t addr) {
    const auto known = steps_.find(addr);
    if (known != steps_.end()) return known->second.owner ? &known->second.step : nullptr;
    Held& h = steps_.emplace(addr, Held{{}, {nullptr, +[](cs_insn*) {}}}).first->second;
    const std::size_t step = mode_ == Mode::Thumb ? 2 : 4;
    if (addr % step) return nullptr;

    // An it and the four instructions it may cover come to eighteen bytes at the most. Near the end of what is mapped there are fewer.
    std::vector<uint8_t> raw;
    for (std::size_t n = mode_ == Mode::Thumb ? 18 : 4; n >= step && raw.empty(); n -= step) raw = w_.read(addr, n);
    if (raw.empty()) return nullptr;
    cs_insn* run = nullptr;
    std::size_t n = cs_disasm(cs_, raw.data(), raw.size(), addr, 1, &run);
    if (!n) return nullptr;
    const std::size_t want = run[0].id == ARM_INS_IT ? std::strlen(run[0].mnemonic) : 1;
    if (want > 1) {
        cs_free(run, n);
        n = cs_disasm(cs_, raw.data(), raw.size(), addr, want, &run);
    }
    if (n != want) {
        if (n) cs_free(run, n);
        return nullptr;
    }

    Step& s = h.step;
    s.at = addr;
    for (std::size_t k = 0; k < n; ++k) {
        s.size += run[k].size;
        s.parts.push_back(describe(run[k], mode_));
    }
    if (n > 1) {
        // Nothing can be put in between what an it covers, so only what stays one instruction can come along.
        for (const Insn& i : s.parts) s.stays = s.stays || (i.carry != Carry::AsIs && i.carry != Carry::Branch && i.carry != Carry::Literal) || i.in->id == ARM_INS_CBZ || i.in->id == ARM_INS_CBNZ;
    } else {
        const Insn& i = s.parts[0];
        s.stays = i.carry == Carry::Stays;
        s.cond = i.cond;
        if (i.in->id == ARM_INS_B) {
            s.flow = i.cond == 14 ? Flow::Jump : Flow::JumpIf;
            s.to = i.names;
        } else if (i.in->id == ARM_INS_CBZ || i.in->id == ARM_INS_CBNZ) {
            s.flow = Flow::JumpIf;
            s.to = i.names;
            s.zero = static_cast<int>(number_of(static_cast<unsigned>(i.in->detail->arm.operands[0].reg)));
            s.cond = i.in->id == ARM_INS_CBZ ? 0 : 1;
        } else if (is_table(i, mode_)) {
            s.flow = Flow::Table;
            s.stays = true;
        } else if (i.leaves && i.cond == 14) {
            s.flow = Flow::Leaves;
        }
        s.falls = s.flow == Flow::Next || s.flow == Flow::JumpIf || (s.flow == Flow::Table && i.cond != 14);
    }
    h.owner = {run, n == 1 ? +[](cs_insn* r) { cs_free(r, 1); }
                  : n == 2 ? +[](cs_insn* r) { cs_free(r, 2); }
                  : n == 3 ? +[](cs_insn* r) { cs_free(r, 3); }
                  : n == 4 ? +[](cs_insn* r) { cs_free(r, 4); }
                           : +[](cs_insn* r) { cs_free(r, 5); }};
    return &s;
}

bool Reading::ends_at_call(const Step& s, const Landmarks& known) {
    if (!s.calls()) return false;
    for (uint64_t addr = s.end();;) {
        const Step* const next = at(addr);
        // lld fills with halfwords of D4D4, which would be a branch on a condition if they were run.
        if (!next || known.stop_at(addr, next->size) || (mode_ == Mode::Thumb && (next->parts[0].word & 0xFFFF) == 0xD4D4)) return true;
        if (next->parts[0].in->id != ARM_INS_NOP && std::strncmp(next->parts[0].in->mnemonic, "nop", 3) != 0) return false;
        addr = next->end();
    }
}

std::vector<uint64_t> table_of(const ElfWriter& w, Mode mode, const Step& s, const std::vector<const Step*>& before) {
    const Insn& t = s.parts[0];
    if (mode == Mode::Thumb && (t.word & 15) != kPc) return {};
    const unsigned index = mode == Mode::Thumb ? t.word >> 16 & 15 : t.word & 15;

    // hi and ls count the last entry in, hs and lo do not.
    const auto counts = [](unsigned cond, bool stays_on) { return stays_on ? (cond == 9 ? 1 : cond == 3 ? 0 : -1) : (cond == 8 ? 1 : cond == 2 ? 0 : -1); };
    int extra = t.cond != 14 ? counts(t.cond, true) : -1;
    std::size_t entries = 0;
    for (std::size_t k = before.size(); k-- > 0 && !entries;) {
        const Step& b = *before[k];
        if (b.parts.size() != 1) return {};
        const cs_insn& in = *b.parts[0].in;
        if (b.flow == Flow::JumpIf && extra < 0 && b.zero < 0) { extra = counts(b.cond, false); continue; }
        if (b.flow != Flow::Next || is_call(in) || (extra >= 0 && sets_flags(in) && in.id != ARM_INS_CMP)) return {};
        const cs_arm& a = in.detail->arm;
        if (in.id == ARM_INS_CMP && extra >= 0) {
            if (number_of(static_cast<unsigned>(a.operands[0].reg)) != index || a.operands[1].type != ARM_OP_IMM || a.operands[1].imm < 0 || a.operands[1].imm > 4096) return {};
            entries = static_cast<std::size_t>(a.operands[1].imm) + static_cast<std::size_t>(extra);
        } else if (writes(in, index)) {
            return {};
        }
    }
    if (!entries) return {};

    std::vector<uint64_t> to;
    const uint64_t pc = s.at + (mode == Mode::Thumb ? 4 : 8);
    const std::size_t width = mode == Mode::Arm ? 4 : t.word >> 20 & 1 ? 2 : 1;
    const bool jumps_into_itself = mode == Mode::Arm && (t.word & 0x0F000000u) == 0;      // add pc, pc, rM, lsl #2: the entries are branches
    const std::vector<uint8_t> table = jumps_into_itself ? std::vector<uint8_t>{} : w.read(pc, entries * width);
    if (!jumps_into_itself && table.size() != entries * width) return {};
    for (std::size_t k = 0; k < entries; ++k) {
        uint32_t e = 0;
        if (!jumps_into_itself) std::memcpy(&e, table.data() + k * width, width);
        to.push_back(jumps_into_itself ? pc + 4 * k : mode == Mode::Arm ? e : pc + 2 * uint64_t{e});
    }
    return to;
}

bool Landmarks::stop_at(uint64_t addr, uint32_t size) const {
    if (starts.count(addr)) return true;
    for (uint64_t at = addr & ~uint64_t{1}; at < addr + size; at += 2)
        if (constants.count(at)) return true;
    return false;
}

void Landmarks::add_constant(uint64_t addr, uint32_t size) {
    for (uint64_t at = addr & ~uint64_t{1}; at < addr + size; at += 2) constants.insert(at);
}

Walk walk_from(Reading& code, const ElfWriter& w, Mode mode, uint64_t lo, uint64_t hi, const Landmarks& known) {
    // The lowest address first. A constant is nearly always loaded before the code gets to where it is kept, and then it is known for one by the time something runs on into it. Where that was not enough the walk is done over, with what it found out.
    Landmarks own;
    for (unsigned again = 0;; ++again) {
        Walk found;
        std::set<uint64_t> todo{lo}, tables;
        bool overran = false;
        const auto lead = [&](uint64_t to) {
            if (to < lo || to >= hi) return;
            found.leaders.insert(to);
            todo.insert(to);
        };
        found.leaders.insert(lo);
        while (!todo.empty() || !tables.empty()) {
            while (!todo.empty()) {
                uint64_t at = *todo.begin();
                todo.erase(todo.begin());
                while (at < hi && !found.runs.count(at)) {
                    const Step* const s = code.at(at);
                    if (!s || s->end() > hi) { found.unread = true; break; }
                    if ((at != lo && known.stop_at(at, s->size)) || own.stop_at(at, s->size)) break;
                    found.runs.emplace(at, s);
                    for (const Insn& i : s->parts) {
                        if (i.carry == Carry::Branch && i.in->id == ARM_INS_B) lead(i.names);
                        if (i.carry != Carry::Literal && i.carry != Carry::Address) continue;
                        // How much is read through an address is not written anywhere, but one word is the least.
                        const uint32_t width = i.carry == Carry::Literal ? i.width : 4;
                        if (i.names < lo || i.names + width > hi) continue;
                        found.constants.emplace_back(i.names, width);
                        own.add_constant(i.names, width);
                    }
                    if (s->flow == Flow::JumpIf) { lead(s->to); lead(s->end()); }
                    if (s->flow == Flow::Table) tables.insert(at);
                    if (s->stays) { found.kept.insert(at); if (s->falls) lead(s->end()); }
                    if (!s->falls || code.ends_at_call(*s, known) || code.ends_at_call(*s, own)) break;
                    at = s->end();
                    if (!todo.empty() && *todo.begin() < at) { todo.insert(at); break; }
                }
            }
            // The compare that says how long a table is stands in front of it, on the way the code was written and not always on the way the walk came.
            for (const uint64_t at : tables) {
                std::vector<const Step*> before;
                for (auto it = found.runs.find(at); it != found.runs.begin() && before.size() < 16;) {
                    const uint64_t from = it->first;
                    --it;
                    if (it->second->end() != from) break;
                    before.insert(before.begin(), it->second);
                }
                const std::vector<uint64_t> to = table_of(w, mode, *found.runs.at(at), before);
                const uint64_t step = mode == Mode::Thumb ? 2 : 4;
                if (to.empty() || std::any_of(to.begin(), to.end(), [&](uint64_t t) { return t < lo || t >= hi || t % step; })) found.lost = true;
                else {
                    for (const uint64_t t : to) lead(t);
                    found.tables[at] = to;
                }
            }
            tables.clear();
        }
        uint64_t end = lo;
        for (const auto& [at, s] : found.runs) {
            if (at < end) found.tangled = true;
            end = s->end();
            overran = overran || own.stop_at(at, s->size);
        }
        if (!overran || again == 3) return found;
    }
}

Wants::Wants(const Decoders& d, const ElfWriter& w, Mode mode, const Landmarks& known)
    : w_(w), mode_(mode), read_(d, w, mode), other_(d, w, mode == Mode::Thumb ? Mode::Arm : Mode::Thumb), known_(known), begins_(known.named), starts_(known.starts.begin(), known.starts.end()) {
    uint64_t start = 0;
    std::vector<uint8_t> code;
    if (w.primary_code(start, code)) begins_.insert(start + code.size());
}

Use Wants::of(const Step& s, unsigned what) { return of(s, what, false); }

Use Wants::of(const Step& s, unsigned what, bool anywhere) {
    const bool saved = what >= 4 && what <= 11;
    for (const Insn& i : s.parts) {
        const cs_insn& in = *i.in;
        if (in.id == ARM_INS_IT) continue;
        if (what == kFlags ? reads_flags(in) : reads(in, what)) return Use::Taken;
        if (is_call(in)) {
            // Arguments, and which of the four hold one is not written at the call.
            if (what < 4) return Use::Taken;
            if (what == kLr) {
                if (i.cond == 14) return Use::Gone;
            } else if (i.carry == Carry::Branch && called(i.names, in.id == ARM_INS_BLX, what)) {
                return Use::Taken;
            }
            continue;
        }
        // Where a table leads is known, and whoever asked follows it there.
        if (s.flow == Flow::Table) return Use::Untouched;
        if (i.leaves && in.id != ARM_INS_UDF && in.id != ARM_INS_TRAP && (what == kFlags || !writes(in, what))) {
            // The caller wants its own registers back and whatever is returned. Where this is a jump to another function that one wants to know where to return to as well, and a pop into the pc has just used that up.
            const bool returns = in.id == ARM_INS_POP || in.id == ARM_INS_LDM || reads(in, kLr);
            if (what != kFlags && (saved || what < 4 || (what == kLr && !returns))) return Use::Taken;
            if (!returns && !anywhere && !tail_call(in.address) && jumped(in.address, what)) return Use::Taken;
        }
        if (i.carry == Carry::Branch && in.id == ARM_INS_B && s.parts.size() > 1 && from(i.names, what)) return Use::Taken;
        if (i.cond == 14 && (i.leaves || (what == kFlags ? sets_flags(in) : writes(in, what)))) return Use::Gone;
    }
    return Use::Untouched;
}

// Code the compiler cut out of two functions that had it in common goes on using whatever its callers had in hand, which no calling convention mentions. It was cut from inside one block, so it is a straight line, and the reading stops at the first place it could turn.
bool Wants::called(uint64_t addr, bool exchanged, unsigned what) {
    const auto key = std::make_pair(addr, what);
    const auto known = calls_.find(key);
    if (known != calls_.end()) return known->second;
    calls_[key] = false;                        // for a cycle of calls, which adds nothing to what its first pass finds
    bool wants = false;
    Reading& read = exchanged ? other_ : read_;
    for (unsigned k = 0; k < 64 && !wants; ++k) {
        const Step* const s = read.at(addr);
        if (!s) { wants = k == 0; break; }
        const cs_insn& in = *s->parts[0].in;
        // Put away at the start, a register comes back at the end as it was. That is not a use of it.
        const bool put_away = in.id == ARM_INS_PUSH || in.id == ARM_INS_STMDB;
        if (s->parts[0].leaves) {
            wants = what == kFlags ? reads_flags(in) : what == 12 && reads(in, what);
        } else if (!put_away) {
            const Use use = of(*s, what);
            if (use == Use::Gone) break;
            wants = use == Use::Taken;
        }
        if (s->flow == Flow::Jump && !exchanged && !wants) wants = (what == 12 || what == kFlags) && from(s->to, what);
        if (s->flow != Flow::Next || read.ends_at_call(*s, known_)) break;
        addr = s->end();
    }
    return calls_[key] = wants;
}

bool Wants::from(uint64_t start, unsigned what) {
    const auto key = std::make_pair(start, what);
    const auto known = paths_.find(key);
    if (known != paths_.end()) return known->second;
    paths_[key] = true;                         // for a path that comes back here by way of a call
    return paths_[key] = any_path({start}, what, false);
}

// movw ip; movt ip; add ip, pc; bx ip, to somewhere outside the function around it.
bool Wants::veneer(uint64_t at) {
    const bool thumb = mode_ == Mode::Thumb;
    const Step* const low = read_.at(at - (thumb ? 10 : 12));
    const Step* const high = low && low->parts.size() == 1 ? read_.at(low->end()) : nullptr;
    const Step* const sum = high && high->parts.size() == 1 ? read_.at(high->end()) : nullptr;
    const Step* const jump = read_.at(at);
    if (!sum || sum->parts.size() != 1 || sum->end() != at || !jump || !reads(*jump->parts[0].in, 12)) return false;
    const cs_insn &l = *low->parts[0].in, &h = *high->parts[0].in;
    // Capstone gives movw the number of mov.
    if (std::strncmp(l.mnemonic, "movw", 4) != 0 || std::strncmp(h.mnemonic, "movt", 4) != 0 || !writes(l, 12) || !writes(h, 12) || sum->parts[0].carry != Carry::PcSum || sum->parts[0].rd != 12 || low->cond != 14 || high->cond != 14 || sum->cond != 14) return false;
    const uint32_t distance = static_cast<uint32_t>(l.detail->arm.operands[1].imm & 0xFFFF) | static_cast<uint32_t>(h.detail->arm.operands[1].imm) << 16;
    const uint64_t to = static_cast<uint32_t>(sum->at + (thumb ? 4 : 8) + distance) & ~uint32_t{1};
    const auto after = begins_.upper_bound(at);
    return after == begins_.begin() || after == begins_.end() || to < *std::prev(after) || to >= *after;
}

bool Wants::tail_call(uint64_t at) {
    const auto known = tails_.find(at);
    if (known != tails_.end()) return known->second;
    tails_[at] = false;
    // Instructions are only known by running into them, so this begins where a function does.
    const auto after = starts_.upper_bound(at);
    if (after == starts_.begin()) return false;
    const Walk walk = walk_from(read_, w_, mode_, *std::prev(after), after == starts_.end() ? at + 4 : *after, known_);
    bool ends = !walk.leaders.count(at) && veneer(at);
    for (auto it = walk.runs.find(at); it != walk.runs.end() && !ends && !walk.leaders.count(it->first) && it != walk.runs.begin();) {
        const uint64_t below = it->first;
        --it;
        const Step& s = *it->second;
        if (s.end() != below || s.parts.size() != 1 || s.flow != Flow::Next || s.calls()) break;
        const cs_insn& in = *s.parts[0].in;
        // The stack has to come back with it. Loaded from a place that stays, lr is a register like any other.
        const bool one = mode_ == Mode::Thumb ? (s.parts[0].word & 0xFF00FFFFu) == 0xEB00F85Du : (s.parts[0].word & 0xFFFFF000u) == 0xE49DE000u;
        ends = one || (writes(in, kLr) && s.cond == 14 && (in.id == ARM_INS_POP || (in.id == ARM_INS_LDM && writes(in, 13))));
    }
    return tails_[at] = ends;
}

bool Wants::jumped(uint64_t from, unsigned what) {
    // What a linker puts beside the code to reach another library is no function of its own.
    if (!w_.in_primary_code(from, 2)) return false;
    const auto after = begins_.upper_bound(from);
    if (after == begins_.begin() || after == begins_.end()) return true;
    const uint64_t lo = *std::prev(after), hi = *after;
    if (hi - lo > 0x100000) return true;
    const auto key = std::make_pair(lo, what);
    const auto known = jumps_.find(key);
    if (known != jumps_.end()) return known->second;
    jumps_[key] = true;                         // for a path that comes back here while this is being found out

    const Walk walk = walk_from(read_, w_, mode_, lo, hi, known_);
    bool wants = walk.lost || walk.tangled;
    std::vector<uint64_t> roots(walk.leaders.begin(), walk.leaders.end());
    const std::vector<uint64_t>& pointers = w_.relative_pointers();
    for (auto it = std::upper_bound(pointers.begin(), pointers.end(), lo | 1); it != pointers.end() && *it < hi; ++it) roots.push_back(*it & ~uint64_t{1});
    // What the walk did not come to is what only such a jump could reach: the first instruction of it, and each one behind an instruction that does not go on. Where instructions begin there is not certain either, so what one of them reads is asked of every place one could.
    std::unordered_set<uint64_t> constants;
    const auto loads = [&](const Step& s) {
        for (const Insn& i : s.parts)
            if (i.carry == Carry::Literal || i.carry == Carry::Address)
                for (uint64_t at = i.names & ~uint64_t{1}; at < i.names + std::max<uint32_t>(i.width, 4); at += 2) constants.insert(at);
    };
    for (const auto& [at, s] : walk.runs) loads(*s);
    const uint64_t step = mode_ == Mode::Thumb ? 2 : 4;
    bool on = false;
    for (uint64_t at = lo; at < hi && !wants;) {
        if (const auto it = walk.runs.find(at); it != walk.runs.end()) {
            at = it->second->end();
            on = false;
            continue;
        }
        const Step* const s = constants.count(at) || known_.constants.count(at) ? nullptr : read_.at(at);
        const bool filler = s && !on && (std::strncmp(s->parts[0].in->mnemonic, "nop", 3) == 0 || (mode_ == Mode::Thumb && (s->parts[0].word & 0xFFFF) == 0xD4D4));
        if (!s || filler) {
            at += s ? s->size : step;
            on = false;
            continue;
        }
        loads(*s);
        if (!on || known_.starts.count(at)) roots.push_back(at);
        on = s->falls && !read_.ends_at_call(*s, known_);
        const uint64_t end = s->end();
        for (; at < end; at += step)
            if (const Step* const t = what == kFlags ? nullptr : read_.at(at); t && !wants) wants = std::any_of(t->parts.begin(), t->parts.end(), [&](const Insn& i) { return reads(*i.in, what); });
    }
    return jumps_[key] = wants || any_path(std::move(roots), what, true);
}

bool Wants::any_path(std::vector<uint64_t> todo, unsigned what, bool anywhere) {
    bool wants = false;
    std::set<uint64_t> seen;
    while (!todo.empty() && !wants) {
        uint64_t addr = todo.back();
        todo.pop_back();
        std::vector<const Step*> before;
        while (!wants && seen.insert(addr).second) {
            const Step* const s = read_.at(addr);
            // Further than any function a compiler writes, and not worth finding out.
            if (!s || seen.size() > 20000) { wants = true; break; }
            const Use use = of(*s, what, anywhere);
            wants = use == Use::Taken;
            if (use != Use::Untouched) break;
            if (s->flow == Flow::Jump || s->flow == Flow::JumpIf) todo.push_back(s->to);
            if (s->flow == Flow::Table) {
                const auto read = tables_.find(addr);
                const std::vector<uint64_t> to = read != tables_.end() ? read->second : table_of(w_, mode_, *s, before);
                wants = to.empty();
                todo.insert(todo.end(), to.begin(), to.end());
            }
            if (!s->falls || read_.ends_at_call(*s, known_)) break;
            before.push_back(s);
            addr = s->end();
        }
    }
    return wants;
}

} // namespace ObfuGuard::arm32

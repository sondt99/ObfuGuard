// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm32_cff.h"

#include <algorithm>
#include <cstdio>
#include <limits>
#include <random>
#include <set>
#include <utility>

#include <capstone/capstone.h>
#include <keystone/keystone.h>

#include "elf_arm32.h"
#include "elf_arm_exidx.h"
#include "elf_writer.h"

namespace ObfuGuard {
namespace {

// A state fits in an eight-bit immediate, which both instruction sets can build in one mov with no literal and no second instruction. That is also the ceiling on how many blocks a body may be cut into.
constexpr uint32_t kMaxState = 255;

// What ends a block, and what that costs to emit.
enum class End {
    Fallthrough,   // the next instruction is a leader: one transition
    Uncond,        // a branch to a block: one transition in place of the branch
    Tail,          // a branch out of the body: kept as it is
    Conditional,   // two successors: a transition that picks between two states
    Return,        // nothing follows
};

struct Block {
    std::size_t first = 0;      // index of its first instruction
    std::size_t count = 0;
    uint64_t start = 0;         // where it was
    End end = End::Fallthrough;
    uint64_t taken = 0;
    std::size_t taken_block = 0;
    std::size_t next_block = 0;
    uint32_t state = 0;
    uint64_t at = 0;            // where it lands, as an offset into the new body
    std::size_t bytes = 0;
    std::string cond;           // the condition on a Conditional end, as capstone spells it
    std::string compare;        // for cbz and cbnz: the register whose value is the condition
};

// Assemble one line and insist it came out the length the layout was computed from. Keystone picks a narrow encoding when it can, and a transition that assembles two bytes shorter than its slot leaves a hole every later offset is wrong by. Asking for the wide form is not enough on its own, because which mnemonics accept .w differs between the two instruction sets.
bool emit(ks_engine* ks, const char* text, uint64_t at, std::size_t want,
          std::vector<uint8_t>& out) {
    unsigned char* enc = nullptr;
    std::size_t len = 0, count = 0;
    if (ks_asm(ks, text, at, &enc, &len, &count) != KS_ERR_OK) return false;
    const bool good = len == want;
    if (good) out.insert(out.end(), enc, enc + len);
    ks_free(enc);
    return good;
}

// The condition a branch carries, spelled the way keystone wants it back.
const char* cond_name(arm_cc cc) {
    switch (cc) {
    case ARM_CC_EQ: return "eq";
    case ARM_CC_NE: return "ne";
    case ARM_CC_HS: return "hs";
    case ARM_CC_LO: return "lo";
    case ARM_CC_MI: return "mi";
    case ARM_CC_PL: return "pl";
    case ARM_CC_VS: return "vs";
    case ARM_CC_VC: return "vc";
    case ARM_CC_HI: return "hi";
    case ARM_CC_LS: return "ls";
    case ARM_CC_GE: return "ge";
    case ARM_CC_LT: return "lt";
    case ARM_CC_GT: return "gt";
    case ARM_CC_LE: return "le";
    default: return nullptr;
    }
}

// The opposite condition, for the half of a two-way transition that is not taken.
const char* inverse_of(arm_cc cc) {
    switch (cc) {
    case ARM_CC_EQ: return "ne";
    case ARM_CC_NE: return "eq";
    case ARM_CC_HS: return "lo";
    case ARM_CC_LO: return "hs";
    case ARM_CC_MI: return "pl";
    case ARM_CC_PL: return "mi";
    case ARM_CC_VS: return "vc";
    case ARM_CC_VC: return "vs";
    case ARM_CC_HI: return "ls";
    case ARM_CC_LS: return "hi";
    case ARM_CC_GE: return "lt";
    case ARM_CC_LT: return "ge";
    case ARM_CC_GT: return "le";
    case ARM_CC_LE: return "gt";
    default: return nullptr;
    }
}

// A branch to a given address, read back to confirm that is where it goes.
//
// Keystone is not consistent about what the immediate after a branch means. Assembling at 0x200c, "b.w #0x2046" lands on 0x2046 and "beq.w #0x2046" lands on 0x4056: the first took the number as an address and the second as a displacement. Nothing in the result says which happened, and checking only the length -- which is what this did first -- accepts both and ships a dispatcher whose cases jump into open space. The synthetic image flattened five of five bodies and died with SIGSEGV.
//
// So both spellings are tried and the answer is disassembled. This is the same rule the junk engine's branch re-encoding already follows, and the reason to follow it is that it is cheap and the alternative is believing an assembler.
bool emit_branch(ks_engine* ks, csh cs, const char* mnemonic, uint64_t target, uint64_t at,
                 std::size_t want, std::vector<uint8_t>& out) {
    // The spellings worth trying: the address itself, and the displacement measured from the instruction, from the ARM reading of PC, and from the Thumb one. Which is right depends on the mnemonic and not on anything this can ask about, so all four are offered and the disassembly picks.
    const int64_t to = static_cast<int64_t>(target);
    const int64_t here = static_cast<int64_t>(at);
    const int64_t forms[] = {to, to - here, to - here - 4, to - here - 8};
    for (std::size_t f = 0; f < sizeof(forms) / sizeof(forms[0]); ++f) {
        char text[64];
        std::snprintf(text, sizeof(text), "%s #%lld", mnemonic,
                      static_cast<long long>(forms[f]));
        unsigned char* enc = nullptr;
        std::size_t len = 0, count = 0;
        if (ks_asm(ks, text, at, &enc, &len, &count) != KS_ERR_OK) continue;
        bool good = false;
        if (len == want && count == 1) {
            cs_insn* back = nullptr;
            const std::size_t n = cs_disasm(cs, enc, len, at, 0, &back);
            if (n == 1 && back[0].size == len) {
                const cs_arm& a = back[0].detail->arm;
                for (uint8_t k = 0; k < a.op_count; ++k)
                    if (a.operands[k].type == ARM_OP_IMM &&
                        static_cast<uint64_t>(a.operands[k].imm) == target)
                        good = true;
            }
            if (n) cs_free(back, n);
        }
        if (good) out.insert(out.end(), enc, enc + len);
        ks_free(enc);
        if (good) return true;
    }
    return false;
}

// The word a pc-relative load reads, if that is what this is. The pc a Thumb load sees is its own address plus four, rounded down to a word; in ARM it is plus eight and already aligned.
bool literal_address(const cs_insn& in, uint64_t* out) {
    const cs_arm& a = in.detail->arm;
    for (uint8_t k = 0; k < a.op_count; ++k) {
        if (a.operands[k].type != ARM_OP_MEM) continue;
        if (a.operands[k].mem.base != ARM_REG_PC) continue;
        if (a.operands[k].mem.index != ARM_REG_INVALID) return false;
        const uint64_t pc = (in.size == 4 && in.address % 4 == 0)
                                ? in.address + 8
                                : (in.address + 4) & ~uint64_t{3};
        const int64_t disp = a.operands[k].mem.disp;
        *out = static_cast<uint64_t>(static_cast<int64_t>(pc) + disp);
        return true;
    }
    return false;
}

// A pc-relative load of a given word, read back to confirm that is the word it reads.
//
// Always the wide form, so the layout can be computed before anything is assembled: a narrow Thumb literal load is two bytes and reaches 1020 forward only, and which one keystone picks would otherwise decide how long the block is after the block has been placed.
bool emit_literal(ks_engine* ks, csh cs, const char* rd, uint64_t target, uint64_t at,
                  bool thumb, std::vector<uint8_t>& out) {
    const uint64_t pc = thumb ? ((at + 4) & ~uint64_t{3}) : (at + 8);
    const int64_t disp = static_cast<int64_t>(target) - static_cast<int64_t>(pc);
    if (disp > 4095 || disp < -4095) return false;
    char text[72];
    std::snprintf(text, sizeof(text), "ldr%s %s, [pc, #%lld]", thumb ? ".w" : "", rd,
                  static_cast<long long>(disp));
    unsigned char* enc = nullptr;
    std::size_t len = 0, count = 0;
    if (ks_asm(ks, text, at, &enc, &len, &count) != KS_ERR_OK) return false;
    bool good = false;
    if (len == 4 && count == 1) {
        cs_insn* back = nullptr;
        const std::size_t n = cs_disasm(cs, enc, len, at, 0, &back);
        if (n == 1 && back[0].size == 4) {
            uint64_t got = 0;
            good = literal_address(back[0], &got) && got == target;
        }
        if (n) cs_free(back, n);
    }
    if (good) out.insert(out.end(), enc, enc + len);
    ks_free(enc);
    return good;
}

// Whether an instruction names the pc as an operand, which is how a literal load, an adr, or the add that completes a pc-relative address reaches bytes that are about to be somewhere else.
//
// Asked of the operands and not of cs_regs_access, which answers a different question. Every relative branch reads the pc to work out where it goes, and svc reads it to record where to come back to; neither names a byte. Going by the register access refused all six speakers of the synthetic image, and 1022 bodies of libsqlcipher, for instructions that would have survived being moved perfectly well.
bool names_pc_operand(const cs_insn& in) {
    const cs_arm& a = in.detail->arm;
    for (uint8_t k = 0; k < a.op_count; ++k) {
        if (a.operands[k].type == ARM_OP_REG && a.operands[k].reg == ARM_REG_PC) return true;
        if (a.operands[k].type == ARM_OP_MEM && a.operands[k].mem.base == ARM_REG_PC)
            return true;
    }
    return false;
}

// Where a branch says it goes. cbz and cbnz put the register they test first and the target second, so reading operand zero and finding no immediate says the branch is indirect when it is nothing of the kind: on libsqlcipher that was 311 of the 982 bodies refused for it.
bool imm_target(const cs_insn& in, uint64_t& out) {
    const cs_arm& a = in.detail->arm;
    for (uint8_t k = 0; k < a.op_count; ++k)
        if (a.operands[k].type == ARM_OP_IMM) {
            out = static_cast<uint64_t>(a.operands[k].imm);
            return true;
        }
    return false;
}

} // namespace

ElfArm32CffReport elf_arm32_flatten(const std::string& in_path, const std::string& out_path,
                                    const ElfArm32CffOptions& opts) {
    ElfArm32CffReport rep;

    ArmExidxIndex idx(in_path);
    if (!idx.ok()) { rep.error = idx.error(); return rep; }
    if (idx.machine() != EM_ARM) {
        rep.error = "this engine emits 32-bit ARM, and this image is not";
        return rep;
    }

    ElfWriter w(in_path);
    if (!w.ok()) { rep.error = w.error(); return rep; }
    if (w.is_elf64()) {
        rep.error = "this engine reads ELF32, and this image is ELF64";
        return rep;
    }
    if (!w.arm_exidx_size()) {
        rep.error = "this image has no PT_ARM_EXIDX, so a rebuilt unwind index "
                    "would be read by nothing";
        return rep;
    }

    arm32::Decoders dec;
    if (!arm32::open_decoders(dec)) {
        rep.error = "capstone would not open for ARM: this build has no arm support";
        return rep;
    }

    const char* seed_text = std::getenv("OBFUGUARD_SEED");
    std::mt19937_64 rng(seed_text ? std::strtoull(seed_text, nullptr, 10) : 0x5eed5eed5eedULL);

    // Which instruction set each body is, settled before the scan reads a branch out of it, and reused in the loop below so the work moves rather than doubles. Reading Thumb bytes as ARM does not fail, it produces instructions, and the branches among them point at addresses nothing branches to -- the junk engine refused 26,486 bodies over twelve libraries on those phantoms where 12,977 are really entered inside.
    std::vector<arm32::Mode> modes(idx.entries().size(), arm32::Mode::Unknown);
    {
        std::size_t at = 0;
        for (const ExidxEntry& e : idx.entries()) {
            const std::size_t slot = at++;
            if (!e.size || !w.in_primary_code(e.start, e.size)) continue;
            const std::vector<uint8_t> body = w.read(e.start, e.size);
            if (body.size() != e.size) continue;
            const arm32::Mode stated = e.mode_known
                                           ? (e.thumb ? arm32::Mode::Thumb : arm32::Mode::Arm)
                                           : arm32::Mode::Unknown;
            modes[slot] = arm32::decide_mode(dec, body, e.start, stated);
        }
    }

    // Every direct branch target in the program's own code, so a body something enters below its first byte is left alone. Same scan and the same reasoning as the junk engine, and it matters more here: flattening rewrites the body's interior, so a branch landing inside it would arrive at bytes that are no longer the instruction it meant.
    std::vector<std::pair<uint64_t, uint64_t>> targets;
    {
        uint64_t code_addr = 0;
        std::vector<uint8_t> code;
        if (w.primary_code(code_addr, code)) {
            const auto read_as = [&](csh cs, std::size_t step, std::size_t from, std::size_t to) {
                for (std::size_t off = from; off + step <= to;) {
                    cs_insn* all = nullptr;
                    const std::size_t n = cs_disasm(cs, code.data() + off, to - off,
                                                    code_addr + off, 0, &all);
                    for (std::size_t i = 0; i < n; ++i) {
                        if (!cs_insn_group(cs, &all[i], ARM_GRP_JUMP) &&
                            !cs_insn_group(cs, &all[i], ARM_GRP_CALL))
                            continue;
                        const cs_arm& a = all[i].detail->arm;
                        for (uint8_t k = 0; k < a.op_count; ++k) {
                            if (a.operands[k].type != ARM_OP_IMM) continue;
                            targets.emplace_back(static_cast<uint64_t>(a.operands[k].imm),
                                                 all[i].address);
                            break;
                        }
                    }
                    std::size_t consumed = 0;
                    if (n) {
                        consumed = static_cast<std::size_t>(all[n - 1].address + all[n - 1].size)
                                   - (code_addr + off);
                        cs_free(all, n);
                    }
                    off += consumed + step;
                }
            };

            // A body whose set is settled is read in that set alone; bytes no entry covers are read both ways, because the only region of an image no entry covers is in front of the first one and anything there can still branch into a body.
            std::vector<std::pair<std::size_t, std::size_t>> settled;
            std::size_t at = 0;
            for (const ExidxEntry& e : idx.entries()) {
                const arm32::Mode m = modes[at++];
                if (m == arm32::Mode::Unknown || e.start < code_addr) continue;
                const std::size_t from = static_cast<std::size_t>(e.start - code_addr);
                if (from >= code.size()) continue;
                const std::size_t to = std::min(code.size(),
                                                from + static_cast<std::size_t>(e.size));
                if (to <= from) continue;
                read_as(m == arm32::Mode::Thumb ? dec.thumb : dec.arm,
                        m == arm32::Mode::Thumb ? 2u : 4u, from, to);
                settled.emplace_back(from, to);
            }
            std::sort(settled.begin(), settled.end());
            std::size_t gap = 0;
            for (const auto& [from, to] : settled) {
                if (from > gap) {
                    read_as(dec.thumb, 2, gap, from);
                    read_as(dec.arm, 4, gap, from);
                }
                gap = std::max(gap, to);
            }
            if (gap < code.size()) {
                read_as(dec.thumb, 2, gap, code.size());
                read_as(dec.arm, 4, gap, code.size());
            }
        }
        std::sort(targets.begin(), targets.end());
        targets.erase(std::unique(targets.begin(), targets.end()), targets.end());
    }
    const auto entered_below_the_top = [&](uint64_t start, uint64_t size) {
        auto it = std::upper_bound(targets.begin(), targets.end(),
                                   std::make_pair(start, std::numeric_limits<uint64_t>::max()));
        for (; it != targets.end() && it->first < start + size; ++it) {
            const uint64_t from = it->second;
            if (from < start || from >= start + size) return true;
        }
        return false;
    };

    struct Move {
        const ExidxEntry* entry = nullptr;
        uint64_t new_va = 0;
        uint64_t new_size = 0;
        arm32::Mode mode = arm32::Mode::Unknown;
    };
    std::vector<Move> moves;
    std::vector<uint8_t> region;

    const uint64_t code_va = w.next_section_vaddr(16);
    std::size_t entry_at = 0;
    for (const ExidxEntry& e : idx.entries()) {
        const arm32::Mode settled_mode = modes[entry_at++];
        if (opts.max_functions && moves.size() >= opts.max_functions) break;
        if (e.cls == ExidxClass::HasPersonality || e.cls == ExidxClass::Malformed) {
            ++rep.rejected_personality;
            continue;
        }
        if (e.size < opts.min_size || e.size < arm32::short_trampoline_size()) {
            ++rep.rejected_small;
            continue;
        }
        if (e.start % 4) { ++rep.rejected_small; continue; }
        if (idx.has_inner_entry(e.start, e.size)) { ++rep.rejected_shape; continue; }
        if (!w.in_primary_code(e.start, e.size)) { ++rep.rejected_shape; continue; }
        if (entered_below_the_top(e.start, e.size)) { ++rep.rejected_interior_entry; continue; }
        if (w.relative_pointer_inside(e.start, e.start + e.size)) {
            ++rep.rejected_indirect;
            continue;
        }

        std::vector<uint8_t> body = w.read(e.start, e.size);
        if (body.size() != e.size) { ++rep.rejected_small; continue; }

        const arm32::Mode mode = settled_mode;
        if (mode == arm32::Mode::Unknown) { ++rep.rejected_mode; continue; }

        const bool thumb = mode == arm32::Mode::Thumb;
        const csh cs = thumb ? dec.thumb : dec.arm;
        ks_engine* const ks = thumb ? dec.ks_thumb : dec.ks_arm;

        cs_insn* insn = nullptr;
        const std::size_t n = cs_disasm(cs, body.data(), body.size(), e.start, 0, &insn);
        const auto drop = [&](std::size_t& counter) {
            ++counter;
            if (n) cs_free(insn, n);
        };
        uint64_t decoded = 0;
        for (std::size_t i = 0; i < n; ++i) decoded += insn[i].size;
        if (!n || decoded != e.size) { drop(rep.rejected_decode); continue; }

        const uint64_t lo = e.start, hi = e.start + e.size;

        // Where the dispatcher keeps its state. A body that calls nothing may use r12 for its whole length: AAPCS makes it call-clobbered, and with no call there is nothing to clobber it. A body that calls something has to borrow a register its own prologue already pushed and its code never reads or writes, so the frame the unwind recipe describes is the frame that exists.
        bool calls = false, reads_pc = false, indirect = false, has_it = false;
        std::set<unsigned> pushed, touched;
        std::vector<uint64_t> literal_at(n, 0);   // per instruction: the word it reads, or zero
        for (std::size_t i = 0; i < n; ++i) {
            const cs_arm& a = insn[i].detail->arm;
            if (cs_insn_group(cs, &insn[i], ARM_GRP_CALL)) calls = true;
            if (insn[i].id == ARM_INS_IT) has_it = true;
            if (insn[i].id == ARM_INS_PUSH || insn[i].id == ARM_INS_STMDB) {
                if (i < 3)
                    for (uint8_t k = 0; k < a.op_count; ++k)
                        if (a.operands[k].type == ARM_OP_REG)
                            pushed.insert(static_cast<unsigned>(a.operands[k].reg));
                continue;
            }
            // pop {r4, pc} names the pc because that is how a function returns, not because it reads anything relative to it. Capstone does not file it under the jump group, so the test above does not exclude it, and counting it refused 1963 of the bodies in eight libraries -- more than any other pc shape.
            const bool pops_to_pc = insn[i].id == ARM_INS_POP || insn[i].id == ARM_INS_LDM;
            if (!pops_to_pc && names_pc_operand(insn[i]) &&
                !cs_insn_group(cs, &insn[i], ARM_GRP_JUMP) &&
                !cs_insn_group(cs, &insn[i], ARM_GRP_CALL)) {
                // A literal load reading a word inside this body is the one pc-relative shape that survives being rearranged, because the word can come along. Everything else -- an adr, an add that completes an address, a load from outside the body -- names something this does not move and cannot re-point.
                uint64_t at = 0;
                if (insn[i].id == ARM_INS_LDR && literal_address(insn[i], &at) &&
                    at >= lo && at + 4 <= hi && a.op_count >= 1 &&
                    a.operands[0].type == ARM_OP_REG)
                    literal_at[i] = at;
                else
                    reads_pc = true;
            }
            if (insn[i].id == ARM_INS_POP || insn[i].id == ARM_INS_LDM) continue;
            cs_regs reads{}, writes{};
            uint8_t nr = 0, nw = 0;
            if (cs_regs_access(cs, &insn[i], reads, &nr, writes, &nw) != CS_ERR_OK) {
                indirect = true;
                break;
            }
            bool reads_lr = false, writes_pc = false, names_pc = false;
            for (uint8_t k = 0; k < nr; ++k) {
                if (reads[k] == ARM_REG_PC) names_pc = true;
                if (reads[k] == ARM_REG_LR) reads_lr = true;
                touched.insert(reads[k]);
            }
            (void)names_pc;
            for (uint8_t k = 0; k < nw; ++k) {
                if (writes[k] == ARM_REG_PC) writes_pc = true;
                touched.insert(writes[k]);
            }
            // What rearranging the blocks breaks is a jump whose target was computed, because the byte that pointer names is about to be a different instruction. Two things that look like one in capstone's groups are not that.
            //
            // Leaving the function is not an indirect jump: bx lr and mov pc, lr read the link register, pop {pc} takes it off the stack the prologue put it on. Calling through a register is not one either -- blx r3 comes back to the instruction after it, and the address it comes back to is pushed at run time, so where the block sits makes no difference. A shared library compiled PIC calls through a register constantly, and counting those refused 998 bodies of libsqlcipher's 1004.
            const bool returns = writes_pc && (reads_lr || insn[i].id == ARM_INS_POP ||
                                               insn[i].id == ARM_INS_LDM);
            const bool call = cs_insn_group(cs, &insn[i], ARM_GRP_CALL) != 0;
            uint64_t ignored = 0;
            if (!returns && !call && cs_insn_group(cs, &insn[i], ARM_GRP_JUMP) &&
                !imm_target(insn[i], ignored))
                indirect = true;
        }
        if (indirect) { drop(rep.rejected_indirect); continue; }
        // Milestone one leaves these alone. A pc-relative reference inside a flattened body needs the fix applied once per block with that block's own delta, which is a different piece of work from the one the junk engine does to a body moved whole.
        if (reads_pc) { drop(rep.rejected_pc_relative); continue; }
        // An IT block makes the next one to four instructions conditional, and a leader landing inside one would start a block whose first instructions carry a condition set by an instruction that is now somewhere else.
        if (has_it) { drop(rep.rejected_it_block); continue; }

        unsigned state_reg = 0;
        std::size_t head = 0;                    // instructions kept verbatim at the front
        // Calling nothing is what frees r12 from the ABI. It does not free it from the function: a leaf is still entitled to use r12 as a scratch register, and a compiler does. Handing the dispatcher a register the body writes gives a body that runs until its own mov lands in the state and the next trip through the dispatcher matches nothing and takes the trap.
        //
        // libc++_shared.so had exactly that, and it is why verify_arm32_cff.py checks that every state a block assigns is one the dispatcher tests: the body's own "mov ip, #192" read as a transition to a state that did not exist.
        if (!calls && !touched.count(ARM_REG_IP)) {
            state_reg = ARM_REG_IP;              // r12
        } else {
            for (const unsigned r : pushed)
                if (!touched.count(r)) { state_reg = r; break; }
            if (state_reg) {
                // The push has to happen before the dispatcher reads the register, so everything up to and including the last prologue push stays at the front.
                for (std::size_t i = 0; i < n && i < 3; ++i)
                    if (insn[i].id == ARM_INS_PUSH || insn[i].id == ARM_INS_STMDB) head = i + 1;
            }
        }
        if (!state_reg || (calls && !head)) { drop(rep.rejected_state_register); continue; }

        const char* reg = cs_reg_name(cs, state_reg);
        if (!reg) { drop(rep.rejected_state_register); continue; }
        ++rep.eligible;

        const uint64_t flat_lo = (head < n) ? insn[head].address : hi;

        // Leaders: the first instruction past the head, every branch target inside the flattened part, and whatever follows a branch.
        std::set<uint64_t> leaders{flat_lo};
        bool shape_ok = true;
        std::vector<uint64_t> boundary;
        boundary.reserve(n);
        for (std::size_t i = 0; i < n; ++i) boundary.push_back(insn[i].address);
        const auto is_boundary = [&](uint64_t a) {
            return std::binary_search(boundary.begin(), boundary.end(), a);
        };
        const auto is_return = [&](const cs_insn& in) {
            cs_regs r{}, wr{};
            uint8_t nr = 0, nw = 0;
            if (cs_regs_access(cs, &in, r, &nr, wr, &nw) != CS_ERR_OK) return false;
            bool pc = false, lr = false;
            for (uint8_t k = 0; k < nw; ++k) pc |= wr[k] == ARM_REG_PC;
            for (uint8_t k = 0; k < nr; ++k) lr |= r[k] == ARM_REG_LR;
            return pc && (lr || in.id == ARM_INS_POP || in.id == ARM_INS_LDM);
        };
        for (std::size_t i = head; i < n && shape_ok; ++i) {
            const cs_arm& a = insn[i].detail->arm;
            const bool jump = cs_insn_group(cs, &insn[i], ARM_GRP_JUMP) != 0 &&
                              !is_return(insn[i]);
            const uint64_t after = insn[i].address + insn[i].size;
            uint64_t t = 0;
            if (jump && imm_target(insn[i], t)) {
                if (t >= lo && t < flat_lo) { shape_ok = false; break; }   // back into the head
                if (t >= flat_lo && t < hi) {
                    if (!is_boundary(t)) { shape_ok = false; break; }
                    leaders.insert(t);
                } else if ((a.cc != ARM_CC_AL && a.cc != ARM_CC_INVALID) ||
                           insn[i].id == ARM_INS_CBZ || insn[i].id == ARM_INS_CBNZ) {
                    // A conditional branch leaving the body would need its own landing pad to keep its reach from the new address.
                    shape_ok = false;
                    break;
                }
            }
            if (jump && after < hi) leaders.insert(after);
        }
        if (!shape_ok) { drop(rep.rejected_shape); continue; }
        if (leaders.size() < opts.min_blocks) { drop(rep.rejected_blocks); continue; }
        if (leaders.size() > kMaxState) { drop(rep.rejected_blocks); continue; }

        const auto index_of = [&](uint64_t addr, std::size_t& out) {
            const auto it = std::lower_bound(boundary.begin(), boundary.end(), addr);
            if (it == boundary.end() || *it != addr) return false;
            out = static_cast<std::size_t>(it - boundary.begin());
            return true;
        };

        std::vector<Block> blocks;
        blocks.reserve(leaders.size());
        {
            std::vector<uint64_t> starts(leaders.begin(), leaders.end());
            for (std::size_t b = 0; b < starts.size() && shape_ok; ++b) {
                Block blk;
                blk.start = starts[b];
                std::size_t first = 0, end_i = n;
                if (!index_of(starts[b], first)) { shape_ok = false; break; }
                if (b + 1 < starts.size() && !index_of(starts[b + 1], end_i)) {
                    shape_ok = false;
                    break;
                }
                blk.first = first;
                blk.count = end_i - first;
                blocks.push_back(blk);
            }
        }
        if (!shape_ok || blocks.empty()) { drop(rep.rejected_shape); continue; }

        const auto block_of = [&](uint64_t addr, std::size_t& out) {
            for (std::size_t b = 0; b < blocks.size(); ++b)
                if (blocks[b].start == addr) { out = b; return true; }
            return false;
        };

        // How many bytes each kind of transition takes. Both are written in wide forms so the layout below can be computed before anything is assembled.
        const std::size_t mov_len = 4;
        const std::size_t branch_len = 4;
        const std::size_t it_len = thumb ? 2 : 0;
        const std::size_t one_way = mov_len + branch_len;
        const std::size_t two_way = mov_len + it_len + mov_len + branch_len;

        for (std::size_t b = 0; b < blocks.size() && shape_ok; ++b) {
            Block& blk = blocks[b];
            if (!blk.count) { shape_ok = false; break; }
            const cs_insn& last = insn[blk.first + blk.count - 1];
            const cs_arm& a = last.detail->arm;
            const bool jump = cs_insn_group(cs, &last, ARM_GRP_JUMP) != 0 && !is_return(last);
            uint64_t t = 0;
            const bool has_imm = imm_target(last, t);
            const bool in_body = has_imm && t >= flat_lo && t < hi;
            const bool compare_branch = last.id == ARM_INS_CBZ || last.id == ARM_INS_CBNZ;
            const bool conditional =
                (a.cc != ARM_CC_AL && a.cc != ARM_CC_INVALID) || compare_branch;
            blk.next_block = b + 1;

            cs_regs reads{}, writes{};
            uint8_t nr = 0, nw = 0;
            bool writes_pc = false;
            if (cs_regs_access(cs, &last, reads, &nr, writes, &nw) == CS_ERR_OK)
                for (uint8_t k = 0; k < nw; ++k)
                    if (writes[k] == ARM_REG_PC) writes_pc = true;

            if (jump && conditional) {
                if (!in_body || b + 1 >= blocks.size()) { shape_ok = false; break; }
                // cbz and cbnz carry no condition code: the test is the instruction. Dropping it and writing the comparison out as cmp rX, #0 says the same thing in a form the transition below can put a condition on, and the flags it clobbers are the last thing the block does with them.
                const char* c = nullptr;
                if (compare_branch) {
                    if (a.op_count < 1 || a.operands[0].type != ARM_OP_REG) {
                        shape_ok = false;
                        break;
                    }
                    const char* rn = cs_reg_name(cs, static_cast<unsigned>(a.operands[0].reg));
                    if (!rn) { shape_ok = false; break; }
                    blk.compare = rn;
                    c = (last.id == ARM_INS_CBZ) ? "eq" : "ne";
                } else {
                    c = cond_name(a.cc);
                    if (!c || !inverse_of(a.cc)) { shape_ok = false; break; }
                }
                blk.end = End::Conditional;
                blk.cond = c;
                blk.taken = t;
                if (!block_of(t, blk.taken_block)) shape_ok = false;
            } else if (jump && in_body) {
                blk.end = End::Uncond;
                blk.taken = t;
                if (!block_of(t, blk.taken_block)) shape_ok = false;
            } else if (jump) {
                blk.end = End::Tail;                 // a tail call, or a branch to a sibling
            } else if (writes_pc) {
                blk.end = End::Return;               // pop {pc}, bx lr, mov pc, lr
            } else {
                if (b + 1 >= blocks.size()) { shape_ok = false; break; }
                blk.end = End::Fallthrough;
            }

            std::size_t kept = 0;
            for (std::size_t i = 0; i < blk.count; ++i) {
                const std::size_t at_i = blk.first + i;
                kept += insn[at_i].size;
                if (literal_at[at_i] && insn[at_i].size == 2) kept += 2;   // narrow becomes wide
            }
            switch (blk.end) {
            case End::Return:
            case End::Tail:        blk.bytes = kept; break;
            case End::Uncond:      blk.bytes = kept - last.size + one_way; break;
            case End::Fallthrough: blk.bytes = kept + one_way; break;
            case End::Conditional:
                blk.bytes = kept - last.size + two_way + (blk.compare.empty() ? 0 : 4);
                break;
            }
        }
        if (!shape_ok) { drop(rep.rejected_shape); continue; }

        std::vector<uint32_t> states(blocks.size());
        for (std::size_t i = 0; i < states.size(); ++i) states[i] = static_cast<uint32_t>(i + 1);
        std::shuffle(states.begin(), states.end(), rng);
        for (std::size_t i = 0; i < blocks.size(); ++i) blocks[i].state = states[i];

        std::vector<std::size_t> order(blocks.size());
        for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::shuffle(order.begin(), order.end(), rng);

        std::size_t head_bytes = 0;
        for (std::size_t i = 0; i < head; ++i) head_bytes += insn[i].size;

        // The head, then one transition into the dispatcher, then the dispatcher itself: one compare and one conditional branch per block, and a trap past the end for a state that cannot happen.
        const std::size_t dispatch_at = head_bytes + one_way;
        const std::size_t per_case = 4 + branch_len;
        const std::size_t trap_at = dispatch_at + blocks.size() * per_case;
        std::size_t cursor = trap_at + 4;
        for (const std::size_t i : order) { blocks[i].at = cursor; cursor += blocks[i].bytes; }

        // One copy of every word the body reads through the pc, past the last block so nothing runs into it: every block ends in a branch, a return or a tail call, so control never reaches the end of the layout.
        std::vector<uint64_t> pool;
        for (std::size_t i = 0; i < n; ++i)
            if (literal_at[i] &&
                std::find(pool.begin(), pool.end(), literal_at[i]) == pool.end())
                pool.push_back(literal_at[i]);
        const std::size_t blocks_end = cursor;          // what the emitter must reach exactly
        cursor = (cursor + 3) & ~std::size_t{3};        // the pool is words, so it starts on one
        const std::size_t pool_at = cursor;
        cursor += pool.size() * 4;
        const std::size_t total = cursor;

        region.resize((region.size() + 15) & ~std::size_t{15}, 0);
        const uint64_t new_va = code_va + region.size();
        const auto where = [&](std::size_t off) { return new_va + off; };

        std::vector<uint8_t> out;
        out.reserve(total);
        char text[96];

        for (std::size_t i = 0; i < head; ++i)
            out.insert(out.end(), body.begin() + static_cast<long>(insn[i].address - lo),
                       body.begin() + static_cast<long>(insn[i].address - lo + insn[i].size));

        // Into the dispatcher with the first block's state.
        std::size_t entry_block = 0;
        if (!block_of(flat_lo, entry_block)) { drop(rep.rejected_shape); continue; }
        std::snprintf(text, sizeof(text), "mov%s %s, #%u", thumb ? ".w" : "", reg,
                      blocks[entry_block].state);
        shape_ok = emit(ks, text, where(out.size()), mov_len, out);
        if (shape_ok) {
            shape_ok = emit_branch(ks, cs, thumb ? "b.w" : "b", where(dispatch_at),
                                   where(out.size()), branch_len, out);
        }

        for (std::size_t b = 0; b < blocks.size() && shape_ok; ++b) {
            std::snprintf(text, sizeof(text), "cmp%s %s, #%u", thumb ? ".w" : "", reg,
                          blocks[b].state);
            shape_ok = emit(ks, text, where(out.size()), 4, out);
            if (!shape_ok) break;
            shape_ok = emit_branch(ks, cs, thumb ? "beq.w" : "beq", where(blocks[b].at),
                                   where(out.size()), branch_len, out);
        }
        if (shape_ok) {
            std::snprintf(text, sizeof(text), "udf%s #0", thumb ? ".w" : "");
            shape_ok = emit(ks, text, where(out.size()), 4, out);
        }

        for (const std::size_t b : order) {
            if (!shape_ok) break;
            const Block& blk = blocks[b];
            if (out.size() != blk.at) { shape_ok = false; break; }
            const std::size_t keep_insns =
                (blk.end == End::Uncond || blk.end == End::Conditional) ? blk.count - 1
                                                                        : blk.count;
            for (std::size_t i = 0; i < keep_insns && shape_ok; ++i) {
                const std::size_t at_i = blk.first + i;
                const cs_insn& in = insn[at_i];
                if (literal_at[at_i]) {
                    const auto it = std::find(pool.begin(), pool.end(), literal_at[at_i]);
                    const std::size_t slot =
                        static_cast<std::size_t>(it - pool.begin()) * 4 + pool_at;
                    const char* rd =
                        cs_reg_name(cs, static_cast<unsigned>(in.detail->arm.operands[0].reg));
                    shape_ok = rd && emit_literal(ks, cs, rd, where(slot), where(out.size()),
                                                  thumb, out);
                    continue;
                }
                out.insert(out.end(), body.begin() + static_cast<long>(in.address - lo),
                           body.begin() + static_cast<long>(in.address - lo + in.size));
            }
            const auto go = [&](uint32_t state) {
                std::snprintf(text, sizeof(text), "mov%s %s, #%u", thumb ? ".w" : "", reg, state);
                if (!emit(ks, text, where(out.size()), mov_len, out)) return false;
                return emit_branch(ks, cs, thumb ? "b.w" : "b", where(dispatch_at),
                                   where(out.size()), branch_len, out);
            };
            switch (blk.end) {
            case End::Return:
            case End::Tail:
                break;
            case End::Uncond:
                shape_ok = go(blocks[blk.taken_block].state);
                break;
            case End::Fallthrough:
                shape_ok = go(blocks[blk.next_block].state);
                break;
            case End::Conditional: {
                // The state for the path not taken first, then the taken one under the branch's own condition. mov does not touch the flags, so the condition the block computed is still the condition the second mov is tested against.
                std::snprintf(text, sizeof(text), "mov%s %s, #%u", thumb ? ".w" : "", reg,
                              blocks[blk.next_block].state);
                shape_ok = emit(ks, text, where(out.size()), mov_len, out);
                if (shape_ok && !blk.compare.empty()) {
                    std::snprintf(text, sizeof(text), "cmp%s %s, #0", thumb ? ".w" : "",
                                  blk.compare.c_str());
                    shape_ok = emit(ks, text, where(out.size()), 4, out);
                }
                if (shape_ok) {
                    // The it and the instruction it covers go to keystone together. Assembled on its own a conditional Thumb instruction has no it to belong to, and keystone answers with no bytes at all rather than an error -- which is what five of the six speakers in the synthetic image were refused for.
                    if (thumb)
                        std::snprintf(text, sizeof(text), "it %s\nmov%s.w %s, #%u",
                                      blk.cond.c_str(), blk.cond.c_str(), reg,
                                      blocks[blk.taken_block].state);
                    else
                        std::snprintf(text, sizeof(text), "mov%s %s, #%u", blk.cond.c_str(),
                                      reg, blocks[blk.taken_block].state);
                    shape_ok = emit(ks, text, where(out.size()), it_len + mov_len, out);
                }
                if (shape_ok)
                    shape_ok = emit_branch(ks, cs, thumb ? "b.w" : "b", where(dispatch_at),
                                           where(out.size()), branch_len, out);
                break;
            }
            }
        }
        if (shape_ok && out.size() != blocks_end) shape_ok = false;
        if (shape_ok) {
            out.resize(pool_at, 0);
            for (const uint64_t at_word : pool) {
                const std::size_t from = static_cast<std::size_t>(at_word - lo);
                out.insert(out.end(), body.begin() + static_cast<long>(from),
                           body.begin() + static_cast<long>(from + 4));
            }
        }
        if (!shape_ok || out.size() != total) { drop(rep.rejected_reach); continue; }

        // Read the whole thing back. Everything above was assembled one line at a time and checked only for length; this asks whether the bytes that came out decode as a body at all.
        {
            cs_insn* back = nullptr;
            // Up to the pool and no further: the words past it are data, and data that happens not to decode is not a fault.
            const std::size_t m = cs_disasm(cs, out.data(), blocks_end, new_va, 0, &back);
            uint64_t got = 0;
            for (std::size_t i = 0; i < m; ++i) got += back[i].size;
            if (m) cs_free(back, m);
            if (got != blocks_end) { drop(rep.rejected_reach); continue; }
        }

        cs_free(insn, n);
        region.insert(region.end(), out.begin(), out.end());
        region.resize((region.size() + 15) & ~std::size_t{15}, 0x00);
        moves.push_back({&e, new_va, static_cast<uint64_t>(out.size()), mode});
    }
    arm32::close_decoders(dec);

    {
        const std::size_t before = moves.size();
        moves.erase(std::remove_if(moves.begin(), moves.end(), [](const Move& m) {
                        return arm32::trampoline_size_for(m.entry->start, m.new_va,
                                                          m.mode) > m.entry->size;
                    }),
                    moves.end());
        rep.rejected_small += before - moves.size();
    }

    if (moves.empty()) {
        rep.error = "no body was eligible";
        return rep;
    }
    w.add_section(".0flat", region, /*executable=*/true);

    std::vector<arm32::MovedBody> described;
    described.reserve(moves.size());
    for (const Move& m : moves) described.push_back({m.entry, m.new_va, m.new_size});
    if (!arm32::rebuild_exidx(w, idx, described)) {
        rep.error = "the unwind index could not be rebuilt";
        return rep;
    }

    for (const Move& m : moves) {
        std::vector<uint8_t> tramp;
        if (!arm32::trampoline(m.entry->start, m.new_va, m.mode, tramp)) continue;
        if (tramp.size() > m.entry->size) continue;
        if (w.patch(m.entry->start, tramp)) {
            ++rep.flattened;
            rep.moves.emplace_back(m.entry->start, m.new_va);
        }
    }

    if (!w.save(out_path)) { rep.error = w.error(); return rep; }
    return rep;
}

} // namespace ObfuGuard

// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm64.h"

#include <algorithm>
#include <cstring>

namespace ObfuGuard::arm64 {
namespace {

constexpr std::size_t kInsn = 4;          // every aarch64 instruction is 4 bytes

uint32_t word_at(const std::vector<uint8_t>& b, std::size_t at) {
    uint32_t w = 0;
    std::memcpy(&w, b.data() + at, sizeof(w));
    return w;
}

void put_word(std::vector<uint8_t>& b, std::size_t at, uint32_t w) {
    std::memcpy(b.data() + at, &w, sizeof(w));
}

// Does `v` fit in a signed field of `bits` bits?
bool fits_signed(int64_t v, int bits) {
    const int64_t lim = int64_t{1} << (bits - 1);
    return v >= -lim && v < lim;
}

// b and bl: a 26-bit signed count of instructions, so +/-128 MB.
bool set_imm26(uint32_t& w, int64_t byte_off) {
    if (byte_off % 4) return false;
    const int64_t n = byte_off / 4;
    if (!fits_signed(n, 26)) return false;
    w = (w & 0xFC000000u) | (static_cast<uint32_t>(n) & 0x03FFFFFFu);
    return true;
}

// b.cond, cbz, cbnz and a literal ldr: 19 bits at [23:5], so +/-1 MB.
bool set_imm19(uint32_t& w, int64_t byte_off) {
    if (byte_off % 4) return false;
    const int64_t n = byte_off / 4;
    if (!fits_signed(n, 19)) return false;
    w = (w & ~(0x7FFFFu << 5)) | ((static_cast<uint32_t>(n) & 0x7FFFFu) << 5);
    return true;
}

// tbz and tbnz: 14 bits at [18:5], so +/-32 KB.
bool set_imm14(uint32_t& w, int64_t byte_off) {
    if (byte_off % 4) return false;
    const int64_t n = byte_off / 4;
    if (!fits_signed(n, 14)) return false;
    w = (w & ~(0x3FFFu << 5)) | ((static_cast<uint32_t>(n) & 0x3FFFu) << 5);
    return true;
}

// adr and adrp share a 21-bit immediate split in two: the low two bits sit at
// [30:29] and the other nineteen at [23:5]. For adr it counts bytes, for adrp
// it counts 4 KB pages.
bool set_adr_imm(uint32_t& w, int64_t v) {
    if (!fits_signed(v, 21)) return false;
    const uint32_t u = static_cast<uint32_t>(v) & 0x1FFFFFu;
    w &= ~((0x3u << 29) | (0x7FFFFu << 5));
    w |= (u & 0x3u) << 29;
    w |= ((u >> 2) & 0x7FFFFu) << 5;
    return true;
}

constexpr uint64_t kPage = 0x1000;
uint64_t page_of(uint64_t a) { return a & ~(kPage - 1); }

// What this has to say about one instruction to decide its fate.
enum class Form {
    None,        // nothing PC-relative about it
    B,           // b, bl           +/-128 MB
    Cond19,      // b.cond, cbz, cbnz, literal ldr   +/-1 MB
    Test14,      // tbz, tbnz       +/-32 KB
    Adr,         // adr             +/-1 MB
    Adrp,        // adrp            page-relative, always recomputed
    Indirect,    // br, blr and the authenticated forms
};

Form form_of(const cs_insn& in) {
    const char* m = in.mnemonic;
    auto is = [&](const char* s) { return std::strcmp(m, s) == 0; };
    if (is("b") || is("bl")) return Form::B;
    if (m[0] == 'b' && m[1] == '.') return Form::Cond19;
    if (is("cbz") || is("cbnz")) return Form::Cond19;
    if (is("tbz") || is("tbnz")) return Form::Test14;
    if (is("adr")) return Form::Adr;
    if (is("adrp")) return Form::Adrp;
    // Only a branch, never a call. blr leaves the address it jumps to in a
    // register that was computed at run time, and moving the body changes
    // nothing about that computation -- the one part of it that depends on
    // where the code sits is an adrp, and that is repaired.
    //
    // br is not refused on sight either. Form::Indirect only means the
    // question has to be asked: classify_indirect walks back to whatever
    // defined the register, and the answer is usually that moving the code
    // cannot reach it. What this form carries is "ask", not "no".
    if (is("br") || is("braa") || is("brab") || is("braaz") || is("brabz"))
        return Form::Indirect;
    // A literal load names an address rather than a base register.
    if (std::strncmp(m, "ldr", 3) == 0) {
        const cs_arm64& a = in.detail->arm64;
        if (a.op_count == 2 && a.operands[1].type == ARM64_OP_IMM) return Form::Cond19;
    }
    return Form::None;
}

// Where a PC-relative instruction points. The LAST immediate, never the
// first: tbz and tbnz carry the bit number ahead of the label, and reading
// that as an address makes every one of them look like it leaves the body.
bool target_of(const cs_insn& in, uint64_t& out) {
    const cs_arm64& a = in.detail->arm64;
    for (int i = a.op_count - 1; i >= 0; --i) {
        if (a.operands[i].type == ARM64_OP_IMM) {
            out = static_cast<uint64_t>(a.operands[i].imm);
            return true;
        }
    }
    return false;
}

} // namespace

const char* to_string(FixResult r) noexcept {
    switch (r) {
    case FixResult::Ok:             return "ok";
    case FixResult::Undecodable:    return "the bytes are not all instructions";
    case FixResult::OutOfRange:     return "a reference leaving the body cannot reach that far";
    case FixResult::IndirectBranch: return "an indirect branch this cannot account for";
    case FixResult::NotCode:        return "a repaired reference points outside the image";
    }
    return "unknown";
}

std::size_t trampoline_size(uint32_t keep) noexcept {
    return keep ? 2 * kInsn : kInsn;
}

uint32_t leading_bti(const std::vector<uint8_t>& body) noexcept {
    if (body.size() < kInsn) return 0;
    // BTI is a HINT with CRm 0100, and its four forms -- none, c, j, jc --
    // are 0xD503241F, 245F, 249F and 24DF. They differ only in bits 7 and 6,
    // so masking those off and comparing identifies all four and nothing
    // else: the odd op2 values in the same CRm are other hints and do not
    // match.
    const uint32_t w = word_at(body, 0);
    return (w & 0xFFFFFF3Fu) == 0xD503241Fu ? w : 0;
}

bool trampoline(uint64_t at, uint64_t to, uint32_t keep, std::vector<uint8_t>& out) {
    out.clear();
    if (keep) {
        out.resize(kInsn);
        put_word(out, 0, keep);
        at += kInsn;
    }
    uint32_t b = 0x14000000u;                   // b
    if (!set_imm26(b, static_cast<int64_t>(to) - static_cast<int64_t>(at))) return false;
    const std::size_t off = out.size();
    out.resize(off + kInsn);
    put_word(out, off, b);
    return true;
}

FixResult fix_body(csh cs, const ElfWriter& w, std::vector<uint8_t>& body,
                   uint64_t old_va, int64_t delta) {
    if (body.empty() || body.size() % kInsn) return FixResult::Undecodable;

    cs_insn* insn = nullptr;
    const std::size_t n = cs_disasm(cs, body.data(), body.size(), old_va, 0, &insn);
    if (n == 0) return FixResult::Undecodable;

    // On a machine where every instruction is four bytes, a decode that stops
    // short does not mean the decoder gave up on one instruction: it means the
    // bytes stopped being instructions. A literal pool in the middle of a
    // function reads as garbage or as nothing at all, and a body holding one
    // cannot be moved without moving the pool with it.
    if (n * kInsn != body.size()) { cs_free(insn, n); return FixResult::Undecodable; }

    const uint64_t lo = old_va, hi = old_va + body.size();
    const uint64_t new_va = static_cast<uint64_t>(static_cast<int64_t>(old_va) + delta);

    // What each PC-relative instruction named before anything was touched.
    // Nothing a relocation does may change any of these, and comparing them
    // afterwards is the check that each immediate went into the right field:
    // these bytes are written field by field, not assembled from text.
    struct Ref { std::size_t at; Form form; uint64_t target; };
    std::vector<Ref> refs;
    refs.reserve(n / 4);

    FixResult verdict = FixResult::Ok;
    bool checked_relocs = false, stale_table = false;
    for (std::size_t i = 0; i < n && verdict == FixResult::Ok; ++i) {
        const Form f = form_of(insn[i]);
        if (f == Form::None) continue;
        if (f == Form::Indirect) {
            // Moving the body keeps the bytes in the same order at a new
            // address, so a branch through a run-time pointer, and one whose
            // base is an adr naming a byte inside this body, both still go
            // where they went. Anything else this cannot account for.
            const IndirectKind k = classify_indirect(cs, insn, n, i, lo, hi);
            if (k == IndirectKind::Unknown) {
                verdict = FixResult::IndirectBranch;
                break;
            }
            // One thing a run-time pointer can be is an ABSOLUTE address into
            // this very body, from a table the loader filled in: a list of
            // relative relocations whose addends land in the middle of the
            // function. Reading that back and branching to it names the old
            // copy, which keeps working only because the old bytes are left
            // where they were -- and no FDE describes them any more. Asked
            // once, and only when there is an indirect branch to ask about.
            if (!checked_relocs) {
                checked_relocs = true;
                stale_table = w.relative_pointer_inside(lo, hi);
            }
            if (stale_table) {
                verdict = FixResult::IndirectBranch;
                break;
            }
            continue;
        }
        uint64_t target = 0;
        if (!target_of(insn[i], target)) { verdict = FixResult::Undecodable; break; }
        refs.push_back({static_cast<std::size_t>(insn[i].address - old_va), f, target});
    }
    cs_free(insn, n);
    if (verdict != FixResult::Ok) return verdict;

    for (const Ref& r : refs) {
        const uint64_t new_pc = new_va + r.at;
        uint32_t word = word_at(body, r.at);

        if (r.form == Form::Adrp) {
            // Page-relative, so it changes meaning wherever it lands even
            // though the page it names has not moved. The `add` or `ldr` that
            // consumes it holds the low 12 bits of the same address, and those
            // do not change, so the pair never has to be matched up.
            const int64_t pages = (static_cast<int64_t>(r.target) -
                                   static_cast<int64_t>(page_of(new_pc))) /
                                  static_cast<int64_t>(kPage);
            if (!set_adr_imm(word, pages)) return FixResult::OutOfRange;
            put_word(body, r.at, word);
            continue;
        }

        // A reference that stays inside the body moved with it, so its
        // displacement is still right and touching it would be a mistake.
        if (r.target >= lo && r.target < hi) continue;
        if (!w.is_mapped(r.target)) return FixResult::NotCode;

        const int64_t rel = static_cast<int64_t>(r.target) - static_cast<int64_t>(new_pc);
        bool ok = false;
        switch (r.form) {
        case Form::B:      ok = set_imm26(word, rel); break;
        case Form::Cond19: ok = set_imm19(word, rel); break;
        case Form::Test14: ok = set_imm14(word, rel); break;
        case Form::Adr:    ok = set_adr_imm(word, rel); break;
        default:           ok = false; break;
        }
        if (!ok) return FixResult::OutOfRange;
        put_word(body, r.at, word);
    }

    // Read the repaired bytes back at the address they will live at, and
    // require every one of them to name exactly what it named before. An
    // immediate written into the wrong field decodes as a different target,
    // not as a decode failure, so this is the check that catches it.
    cs_insn* after = nullptr;
    const std::size_t m = cs_disasm(cs, body.data(), body.size(), new_va, 0, &after);
    if (m != n) { if (m) cs_free(after, m); return FixResult::Undecodable; }
    std::size_t seen = 0;
    for (std::size_t i = 0; i < m && verdict == FixResult::Ok; ++i) {
        const Form f = form_of(after[i]);
        // Indirect names no address, so the pass above recorded nothing for
        // it. Letting it consume a Ref here would hand every later
        // instruction the entry belonging to the one before, and the first
        // mismatched form would be reported as bytes that are not code.
        if (f == Form::None || f == Form::Indirect) continue;
        if (seen >= refs.size()) { verdict = FixResult::Undecodable; break; }
        const Ref& r = refs[seen++];
        uint64_t t = 0;
        if (f != r.form || !target_of(after[i], t)) { verdict = FixResult::Undecodable; break; }
        // Everything but an internal reference must still name the same
        // address; an internal one must have followed the body.
        const uint64_t want = (r.form != Form::Adrp && r.target >= lo && r.target < hi)
                                  ? static_cast<uint64_t>(static_cast<int64_t>(r.target) + delta)
                                  : r.target;
        if (t != want) verdict = FixResult::OutOfRange;
    }
    if (seen != refs.size() && verdict == FixResult::Ok) verdict = FixResult::Undecodable;
    cs_free(after, m);
    return verdict;
}


// --------------------------------------------------------------------------
// Flattening

namespace {

constexpr uint32_t kMrsNzcvX17 = 0xD53B4211u;   // mrs x17, nzcv
constexpr uint32_t kMsrNzcvX17 = 0xD51B4211u;   // msr nzcv, x17

// movz w16, #imm16
uint32_t movz_w16(uint32_t imm16) {
    return 0x52800000u | ((imm16 & 0xFFFFu) << 5) | 16u;
}

// cmp w16, #imm12  (subs wzr, w16, #imm12)
uint32_t cmp_w16(uint32_t imm12) {
    return 0x7100001Fu | ((imm12 & 0xFFFu) << 10) | (16u << 5);
}

// b.ne rel
bool bne(int64_t rel, uint32_t& out) {
    uint32_t w = 0x54000001u;                   // cond = NE
    if (!set_imm19(w, rel)) return false;
    out = w;
    return true;
}

// b rel
bool b_uncond(int64_t rel, uint32_t& out) {
    uint32_t w = 0x14000000u;
    if (!set_imm26(w, rel)) return false;
    out = w;
    return true;
}

void push_word(std::vector<uint8_t>& v, uint32_t w) {
    const std::size_t at = v.size();
    v.resize(at + kInsn);
    put_word(v, at, w);
}

} // namespace

uint32_t word_of(const std::vector<uint8_t>& body, std::size_t at) noexcept {
    return word_at(body, at);
}

void set_word(std::vector<uint8_t>& body, std::size_t at, uint32_t w) noexcept {
    put_word(body, at, w);
}

bool transition(uint64_t at, uint32_t state, uint64_t dispatch, std::vector<uint8_t>& out) {
    if (state > kMaxState) return false;
    uint32_t jump = 0;
    // The b sits two instructions in, which is what it must measure from.
    const int64_t rel = static_cast<int64_t>(dispatch) -
                        static_cast<int64_t>(at + 2 * kInsn);
    if (!b_uncond(rel, jump)) return false;
    out.clear();
    out.reserve(kTransitionLen);
    push_word(out, kMrsNzcvX17);
    push_word(out, movz_w16(state));
    push_word(out, jump);
    return true;
}

bool dispatch_arm(uint64_t at, uint32_t state, uint64_t next, uint64_t block,
                  std::vector<uint8_t>& out) {
    if (state > kMaxState) return false;
    uint32_t skip = 0, enter = 0;
    if (!bne(static_cast<int64_t>(next) - static_cast<int64_t>(at + kInsn), skip)) return false;
    if (!b_uncond(static_cast<int64_t>(block) - static_cast<int64_t>(at + 3 * kInsn), enter))
        return false;
    out.clear();
    out.reserve(kArmLen);
    push_word(out, cmp_w16(state));
    push_word(out, skip);
    push_word(out, kMsrNzcvX17);
    push_word(out, enter);
    return true;
}

bool uses_scratch(csh cs, const cs_insn& in) noexcept {
    auto is_scratch = [](unsigned r) {
        return r == ARM64_REG_X16 || r == ARM64_REG_X17 ||
               r == ARM64_REG_W16 || r == ARM64_REG_W17;
    };
    // Explicit operands first, then what the instruction touches without
    // naming -- cs_regs_access reports both, but only when detail is on and
    // the build knows this instruction, so the explicit pass is not redundant.
    const cs_arm64& a = in.detail->arm64;
    for (uint8_t i = 0; i < a.op_count; ++i) {
        const cs_arm64_op& op = a.operands[i];
        if (op.type == ARM64_OP_REG && is_scratch(op.reg)) return true;
        if (op.type == ARM64_OP_MEM) {
            if (op.mem.base && is_scratch(op.mem.base)) return true;
            if (op.mem.index && is_scratch(op.mem.index)) return true;
        }
    }
    cs_regs read{}, written{};
    uint8_t nread = 0, nwritten = 0;
    if (cs_regs_access(cs, &in, read, &nread, written, &nwritten) == CS_ERR_OK) {
        for (uint8_t i = 0; i < nread; ++i)
            if (is_scratch(read[i])) return true;
        for (uint8_t i = 0; i < nwritten; ++i)
            if (is_scratch(written[i])) return true;
    }
    return false;
}

Branch branch_of(const cs_insn& in, uint64_t& target) noexcept {
    target = 0;
    const char* m = in.mnemonic;
    auto is = [&](const char* s) { return std::strcmp(m, s) == 0; };
    if (is("br") || is("braa") || is("brab") || is("braaz") || is("brabz"))
        return Branch::Indirect;
    if (is("ret") || is("retaa") || is("retab")) return Branch::Return;
    // eret and the exception-return family end a block too, and nothing this
    // emits should ever meet one in user code.
    if (is("eret") || is("eretaa") || is("eretab")) return Branch::Return;
    const Form f = form_of(in);
    if (f == Form::B || f == Form::Cond19 || f == Form::Test14) {
        // A literal ldr is Cond19 as well, and names data rather than a block.
        if (std::strncmp(m, "ldr", 3) == 0) return Branch::None;
        if (!target_of(in, target)) return Branch::None;
        if (is("bl")) return Branch::Call;
        if (is("b")) return Branch::Uncond;
        return Branch::Conditional;
    }
    return Branch::None;
}

// --- what feeds an indirect branch -------------------------------------

namespace {

// capstone's cs_regs_access says `cmp x16, x8` WRITES x16. It does not: cmp
// is `subs xzr, x16, x8`, and the only thing it writes is NZCV. Believing it
// would end the walk below at an instruction that defined nothing, and report
// a branch as safe on the strength of an instruction that never touched its
// register. The compare aliases are the family that does this.
bool defines_nothing(const cs_insn& in) noexcept {
    const char* m = in.mnemonic;
    auto is = [&](const char* s) { return std::strcmp(m, s) == 0; };
    return is("cmp") || is("cmn") || is("tst") || is("ccmp") || is("ccmn");
}

// w8 and x8 are one register: a write to the 32-bit half defines the 64-bit
// whole, because aarch64 zeroes the top. X29 and X30 are spelled FP and LR
// and sit outside the contiguous X0..X28 run, so they are mapped by name.
unsigned canon(unsigned r) noexcept {
    if (r >= ARM64_REG_W0 && r <= ARM64_REG_W28)
        return ARM64_REG_X0 + (r - ARM64_REG_W0);
    if (r == ARM64_REG_W29) return ARM64_REG_X29;
    if (r == ARM64_REG_W30) return ARM64_REG_X30;
    if (r == ARM64_REG_WZR) return ARM64_REG_XZR;
    if (r == ARM64_REG_WSP) return ARM64_REG_SP;
    return r;
}

bool defines(csh cs, const cs_insn& in, unsigned want) noexcept {
    if (defines_nothing(in)) return false;
    cs_regs read{}, written{};
    uint8_t nread = 0, nwritten = 0;
    if (cs_regs_access(cs, &in, read, &nread, written, &nwritten) != CS_ERR_OK)
        return true;   // cannot tell: treat as a definition and stop the walk
    for (uint8_t i = 0; i < nwritten; ++i)
        if (canon(written[i]) == want) return true;
    return false;
}

bool loads_from_memory(const cs_insn& in) noexcept {
    const char* m = in.mnemonic;
    return std::strncmp(m, "ldr", 3) == 0 || std::strncmp(m, "ldp", 3) == 0 ||
           std::strncmp(m, "ldur", 4) == 0 || std::strncmp(m, "ldax", 4) == 0 ||
           std::strncmp(m, "ldar", 4) == 0 || std::strncmp(m, "ldtr", 4) == 0;
}

} // namespace

IndirectKind classify_indirect(csh cs, const cs_insn* insn, std::size_t n,
                               std::size_t idx, uint64_t lo, uint64_t hi) noexcept {
    if (!insn || idx >= n || !insn[idx].detail) return IndirectKind::Unknown;
    const cs_arm64& br = insn[idx].detail->arm64;
    if (br.op_count < 1 || br.operands[0].type != ARM64_OP_REG)
        return IndirectKind::Unknown;

    // Every address something inside this body can jump to. Reaching one of
    // them while walking back means control could have arrived there from
    // somewhere else, and whatever came before it did not necessarily run.
    std::vector<uint64_t> targets;
    targets.reserve(n / 8);
    for (std::size_t i = 0; i < n; ++i) {
        uint64_t t = 0;
        const Branch b = branch_of(insn[i], t);
        if (b == Branch::Uncond || b == Branch::Conditional || b == Branch::Call)
            targets.push_back(t);
    }
    auto is_target = [&](uint64_t a) {
        return std::find(targets.begin(), targets.end(), a) != targets.end();
    };

    // 25 instructions is past the longest of these sequences seen in the
    // measurement; beyond it the answer would be a guess either way.
    constexpr std::size_t kWalk = 25;
    unsigned want = canon(br.operands[0].reg);

    const std::size_t stop = idx > kWalk ? idx - kWalk : 0;
    for (std::size_t j = idx; j-- > stop;) {
        const cs_insn& in = insn[j];
        uint64_t unused = 0;
        if (branch_of(in, unused) != Branch::None) return IndirectKind::Unknown;
        // branch_of does not classify blr -- an indirect call is not a branch
        // the flattener has to reason about -- but the walk still has to stop
        // at one. A call clobbers the caller-saved registers, so a definition
        // from before it tells us nothing about what the branch will read.
        if (std::strncmp(in.mnemonic, "blr", 3) == 0) return IndirectKind::Unknown;
        if (is_target(in.address)) return IndirectKind::Unknown;
        if (!in.detail) return IndirectKind::Unknown;
        if (!defines(cs, in, want)) continue;

        const cs_arm64& a = in.detail->arm64;
        const char* m = in.mnemonic;
        auto is = [&](const char* s) { return std::strcmp(m, s) == 0; };

        // A load puts a value from memory in the register. Where the code
        // sits does not change what that memory holds.
        if (loads_from_memory(in)) return IndirectKind::FromMemory;

        // Anything else must name the register it writes as its first
        // operand for the walk to follow it any further.
        if (a.op_count < 1 || a.operands[0].type != ARM64_OP_REG ||
            canon(a.operands[0].reg) != want)
            return IndirectKind::Unknown;

        if (is("adr")) {
            const uint64_t t = a.operands[a.op_count - 1].imm >= 0
                                   ? static_cast<uint64_t>(a.operands[a.op_count - 1].imm)
                                   : 0;
            return (t >= lo && t < hi) ? IndirectKind::BaseInBody : IndirectKind::Unknown;
        }
        // An adrp names a page outside the body -- the table itself, in the
        // shape that would need the table rebuilt. Not implemented, refused.
        if (is("adrp")) return IndirectKind::Unknown;

        // add and mov pass the question to the register they read.
        if ((is("add") || is("mov") || is("orr")) && a.op_count >= 2 &&
            a.operands[1].type == ARM64_OP_REG) {
            want = canon(a.operands[1].reg);
            continue;
        }
        return IndirectKind::Unknown;
    }
    return IndirectKind::Unknown;
}


bool set_branch_target(const cs_insn& in, uint64_t at, uint64_t to, uint32_t& word) noexcept {
    const int64_t rel = static_cast<int64_t>(to) - static_cast<int64_t>(at);
    switch (form_of(in)) {
    case Form::B:      return set_imm26(word, rel);
    case Form::Cond19: return set_imm19(word, rel);
    case Form::Test14: return set_imm14(word, rel);
    default:           return false;
    }
}

bool is_pc_relative(const cs_insn& in) noexcept {
    return form_of(in) != Form::None;
}

FixResult retarget(const cs_insn& in, uint64_t new_pc, uint32_t& word) noexcept {
    const Form f = form_of(in);
    if (f == Form::None) return FixResult::Ok;
    if (f == Form::Indirect) return FixResult::IndirectBranch;
    uint64_t target = 0;
    if (!target_of(in, target)) return FixResult::Undecodable;

    if (f == Form::Adrp) {
        const int64_t pages = (static_cast<int64_t>(target) -
                               static_cast<int64_t>(page_of(new_pc))) /
                              static_cast<int64_t>(kPage);
        return set_adr_imm(word, pages) ? FixResult::Ok : FixResult::OutOfRange;
    }
    const int64_t rel = static_cast<int64_t>(target) - static_cast<int64_t>(new_pc);
    bool ok = false;
    switch (f) {
    case Form::B:      ok = set_imm26(word, rel); break;
    case Form::Cond19: ok = set_imm19(word, rel); break;
    case Form::Test14: ok = set_imm14(word, rel); break;
    case Form::Adr:    ok = set_adr_imm(word, rel); break;
    default:           ok = false; break;
    }
    return ok ? FixResult::Ok : FixResult::OutOfRange;
}

} // namespace ObfuGuard::arm64

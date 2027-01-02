// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm64.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <set>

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

// adr and adrp share a 21-bit immediate split in two: the low two bits sit at [30:29] and the other nineteen at [23:5]. For adr it counts bytes, for adrp it counts 4 KB pages.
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
    // Only a branch, never a call. blr leaves the address it jumps to in a register that was computed at run time, and moving the body changes nothing about that computation -- the one part of it that depends on where the code sits is an adrp, and that is repaired.
    //
    // br is not refused on sight either. Form::Indirect only means the question has to be asked: classify_indirect walks back to whatever defined the register, and the answer is usually that moving the code cannot reach it. What this form carries is "ask", not "no".
    if (is("br") || is("braa") || is("brab") || is("braaz") || is("brabz"))
        return Form::Indirect;
    // A literal load names an address rather than a base register.
    if (std::strncmp(m, "ldr", 3) == 0) {
        const cs_arm64& a = in.detail->arm64;
        if (a.op_count == 2 && a.operands[1].type == ARM64_OP_IMM) return Form::Cond19;
    }
    return Form::None;
}

// Where a PC-relative instruction points. The LAST immediate, never the first: tbz and tbnz carry the bit number ahead of the label, and reading that as an address makes every one of them look like it leaves the body.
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
    // BTI is a HINT with CRm 0100, and its four forms -- none, c, j, jc -- are 0xD503241F, 245F, 249F and 24DF. They differ only in bits 7 and 6, so masking those off and comparing identifies all four and nothing else: the odd op2 values in the same CRm are other hints and do not match.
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

    // On a machine where every instruction is four bytes, a decode that stops short does not mean the decoder gave up on one instruction: it means the bytes stopped being instructions. A literal pool in the middle of a function reads as garbage or as nothing at all, and a body holding one cannot be moved without moving the pool with it.
    if (n * kInsn != body.size()) { cs_free(insn, n); return FixResult::Undecodable; }

    const uint64_t lo = old_va, hi = old_va + body.size();
    const uint64_t new_va = static_cast<uint64_t>(static_cast<int64_t>(old_va) + delta);

    // What each PC-relative instruction named before anything was touched. Nothing a relocation does may change any of these, and comparing them afterwards is the check that each immediate went into the right field: these bytes are written field by field, not assembled from text.
    struct Ref { std::size_t at; Form form; uint64_t target; };
    std::vector<Ref> refs;
    refs.reserve(n / 4);

    FixResult verdict = FixResult::Ok;
    bool checked_relocs = false, stale_table = false;
    for (std::size_t i = 0; i < n && verdict == FixResult::Ok; ++i) {
        const Form f = form_of(insn[i]);
        if (f == Form::None) continue;
        if (f == Form::Indirect) {
            // Moving the body keeps the bytes in the same order at a new address, so a branch through a run-time pointer, and one whose base is an adr naming a byte inside this body, both still go where they went. Anything else this cannot account for.
            const IndirectKind k = classify_indirect(cs, insn, n, i, lo, hi);
            if (k == IndirectKind::Unknown) {
                verdict = FixResult::IndirectBranch;
                break;
            }
            // One thing a run-time pointer can be is an ABSOLUTE address into this very body, from a table the loader filled in: a list of relative relocations whose addends land in the middle of the function. Reading that back and branching to it names the old copy, which keeps working only because the old bytes are left where they were -- and no FDE describes them any more. Asked once, and only when there is an indirect branch to ask about.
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
            // Page-relative, so it changes meaning wherever it lands even though the page it names has not moved. The `add` or `ldr` that consumes it holds the low 12 bits of the same address, and those do not change, so the pair never has to be matched up.
            const int64_t pages = (static_cast<int64_t>(r.target) -
                                   static_cast<int64_t>(page_of(new_pc))) /
                                  static_cast<int64_t>(kPage);
            if (!set_adr_imm(word, pages)) return FixResult::OutOfRange;
            put_word(body, r.at, word);
            continue;
        }

        // A reference that stays inside the body moved with it, so its displacement is still right and touching it would be a mistake.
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

    // Read the repaired bytes back at the address they will live at, and require every one of them to name exactly what it named before. An immediate written into the wrong field decodes as a different target, not as a decode failure, so this is the check that catches it.
    cs_insn* after = nullptr;
    const std::size_t m = cs_disasm(cs, body.data(), body.size(), new_va, 0, &after);
    if (m != n) { if (m) cs_free(after, m); return FixResult::Undecodable; }
    std::size_t seen = 0;
    for (std::size_t i = 0; i < m && verdict == FixResult::Ok; ++i) {
        const Form f = form_of(after[i]);
        // Indirect names no address, so the pass above recorded nothing for it. Letting it consume a Ref here would hand every later instruction the entry belonging to the one before, and the first mismatched form would be reported as bytes that are not code.
        if (f == Form::None || f == Form::Indirect) continue;
        if (seen >= refs.size()) { verdict = FixResult::Undecodable; break; }
        const Ref& r = refs[seen++];
        uint64_t t = 0;
        if (f != r.form || !target_of(after[i], t)) { verdict = FixResult::Undecodable; break; }
        // Everything but an internal reference must still name the same address; an internal one must have followed the body.
        const uint64_t want = (r.form != Form::Adrp && r.target >= lo && r.target < hi)
                                  ? static_cast<uint64_t>(static_cast<int64_t>(r.target) + delta)
                                  : r.target;
        if (t != want) verdict = FixResult::OutOfRange;
    }
    if (seen != refs.size() && verdict == FixResult::Ok) verdict = FixResult::Undecodable;
    cs_free(after, m);
    return verdict;
}


// -------------------------------------------------------------------------- Flattening

namespace {

// Whether `text` names register number `reg` in either width. Written out of the operand string and not asked of capstone's register lists, which give the first operand of a comparison as written and not as read, and give umov out of lane zero as touching nothing at all.
bool names(const char* text, std::size_t len, unsigned reg) noexcept {
    for (std::size_t i = 0; i < len; ++i) {
        if (text[i] != 'x' && text[i] != 'w') continue;
        if (i && (std::isalnum(static_cast<unsigned char>(text[i - 1])) || text[i - 1] == '_')) continue;
        unsigned n = 0;
        std::size_t k = i + 1;
        for (; k < len && std::isdigit(static_cast<unsigned char>(text[k])); ++k) n = n * 10 + static_cast<unsigned>(text[k] - '0');
        if (k > i + 1 && n == reg && (k == len || !std::isalnum(static_cast<unsigned char>(text[k])))) return true;
    }
    return false;
}

// What names a register first and reads it: stores, comparisons, tests, the moves that replace only part of one, and the atomics that take their operand before their result.
bool reads_its_first(const char* m) noexcept {
    static const char* const starts[] = {"st", "cmp", "cmn", "tst", "ccm", "cb", "tb", "br", "blr", "movk", "bfi", "bfxil", "bfm", "bfc", "msr", "prfm", "cas",
                                         "swp", "pac", "aut", "xpac", "ldadd", "ldclr", "ldset", "ldeor", "ldsmax", "ldsmin", "ldumax", "ldumin"};
    for (const char* s : starts)
        if (std::strncmp(m, s, std::strlen(s)) == 0) return true;
    return false;
}

} // namespace

uint32_t word_of(const std::vector<uint8_t>& body, std::size_t at) noexcept {
    return word_at(body, at);
}

void set_word(std::vector<uint8_t>& body, std::size_t at, uint32_t w) noexcept {
    put_word(body, at, w);
}

uint32_t put_state(unsigned reg, uint32_t state) noexcept {
    return 0x52800000u | ((state & 0xFFFFu) << 5) | reg;
}

uint32_t count_down(unsigned reg, int64_t by) noexcept {
    const uint32_t step = static_cast<uint32_t>(by < 0 ? -by : by) & 0xFFFu;
    return (by < 0 ? 0x11000000u : 0x51000000u) | (step << 10) | (reg << 5) | reg;
}

bool branch_if_zero(unsigned reg, uint64_t at, uint64_t to, uint32_t& word) noexcept {
    word = 0x34000000u | reg;
    return set_imm19(word, static_cast<int64_t>(to) - static_cast<int64_t>(at));
}

bool branch_to(uint64_t at, uint64_t to, uint32_t& word) noexcept {
    word = 0x14000000u;
    return set_imm26(word, static_cast<int64_t>(to) - static_cast<int64_t>(at));
}

bool address_pair(unsigned reg, uint64_t at, uint64_t to, uint32_t& page, uint32_t& low) noexcept {
    page = 0x90000000u | reg;
    low = 0x91000000u | (static_cast<uint32_t>(to & (kPage - 1)) << 10) | (reg << 5) | reg;
    return set_adr_imm(page, (static_cast<int64_t>(page_of(to)) - static_cast<int64_t>(page_of(at))) / static_cast<int64_t>(kPage));
}

bool reads_register(const cs_insn& in, unsigned reg) noexcept {
    const std::size_t m = std::strlen(in.mnemonic), n = std::strlen(in.op_str);
    // pacia1716 and its kin sign x17 with x16 and name neither.
    if (m > 4 && std::strcmp(in.mnemonic + m - 4, "1716") == 0) return reg > 15;
    if (!names(in.op_str, n, reg)) return false;
    const char* comma = std::strchr(in.op_str, ',');
    const std::size_t first = comma ? static_cast<std::size_t>(comma - in.op_str) : n;
    if (reads_its_first(in.mnemonic) || std::memchr(in.op_str, '[', first)) return true;
    const char* rest = comma ? comma + 1 : in.op_str + n;
    // A load of a pair writes two.
    if (rest != in.op_str + n && (std::strncmp(in.mnemonic, "ldp", 3) == 0 || std::strcmp(in.mnemonic, "ldnp") == 0 ||
                                  std::strcmp(in.mnemonic, "ldxp") == 0 || std::strcmp(in.mnemonic, "ldaxp") == 0)) {
        const char* second = std::strchr(rest, ',');
        rest = second ? second + 1 : in.op_str + n;
    }
    return names(rest, static_cast<std::size_t>(in.op_str + n - rest), reg);
}

bool writes_register(const cs_insn& in, unsigned reg) noexcept {
    return !reads_its_first(in.mnemonic) && std::strcmp(in.mnemonic, "bl") != 0 && names(in.op_str, std::strlen(in.op_str), reg);
}

std::size_t Callees::decode(uint64_t at, std::size_t count, cs_insn** out) const {
    std::vector<uint8_t> code;
    for (std::size_t bytes = count * kInsn; bytes >= kInsn && code.empty(); bytes /= 2) code = w_.read(at, bytes);
    return code.empty() ? 0 : cs_disasm(cs_, code.data(), code.size(), at, 0, out);
}

bool Callees::ends_in_a_call(const cs_insn& in, Branch b) const {
    return b == Branch::Call && std::binary_search(starts_.begin(), starts_.end(), in.address + kInsn);
}

bool Callees::want(const cs_insn& in, unsigned reg) {
    uint64_t to = 0;
    const Branch b = branch_of(in, to);
    // Through a register there is no telling where it goes. x16 and x17 are what a veneer on the way may overwrite, so nobody passes anything there; the others are only free by convention.
    if (b == Branch::Indirect || std::strncmp(in.mnemonic, "blr", 3) == 0) return reg < 16;
    return b == Branch::Call && want_called(to, reg);
}

bool Callees::want_called(uint64_t at, unsigned reg) {
    const auto key = std::make_pair(at, reg);
    const auto it = calls_.find(key);
    if (it != calls_.end()) return it->second;
    calls_[key] = false;                        // for a cycle of calls, which adds nothing to what its first pass finds
    return calls_[key] = called(at, reg);
}

namespace {

// unw_getcontext and its like: every register in turn, each at its own number times eight from x0. It reads them all and takes nothing, since what a temporary holds at a call is no more than what the caller happened to leave there. Every library with libunwind in it has one, and it is a straight line away from whatever throws, which operator new does.
bool saves_every_register(const cs_insn* insn, std::size_t n) {
    std::size_t pairs = 0;
    for (std::size_t i = 0; i < n && pairs < 6; ++i) {
        const cs_arm64& a = insn[i].detail->arm64;
        if (std::strcmp(insn[i].mnemonic, "stp") != 0 || a.op_count != 3 || a.operands[2].type != ARM64_OP_MEM || a.operands[2].mem.base != ARM64_REG_X0) continue;
        pairs += a.operands[0].reg == ARM64_REG_X0 + 2 * pairs && a.operands[1].reg == ARM64_REG_X0 + 2 * pairs + 1 && a.operands[2].mem.disp == static_cast<int>(16 * pairs);
    }
    return pairs == 6;
}

} // namespace

bool Callees::called(uint64_t at, unsigned reg) {
    cs_insn* insn = nullptr;
    const std::size_t n = decode(at, 64, &insn);
    if (!n) return reg < 16;
    bool wants = false;
    const std::size_t look = saves_every_register(insn, n) ? 0 : n;
    for (std::size_t i = 0; i < look; ++i) {
        uint64_t to = 0;
        const Branch b = branch_of(insn[i], to);
        if (reads_register(insn[i], reg) || want(insn[i], reg) || (b == Branch::Uncond && want_at(to, reg))) { wants = true; break; }
        if (writes_register(insn[i], reg) || (b != Branch::None && b != Branch::Call) || ends_in_a_call(insn[i], b)) break;
    }
    cs_free(insn, n);
    return wants;
}

bool Callees::want_at(uint64_t at, unsigned reg) {
    const auto key = std::make_pair(at, reg);
    const auto it = jumps_.find(key);
    if (it != jumps_.end()) return it->second;
    jumps_[key] = true;                         // for a path that comes back here by way of a call
    bool wants = false;
    std::set<uint64_t> seen;
    std::vector<uint64_t> todo{at};
    while (!todo.empty() && !wants) {
        uint64_t from = todo.back();
        todo.pop_back();
        for (bool on = true; on && !wants;) {
            cs_insn* insn = nullptr;
            const std::size_t n = decode(from, 64, &insn);
            if (!n) { wants = reg < 16; break; }
            for (std::size_t i = 0; i < n && on && !wants; ++i) {
                if (!seen.insert(insn[i].address).second) { on = false; break; }
                uint64_t to = 0;
                const Branch b = branch_of(insn[i], to);
                // Further than any function a compiler writes, and not worth finding out.
                wants = seen.size() > 20000 || reads_register(insn[i], reg) || want(insn[i], reg);
                if (b == Branch::Uncond || b == Branch::Conditional) todo.push_back(to);
                on = !writes_register(insn[i], reg) && !ends_in_a_call(insn[i], b) && (b == Branch::None || b == Branch::Call || b == Branch::Conditional);
            }
            from = insn[n - 1].address + kInsn;
            cs_free(insn, n);
        }
    }
    return jumps_[key] = wants;
}

Branch branch_of(const cs_insn& in, uint64_t& target) noexcept {
    target = 0;
    const char* m = in.mnemonic;
    auto is = [&](const char* s) { return std::strcmp(m, s) == 0; };
    if (is("br") || is("braa") || is("brab") || is("braaz") || is("brabz"))
        return Branch::Indirect;
    if (is("ret") || is("retaa") || is("retab")) return Branch::Return;
    // eret and the exception-return family end a block too, and nothing this emits should ever meet one in user code.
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

// capstone's cs_regs_access says `cmp x16, x8` WRITES x16. It does not: cmp is `subs xzr, x16, x8`, and the only thing it writes is NZCV. Believing it would end the walk below at an instruction that defined nothing, and report a branch as safe on the strength of an instruction that never touched its register. The compare aliases are the family that does this.
bool defines_nothing(const cs_insn& in) noexcept {
    const char* m = in.mnemonic;
    auto is = [&](const char* s) { return std::strcmp(m, s) == 0; };
    return is("cmp") || is("cmn") || is("tst") || is("ccmp") || is("ccmn");
}

// w8 and x8 are one register: a write to the 32-bit half defines the 64-bit whole, because aarch64 zeroes the top. X29 and X30 are spelled FP and LR and sit outside the contiguous X0..X28 run, so they are mapped by name.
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

    // Every address something inside this body can jump to. Reaching one of them while walking back means control could have arrived there from somewhere else, and whatever came before it did not necessarily run.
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

    // 25 instructions is past the longest of these sequences seen in the measurement; beyond it the answer would be a guess either way.
    constexpr std::size_t kWalk = 25;
    unsigned want = canon(br.operands[0].reg);

    const std::size_t stop = idx > kWalk ? idx - kWalk : 0;
    for (std::size_t j = idx; j-- > stop;) {
        const cs_insn& in = insn[j];
        uint64_t unused = 0;
        if (branch_of(in, unused) != Branch::None) return IndirectKind::Unknown;
        // branch_of does not classify blr -- an indirect call is not a branch the flattener has to reason about -- but the walk still has to stop at one. A call clobbers the caller-saved registers, so a definition from before it tells us nothing about what the branch will read.
        if (std::strncmp(in.mnemonic, "blr", 3) == 0) return IndirectKind::Unknown;
        if (is_target(in.address)) return IndirectKind::Unknown;
        if (!in.detail) return IndirectKind::Unknown;
        if (!defines(cs, in, want)) continue;

        const cs_arm64& a = in.detail->arm64;
        const char* m = in.mnemonic;
        auto is = [&](const char* s) { return std::strcmp(m, s) == 0; };

        // A load puts a value from memory in the register. Where the code sits does not change what that memory holds.
        if (loads_from_memory(in)) return IndirectKind::FromMemory;

        // Anything else must name the register it writes as its first operand for the walk to follow it any further.
        if (a.op_count < 1 || a.operands[0].type != ARM64_OP_REG ||
            canon(a.operands[0].reg) != want)
            return IndirectKind::Unknown;

        if (is("adr")) {
            const uint64_t t = a.operands[a.op_count - 1].imm >= 0
                                   ? static_cast<uint64_t>(a.operands[a.op_count - 1].imm)
                                   : 0;
            return (t >= lo && t < hi) ? IndirectKind::BaseInBody : IndirectKind::Unknown;
        }
        // An adrp names a page outside the body -- the table itself, in the shape that would need the table rebuilt. Not implemented, refused.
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

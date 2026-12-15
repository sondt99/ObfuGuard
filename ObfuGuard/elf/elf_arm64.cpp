// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm64.h"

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
    // where the code sits is an adrp, and that is repaired. br is kept out
    // because it may be a switch dispatch, and until the table it indexes is
    // understood there is no way to tell it from a tail call.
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
    for (std::size_t i = 0; i < n && verdict == FixResult::Ok; ++i) {
        const Form f = form_of(insn[i]);
        if (f == Form::None) continue;
        if (f == Form::Indirect) { verdict = FixResult::IndirectBranch; break; }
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
        if (f == Form::None) continue;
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

} // namespace ObfuGuard::arm64

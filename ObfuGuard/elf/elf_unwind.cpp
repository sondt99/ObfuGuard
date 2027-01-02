// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_unwind.h"

#include "elf_bounds.h"
#include "elf_index.h"
#include "elf_writer.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <set>
#include <utility>

namespace ObfuGuard {
namespace {

constexpr uint8_t DW_EH_PE_pcrel_sdata4 = 0x1B;
// The search table's own two: how many entries it has, and each entry measured from the start of the table.
constexpr uint8_t DW_EH_PE_udata4 = 0x03;
constexpr uint8_t DW_EH_PE_datarel_sdata4 = 0x3B;
// The low nibble of an encoding is its width. A personality pointer is written sdata4 by gcc and sdata8 by clang, and the CIE's bytes have to be rewritten at whichever width the one being copied used.
constexpr uint8_t DW_EH_PE_sdata8_width = 0x0C;

// pcrel | sdata8, which is what a 64-bit MIPS linker emits where x86-64 and aarch64 emit sdata4. The difference is only in these two fields; the CIE pointer, the LSDA pointer and the search table are four bytes whatever the machine.
constexpr uint8_t DW_EH_PE_pcrel_sdata8 = 0x1C;

// Both say whether they wrote. Where these fields sit was read out of the file, and the entry they are written into is a copy exactly as long as the one that was read.
[[nodiscard]] bool put64(std::vector<uint8_t>& v, std::size_t at, int64_t value) {
    if (!span_fits(at, 8, v.size())) return false;
    std::memcpy(v.data() + at, &value, 8);
    return true;
}

[[nodiscard]] bool put32(std::vector<uint8_t>& v, std::size_t at, int64_t value) {
    if (value < INT32_MIN || value > INT32_MAX || !span_fits(at, 4, v.size())) return false;
    const int32_t narrow = static_cast<int32_t>(value);
    std::memcpy(v.data() + at, &narrow, 4);
    return true;
}

// Subtracted as the addresses they are and only then given a sign, because one of the two came out of the file and the signed difference of two arbitrary 64-bit numbers is not always a number.
int64_t distance(uint64_t to, uint64_t from) { return static_cast<int64_t>(to - from); }

struct TableEntry { uint64_t pc; uint64_t fde; };

// What the image's own search table names and the index of .eh_frame does not hold, each with the address of its FDE. Empty for a table in any form but the one every linker writes, which is what the unwinder does with one too: it falls back to reading .eh_frame.
std::vector<TableEntry> entries_outside(const ElfWriter& w, const ElfIndex& idx) {
    const uint64_t hdr_va = w.eh_frame_hdr_vaddr();
    const std::vector<uint8_t> head = w.read(hdr_va, 12);
    if (head.size() != 12 || head[0] != 1 || head[2] != DW_EH_PE_udata4 || head[3] != DW_EH_PE_datarel_sdata4) return {};
    uint32_t count = 0;
    std::memcpy(&count, head.data() + 8, 4);
    const std::vector<uint8_t> rows = w.read(hdr_va + 12, uint64_t{8} * count);

    std::vector<uint64_t> known;
    known.reserve(idx.entries().size());
    for (const FdeEntry& e : idx.entries()) known.push_back(e.fde_vaddr);
    std::sort(known.begin(), known.end());                                       // the index is in the order of the functions
    std::vector<TableEntry> out;
    for (std::size_t at = 0; at + 8 <= rows.size(); at += 8) {
        int32_t pc = 0, fde = 0;
        std::memcpy(&pc, rows.data() + at, 4);
        std::memcpy(&fde, rows.data() + at + 4, 4);
        const TableEntry e{hdr_va + static_cast<uint64_t>(int64_t{pc}), hdr_va + static_cast<uint64_t>(int64_t{fde})};
        if (!std::binary_search(known.begin(), known.end(), e.fde)) out.push_back(e);
    }
    return out;
}

} // namespace

// ---- Reading a rule program into states ------------------------------------
//
// Everything below works in complete states where DWARF works in deltas. A delta is the right shape for describing a function laid out once, in order; it is the wrong shape for describing one whose blocks have been dealt out again, because a delta is only meaningful after exactly the bytes that preceded it originally.

bool CfiState::same_frame_as(const CfiState& o) const {
    return cfa_kind == o.cfa_kind && cfa_reg == o.cfa_reg && cfa_off == o.cfa_off &&
           cfa_expr == o.cfa_expr && ra_signed == o.ra_signed && regs == o.regs;
}

namespace {

// Reads the forms a rule program is written in, and says so rather than running off the end. Every read is bounded by the buffer it was given, because the buffer came out of a file.
struct CfiReader {
    const std::vector<uint8_t>& b;
    std::size_t i;
    explicit CfiReader(const std::vector<uint8_t>& buf, std::size_t at) : b(buf), i(at) {}
    bool byte(uint8_t& v) { if (i >= b.size()) return false; v = b[i++]; return true; }
    bool uleb(uint64_t& v) {
        v = 0; unsigned shift = 0;
        while (i < b.size()) {
            const uint8_t c = b[i++];
            if (shift > 63) return false;
            v |= static_cast<uint64_t>(c & 0x7F) << shift;
            if (!(c & 0x80)) return true;
            shift += 7;
        }
        return false;
    }
    bool sleb(int64_t& v) {
        uint64_t acc = 0; unsigned shift = 0; uint8_t c = 0;
        while (i < b.size()) {
            c = b[i++];
            if (shift > 63) return false;
            acc |= static_cast<uint64_t>(c & 0x7F) << shift;
            shift += 7;
            if (!(c & 0x80)) {
                // Sign-extend by hand: shifting a negative value in is implementation-defined, and the top bit of the last byte is the sign.
                if (shift < 64 && (c & 0x40)) acc |= ~uint64_t{0} << shift;
                v = static_cast<int64_t>(acc);
                return true;
            }
        }
        return false;
    }
    bool block(uint64_t len, std::vector<uint8_t>& out) {
        if (len > b.size() - i) return false;
        out.assign(b.begin() + static_cast<std::ptrdiff_t>(i),
                   b.begin() + static_cast<std::ptrdiff_t>(i + len));
        i += static_cast<std::size_t>(len);
        return true;
    }
    bool u16(uint64_t& v) {
        if (b.size() - i < 2) return false;
        v = static_cast<uint64_t>(b[i]) | (static_cast<uint64_t>(b[i + 1]) << 8); i += 2; return true;
    }
    bool u32(uint64_t& v) {
        if (b.size() - i < 4) return false;
        v = static_cast<uint64_t>(b[i]) | (static_cast<uint64_t>(b[i + 1]) << 8) |
            (static_cast<uint64_t>(b[i + 2]) << 16) | (static_cast<uint64_t>(b[i + 3]) << 24);
        i += 4; return true;
    }
};

// One pass of a rule program over a state. `initial` is what DW_CFA_restore restores to, which is the state the CIE left behind and not the state this pass started in.
//
// `rows` gets a row whenever the location advances, so that a row is the state in force from its offset until the next one. The caller gets the final state in `st` whether or not the program ever advanced.
bool run_cfi(const std::vector<uint8_t>& buf, std::size_t at, std::size_t end,
             uint64_t code_align, int64_t data_align, const CfiState& initial,
             std::vector<CfiRow>& rows, uint64_t& loc) {
    if (code_align == 0 || rows.empty()) return false;
    CfiReader r(buf, at);
    std::vector<CfiState> stack;
    // What the next opcode changes: always the row being built. An advance closes that row and opens the next, so the rules after an advance belong to the offset it moved to and not to the one it left -- which is the whole difference between a row saying where a register was saved and one saying where it was saved a moment too early.
    const auto cur = [&]() -> CfiState& { return rows.back().state; };
    const auto scale = [&](int64_t factored, int64_t& out) {
        // The factored value times the data alignment, refusing the multiply that would wrap rather than describing a frame slot that is not where the file said.
        if (data_align != 0 && (factored > INT64_MAX / (data_align < 0 ? -data_align : data_align) ||
                                factored < INT64_MIN / (data_align < 0 ? -data_align : data_align)))
            return false;
        out = factored * data_align;
        return true;
    };
    const auto advance = [&](uint64_t units) {
        if (units > (UINT64_MAX - loc) / code_align) return false;
        const uint64_t next = loc + units * code_align;
        if (next != loc) rows.push_back({next, rows.back().state});
        loc = next;
        return true;
    };
    while (r.i < end) {
        uint8_t op = 0;
        if (!r.byte(op)) return false;
        const uint8_t high = op & 0xC0, low = op & 0x3F;
        if (high == 0x40) { if (!advance(low)) return false; continue; }
        if (high == 0x80) {
            uint64_t f = 0; int64_t v = 0;
            if (!r.uleb(f) || f > static_cast<uint64_t>(INT64_MAX) ||
                !scale(static_cast<int64_t>(f), v)) return false;
            cur().regs[low] = RegRule{RegRule::Kind::Offset, v, {}};
            continue;
        }
        if (high == 0xC0) {                                  // restore
            const auto it = initial.regs.find(low);
            if (it == initial.regs.end()) cur().regs[low] = RegRule{};
            else cur().regs[low] = it->second;
            continue;
        }
        uint64_t a = 0, c = 0; int64_t s = 0, v = 0;
        switch (op) {
        case 0x00: break;                                    // nop
        case 0x01: return false;                             // set_loc: an absolute address, and an absolute address is the one thing that stops being true when a body moves
        case 0x02: { uint8_t d = 0; if (!r.byte(d) || !advance(d)) return false; break; }
        case 0x03: if (!r.u16(a) || !advance(a)) return false; break;
        case 0x04: if (!r.u32(a) || !advance(a)) return false; break;
        case 0x05:                                           // offset_extended
            if (!r.uleb(a) || !r.uleb(c) || c > static_cast<uint64_t>(INT64_MAX) ||
                !scale(static_cast<int64_t>(c), v)) return false;
            cur().regs[a] = RegRule{RegRule::Kind::Offset, v, {}}; break;
        case 0x06: {                                         // restore_extended
            if (!r.uleb(a)) return false;
            const auto it = initial.regs.find(a);
            cur().regs[a] = it == initial.regs.end() ? RegRule{} : it->second;
            break;
        }
        case 0x07: if (!r.uleb(a)) return false;
                   cur().regs[a] = RegRule{RegRule::Kind::Undefined, 0, {}}; break;
        case 0x08: if (!r.uleb(a)) return false;
                   cur().regs[a] = RegRule{RegRule::Kind::SameValue, 0, {}}; break;
        case 0x09: if (!r.uleb(a) || !r.uleb(c) || c > static_cast<uint64_t>(INT64_MAX)) return false;
                   cur().regs[a] = RegRule{RegRule::Kind::Register, static_cast<int64_t>(c), {}}; break;
        case 0x0A: stack.push_back(cur()); break;               // remember_state
        case 0x0B:                                           // restore_state
            if (stack.empty()) return false;
            cur() = stack.back(); stack.pop_back(); break;
        case 0x0C:                                           // def_cfa: neither field is factored
            if (!r.uleb(a) || !r.uleb(c) || c > static_cast<uint64_t>(INT64_MAX)) return false;
            cur().cfa_kind = CfiState::CfaKind::RegisterOffset;
            cur().cfa_reg = a; cur().cfa_off = static_cast<int64_t>(c); cur().cfa_expr.clear(); break;
        // Either of these on a CFA that has not been defined yet names one half of a rule whose other half is zero, which is what an unwinder starting from a cleared state reads them as -- and it is what a MIPS CIE actually says: gcc opens one with `def_cfa_register r29` and nothing before it. Refusing that refused every MIPS body there is. On a CFA that is an expression there is no half to change, and refusing is right.
        case 0x0D:                                           // def_cfa_register
            if (!r.uleb(a) || cur().cfa_kind == CfiState::CfaKind::Expression) return false;
            cur().cfa_kind = CfiState::CfaKind::RegisterOffset;
            cur().cfa_reg = a; break;
        case 0x0E:                                           // def_cfa_offset
            if (!r.uleb(c) || c > static_cast<uint64_t>(INT64_MAX) ||
                cur().cfa_kind == CfiState::CfaKind::Expression) return false;
            cur().cfa_kind = CfiState::CfaKind::RegisterOffset;
            cur().cfa_off = static_cast<int64_t>(c); break;
        case 0x0F:                                           // def_cfa_expression
            if (!r.uleb(a) || !r.block(a, cur().cfa_expr)) return false;
            cur().cfa_kind = CfiState::CfaKind::Expression; break;
        case 0x10: case 0x16: {                              // expression, val_expression
            std::vector<uint8_t> blk;
            if (!r.uleb(a) || !r.uleb(c) || !r.block(c, blk)) return false;
            cur().regs[a] = RegRule{op == 0x10 ? RegRule::Kind::Expression : RegRule::Kind::ValExpression,
                                 0, std::move(blk)};
            break;
        }
        case 0x11:                                           // offset_extended_sf
            if (!r.uleb(a) || !r.sleb(s) || !scale(s, v)) return false;
            cur().regs[a] = RegRule{RegRule::Kind::Offset, v, {}}; break;
        case 0x12:                                           // def_cfa_sf: the offset is factored, the register is not
            if (!r.uleb(a) || !r.sleb(s) || !scale(s, v)) return false;
            cur().cfa_kind = CfiState::CfaKind::RegisterOffset;
            cur().cfa_reg = a; cur().cfa_off = v; cur().cfa_expr.clear(); break;
        case 0x13:                                           // def_cfa_offset_sf
            if (!r.sleb(s) || !scale(s, v) ||
                cur().cfa_kind == CfiState::CfaKind::Expression) return false;
            cur().cfa_kind = CfiState::CfaKind::RegisterOffset;
            cur().cfa_off = v; break;
        case 0x14:                                           // val_offset
            if (!r.uleb(a) || !r.uleb(c) || c > static_cast<uint64_t>(INT64_MAX) ||
                !scale(static_cast<int64_t>(c), v)) return false;
            cur().regs[a] = RegRule{RegRule::Kind::ValOffset, v, {}}; break;
        case 0x15:                                           // val_offset_sf
            if (!r.uleb(a) || !r.sleb(s) || !scale(s, v)) return false;
            cur().regs[a] = RegRule{RegRule::Kind::ValOffset, v, {}}; break;
        case 0x2D:                                           // GNU_window_save on sparc, negate_ra_state on aarch64: a toggle either way
            cur().ra_signed = !cur().ra_signed; break;
        case 0x2E:                                           // GNU_args_size
            if (!r.uleb(a)) return false;
            cur().args_size = a; break;
        case 0x2F:                                           // GNU_negative_offset_extended, written by old compilers
            if (!r.uleb(a) || !r.uleb(c) || c > static_cast<uint64_t>(INT64_MAX) ||
                !scale(static_cast<int64_t>(c), v) || v == INT64_MIN) return false;
            cur().regs[a] = RegRule{RegRule::Kind::Offset, -v, {}}; break;
        default: return false;                               // a rule this cannot represent is not one to guess at
        }
    }
    return r.i == end;
}

} // namespace

bool cfi_read_rows(const std::vector<uint8_t>& cie, uint32_t cie_cfi_at,
                   const std::vector<uint8_t>& fde, uint32_t fde_cfi_at,
                   uint64_t code_align, int64_t data_align, std::vector<CfiRow>& out) {
    out.clear();
    if (cie_cfi_at > cie.size() || fde_cfi_at == 0 || fde_cfi_at > fde.size()) return false;

    // The CIE's instructions first, because they are the state an FDE starts from and the state DW_CFA_restore goes back to. They describe no location of their own, so a row past the first means the CIE advanced somewhere, which is a CIE this does not understand.
    std::vector<CfiRow> head{CfiRow{}};
    uint64_t loc = 0;
    if (!run_cfi(cie, cie_cfi_at, cie.size(), code_align, data_align, CfiState{}, head, loc) ||
        head.size() != 1 || loc != 0)
        return false;
    const CfiState base = head.front().state;

    out.push_back({0, base});
    if (!run_cfi(fde, fde_cfi_at, fde.size(), code_align, data_align, base, out, loc)) return false;

    // Every row ends up describing the same set of columns, so that comparing two of them, or writing one out as a delta against another, never has to ask what an absent column meant. Absent means whatever the CIE left there.
    std::set<uint64_t> columns;
    for (const CfiRow& row : out)
        for (const auto& [reg, rule] : row.state.regs) columns.insert(reg);
    for (CfiRow& row : out)
        for (const uint64_t reg : columns)
            if (!row.state.regs.count(reg)) {
                const auto it = base.regs.find(reg);
                row.state.regs[reg] = it == base.regs.end() ? RegRule{} : it->second;
            }
    return true;
}

// ---- Writing a rule program for a layout that has changed ------------------

namespace {

void put_uleb(std::vector<uint8_t>& out, uint64_t v) {
    do { uint8_t c = v & 0x7F; v >>= 7; if (v) c |= 0x80; out.push_back(c); } while (v);
}

void put_sleb(std::vector<uint8_t>& out, int64_t v) {
    bool more = true;
    while (more) {
        uint8_t c = static_cast<uint8_t>(static_cast<uint64_t>(v) & 0x7F);
        v >>= 7;                                             // arithmetic on a signed value, which is what sign extension wants
        if ((v == 0 && !(c & 0x40)) || (v == -1 && (c & 0x40))) more = false;
        else c |= 0x80;
        out.push_back(c);
    }
}

// The factored form of a byte offset, or false when the file's own alignment cannot express it. Refusing is right: a rounded frame slot is a wrong frame slot.
bool factor(int64_t bytes, int64_t data_align, int64_t& out) {
    if (data_align == 0 || bytes % data_align != 0) return false;
    out = bytes / data_align;
    return true;
}

bool put_advance(std::vector<uint8_t>& out, uint64_t bytes, uint64_t code_align) {
    if (bytes == 0) return true;
    if (code_align == 0 || bytes % code_align != 0) return false;
    const uint64_t units = bytes / code_align;
    if (units < 0x40) { out.push_back(static_cast<uint8_t>(0x40 | units)); return true; }
    if (units <= 0xFF) { out.push_back(0x02); out.push_back(static_cast<uint8_t>(units)); return true; }
    if (units <= 0xFFFF) {
        out.push_back(0x03);
        out.push_back(static_cast<uint8_t>(units)); out.push_back(static_cast<uint8_t>(units >> 8));
        return true;
    }
    if (units <= 0xFFFFFFFF) {
        out.push_back(0x04);
        for (int k = 0; k < 4; ++k) out.push_back(static_cast<uint8_t>(units >> (8 * k)));
        return true;
    }
    return false;
}

bool put_reg_rule(std::vector<uint8_t>& out, uint64_t reg, const RegRule& rule, int64_t data_align) {
    switch (rule.kind) {
    case RegRule::Kind::Undefined: out.push_back(0x07); put_uleb(out, reg); return true;
    case RegRule::Kind::SameValue: out.push_back(0x08); put_uleb(out, reg); return true;
    case RegRule::Kind::Register:
        if (rule.value < 0) return false;
        out.push_back(0x09); put_uleb(out, reg); put_uleb(out, static_cast<uint64_t>(rule.value));
        return true;
    case RegRule::Kind::Offset: case RegRule::Kind::ValOffset: {
        int64_t f = 0;
        if (!factor(rule.value, data_align, f)) return false;
        const bool val = rule.kind == RegRule::Kind::ValOffset;
        if (f < 0) {
            out.push_back(val ? 0x15 : 0x11); put_uleb(out, reg); put_sleb(out, f);
        } else if (!val && reg < 0x40) {
            out.push_back(static_cast<uint8_t>(0x80 | reg)); put_uleb(out, static_cast<uint64_t>(f));
        } else {
            out.push_back(val ? 0x14 : 0x05); put_uleb(out, reg); put_uleb(out, static_cast<uint64_t>(f));
        }
        return true;
    }
    case RegRule::Kind::Expression: case RegRule::Kind::ValExpression:
        out.push_back(rule.kind == RegRule::Kind::Expression ? 0x10 : 0x16);
        put_uleb(out, reg);
        put_uleb(out, rule.expr.size());
        out.insert(out.end(), rule.expr.begin(), rule.expr.end());
        return true;
    }
    return false;
}

// What has to be said to turn `cur` into `want`, and nothing else. A column that already reads right costs no bytes, which is why a stretch of blocks that all share a frame costs only its advances.
bool put_delta(std::vector<uint8_t>& out, CfiState& cur, const CfiState& want, int64_t data_align) {
    if (cur.cfa_kind != want.cfa_kind || cur.cfa_reg != want.cfa_reg ||
        cur.cfa_off != want.cfa_off || cur.cfa_expr != want.cfa_expr) {
        if (want.cfa_kind == CfiState::CfaKind::Expression) {
            out.push_back(0x0F);
            put_uleb(out, want.cfa_expr.size());
            out.insert(out.end(), want.cfa_expr.begin(), want.cfa_expr.end());
        } else if (want.cfa_kind == CfiState::CfaKind::RegisterOffset) {
            const bool same_kind = cur.cfa_kind == CfiState::CfaKind::RegisterOffset;
            const bool reg_ok = same_kind && cur.cfa_reg == want.cfa_reg;
            const bool off_ok = same_kind && cur.cfa_off == want.cfa_off;
            if (reg_ok) {                                    // only the offset moved
                if (want.cfa_off >= 0) { out.push_back(0x0E); put_uleb(out, static_cast<uint64_t>(want.cfa_off)); }
                else { int64_t f = 0; if (!factor(want.cfa_off, data_align, f)) return false;
                       out.push_back(0x13); put_sleb(out, f); }
            } else if (off_ok) {                             // only the register moved
                out.push_back(0x0D); put_uleb(out, want.cfa_reg);
            } else if (want.cfa_off >= 0) {
                out.push_back(0x0C); put_uleb(out, want.cfa_reg); put_uleb(out, static_cast<uint64_t>(want.cfa_off));
            } else {
                int64_t f = 0; if (!factor(want.cfa_off, data_align, f)) return false;
                out.push_back(0x12); put_uleb(out, want.cfa_reg); put_sleb(out, f);
            }
        } else {
            return false;                                    // no CFA at all is not a frame that can be described
        }
        cur.cfa_kind = want.cfa_kind; cur.cfa_reg = want.cfa_reg;
        cur.cfa_off = want.cfa_off; cur.cfa_expr = want.cfa_expr;
    }
    for (const auto& [reg, rule] : want.regs) {
        const auto it = cur.regs.find(reg);
        if (it != cur.regs.end() && it->second == rule) continue;
        if (!put_reg_rule(out, reg, rule, data_align)) return false;
        cur.regs[reg] = rule;
    }
    // A column the new state does not mention but the old one left set has to be put back to what no rule means, or it would keep reading as whatever the last block written happened to leave there. `cfi_read_rows` gives every row the same columns, so with rows from there this never fires; it is here so that rows built some other way are still described rather than silently half-described.
    for (auto& [reg, rule] : cur.regs) {
        if (want.regs.count(reg) || rule.kind == RegRule::Kind::Undefined) continue;
        if (!put_reg_rule(out, reg, RegRule{}, data_align)) return false;
        rule = RegRule{};
    }
    if (cur.ra_signed != want.ra_signed) { out.push_back(0x2D); cur.ra_signed = want.ra_signed; }
    if (cur.args_size != want.args_size) { out.push_back(0x2E); put_uleb(out, want.args_size); cur.args_size = want.args_size; }
    return true;
}

// The row in force at an offset: the last one that begins at or before it.
const CfiRow* row_at(const std::vector<CfiRow>& rows, uint64_t off) {
    if (rows.empty() || rows.front().at > off) return nullptr;
    std::size_t lo = 0, hi = rows.size();
    while (hi - lo > 1) {
        const std::size_t mid = lo + (hi - lo) / 2;
        if (rows[mid].at <= off) lo = mid; else hi = mid;
    }
    return &rows[lo];
}

} // namespace

bool cfi_settled_from(const std::vector<CfiRow>& rows, uint64_t size, uint64_t& out) {
    if (rows.empty() || rows.front().at != 0 || size == 0) return false;
    std::size_t best = 0;
    uint64_t best_span = 0;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const uint64_t to = i + 1 < rows.size() ? rows[i + 1].at : size;
        if (to <= rows[i].at) continue;
        const uint64_t span = to - rows[i].at;
        if (span > best_span) { best_span = span; best = i; }
    }
    if (best_span == 0) return false;
    for (std::size_t i = 0; i <= best; ++i)
        if (rows[i].state.same_frame_as(rows[best].state)) { out = rows[i].at; return true; }
    out = rows[best].at;
    return true;
}

bool cfi_uniform_at(const std::vector<CfiRow>& rows, const std::vector<uint64_t>& at, CfiState& out) {
    if (at.empty()) return false;
    const CfiRow* first = row_at(rows, at.front());
    if (!first) return false;
    for (const uint64_t off : at) {
        const CfiRow* row = row_at(rows, off);
        if (!row || !row->state.same_frame_as(first->state)) return false;
    }
    out = first->state;
    return true;
}

bool cfi_for_layout(const std::vector<CfiRow>& rows, const std::vector<CfiPiece>& pieces,
                    uint64_t code_align, int64_t data_align, std::vector<uint8_t>& out) {
    out.clear();
    if (rows.empty() || pieces.empty() || code_align == 0 || data_align == 0) return false;

    // An unwinder begins an FDE in the state the CIE left, and every column any row mentions is a column the rows already carry explicitly, so starting from nothing said and writing each column out the first time it matters says the same thing.
    CfiState cur;
    uint64_t written = 0;                                    // how far into the new body the program has reached
    uint64_t prev_end = 0;
    for (std::size_t k = 0; k < pieces.size(); ++k) {
        const CfiPiece& p = pieces[k];
        if (p.bytes == 0) return false;
        if (k && p.at < prev_end) return false;              // given out of order, or overlapping
        if (p.at < written) return false;
        if (p.bytes > UINT64_MAX - p.at || p.bytes > UINT64_MAX - p.from) return false;
        prev_end = p.at + p.bytes;

        // The state the piece's first byte had where it used to be, stated in full at where it sits now.
        const CfiRow* start = row_at(rows, p.from);
        if (!start) return false;
        if (!put_advance(out, p.at - written, code_align)) return false;
        written = p.at;
        if (!put_delta(out, cur, start->state, data_align)) return false;

        // And every change the rules made inside the piece, moved by the same distance. A piece is a run of bytes that kept its contents, so a rule that applied part-way into it still applies part-way into it.
        for (const CfiRow& row : rows) {
            if (p.steady || row.at <= p.from) continue;
            if (row.at >= p.from + p.bytes) break;
            const uint64_t here = p.at + (row.at - p.from);
            if (!put_advance(out, here - written, code_align)) return false;
            written = here;
            if (!put_delta(out, cur, row.state, data_align)) return false;
        }
    }
    return true;
}

bool cfi_last_rule_offset(const std::vector<uint8_t>& fde, uint32_t cfi_at,
                          uint64_t code_align, uint64_t& out) {
    if (cfi_at == 0 || cfi_at >= fde.size() || code_align == 0) return false;
    std::size_t i = cfi_at;
    uint64_t loc = 0, last = 0;
    auto uleb = [&](uint64_t& v) {
        v = 0; unsigned shift = 0;
        while (i < fde.size()) {
            const uint8_t b = fde[i++];
            v |= static_cast<uint64_t>(b & 0x7F) << shift;
            if (!(b & 0x80)) return true;
            shift += 7;
            if (shift > 63) return false;
        }
        return false;
    };
    while (i < fde.size()) {
        const uint8_t op = fde[i++];
        const uint8_t high = op & 0xC0;
        if (high == 0x40) { loc += (op & 0x3F); continue; }         // advance_loc
        if (high == 0x80) { uint64_t t; if (!uleb(t)) return false; last = loc; continue; }
        if (high == 0xC0) { last = loc; continue; }                 // restore
        switch (op) {
        case 0x00: break;                                           // nop
        case 0x01: return false;                                    // set_loc: an
                   // absolute address, which this does not track. Reporting an offset it never computed would be worse than refusing.
        case 0x02: if (i >= fde.size()) return false; loc += fde[i++]; break;
        case 0x03: if (i + 1 >= fde.size()) return false;
                   loc += static_cast<uint64_t>(fde[i]) | (static_cast<uint64_t>(fde[i + 1]) << 8);
                   i += 2; break;
        case 0x04: if (i + 3 >= fde.size()) return false;
                   loc += static_cast<uint64_t>(fde[i]) | (static_cast<uint64_t>(fde[i + 1]) << 8) |
                          (static_cast<uint64_t>(fde[i + 2]) << 16) |
                          (static_cast<uint64_t>(fde[i + 3]) << 24);
                   i += 4; break;
        case 0x0A: case 0x0B:                                       // remember/restore_state
            last = loc; break;
        case 0x06: case 0x07: case 0x08: case 0x0D: case 0x0E: case 0x13: case 0x2E: {
            uint64_t a; if (!uleb(a)) return false; last = loc; break;
        }
        case 0x05: case 0x09: case 0x0C: case 0x11: case 0x12: case 0x14: case 0x15: {
            uint64_t a, b; if (!uleb(a) || !uleb(b)) return false; last = loc; break;
        }
        case 0x0F: case 0x10: case 0x16: {                          // expressions
            uint64_t a, len;
            if (op == 0x0F) { if (!uleb(len)) return false; }
            else { if (!uleb(a) || !uleb(len)) return false; }
            // Forward only, and no further than there is. Added on without asking, a length near 2^64 steps back to bytes already read and the walk goes round for good.
            if (len > fde.size() - i) return false;
            i += static_cast<std::size_t>(len);
            last = loc;
            break;
        }
        default:
            return false;                                           // unknown: fail closed
        }
    }
    // loc counted in code alignment units all the way down. Both numbers are the file's, and a product that wraps names an offset nearer the top than the rule is.
    if (last > ~uint64_t{0} / code_align) return false;
    out = last * code_align;
    return true;
}

bool rebuild_unwind(ElfWriter& w, const ElfIndex& idx, const std::vector<MovedBody>& moves) {
    if (moves.empty()) return false;
    // Asked before anything is written: without that segment the rebuilt table is unreachable, and an output whose moved code has no unwind description is worse than no output.
    if (!w.has_eh_frame_hdr()) return false;

    // The unwind description has to name its own address, so it is built against the address it is about to be given. A body that cannot be described ends it: the caller still has the choice of writing nothing, and an image where one moved body has no rules is worse than that.
    const uint64_t eh_va = w.next_section_vaddr(16);
    std::vector<uint8_t> eh;
    std::map<uint64_t, uint64_t> cie_at;        // original CIE vaddr -> offset in eh
    for (const MovedBody& m : moves) {
        if (cie_at.count(m.fde->cie_vaddr)) continue;
        std::vector<uint8_t> cie = w.read(m.fde->cie_vaddr, m.fde->cie_bytes);
        if (cie.empty()) return false;
        const uint64_t off = eh.size();
        if (m.fde->cie_has_personality && m.fde->personality_at) {
            // Same address, new bytes: the pointer is relative to where it sits, and it has just moved. Its width is whatever the encoding said -- gcc writes sdata4 and clang writes sdata8, so an Android library built with the NDK is the second kind and most of this corpus is.
            const int64_t rel = distance(m.fde->personality_addr, eh_va + off + m.fde->personality_at);
            const bool eight = (m.fde->personality_enc & 0x0F) == DW_EH_PE_sdata8_width;
            if (!(eight ? put64(cie, m.fde->personality_at, rel) : put32(cie, m.fde->personality_at, rel)))
                return false;
        }
        cie_at[m.fde->cie_vaddr] = off;
        eh.insert(eh.end(), cie.begin(), cie.end());
    }

    std::vector<TableEntry> table;
    for (const MovedBody& m : moves) {
        std::vector<uint8_t> fde = w.read(m.fde->fde_vaddr, m.fde->fde_bytes);
        if (fde.empty()) return false;
        if (!m.cfi.empty()) {
            // The entry keeps its header and gets a new tail. What counts towards the length is everything after the field that holds it, and with the escape to a 64-bit length that field is twelve bytes instead of four.
            const std::size_t after = m.fde->cie_pointer_at;
            if ((after != 4 && after != 12) || m.fde->cfi_at < after + 4 || m.fde->cfi_at > fde.size())
                return false;
            fde.resize(m.fde->cfi_at);
            fde.insert(fde.end(), m.cfi.begin(), m.cfi.end());
            while (fde.size() % 4) fde.push_back(0x00);      // DW_CFA_nop, which is what the padding at the end of an entry is
            const int64_t length = static_cast<int64_t>(fde.size() - after);
            if (fde.size() > UINT32_MAX || !(after == 12 ? put64(fde, 4, length) : put32(fde, 0, length)))
                return false;
        }
        const uint64_t off = eh.size();
        // The CIE pointer is how far back the CIE sits from the field itself.
        const uint64_t pointer_at = off + m.fde->cie_pointer_at;
        if (!put32(fde, m.fde->cie_pointer_at, static_cast<int64_t>(pointer_at - cie_at.at(m.fde->cie_vaddr))))
            return false;
        // initial_location is pcrel: the distance from the field to the body.
        const bool wide = m.fde->fde_enc == DW_EH_PE_pcrel_sdata8;
        const std::size_t loc_at = m.fde->initial_loc_at;
        const int64_t rel = distance(m.new_va, eh_va + off + loc_at);
        if (!(wide ? put64(fde, loc_at, rel) : put32(fde, loc_at, rel))) return false;
        if (m.new_size) {
            const int64_t size = static_cast<int64_t>(m.new_size);
            if (!(wide ? put64(fde, loc_at + 8, size) : put32(fde, loc_at + 4, size))) return false;
        }
        if (m.fde->lsda_at && m.fde->lsda_addr) {
            // The LSDA stays where it is -- its call-site table is written in offsets from the function's start and does not care that the function moved -- but the pointer to it is pcrel and does. Four bytes or eight, whichever the encoding named.
            const int64_t lrel = distance(m.fde->lsda_addr, eh_va + off + m.fde->lsda_at);
            const bool eight = (m.fde->lsda_enc & 0x0F) == DW_EH_PE_sdata8_width;
            if (!(eight ? put64(fde, m.fde->lsda_at, lrel) : put32(fde, m.fde->lsda_at, lrel))) return false;
        }
        eh.insert(eh.end(), fde.begin(), fde.end());
        table.push_back({m.new_va, eh_va + off});
    }
    w.add_section(kSectionUnwindFrame, eh, /*executable=*/false);

    // Every body the image already described stays described: the old FDE now covers the trampoline, which is correct, and the table must still carry it or the unwinder loses those functions entirely. One the table cannot name, because it is more than two gigabytes away, is left out only when nothing is mapped where it starts -- a linker leaves an FDE at address zero behind when it discards the function -- and is a reason to stop when something is.
    const uint64_t hdr_va = w.next_section_vaddr(16);
    const auto reaches = [hdr_va](uint64_t va) {
        const int64_t off = distance(va, hdr_va);
        return off >= INT32_MIN && off <= INT32_MAX;
    };
    for (const FdeEntry& e : idx.entries()) {
        if (e.cls == CfiClass::Malformed) continue;
        if (reaches(e.start) && reaches(e.fde_vaddr))
            table.push_back({e.start, e.fde_vaddr});
        else if (w.is_mapped(e.start))
            return false;
    }
    // And every body something else described. The search table is the only list the unwinder consults, and .eh_frame is not all of what it names: in an image that has been through this tool before, the bodies the first pass moved are described in a section of their own and named by the table alone. Left out of the new one, an exception thrown through any of them would find no rules and end the program.
    for (const auto& [start, fde_vaddr] : entries_outside(w, idx)) {
        if (!reaches(start) || !reaches(fde_vaddr)) return false;
        table.push_back({start, fde_vaddr});
    }
    std::sort(table.begin(), table.end(),
              [](const TableEntry& a, const TableEntry& b) { return a.pc < b.pc; });

    std::vector<uint8_t> hdr;
    hdr.push_back(1);                       // version
    hdr.push_back(DW_EH_PE_pcrel_sdata4);   // eh_frame_ptr encoding
    hdr.push_back(DW_EH_PE_udata4);         // fde_count
    hdr.push_back(DW_EH_PE_datarel_sdata4); // table
    hdr.resize(12 + 8 * table.size());
    if (!put32(hdr, 4, distance(eh_va, hdr_va + 4))) return false;
    const uint32_t count = static_cast<uint32_t>(table.size());
    std::memcpy(hdr.data() + 8, &count, 4);
    for (std::size_t i = 0; i < table.size(); ++i) {
        // Every entry or none: the count in front of them is what the unwinder bisects, and one left out would have it reading past the end.
        if (!put32(hdr, 12 + 8 * i, distance(table[i].pc, hdr_va)) ||
            !put32(hdr, 16 + 8 * i, distance(table[i].fde, hdr_va)))
            return false;
    }
    w.add_section(kSectionUnwindHeader, hdr, /*executable=*/false);
    return w.retarget_eh_frame_hdr(hdr_va);
}

} // namespace ObfuGuard

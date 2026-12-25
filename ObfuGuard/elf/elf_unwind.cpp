// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_unwind.h"

#include "elf_bounds.h"
#include "elf_index.h"
#include "elf_writer.h"

#include <algorithm>
#include <cstring>
#include <map>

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
    w.add_section(".0ehfrm", eh, /*executable=*/false);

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
    w.add_section(".0ehhdr", hdr, /*executable=*/false);
    return w.retarget_eh_frame_hdr(hdr_va);
}

} // namespace ObfuGuard

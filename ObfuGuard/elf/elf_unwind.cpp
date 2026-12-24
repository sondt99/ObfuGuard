// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_unwind.h"

#include "elf_index.h"
#include "elf_writer.h"

#include <algorithm>
#include <cstring>
#include <map>

namespace ObfuGuard {
namespace {

constexpr uint8_t DW_EH_PE_pcrel_sdata4 = 0x1B;
// The low nibble of an encoding is its width. A personality pointer is written sdata4 by gcc and sdata8 by clang, and the CIE's bytes have to be rewritten at whichever width the one being copied used.
constexpr uint8_t DW_EH_PE_sdata8_width = 0x0C;

// pcrel | sdata8, which is what a 64-bit MIPS linker emits where x86-64 and aarch64 emit sdata4. The difference is only in these two fields; the CIE pointer, the LSDA pointer and the search table are four bytes whatever the machine.
constexpr uint8_t DW_EH_PE_pcrel_sdata8 = 0x1C;

void put64(std::vector<uint8_t>& v, std::size_t at, int64_t value) {
    if (at + 8 > v.size()) return;
    std::memcpy(v.data() + at, &value, 8);
}

void put32(std::vector<uint8_t>& v, std::size_t at, int32_t value) {
    std::memcpy(v.data() + at, &value, 4);
}

bool fits_i32(int64_t v) { return v >= INT32_MIN && v <= INT32_MAX; }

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
            i += static_cast<std::size_t>(len);
            last = loc;
            break;
        }
        default:
            return false;                                           // unknown: fail closed
        }
    }
    // loc counted in code alignment units all the way down.
    out = last * code_align;
    return true;
}

bool rebuild_unwind(ElfWriter& w, const ElfIndex& idx, const std::vector<MovedBody>& moves) {
    if (moves.empty()) return false;
    // Asked before anything is written: without that segment the rebuilt table is unreachable, and an output whose moved code has no unwind description is worse than no output.
    if (!w.has_eh_frame_hdr()) return false;

    // The unwind description has to name its own address, so it is built against the address it is about to be given.
    const uint64_t eh_va = w.next_section_vaddr(16);
    std::vector<uint8_t> eh;
    std::map<uint64_t, uint64_t> cie_at;        // original CIE vaddr -> offset in eh
    for (const MovedBody& m : moves) {
        if (cie_at.count(m.fde->cie_vaddr)) continue;
        std::vector<uint8_t> cie = w.read(m.fde->cie_vaddr, m.fde->cie_bytes);
        if (cie.size() != m.fde->cie_bytes) continue;
        const uint64_t off = eh.size();
        if (m.fde->cie_has_personality && m.fde->personality_at) {
            // Same address, new bytes: the pointer is relative to where it sits, and it has just moved. Its width is whatever the encoding said -- gcc writes sdata4 and clang writes sdata8, so an Android library built with the NDK is the second kind and most of this corpus is.
            const int64_t rel = static_cast<int64_t>(m.fde->personality_addr) -
                                static_cast<int64_t>(eh_va + off + m.fde->personality_at);
            if ((m.fde->personality_enc & 0x0F) == DW_EH_PE_sdata8_width) {
                put64(cie, m.fde->personality_at, rel);
            } else {
                if (!fits_i32(rel)) continue;
                put32(cie, m.fde->personality_at, static_cast<int32_t>(rel));
            }
        }
        cie_at[m.fde->cie_vaddr] = off;
        eh.insert(eh.end(), cie.begin(), cie.end());
    }

    struct TableEntry { int64_t pc; int64_t fde; };
    std::vector<TableEntry> table;
    for (const MovedBody& m : moves) {
        auto it = cie_at.find(m.fde->cie_vaddr);
        if (it == cie_at.end()) continue;
        std::vector<uint8_t> fde = w.read(m.fde->fde_vaddr, m.fde->fde_bytes);
        if (fde.size() != m.fde->fde_bytes) continue;
        const uint64_t off = eh.size();
        // The CIE pointer is how far back the CIE sits from the field itself.
        put32(fde, 4, static_cast<int32_t>((off + 4) - it->second));
        // initial_location is pcrel: the distance from the field to the body.
        const int64_t rel = static_cast<int64_t>(m.new_va) -
                            static_cast<int64_t>(eh_va + off + m.fde->initial_loc_at);
        if (m.fde->fde_enc == DW_EH_PE_pcrel_sdata8) {
            put64(fde, m.fde->initial_loc_at, rel);
            if (m.new_size)
                put64(fde, m.fde->initial_loc_at + 8, static_cast<int64_t>(m.new_size));
        } else {
            if (!fits_i32(rel)) continue;
            put32(fde, m.fde->initial_loc_at, static_cast<int32_t>(rel));
            if (m.new_size) {
                if (!fits_i32(static_cast<int64_t>(m.new_size))) continue;
                put32(fde, m.fde->initial_loc_at + 4, static_cast<int32_t>(m.new_size));
            }
        }
        if (m.fde->lsda_at && m.fde->lsda_addr) {
            // The LSDA stays where it is -- its call-site table is written in offsets from the function's start and does not care that the function moved -- but the pointer to it is pcrel and does. Four bytes or eight, whichever the encoding named.
            const int64_t lrel = static_cast<int64_t>(m.fde->lsda_addr) -
                                 static_cast<int64_t>(eh_va + off + m.fde->lsda_at);
            if ((m.fde->lsda_enc & 0x0F) == DW_EH_PE_sdata8_width) {
                put64(fde, m.fde->lsda_at, lrel);
            } else {
                if (!fits_i32(lrel)) continue;
                put32(fde, m.fde->lsda_at, static_cast<int32_t>(lrel));
            }
        }
        eh.insert(eh.end(), fde.begin(), fde.end());
        table.push_back({static_cast<int64_t>(m.new_va), static_cast<int64_t>(eh_va + off)});
    }
    w.add_section(".0ehfrm", eh, /*executable=*/false);

    // Every body the image already described stays described: the old FDE now covers the trampoline, which is correct, and the table must still carry it or the unwinder loses those functions entirely.
    for (const FdeEntry& e : idx.entries())
        table.push_back({static_cast<int64_t>(e.start), static_cast<int64_t>(e.fde_vaddr)});
    std::sort(table.begin(), table.end(),
              [](const TableEntry& a, const TableEntry& b) { return a.pc < b.pc; });

    const uint64_t hdr_va = w.next_section_vaddr(16);
    std::vector<uint8_t> hdr;
    hdr.push_back(1);                       // version
    hdr.push_back(DW_EH_PE_pcrel_sdata4);   // eh_frame_ptr encoding
    hdr.push_back(0x03);                    // fde_count: udata4
    hdr.push_back(0x3B);                    // table: datarel | sdata4
    hdr.resize(hdr.size() + 4);
    put32(hdr, 4, static_cast<int32_t>(static_cast<int64_t>(eh_va) -
                                       static_cast<int64_t>(hdr_va + 4)));
    hdr.resize(hdr.size() + 4);
    const uint32_t count = static_cast<uint32_t>(table.size());
    std::memcpy(hdr.data() + 8, &count, 4);
    for (const TableEntry& t : table) {
        const int64_t pc = t.pc - static_cast<int64_t>(hdr_va);
        const int64_t fd = t.fde - static_cast<int64_t>(hdr_va);
        if (!fits_i32(pc) || !fits_i32(fd)) continue;
        const std::size_t at = hdr.size();
        hdr.resize(at + 8);
        put32(hdr, at, static_cast<int32_t>(pc));
        put32(hdr, at + 4, static_cast<int32_t>(fd));
    }
    w.add_section(".0ehhdr", hdr, /*executable=*/false);
    return w.retarget_eh_frame_hdr(hdr_va);
}

} // namespace ObfuGuard

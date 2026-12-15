// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_unwind.h"

#include "elf_index.h"
#include "elf_writer.h"

#include <algorithm>
#include <cstring>
#include <map>

namespace ObfuGuard {
namespace {

constexpr uint8_t DW_EH_PE_pcrel_sdata4 = 0x1B;

void put32(std::vector<uint8_t>& v, std::size_t at, int32_t value) {
    std::memcpy(v.data() + at, &value, 4);
}

bool fits_i32(int64_t v) { return v >= INT32_MIN && v <= INT32_MAX; }

} // namespace

bool rebuild_unwind(ElfWriter& w, const ElfIndex& idx, const std::vector<MovedBody>& moves) {
    if (moves.empty()) return false;
    // Asked before anything is written: without that segment the rebuilt
    // table is unreachable, and an output whose moved code has no unwind
    // description is worse than no output.
    if (!w.has_eh_frame_hdr()) return false;

    // The unwind description has to name its own address, so it is built
    // against the address it is about to be given.
    const uint64_t eh_va = w.next_section_vaddr(16);
    std::vector<uint8_t> eh;
    std::map<uint64_t, uint64_t> cie_at;        // original CIE vaddr -> offset in eh
    for (const MovedBody& m : moves) {
        if (cie_at.count(m.fde->cie_vaddr)) continue;
        std::vector<uint8_t> cie = w.read(m.fde->cie_vaddr, m.fde->cie_bytes);
        if (cie.size() != m.fde->cie_bytes) continue;
        const uint64_t off = eh.size();
        if (m.fde->cie_has_personality && m.fde->personality_at) {
            // Same address, new bytes: the pointer is relative to where it
            // sits, and it has just moved.
            const int64_t rel = static_cast<int64_t>(m.fde->personality_addr) -
                                static_cast<int64_t>(eh_va + off + m.fde->personality_at);
            if (!fits_i32(rel)) continue;
            put32(cie, m.fde->personality_at, static_cast<int32_t>(rel));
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
        if (!fits_i32(rel)) continue;
        put32(fde, m.fde->initial_loc_at, static_cast<int32_t>(rel));
        if (m.fde->lsda_at && m.fde->lsda_addr) {
            // The LSDA stays where it is -- its call-site table is written in
            // offsets from the function's start and does not care that the
            // function moved -- but the pointer to it is pcrel and does.
            const int64_t lrel = static_cast<int64_t>(m.fde->lsda_addr) -
                                 static_cast<int64_t>(eh_va + off + m.fde->lsda_at);
            if (!fits_i32(lrel)) continue;
            put32(fde, m.fde->lsda_at, static_cast<int32_t>(lrel));
        }
        eh.insert(eh.end(), fde.begin(), fde.end());
        table.push_back({static_cast<int64_t>(m.new_va), static_cast<int64_t>(eh_va + off)});
    }
    w.add_section(".0ehfrm", eh, /*executable=*/false);

    // Every body the image already described stays described: the old FDE now
    // covers the trampoline, which is correct, and the table must still carry
    // it or the unwinder loses those functions entirely.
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

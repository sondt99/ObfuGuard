// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_junk.h"

#include "elf_index.h"
#include "elf_jumptable.h"
#include "elf_writer.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <map>

#include <capstone/capstone.h>

namespace ObfuGuard {
namespace {

constexpr uint8_t DW_EH_PE_pcrel_sdata4 = 0x1B;

void put32(std::vector<uint8_t>& v, std::size_t at, int32_t value) {
    std::memcpy(v.data() + at, &value, 4);
}

bool fits_i32(int64_t v) { return v >= INT32_MIN && v <= INT32_MAX; }

enum class FixResult { Ok, ShortBranchLeaves, DisplacementTooFar, Undecodable, IndirectJump, NotCode };

// Moves one body by `delta`. Everything inside it keeps its relative distance
// and needs no change; only what points out of the body does.
//
// A switch is the exception. Its table lives in read-only data, holds deltas
// from itself to each case, and so keeps naming the bytes the body used to
// occupy. The table is rebuilt at `table_va` -- the caller places that
// immediately after the moved body -- and the instruction that loads it is
// repointed at the copy, which leaves the original table untouched for
// whatever else may read it.
FixResult fix_body(csh cs, const ElfWriter& w, std::vector<uint8_t>& body,
                   uint64_t old_va, int64_t delta, uint64_t table_va,
                   std::vector<uint8_t>& tables) {
    const uint64_t lo = old_va, hi = old_va + body.size();
    cs_insn* insn = nullptr;
    const std::size_t n = cs_disasm(cs, body.data(), body.size(), old_va, 0, &insn);
    if (n == 0) return FixResult::Undecodable;

    // A function body is not guaranteed to be pure instructions: compilers
    // park constant pools and jump tables inside the range an FDE covers.
    // x86 is dense enough that decoding data yields plausible-looking
    // instructions, and a displacement "fixed" at a wrong offset corrupts the
    // copy silently -- a tetris build crashed exactly this way, in a body
    // whose decode had drifted out of step partway through.
    //
    // Two cheap tests catch the drift. Every branch that stays inside the body
    // must land on a boundary this decode produced, and every address the
    // body names must be one the image actually maps. Real code passes both;
    // data decoded as code almost never does.
    std::vector<uint64_t> boundaries;
    boundaries.reserve(n);
    for (std::size_t i = 0; i < n; ++i) boundaries.push_back(insn[i].address);
    auto is_boundary = [&](uint64_t a) {
        return std::binary_search(boundaries.begin(), boundaries.end(), a);
    };

    // Every indirect jump is settled before a byte is edited, because a body
    // with one this cannot account for must be left alone entirely.
    std::vector<JumpTable> jts;
    std::vector<std::size_t> table_disp;   // disp32 offsets the loop must not touch
    for (std::size_t i = 0; i < n; ++i) {
        if (!cs_insn_group(cs, &insn[i], X86_GRP_JUMP)) continue;
        const cs_x86& x = insn[i].detail->x86;
        if (x.op_count != 1 || x.operands[0].type == X86_OP_IMM) continue;
        // `jmp *[rip+disp]` reads its destination out of memory the body does
        // not own -- a PLT slot, a vtable entry, a function pointer -- so the
        // ordinary displacement fixup below is the whole of what it needs.
        if (x.operands[0].type == X86_OP_MEM &&
            x.operands[0].mem.base == X86_REG_RIP &&
            x.operands[0].mem.index == X86_REG_INVALID)
            continue;
        JumpTable jt;
        if (x.operands[0].type != X86_OP_REG ||
            recover_jump_table(cs, w, insn, n, i, lo, hi, boundaries, jt) !=
                JumpTableResult::Found) {
            cs_free(insn, n);
            return FixResult::IndirectJump;
        }
        table_disp.push_back(jt.lea_disp_at);
        jts.push_back(std::move(jt));
    }

    FixResult result = FixResult::Ok;
    uint64_t covered = 0;
    for (std::size_t i = 0; i < n && result == FixResult::Ok; ++i) {
        const cs_insn& in = insn[i];
        covered += in.size;
        const cs_x86& x = in.detail->x86;
        const std::size_t at = static_cast<std::size_t>(in.address - old_va);

        const bool is_branch = cs_insn_group(cs, &in, X86_GRP_JUMP) ||
                               cs_insn_group(cs, &in, X86_GRP_CALL);
        if (is_branch && x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
            const uint64_t target = static_cast<uint64_t>(x.operands[0].imm);
            if (target >= lo && target < hi) {
                if (!is_boundary(target)) { result = FixResult::NotCode; break; }
                continue;                                   // stays inside: unchanged
            }
            if (!w.is_mapped(target)) { result = FixResult::NotCode; break; }
            if (x.encoding.imm_size == 4) {
                const int64_t rel = static_cast<int64_t>(target) -
                                    (static_cast<int64_t>(in.address) + delta + in.size);
                if (!fits_i32(rel)) { result = FixResult::DisplacementTooFar; break; }
                put32(body, at + x.encoding.imm_offset, static_cast<int32_t>(rel));
            } else {
                result = FixResult::ShortBranchLeaves;
                break;
            }
            continue;
        }

        bool rip_relative = false;
        for (uint8_t k = 0; k < x.op_count; ++k) {
            if (x.operands[k].type == X86_OP_MEM && x.operands[k].mem.base == X86_REG_RIP)
                rip_relative = true;
        }
        if (rip_relative) {
            // RIP-relative addressing in x86-64 always carries a 32-bit
            // displacement, and that is what makes this safe to assume --
            // which it has to be, because capstone's disp_size cannot be
            // trusted here. For `movdqa xmm0, [rip+disp]` it reports 2, the
            // operand-size prefix having been counted instead of the
            // displacement, while disp_offset is correct. Gating on disp_size
            // left exactly those instructions unpatched, and a tetris build
            // died on the first one it reached.
            if (x.encoding.disp_offset == 0) { result = FixResult::NotCode; break; }
            const std::size_t where = at + x.encoding.disp_offset;
            if (std::find(table_disp.begin(), table_disp.end(), where) != table_disp.end())
                continue;                       // repointed at the rebuilt table below
            const uint64_t target = in.address + in.size + static_cast<uint64_t>(x.disp);
            if (!w.is_mapped(target)) { result = FixResult::NotCode; break; }
            const int64_t adjusted = static_cast<int64_t>(x.disp) - delta;
            if (!fits_i32(adjusted)) { result = FixResult::DisplacementTooFar; break; }
            put32(body, where, static_cast<int32_t>(adjusted));
        }
    }
    if (result == FixResult::Ok && covered != body.size()) result = FixResult::Undecodable;

    // Rebuild each table where the moved body can reach it, with entries
    // measured from the copy rather than the original.
    uint64_t next_table = table_va;
    for (const JumpTable& jt : jts) {
        if (result != FixResult::Ok) break;
        const uint64_t at_va = next_table;
        for (uint64_t t : jt.targets) {
            const int64_t e = static_cast<int64_t>(t) + delta - static_cast<int64_t>(at_va);
            if (!fits_i32(e)) { result = FixResult::DisplacementTooFar; break; }
            const int32_t v = static_cast<int32_t>(e);
            const auto* p = reinterpret_cast<const uint8_t*>(&v);
            tables.insert(tables.end(), p, p + 4);
        }
        if (result != FixResult::Ok) break;
        next_table += 4 * jt.targets.size();
        const int64_t d = static_cast<int64_t>(at_va) -
                          (static_cast<int64_t>(jt.lea_addr) + delta +
                           static_cast<int64_t>(jt.lea_size));
        if (!fits_i32(d)) { result = FixResult::DisplacementTooFar; break; }
        put32(body, jt.lea_disp_at, static_cast<int32_t>(d));
    }

    cs_free(insn, n);
    if (result != FixResult::Ok) return result;

    // Read the result back as the processor will see it. Every rule above is
    // a claim about what the bytes mean, and the cheapest way to find a claim
    // that was wrong is to decode the copy at its new address and check that
    // everything it names still exists. The movdqa displacement that capstone
    // mis-sized passed every check made while editing and failed this one.
    cs_insn* after = nullptr;
    const uint64_t new_va = static_cast<uint64_t>(static_cast<int64_t>(old_va) + delta);
    const std::size_t m = cs_disasm(cs, body.data(), body.size(), new_va, 0, &after);
    if (m == 0) return FixResult::Undecodable;
    FixResult verdict = FixResult::Ok;
    for (std::size_t i = 0; i < m && verdict == FixResult::Ok; ++i) {
        const cs_x86& x = after[i].detail->x86;
        for (uint8_t k = 0; k < x.op_count; ++k) {
            if (x.operands[k].type == X86_OP_MEM && x.operands[k].mem.base == X86_REG_RIP) {
                const uint64_t t = after[i].address + after[i].size +
                                   static_cast<uint64_t>(x.disp);
                // The rebuilt tables are not mapped yet -- the section
                // holding them is added once every body has been placed --
                // so they are checked against the range they will occupy.
                const bool in_tables = t >= table_va && t < table_va + tables.size();
                if (!in_tables && !w.is_mapped(t)) { verdict = FixResult::NotCode; break; }
            }
        }
        if (verdict != FixResult::Ok) break;
        const bool br = cs_insn_group(cs, &after[i], X86_GRP_JUMP) ||
                        cs_insn_group(cs, &after[i], X86_GRP_CALL);
        if (br && x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
            const uint64_t t = static_cast<uint64_t>(x.operands[0].imm);
            const bool inside = t >= new_va && t < new_va + body.size();
            if (!inside && !w.is_mapped(t)) verdict = FixResult::NotCode;
        }
    }
    cs_free(after, m);
    return verdict;
}

} // namespace

ElfJunkReport elf_inject_junk(const std::string& in_path, const std::string& out_path,
                              const ElfJunkOptions& opts) {
    ElfJunkReport rep;

    ElfIndex idx(in_path);
    if (!idx.ok()) { rep.error = idx.error(); return rep; }
    ElfWriter w(in_path);
    if (!w.ok()) { rep.error = w.error(); return rep; }

    csh cs = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) {
        rep.error = "capstone would not open";
        return rep;
    }
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);

    // Every direct branch target in the primary code section, so a body that
    // something enters below its first byte can be left alone.
    //
    // This is what a compiler's cold fragments need. Built with
    // -freorder-blocks-and-partition, a function is split in two and the
    // seldom-taken half -- `deep(int) [clone .cold]` -- gets an FDE of its
    // own, which makes it look exactly like a small function. It is not one.
    // Control arrives by a jump from the hot half, at whatever offset the
    // branch names, and a trampoline at the top of it is reached only by the
    // jumps that happen to target the top. The rest land in the fill bytes.
    // (target, where the branch came from): a function's own loops and
    // conditionals target its interior constantly, and only a branch from
    // OUTSIDE the body says something enters it below the top.
    std::vector<std::pair<uint64_t, uint64_t>> targets;
    {
        uint64_t code_addr = 0;
        std::vector<uint8_t> code;
        if (w.primary_code(code_addr, code)) {
            cs_insn* all = nullptr;
            const std::size_t count = cs_disasm(cs, code.data(), code.size(), code_addr, 0, &all);
            for (std::size_t i = 0; i < count; ++i) {
                const cs_x86& x = all[i].detail->x86;
                const bool br = cs_insn_group(cs, &all[i], X86_GRP_JUMP) ||
                                cs_insn_group(cs, &all[i], X86_GRP_CALL);
                if (br && x.op_count == 1 && x.operands[0].type == X86_OP_IMM)
                    targets.emplace_back(static_cast<uint64_t>(x.operands[0].imm),
                                         all[i].address);
            }
            if (count) cs_free(all, count);
        }
        std::sort(targets.begin(), targets.end());
        targets.erase(std::unique(targets.begin(), targets.end()), targets.end());
    }
    auto entered_below_the_top = [&](uint64_t start, uint64_t size) {
        auto it = std::upper_bound(targets.begin(), targets.end(),
                                   std::make_pair(start, std::numeric_limits<uint64_t>::max()));
        for (; it != targets.end() && it->first < start + size; ++it) {
            const uint64_t from = it->second;
            if (from < start || from >= start + size) return true;
        }
        return false;
    };

    struct Move { const FdeEntry* fde; std::vector<uint8_t> body; uint64_t new_va = 0; };
    std::vector<Move> moves;
    std::vector<uint8_t> region;

    // Lay the bodies out first: each one needs to know its own new address
    // before it can be fixed up, and the address depends on what came before.
    const uint64_t code_va = w.next_section_vaddr(16);
    for (const FdeEntry& e : idx.entries()) {
        if (opts.max_functions && moves.size() >= opts.max_functions) break;
        if (e.cls == CfiClass::Malformed) { ++rep.rejected_handler; continue; }
        // A handler is no longer a refusal. What it costs is two more pcrel
        // pointers to re-encode, and both are refused if they are not in the
        // form this knows how to rewrite.
        if (e.cie_has_personality &&
            (e.personality_at == 0 || (e.personality_enc & 0x0F) != 0x0B))
            { ++rep.rejected_handler; continue; }
        if (e.cls == CfiClass::HasLsda &&
            (e.lsda_at == 0 || (e.lsda_enc & 0x0F) != 0x0B))
            { ++rep.rejected_handler; continue; }
        if (e.fde_enc != DW_EH_PE_pcrel_sdata4) { ++rep.rejected_encoding; continue; }
        if (e.size < opts.min_size || e.size < 5) { ++rep.rejected_size; continue; }
        if (idx.has_inner_entry(e.start, e.size)) { ++rep.rejected_size; continue; }
        if (!w.in_primary_code(e.start, e.size)) { ++rep.rejected_not_code; continue; }
        if (entered_below_the_top(e.start, e.size)) { ++rep.rejected_interior_entry; continue; }
        std::vector<uint8_t> body = w.read(e.start, e.size);
        if (body.size() != e.size) { ++rep.rejected_size; continue; }
        ++rep.eligible;

        const uint64_t new_va = code_va + region.size();
        const int64_t delta = static_cast<int64_t>(new_va) - static_cast<int64_t>(e.start);
        // A rebuilt switch table sits just past the body it belongs to, on a
        // four-byte boundary. No FDE covers those bytes, so nothing reads
        // them as code, and the original table in .rodata is left alone.
        const uint64_t table_va = (new_va + body.size() + 3) & ~uint64_t{3};
        std::vector<uint8_t> tables;
        const FixResult fr = fix_body(cs, w, body, e.start, delta, table_va, tables);
        if (fr == FixResult::ShortBranchLeaves) { ++rep.rejected_short_branch; continue; }
        if (fr == FixResult::DisplacementTooFar) { ++rep.rejected_displacement; continue; }
        if (fr == FixResult::Undecodable) { ++rep.rejected_encoding; continue; }
        if (fr == FixResult::IndirectJump) { ++rep.rejected_indirect; continue; }
        if (fr == FixResult::NotCode) { ++rep.rejected_not_pure_code; continue; }

        region.insert(region.end(), body.begin(), body.end());
        if (!tables.empty()) {
            region.resize((region.size() + 3) & ~std::size_t{3}, 0xCC);
            region.insert(region.end(), tables.begin(), tables.end());
            ++rep.tables_rebuilt;
            rep.table_entries += tables.size() / 4;
        }
        region.resize((region.size() + 15) & ~std::size_t{15}, 0xCC);
        moves.push_back({&e, std::move(body), new_va});
    }
    cs_close(&cs);

    if (moves.empty()) {
        rep.error = "no body was eligible";
        return rep;
    }
    w.add_section(".0junk", region, /*executable=*/true);

    // Then the unwind description, which has to name its own address too.
    const uint64_t eh_va = w.next_section_vaddr(16);
    std::vector<uint8_t> eh;
    std::map<uint64_t, uint64_t> cie_at;        // original CIE vaddr -> offset in eh
    for (const Move& m : moves) {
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
    for (const Move& m : moves) {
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
    w.retarget_eh_frame_hdr(hdr_va);

    // Only now the trampolines, so a failure above leaves the image whole.
    for (const Move& m : moves) {
        std::vector<uint8_t> tramp(static_cast<std::size_t>(m.fde->size), 0xCC);
        tramp[0] = 0xE9;
        const int64_t rel = static_cast<int64_t>(m.new_va) -
                            (static_cast<int64_t>(m.fde->start) + 5);
        if (!fits_i32(rel)) continue;
        put32(tramp, 1, static_cast<int32_t>(rel));
        if (w.patch(m.fde->start, tramp)) {
            ++rep.moved;
            rep.moves.emplace_back(m.fde->start, m.new_va);
        }
    }

    if (!w.save(out_path)) { rep.error = w.error(); return rep; }
    return rep;
}

} // namespace ObfuGuard

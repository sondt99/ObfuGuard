// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_junk.h"

#include "elf_index.h"
#include "elf_jumptable.h"
#include "elf_unwind.h"
#include "elf_writer.h"

#include <algorithm>
#include <cstring>
#include <limits>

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
    if (idx.machine() != EM_X86_64) {
        rep.error = "this engine reads x86-64, and this image is not x86-64";
        return rep;
    }
    ElfWriter w(in_path);
    if (!w.ok()) { rep.error = w.error(); return rep; }

    // Asked first, because everything below is wasted without it. The
    // unwinder reaches the search table through PT_GNU_EH_FRAME and nothing
    // else, so an image with no such segment cannot be given a description
    // for code that has moved -- a statically linked program is the case
    // that matters, and it finds .eh_frame through linker symbols instead.
    if (!w.has_eh_frame_hdr()) {
        rep.error = "this image has no PT_GNU_EH_FRAME, so a rebuilt unwind table "
                    "would be read by nothing: statically linked programs find "
                    ".eh_frame through linker symbols instead";
        return rep;
    }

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

    std::vector<MovedBody> described;
    described.reserve(moves.size());
    for (const Move& m : moves) described.push_back({m.fde, m.new_va});
    if (!rebuild_unwind(w, idx, described)) {
        rep.error = "the unwind description could not be rebuilt";
        return rep;
    }

    // Only now the trampolines, so a failure above leaves the image whole.
    //
    // Only the five bytes the jump occupies are overwritten. Filling the rest
    // of the body with int3 is what this used to do, and it is wrong: an
    // FDE's range is not a promise that it holds one function, and
    // has_inner_entry can only see the functions that have an FDE of their
    // own. In a static glibc binary, the FDE at 0x4637f9 runs 25 bytes and
    // _dl_tlsdesc_undefweak sits at 0x463800 inside it with no FDE -- so the
    // fill erased a function the TLS descriptor machinery calls through a
    // pointer. It survived the behavioural corpus because that path is only
    // taken for an undefined weak TLS symbol, which none of those programs
    // has. The same shape, on aarch64, erases __wrap_main out of _start.
    //
    // Leaving the tail alone costs nothing that matters: those bytes are
    // unreachable when the FDE really did describe one function, and still
    // correct when it did not.
    for (const Move& m : moves) {
        if (m.fde->size < 5) continue;
        std::vector<uint8_t> tramp(5, 0);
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

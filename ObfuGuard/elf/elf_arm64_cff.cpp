// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm64_cff.h"

#include "elf_arm64.h"
#include "elf_index.h"
#include "elf_unwind.h"
#include "elf_scan.h"
#include "elf_writer.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <set>
#include <random>
#include <set>

#include <capstone/capstone.h>

namespace ObfuGuard {
namespace {

constexpr uint8_t DW_EH_PE_pcrel_sdata4 = 0x1B;
constexpr std::size_t kInsn = 4;
constexpr uint32_t kBrk = 0xD4200020u;      // brk #1

// What ends a block, and what that costs to emit.
enum class End {
    Fallthrough,   // the next instruction is a leader: one transition
    Uncond,        // b to a block: one transition in place of the branch
    Tail,          // b out of the body: kept as it is
    Conditional,   // two successors: the branch, then two transitions
    Return,        // nothing follows
};

struct Block {
    std::size_t first = 0;      // index of its first instruction
    std::size_t count = 0;
    uint64_t start = 0;         // where it was
    End end = End::Fallthrough;
    uint64_t taken = 0;         // for Uncond and Conditional
    std::size_t taken_block = 0;
    std::size_t next_block = 0; // the fallthrough successor
    uint32_t state = 0;
    uint64_t at = 0;            // where it lands, as an offset into the new body
    std::size_t bytes = 0;
};

} // namespace

ElfArm64CffReport elf_arm64_flatten(const std::string& in_path, const std::string& out_path,
                                    const ElfArm64CffOptions& opts) {
    ElfArm64CffReport rep;

    ElfIndex idx(in_path);
    if (!idx.ok()) { rep.error = idx.error(); return rep; }
    if (idx.machine() != EM_AARCH64) {
        rep.error = "this engine emits aarch64, and this image is not aarch64";
        return rep;
    }

    ElfWriter w(in_path);
    if (!w.ok()) { rep.error = w.error(); return rep; }
    if (!w.has_eh_frame_hdr()) {
        rep.error = "this image has no PT_GNU_EH_FRAME, so a rebuilt unwind table "
                    "would be read by nothing: statically linked programs find "
                    ".eh_frame through linker symbols instead";
        return rep;
    }

    csh cs = 0;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &cs) != CS_ERR_OK) {
        rep.error = "capstone would not open for aarch64: this build has no arm64 support";
        return rep;
    }
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);

    // Every direct branch target in the program's code, with where it came from. A body something enters below its first byte cannot be flattened: the entry would land in the middle of the dispatcher's blocks, which no longer sit where the branch expects them.
    std::vector<std::pair<uint64_t, uint64_t>> targets;
    {
        uint64_t code_addr = 0;
        std::vector<uint8_t> code;
        if (w.primary_code(code_addr, code)) {
            const bool searched = for_each_instruction(cs, code, code_addr, 4, [&](const cs_insn& in) {
                if (!cs_insn_group(cs, &in, ARM64_GRP_JUMP) &&
                    !cs_insn_group(cs, &in, ARM64_GRP_CALL))
                    return;
                const cs_arm64& a = in.detail->arm64;
                // The last immediate, never the first: tbz and tbnz carry the bit number ahead of the label.
                for (int k = a.op_count - 1; k >= 0; --k) {
                    if (a.operands[k].type != ARM64_OP_IMM) continue;
                    targets.emplace_back(static_cast<uint64_t>(a.operands[k].imm),
                                         in.address);
                    break;
                }
            });
            if (!searched) {
                cs_close(&cs);
                rep.error = kScanOutOfMemory;
                return rep;
            }
        }
        std::sort(targets.begin(), targets.end());
    }
    auto entered_below_the_top = [&](uint64_t start, uint64_t size) {
        auto it = std::upper_bound(targets.begin(), targets.end(),
                                   std::make_pair(start, std::numeric_limits<uint64_t>::max()));
        for (; it != targets.end() && it->first < start + size; ++it)
            if (it->second < start || it->second >= start + size) return true;
        return false;
    };

    uint32_t seed = 0x5EED;
    if (const char* s = std::getenv("OBFUGUARD_SEED")) seed = static_cast<uint32_t>(std::atoi(s));
    std::mt19937 rng(seed);

    std::vector<uint8_t> region;
    const uint64_t code_va = w.next_section_vaddr(16);
    struct Flat { const FdeEntry* fde; uint64_t new_va; uint64_t new_size; std::vector<uint8_t> cfi; };
    std::vector<Flat> done;

    for (const FdeEntry& e : idx.entries()) {
        if (opts.max_functions && done.size() >= opts.max_functions) break;
        if (e.cls != CfiClass::PlainCfi) { ++rep.rejected_handler; continue; }
        if (e.fde_enc != DW_EH_PE_pcrel_sdata4 || e.cfi_at == 0) { ++rep.rejected_shape; continue; }
        if (e.size < opts.min_size || e.size % kInsn) { ++rep.rejected_shape; continue; }
        if (idx.has_inner_entry(e.start, e.size)) { ++rep.rejected_shape; continue; }
        if (!w.in_primary_code(e.start, e.size)) { ++rep.rejected_shape; continue; }
        if (entered_below_the_top(e.start, e.size)) { ++rep.rejected_interior_entry; continue; }
        // A stored pointer into the middle of the function: a table of label addresses, entered with a br on a value loaded back from it. The branch looks like any other load-and-jump, so the table is what gives it away.
        if (w.relative_pointer_inside(e.start, e.start + e.size)) {
            ++rep.rejected_interior_entry;
            continue;
        }

        const std::vector<uint8_t> fde_bytes = w.read(e.fde_vaddr, e.fde_bytes);
        uint64_t last_rule = 0;
        if (fde_bytes.size() != e.fde_bytes ||
            !cfi_last_rule_offset(fde_bytes, e.cfi_at, e.cie_code_align, last_rule)) {
            ++rep.rejected_shape;
            continue;
        }
        if (last_rule % kInsn) { ++rep.rejected_shape; continue; }
        // A body whose rules stop early keeps them. One whose rules reach too far in would be refused outright, and is given the other chance first: read the rules into the states they describe, keep only as much head as it takes to reach the state the body spends most of itself in, and write them again for wherever the blocks land. Whether that is describable at all is a question about the blocks, asked once they exist.
        std::vector<CfiRow> rows;
        bool regen = false;
        if (last_rule + opts.min_size > e.size) {
            const std::vector<uint8_t> cie_bytes = w.read(e.cie_vaddr, e.cie_bytes);
            uint64_t shallow = 0;
            if (cie_bytes.size() != e.cie_bytes ||
                !cfi_read_rows(cie_bytes, e.cie_cfi_at, fde_bytes, e.cfi_at,
                               e.cie_code_align, e.cie_data_align, rows) ||
                !cfi_settled_from(rows, e.size, shallow) || shallow % kInsn ||
                shallow + opts.min_size > e.size) {
                ++rep.rejected_cfi_depth;
                continue;
            }
            last_rule = shallow;
            regen = true;
        }

        std::vector<uint8_t> body = w.read(e.start, e.size);
        if (body.size() != e.size) { ++rep.rejected_shape; continue; }

        cs_insn* insn = nullptr;
        const std::size_t n = cs_disasm(cs, body.data(), body.size(), e.start, 0, &insn);
        // A decode that stops short on a fixed-width machine means the bytes stopped being instructions: a literal pool, which cannot be taken apart and put back in a different order.
        if (n == 0 || n * kInsn != body.size()) {
            if (n) cs_free(insn, n);
            ++rep.rejected_literal_pool;
            continue;
        }
        ++rep.eligible;

        auto give_up = [&](std::size_t& counter) { ++counter; cs_free(insn, n); };

        const uint64_t keep = last_rule;                 // bytes kept verbatim
        const std::size_t head = static_cast<std::size_t>(keep / kInsn);
        const uint64_t lo = e.start, hi = e.start + e.size;
        const uint64_t flat_lo = e.start + keep;

        // The dispatcher borrows x16 and x17. A function that uses either of them itself cannot lend them, and there is nowhere else to put the state and the flags without moving SP.
        bool scratch = false, indirect = false, inner_ref = false, head_branch = false;
        // The br instructions this body is allowed to keep. One names no address, so there is nothing in it to re-point, and the emitter has to be told that rather than meeting it and giving up. It used to give up, which made the admission below unreachable along with the End::Tail that goes with it and the sizing for both, and booked the loss as a reference that could not reach.
        std::set<std::size_t> indirect_ok;
        for (std::size_t i = 0; i < n; ++i) {
            if (arm64::uses_scratch(cs, insn[i])) { scratch = true; break; }
            uint64_t t = 0;
            const arm64::Branch b = arm64::branch_of(insn[i], t);
            if (b == arm64::Branch::Indirect) {
                // Stricter here than when merely moving a body. Flattening lays the blocks out in a shuffled order, so a branch whose base is an adr naming a byte inside the body -- a switch, indexing a table of offsets from that byte -- no longer lands on the case it meant. Only an address that came from memory survives being rearranged.
                //
                // Belt and braces: the gate below that refuses any adr naming the body's own bytes already catches every switch of that shape, and forging this test alone changes no output. It is kept because the two gates are about different things, and whichever is relaxed first should not quietly take this with it.
                if (arm64::classify_indirect(cs, insn, n, i, lo, hi) !=
                    arm64::IndirectKind::FromMemory) {
                    indirect = true;
                    break;
                }
                indirect_ok.insert(i);
                continue;
            }
            // A call naming a byte inside this body, other than its first, would still name it after flattening -- and that byte is no longer the instruction it was. A call to the body's own start is fine: the trampoline is there and leads to the new copy.
            if (b == arm64::Branch::Call && t > lo && t < hi) { inner_ref = true; break; }
            if (i < head && (b == arm64::Branch::Uncond || b == arm64::Branch::Conditional)) {
                // The prologue stays verbatim at the front and falls into the dispatcher. A branch out of it would skip that.
                head_branch = true;
                break;
            }
            // An adr or a literal ldr naming the body itself names a byte that is about to be somewhere else. adrp is exempt: it names a 4 KB page, and the add that completes the address holds the low bits, which do not move.
            if (b == arm64::Branch::None && arm64::is_pc_relative(insn[i])) {
                const bool adrp = std::strcmp(insn[i].mnemonic, "adrp") == 0;
                uint64_t at = 0;
                if (!adrp) {
                    const cs_arm64& a = insn[i].detail->arm64;
                    for (int k = a.op_count - 1; k >= 0; --k)
                        if (a.operands[k].type == ARM64_OP_IMM) {
                            at = static_cast<uint64_t>(a.operands[k].imm);
                            break;
                        }
                    if (at >= lo && at < hi) { inner_ref = true; break; }
                }
            }
        }
        if (scratch) { give_up(rep.rejected_scratch); continue; }
        if (indirect) { give_up(rep.rejected_indirect); continue; }
        if (head_branch) { give_up(rep.rejected_prologue_branch); continue; }
        if (inner_ref) { give_up(rep.rejected_inner_reference); continue; }

        // Leaders: the first instruction past the prologue, every branch target inside the flattened part, and whatever follows a branch.
        std::set<uint64_t> leaders{flat_lo};
        bool shape_ok = true;
        for (std::size_t i = head; i < n && shape_ok; ++i) {
            uint64_t t = 0;
            const arm64::Branch b = arm64::branch_of(insn[i], t);
            const uint64_t after = insn[i].address + kInsn;
            if (b == arm64::Branch::Uncond || b == arm64::Branch::Conditional) {
                if (t >= lo && t < flat_lo) { shape_ok = false; break; }   // into the prologue
                if (t >= flat_lo && t < hi) {
                    if (t % kInsn) { shape_ok = false; break; }
                    leaders.insert(t);
                } else if (b == arm64::Branch::Conditional) {
                    // Measured never to happen, and there is no way to give a b.cond a longer reach without inventing a landing pad.
                    shape_ok = false;
                    break;
                }
            }
            if (b == arm64::Branch::Uncond || b == arm64::Branch::Conditional ||
                b == arm64::Branch::Return || b == arm64::Branch::Indirect) {
                if (after < hi) leaders.insert(after);
            }
        }
        if (!shape_ok) { give_up(rep.rejected_shape); continue; }
        if (leaders.size() < opts.min_blocks) { give_up(rep.rejected_blocks); continue; }
        if (leaders.size() > arm64::kMaxState) { give_up(rep.rejected_shape); continue; }

        // Blocks, in the order they were written.
        std::vector<Block> blocks;
        blocks.reserve(leaders.size());
        {
            std::vector<uint64_t> starts(leaders.begin(), leaders.end());
            for (std::size_t b = 0; b < starts.size(); ++b) {
                const uint64_t s = starts[b];
                const uint64_t end = (b + 1 < starts.size()) ? starts[b + 1] : hi;
                Block blk;
                blk.start = s;
                blk.first = static_cast<std::size_t>((s - e.start) / kInsn);
                blk.count = static_cast<std::size_t>((end - s) / kInsn);
                blocks.push_back(blk);
            }
        }
        auto block_of = [&](uint64_t addr, std::size_t& out) {
            for (std::size_t b = 0; b < blocks.size(); ++b)
                if (blocks[b].start == addr) { out = b; return true; }
            return false;
        };

        for (std::size_t b = 0; b < blocks.size() && shape_ok; ++b) {
            Block& blk = blocks[b];
            if (!blk.count) { shape_ok = false; break; }
            const cs_insn& last = insn[blk.first + blk.count - 1];
            uint64_t t = 0;
            const arm64::Branch br = arm64::branch_of(last, t);
            const bool in_body = (t >= flat_lo && t < hi);
            blk.next_block = b + 1;
            switch (br) {
            case arm64::Branch::Return:
                blk.end = End::Return;
                break;
            case arm64::Branch::Uncond:
                if (in_body) {
                    blk.end = End::Uncond;
                    blk.taken = t;
                    if (!block_of(t, blk.taken_block)) shape_ok = false;
                } else {
                    blk.end = End::Tail;
                }
                break;
            case arm64::Branch::Conditional:
                if (!in_body || b + 1 >= blocks.size()) { shape_ok = false; break; }
                blk.end = End::Conditional;
                blk.taken = t;
                if (!block_of(t, blk.taken_block)) shape_ok = false;
                break;
            case arm64::Branch::Indirect:
                // Only a br through a run-time pointer gets this far, and it leaves the function exactly as a tail call does. Saying so matters: the default below would append a transition to the next block after an instruction that never comes back, and would reject the function outright when the br happened to be the last block of all.
                blk.end = End::Tail;
                break;
            default:
                // An ordinary instruction, or a call: the block runs on into whatever follows, which has to exist.
                if (b + 1 >= blocks.size()) { shape_ok = false; break; }
                blk.end = End::Fallthrough;
                break;
            }
            switch (blk.end) {
            case End::Return:      blk.bytes = blk.count * kInsn; break;
            case End::Tail:        blk.bytes = blk.count * kInsn; break;
            case End::Uncond:      blk.bytes = (blk.count - 1) * kInsn + arm64::kTransitionLen;
                                   break;
            case End::Fallthrough: blk.bytes = blk.count * kInsn + arm64::kTransitionLen; break;
            case End::Conditional: blk.bytes = blk.count * kInsn + 2 * arm64::kTransitionLen;
                                   break;
            }
        }
        if (!shape_ok) { give_up(rep.rejected_shape); continue; }

        // States say nothing about the order the blocks were written in, and neither does the order they are laid out in.
        std::vector<uint32_t> states(blocks.size());
        for (std::size_t i = 0; i < states.size(); ++i) states[i] = static_cast<uint32_t>(i + 1);
        std::shuffle(states.begin(), states.end(), rng);
        for (std::size_t i = 0; i < blocks.size(); ++i) blocks[i].state = states[i];

        // How many of a block's own instructions survive into the copy. A branch that becomes a transition is the one that does not.
        const auto kept_of = [&](const Block& b) {
            return b.end == End::Uncond ? b.count - 1 : b.count;
        };

        // Whether a shuffled layout can be described at all. Every block leaves through the same arms and a rule program is read by address, so the arms need one frame that every block reaching them agrees on. Where a block begins is not asked, because a block is written out with its own frame stated in full; nor is a block that ends the function or tails out of it, which arrives nowhere -- and that exclusion is what lets an epilogue put the frame back on its way out, which is the rule whose depth refused this body.
        CfiState shared;
        if (regen) {
            std::vector<uint64_t> points{keep};
            points.reserve(blocks.size() + 1);
            for (const Block& b : blocks) {
                if (b.end == End::Return || b.end == End::Tail) continue;
                points.push_back(b.start - e.start + kept_of(b) * kInsn);
            }
            if (!cfi_uniform_at(rows, points, shared)) { ++rep.rejected_cfi_shape; continue; }
        }

        std::vector<std::size_t> order(blocks.size());
        for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::shuffle(order.begin(), order.end(), rng);

        const uint64_t entry_at = keep;
        const uint64_t dispatch_at = entry_at + arm64::kTransitionLen;
        const uint64_t trap_at = dispatch_at + blocks.size() * arm64::kArmLen;
        uint64_t cursor = trap_at + kInsn;
        for (std::size_t i : order) { blocks[i].at = cursor; cursor += blocks[i].bytes; }
        const uint64_t total = cursor;

        // Which bytes of the copy came from which bytes of the original. The engine's own -- the entry transition, the arms, the trap, every transition appended to a block -- came from no instruction and are given the offset where the head ends, which is one of the points just shown to carry the shared frame.
        std::vector<CfiPiece> pieces;
        if (regen) {
            pieces.reserve(blocks.size() * 2 + 2);
            if (keep) pieces.push_back({0, 0, keep});
            pieces.push_back({entry_at, keep, trap_at + kInsn - entry_at});
            for (std::size_t i : order) {
                const Block& b = blocks[i];
                const uint64_t kept = kept_of(b) * kInsn;
                if (kept) pieces.push_back({b.at, b.start - e.start, kept});
                if (b.bytes > kept) pieces.push_back({b.at + kept, keep, b.bytes - kept});
            }
        }

        region.resize((region.size() + 15) & ~std::size_t{15}, 0);
        const uint64_t new_va = code_va + region.size();

        std::vector<uint8_t> out;
        out.reserve(static_cast<std::size_t>(total));
        bool could_not_write = false;
        auto fail = [&] { shape_ok = false; could_not_write = true; };

        // The prologue, verbatim but for the references that have moved. An admitted indirect branch is skipped here for the same reason it is skipped in the body below: it encodes no address, so there is nothing to retarget, and `retarget` refuses the form on sight. The preserved head can hold one, because the last unwind rule is allowed to sit anywhere up to within `min_size` of the end of the function, so asking anyway refused bodies this engine had already decided to take.
        for (std::size_t i = 0; i < head; ++i) {
            uint32_t word = arm64::word_of(body, i * kInsn);
            if (!indirect_ok.count(i) &&
                arm64::retarget(insn[i], new_va + i * kInsn, word) != arm64::FixResult::Ok) {
                fail();
                break;
            }
            const std::size_t at = out.size();
            out.resize(at + kInsn);
            arm64::set_word(out, at, word);
        }
        if (!shape_ok) { give_up(could_not_write ? rep.rejected_emit : rep.rejected_reach); continue; }

        std::vector<uint8_t> piece;
        auto add = [&](const std::vector<uint8_t>& p) {
            out.insert(out.end(), p.begin(), p.end());
        };
        auto go_to = [&](std::size_t b, uint64_t at) {
            if (!arm64::transition(at, blocks[b].state, new_va + dispatch_at, piece)) {
                fail();
                return;
            }
            add(piece);
        };

        std::size_t first_block = 0;
        if (!block_of(flat_lo, first_block)) { give_up(rep.rejected_shape); continue; }
        go_to(first_block, new_va + entry_at);
        if (!shape_ok) { give_up(rep.rejected_reach); continue; }

        for (std::size_t k = 0; k < order.size() && shape_ok; ++k) {
            const Block& blk = blocks[order[k]];
            const uint64_t arm_at = new_va + dispatch_at + k * arm64::kArmLen;
            const uint64_t next = (k + 1 < order.size()) ? arm_at + arm64::kArmLen
                                                         : new_va + trap_at;
            if (!arm64::dispatch_arm(arm_at, blk.state, next, new_va + blk.at, piece)) {
                fail();
                break;
            }
            add(piece);
        }
        if (!shape_ok) { give_up(rep.rejected_reach); continue; }

        // Nothing should reach this, and if something does it should stop here rather than run into whatever block was laid out first.
        {
            const std::size_t at = out.size();
            out.resize(at + kInsn);
            arm64::set_word(out, at, kBrk);
        }

        for (std::size_t k = 0; k < order.size() && shape_ok; ++k) {
            const Block& blk = blocks[order[k]];
            const std::size_t term = blk.first + blk.count - 1;
            for (std::size_t i = blk.first; i <= term && shape_ok; ++i) {
                const uint64_t pc = new_va + blk.at + (i - blk.first) * kInsn;
                uint32_t word = arm64::word_of(body, i * kInsn);
                if (i == term && blk.end == End::Uncond) break;   // replaced wholesale
                if (i == term && blk.end == End::Conditional) {
                    // The branch keeps its meaning and goes to the transition for the side it takes; the one for the other side sits immediately after it. Both read NZCV, which the branch does not disturb.
                    if (!arm64::set_branch_target(insn[i], pc,
                                                  pc + kInsn + arm64::kTransitionLen, word)) {
                        fail();
                        break;
                    }
                } else if (!indirect_ok.count(i) &&
                           arm64::retarget(insn[i], pc, word) != arm64::FixResult::Ok) {
                    fail();
                    break;
                }
                const std::size_t at = out.size();
                out.resize(at + kInsn);
                arm64::set_word(out, at, word);
            }
            if (!shape_ok) break;
            const uint64_t tail_at = new_va + blk.at + blk.count * kInsn;
            switch (blk.end) {
            case End::Return:
            case End::Tail:
                break;
            case End::Uncond:
                go_to(blk.taken_block, tail_at - kInsn);
                break;
            case End::Fallthrough:
                go_to(blk.next_block, tail_at);
                break;
            case End::Conditional:
                go_to(blk.next_block, tail_at);
                go_to(blk.taken_block, tail_at + arm64::kTransitionLen);
                break;
            }
        }
        if (!shape_ok) { give_up(could_not_write ? rep.rejected_emit : rep.rejected_reach); continue; }
        if (out.size() != total) { give_up(rep.rejected_shape); continue; }

        // The rules for the layout just written. A body that got this far and cannot be described is dropped rather than moved: code that has moved, described by rules written for where it used to be, unwinds into whatever is at that address now.
        std::vector<uint8_t> new_cfi;
        if (regen && !cfi_for_layout(rows, pieces, e.cie_code_align, e.cie_data_align, new_cfi)) {
            give_up(rep.rejected_cfi_shape);
            continue;
        }
        if (regen) ++rep.regenerated;

        region.insert(region.end(), out.begin(), out.end());
        done.push_back({&e, new_va, total, std::move(new_cfi)});
        cs_free(insn, n);
    }
    cs_close(&cs);

    if (done.empty()) { rep.error = "no function could be flattened"; return rep; }
    w.add_section(kSectionFlattened, region, /*executable=*/true);

    std::vector<MovedBody> described;
    described.reserve(done.size());
    for (Flat& m : done) described.push_back({m.fde, m.new_va, m.new_size, std::move(m.cfi)});
    if (!rebuild_unwind(w, idx, described)) {
        rep.error = "the unwind description could not be rebuilt";
        return rep;
    }

    // Only the branch is written. The rest of the body stays as it was, because an FDE's range is not a promise that it holds one function.
    for (const Flat& m : done) {
        const std::vector<uint8_t> first = w.read(m.fde->start, kInsn);
        const uint32_t bti = first.size() == kInsn ? arm64::leading_bti(first) : 0;
        std::vector<uint8_t> tramp;
        if (!arm64::trampoline(m.fde->start, m.new_va, bti, tramp)) continue;
        if (tramp.size() > m.fde->size) continue;
        if (w.patch(m.fde->start, tramp)) {
            ++rep.flattened;
            rep.moves.emplace_back(m.fde->start, m.new_va);
        }
    }

    if (!w.save(out_path)) { rep.error = w.error(); return rep; }
    return rep;
}

} // namespace ObfuGuard

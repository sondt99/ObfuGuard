// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm64_cff.h"

#include "elf_arm64.h"
#include "elf_index.h"
#include "elf_scan.h"
#include "elf_unwind.h"
#include "elf_writer.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <map>
#include <random>
#include <set>

#include <capstone/capstone.h>

namespace ObfuGuard {
namespace {

constexpr uint8_t DW_EH_PE_pcrel_sdata4 = 0x1B;
constexpr uint8_t DW_EH_PE_pcrel_sdata8 = 0x1C;
constexpr std::size_t kInsn = 4;
constexpr uint32_t kBrk = 0xD4200020u;      // brk #1

// Where a block goes when it is done: to another block, or to an address this has not taken apart.
struct Exit {
    bool inside = false;
    std::size_t block = 0;
    uint64_t addr = 0;
};

enum class End {
    Stops,     // the last instruction leaves for good and is kept: ret, br, a tail call
    Goes,      // one successor
    Splits,    // the last instruction chooses between two
};

struct Block {
    std::size_t first = 0;       // index of its first instruction
    std::size_t count = 0;
    End end = End::Stops;
    bool drop_last = false;      // a branch to another block says nothing the transition does not
    Exit next;
    Exit taken;
    std::size_t frame = 0;       // which dispatcher enters it
    uint32_t state = 0;
    uint64_t at = 0;             // where it lands, as an offset into the new body
    std::size_t words = 0;
};

// The blocks that start with the same frame, and the dispatcher they share.
struct Dispatcher {
    std::vector<std::size_t> blocks;
    uint64_t at = 0;
};

// One body, decoded a word at a time. A word that is not an instruction is left empty: a body may hold data, and where it does is for the walk to avoid and not for the decoder to stumble over.
class Listing {
public:
    Listing(csh cs, const std::vector<uint8_t>& body, uint64_t va) : at_(body.size() / kInsn, nullptr) {
        for (std::size_t i = 0; i < at_.size();) {
            cs_insn* run = nullptr;
            const std::size_t n = cs_disasm(cs, body.data() + i * kInsn, body.size() - i * kInsn, va + i * kInsn, 0, &run);
            if (!n) { ++i; continue; }
            runs_.emplace_back(run, n);
            for (std::size_t k = 0; k < n; ++k) at_[i + k] = run + k;
            i += n;
        }
    }
    ~Listing() {
        for (const auto& [run, n] : runs_) cs_free(run, n);
    }
    Listing(const Listing&) = delete;
    Listing& operator=(const Listing&) = delete;

    [[nodiscard]] std::size_t size() const noexcept { return at_.size(); }
    // Null for a word that is not an instruction, and for udf, which is how a compiler spells that.
    [[nodiscard]] const cs_insn* operator[](std::size_t i) const noexcept {
        return at_[i] && std::strcmp(at_[i]->mnemonic, "udf") != 0 ? at_[i] : nullptr;
    }

private:
    std::vector<const cs_insn*> at_;
    std::vector<std::pair<cs_insn*, std::size_t>> runs_;
};

// What the entry reaches by branches that name their target, and where the blocks in it begin.
struct Walk {
    std::vector<char> runs;
    std::set<std::size_t> leaders;
    bool indirect = false;
};

Walk walk_from_entry(const Listing& code, uint64_t lo, uint64_t hi) {
    Walk w;
    w.runs.assign(code.size(), 0);
    std::vector<std::size_t> todo{0};
    w.leaders.insert(0);
    while (!todo.empty()) {
        std::size_t i = todo.back();
        todo.pop_back();
        for (; i < code.size() && code[i] && !w.runs[i]; ++i) {
            w.runs[i] = 1;
            uint64_t to = 0;
            const arm64::Branch b = arm64::branch_of(*code[i], to);
            if ((b == arm64::Branch::Uncond || b == arm64::Branch::Conditional) && to >= lo && to < hi) {
                w.leaders.insert((to - lo) / kInsn);
                todo.push_back((to - lo) / kInsn);
            }
            if (b == arm64::Branch::Indirect) w.indirect = true;
            if (b == arm64::Branch::Conditional) w.leaders.insert(i + 1);
            if (b == arm64::Branch::Uncond || b == arm64::Branch::Return || b == arm64::Branch::Indirect) break;
        }
    }
    return w;
}

// The blocks of a walk, in the order they were written.
std::vector<Block> blocks_of(const Listing& code, const Walk& walk, uint64_t lo, uint64_t hi) {
    std::vector<Block> blocks;
    std::map<std::size_t, std::size_t> starting;
    for (std::size_t i = 0; i < code.size();) {
        if (!walk.runs[i]) { ++i; continue; }
        Block b;
        b.first = i;
        arm64::Branch kind = arm64::Branch::None;
        do {
            uint64_t to = 0;
            kind = arm64::branch_of(*code[i], to);
            ++i;
        } while ((kind == arm64::Branch::None || kind == arm64::Branch::Call) && i < code.size() && walk.runs[i] && !walk.leaders.count(i));
        b.count = i - b.first;
        starting[b.first] = blocks.size();
        blocks.push_back(b);
    }
    const auto leads_to = [&](uint64_t addr) {
        Exit e;
        e.addr = addr;
        const auto it = addr >= lo && addr < hi ? starting.find((addr - lo) / kInsn) : starting.end();
        e.inside = it != starting.end();
        if (e.inside) e.block = it->second;
        return e;
    };
    for (Block& b : blocks) {
        uint64_t to = 0;
        const arm64::Branch kind = arm64::branch_of(*code[b.first + b.count - 1], to);
        const uint64_t after = lo + (b.first + b.count) * kInsn;
        switch (kind) {
        case arm64::Branch::Return:
        case arm64::Branch::Indirect:
            break;
        case arm64::Branch::Uncond:
            b.next = leads_to(to);
            if (b.next.inside) { b.end = End::Goes; b.drop_last = true; }
            break;
        case arm64::Branch::Conditional:
            b.end = End::Splits;
            b.taken = leads_to(to);
            b.next = leads_to(after);
            break;
        default:
            b.end = End::Goes;
            b.next = leads_to(after);
            break;
        }
    }
    return blocks;
}

// A register no block reads before writing it, and no block ends by testing: the state of the next one is written before the test runs.
//
// What was not taken apart counts as well, since it goes on running where it was. A block may leave for it, and then whatever is there finds the dispatcher's leavings in the register and not what an earlier block put there.
bool find_carrier(const Listing& code, const Walk& walk, const std::vector<Block>& blocks, arm64::Callees& callees, unsigned& out) {
    const auto wanted_by = [&](const Block& b, unsigned reg) {
        const std::size_t last = b.first + b.count - 1;
        if (b.end == End::Splits && arm64::reads_register(*code[last], reg)) return true;
        for (std::size_t i = b.first; i <= last; ++i) {
            if (arm64::reads_register(*code[i], reg) || callees.want(*code[i], reg)) return true;
            if (arm64::writes_register(*code[i], reg)) return false;
        }
        uint64_t to = 0;
        const arm64::Branch kind = arm64::branch_of(*code[last], to);
        if (b.end == End::Stops) return kind == arm64::Branch::Uncond && callees.want_at(to, reg);
        // What follows a call at the very end of a body is the next function, and the call is one that does not return. Following that one and the next after it would read the library from here to the end.
        if (last + 1 == code.size() && kind != arm64::Branch::Conditional) return callees.want_called(b.next.addr, reg);
        return (!b.next.inside && callees.want_at(b.next.addr, reg)) || (b.end == End::Splits && !b.taken.inside && callees.want_at(b.taken.addr, reg));
    };
    // Where a jump through a register lands is not known, so anything left behind in this body may be next.
    const auto wanted_by_the_rest = [&](unsigned reg) {
        for (std::size_t i = 0; i < code.size(); ++i) {
            if (walk.runs[i] || !code[i]) continue;
            uint64_t to = 0;
            const arm64::Branch b = arm64::branch_of(*code[i], to);
            if (arm64::reads_register(*code[i], reg) || ((b == arm64::Branch::Uncond || b == arm64::Branch::Conditional) && callees.want_at(to, reg))) return true;
        }
        return false;
    };
    for (const unsigned reg : arm64::kCarriers) {
        if (std::any_of(blocks.begin(), blocks.end(), [&](const Block& b) { return wanted_by(b, reg); }) || (walk.indirect && wanted_by_the_rest(reg))) continue;
        out = reg;
        return true;
    }
    return false;
}

// An adr reaches 1 MB and the new copy may be further away than that, so it becomes the pair that reaches anywhere.
bool is_adr(const cs_insn& in) { return std::strcmp(in.mnemonic, "adr") == 0; }

std::size_t words_to(const Exit& e) { return e.inside ? 2 : 1; }

// A branch that picks between two blocks with one dispatcher writes both states around itself. Any other pair gets a way out each.
bool picks_a_state(const Block& b, const std::vector<Block>& blocks) {
    return b.taken.inside && b.next.inside && blocks[b.taken.block].frame == blocks[b.next.block].frame;
}

std::size_t words_of(const Block& b, const std::vector<Block>& blocks, const Listing& code) {
    std::size_t words = b.count - (b.drop_last ? 1 : 0);
    for (std::size_t i = b.first; i < b.first + b.count; ++i) words += is_adr(*code[i]);
    if (b.end == End::Goes) words += words_to(b.next);
    if (b.end == End::Splits) words += picks_a_state(b, blocks) ? 3 : words_to(b.next) + words_to(b.taken);
    return words;
}

// Writes the new copy. Every branch is checked for reach as it is written, and `ok()` is false from the first that falls short.
class Emitter {
public:
    Emitter(uint64_t va, unsigned reg, const std::vector<Block>& blocks, const std::vector<Dispatcher>& dispatchers)
        : va_(va), reg_(reg), blocks_(blocks), dispatchers_(dispatchers) {}

    [[nodiscard]] bool ok() const noexcept { return ok_; }
    [[nodiscard]] uint64_t here() const noexcept { return va_ + out_.size(); }
    [[nodiscard]] std::vector<uint8_t>& bytes() noexcept { return out_; }

    void word(uint32_t w) {
        out_.resize(out_.size() + kInsn);
        arm64::set_word(out_, out_.size() - kInsn, w);
    }
    void jump(uint64_t to) {
        uint32_t w = 0;
        ok_ = ok_ && arm64::branch_to(here(), to, w);
        word(w);
    }
    void go(const Exit& e) {
        if (!e.inside) { jump(e.addr); return; }
        word(arm64::put_state(reg_, blocks_[e.block].state));
        jump(va_ + dispatchers_[blocks_[e.block].frame].at);
    }
    void dispatch(const Dispatcher& d) {
        int64_t gone = 0;
        for (const std::size_t b : d.blocks) {
            const int64_t state = blocks_[b].state;
            word(arm64::count_down(reg_, state - gone));
            gone = state;
            uint32_t w = 0;
            ok_ = ok_ && arm64::branch_if_zero(reg_, here(), va_ + blocks_[b].at, w);
            word(w);
        }
        word(kBrk);                          // a state nothing has is a mistake to stop at, not to run past
    }
    // An instruction as it was, with what it names found again from here.
    void keep(const cs_insn& in, uint32_t w) {
        uint64_t to = 0;
        if (is_adr(in)) {
            const cs_arm64& a = in.detail->arm64;
            uint32_t low = 0;
            const unsigned rd = w & 31u;
            ok_ = ok_ && a.op_count == 2 && arm64::address_pair(rd, here(), static_cast<uint64_t>(a.operands[1].imm), w, low);
            word(w);
            word(low);
            return;
        }
        if (arm64::branch_of(in, to) != arm64::Branch::Indirect) ok_ = ok_ && arm64::retarget(in, here(), w) == arm64::FixResult::Ok;
        word(w);
    }
    void split(const Block& b, const cs_insn& in, uint32_t w) {
        if (picks_a_state(b, blocks_)) {
            // Assume taken; the branch, aimed past the correction, skips it.
            word(arm64::put_state(reg_, blocks_[b.taken.block].state));
            ok_ = ok_ && arm64::set_branch_target(in, here(), here() + 2 * kInsn, w);
            word(w);
            go(b.next);
            return;
        }
        ok_ = ok_ && arm64::set_branch_target(in, here(), here() + (1 + words_to(b.next)) * kInsn, w);
        word(w);
        go(b.next);
        go(b.taken);
    }

private:
    uint64_t va_;
    unsigned reg_;
    const std::vector<Block>& blocks_;
    const std::vector<Dispatcher>& dispatchers_;
    std::vector<uint8_t> out_;
    bool ok_ = true;
};

// Every direct branch target in the program's code, with where it came from. Read by looking at everything as if it were code, so some of it is not true; nothing here relies on a target being real.
bool every_branch(csh cs, const ElfWriter& w, std::vector<std::pair<uint64_t, uint64_t>>& out) {
    uint64_t code_addr = 0;
    std::vector<uint8_t> code;
    if (!w.primary_code(code_addr, code)) return true;
    const bool searched = for_each_instruction(cs, code, code_addr, kInsn, [&](const cs_insn& in) {
        uint64_t to = 0;
        const arm64::Branch b = arm64::branch_of(in, to);
        if (b == arm64::Branch::Uncond || b == arm64::Branch::Conditional || b == arm64::Branch::Call) out.emplace_back(to, in.address);
    });
    std::sort(out.begin(), out.end());
    return searched;
}

struct Flat {
    const FdeEntry* fde = nullptr;
    uint64_t new_va = 0;
    uint64_t new_size = 0;
    std::vector<uint8_t> cfi;
    std::vector<uint8_t> trampoline;
    std::vector<std::pair<uint64_t, uint64_t>> landings;   // (an old address, where that block is now)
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

    std::vector<std::pair<uint64_t, uint64_t>> branches;
    if (!every_branch(cs, w, branches)) {
        cs_close(&cs);
        rep.error = kScanOutOfMemory;
        return rep;
    }

    uint32_t seed = 0x5EED;
    if (const char* s = std::getenv("OBFUGUARD_SEED")) seed = static_cast<uint32_t>(std::atoi(s));
    std::mt19937 rng(seed);

    std::vector<uint64_t> starts;
    for (const FdeEntry& e : idx.entries()) starts.push_back(e.start);
    std::sort(starts.begin(), starts.end());
    arm64::Callees callees(cs, w, std::move(starts));
    std::vector<uint8_t> region;
    const uint64_t code_va = w.next_section_vaddr(16);
    std::vector<Flat> done;

    for (const FdeEntry& e : idx.entries()) {
        if (opts.max_functions && done.size() >= opts.max_functions) break;
        if (e.cls != CfiClass::PlainCfi) { ++rep.rejected_handler; continue; }
        if (e.size < opts.min_size) { ++rep.rejected_small; continue; }
        if ((e.fde_enc != DW_EH_PE_pcrel_sdata4 && e.fde_enc != DW_EH_PE_pcrel_sdata8) || e.cfi_at == 0 || e.size % kInsn || e.start % kInsn ||
            idx.has_inner_entry(e.start, e.size) || !w.in_primary_code(e.start, e.size)) {
            ++rep.rejected_shape;
            continue;
        }
        const std::vector<uint8_t> body = w.read(e.start, e.size);
        if (body.size() != e.size) { ++rep.rejected_shape; continue; }

        const Listing code(cs, body, e.start);
        if (!code[0]) { ++rep.rejected_shape; continue; }
        ++rep.eligible;

        const uint64_t lo = e.start, hi = e.start + e.size;
        const uint64_t top = lo + arm64::trampoline_size(arm64::leading_bti(body));
        Walk walk = walk_from_entry(code, lo, hi);

        // What else arrives in the middle of this body, by a branch that names where. It is only asked to begin a block, so that the branch back into the new copy has somewhere to go.
        bool arrivals = walk.indirect || w.relative_pointer_inside(lo, hi), under_the_top = top > lo + kInsn && w.relative_pointer_inside(lo, top);
        for (auto it = std::lower_bound(branches.begin(), branches.end(), std::make_pair(lo + 1, uint64_t{0})); it != branches.end() && it->first < hi; ++it) {
            if (it->first < top) under_the_top = true;
            if (it->second >= lo && it->second < hi) continue;
            arrivals = true;
            if (walk.runs[(it->first - lo) / kInsn]) walk.leaders.insert((it->first - lo) / kInsn);
        }
        if (under_the_top) { ++rep.rejected_top; continue; }

        std::vector<Block> blocks = blocks_of(code, walk, lo, hi);
        if (blocks.size() < opts.min_blocks || blocks.size() > arm64::kMaxState) { ++rep.rejected_blocks; continue; }

        bool loads_itself = false;
        for (std::size_t i = 0; i < code.size() && !loads_itself; ++i) {
            if (!walk.runs[i] || std::strncmp(code[i]->mnemonic, "ldr", 3) != 0 || !arm64::is_pc_relative(*code[i])) continue;
            const cs_arm64& a = code[i]->detail->arm64;
            const uint64_t from = static_cast<uint64_t>(a.operands[a.op_count - 1].imm);
            loads_itself = from >= lo && from < hi && walk.runs[(from - lo) / kInsn];
        }
        if (loads_itself) { ++rep.rejected_data; continue; }

        unsigned reg = 0;
        if (!find_carrier(code, walk, blocks, callees, reg)) { ++rep.rejected_register; continue; }

        std::vector<CfiRow> rows;
        {
            const std::vector<uint8_t> cie = w.read(e.cie_vaddr, e.cie_bytes), fde = w.read(e.fde_vaddr, e.fde_bytes);
            if (cie.size() != e.cie_bytes || fde.size() != e.fde_bytes ||
                !cfi_read_rows(cie, e.cie_cfi_at, fde, e.cfi_at, e.cie_code_align, e.cie_data_align, rows)) {
                ++rep.rejected_rules;
                continue;
            }
        }

        // States say nothing about the order the blocks were written in, and neither does the order they are laid out in.
        std::vector<uint32_t> states(blocks.size());
        for (std::size_t i = 0; i < states.size(); ++i) states[i] = static_cast<uint32_t>(i + 1);
        std::shuffle(states.begin(), states.end(), rng);
        std::vector<std::size_t> order(blocks.size());
        for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::shuffle(order.begin(), order.end(), rng);

        std::vector<Dispatcher> dispatchers;
        for (const std::size_t i : order) {
            Block& b = blocks[i];
            b.state = states[i];
            CfiState shared;
            b.frame = 0;
            while (b.frame < dispatchers.size() &&
                   !cfi_uniform_at(rows, {blocks[dispatchers[b.frame].blocks.front()].first * kInsn, b.first * kInsn}, shared)) ++b.frame;
            if (b.frame == dispatchers.size()) dispatchers.emplace_back();
            dispatchers[b.frame].blocks.push_back(i);
        }

        uint64_t cursor = 2 * kInsn;
        for (Dispatcher& d : dispatchers) { d.at = cursor; cursor += (2 * d.blocks.size() + 1) * kInsn; }
        for (const std::size_t i : order) {
            blocks[i].at = cursor;
            blocks[i].words = words_of(blocks[i], blocks, code);
            cursor += blocks[i].words * kInsn;
        }
        const uint64_t total = cursor;

        // Which bytes of the copy came from which of the original. What this writes itself is described as the block it is on its way to.
        std::vector<CfiPiece> pieces{{0, 0, 2 * kInsn, true}};
        for (const Dispatcher& d : dispatchers)
            pieces.push_back({d.at, blocks[d.blocks.front()].first * kInsn, (2 * d.blocks.size() + 1) * kInsn, true});

        region.resize((region.size() + 15) & ~std::size_t{15}, 0);
        const uint64_t new_va = code_va + region.size();
        Emitter out(new_va, reg, blocks, dispatchers);
        out.go(Exit{true, 0, lo});
        for (const Dispatcher& d : dispatchers) out.dispatch(d);
        for (const std::size_t i : order) {
            const Block& b = blocks[i];
            const std::size_t last = b.first + b.count - 1;
            const bool last_kept = b.end != End::Splits && !b.drop_last;
            for (std::size_t k = b.first; k < last + (last_kept ? 1 : 0); ++k) {
                const uint64_t at = out.here() - new_va, from = k * kInsn;
                out.keep(*code[k], arm64::word_of(body, from));
                // An adr takes two words here and took one there, so the run of bytes that kept its contents ends at every one.
                CfiPiece& before = pieces.back();
                if (!before.steady && before.at + before.bytes == at && before.from + before.bytes == from) before.bytes += kInsn;
                else pieces.push_back({at, from, kInsn});
                if (is_adr(*code[k])) pieces.push_back({at + kInsn, from, kInsn, true});
            }
            const uint64_t tail = out.here() - new_va;
            if (b.end == End::Goes) out.go(b.next);
            if (b.end == End::Splits) out.split(b, *code[last], arm64::word_of(body, last * kInsn));
            const uint64_t end = out.here() - new_va;
            if (end > tail) pieces.push_back({tail, (last_kept ? last + 1 : last) * kInsn, end - tail, true});
        }
        if (!out.ok()) { ++rep.rejected_reach; continue; }
        if (out.bytes().size() != total) { ++rep.rejected_shape; continue; }

        Flat f;
        f.fde = &e;
        f.new_va = new_va;
        f.new_size = total;
        if (!cfi_for_layout(rows, pieces, e.cie_code_align, e.cie_data_align, f.cfi)) { ++rep.rejected_rules; continue; }
        if (!arm64::trampoline(lo, new_va, arm64::leading_bti(body), f.trampoline)) { ++rep.rejected_reach; continue; }
        if (arrivals) {
            for (const Block& b : blocks) {
                // A landing pad stays where it is, in front of the branch: what arrives through a register faults on anything else.
                const auto at = body.begin() + static_cast<std::ptrdiff_t>(b.first * kInsn);
                const std::size_t pad = arm64::leading_bti({at, at + kInsn}) ? 1 : 0;
                if (lo + b.first * kInsn >= top && pad < b.count) f.landings.emplace_back(lo + (b.first + pad) * kInsn, new_va + b.at);
            }
        }
        region.insert(region.end(), out.bytes().begin(), out.bytes().end());
        done.push_back(std::move(f));
    }
    cs_close(&cs);

    if (done.empty()) { rep.error = "no function could be flattened"; return rep; }
    w.add_section(kSectionFlattened, region, /*executable=*/true);

    std::vector<MovedBody> described;
    described.reserve(done.size());
    for (Flat& f : done) described.push_back({f.fde, f.new_va, f.new_size, std::move(f.cfi)});
    if (!rebuild_unwind(w, idx, described)) {
        rep.error = "the unwind description could not be rebuilt";
        return rep;
    }

    // Only the jump at the top is written, and where something may arrive in the middle, a branch at the head of every block that now lives somewhere else. The rest stays as it was, because an FDE's range is not a promise that it holds one function.
    for (const Flat& f : done) {
        if (!w.patch(f.fde->start, f.trampoline)) continue;
        for (const auto& [from, to] : f.landings) {
            uint32_t word = 0;
            std::vector<uint8_t> jump(kInsn);
            if (!arm64::branch_to(from, to, word)) continue;
            arm64::set_word(jump, 0, word);
            (void)w.patch(from, jump);
        }
        ++rep.flattened;
        rep.moves.emplace_back(f.fde->start, f.new_va);
    }

    if (!w.save(out_path)) { rep.error = w.error(); return rep; }
    return rep;
}

} // namespace ObfuGuard

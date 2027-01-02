// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm32_cff.h"

#include <algorithm>
#include <cstdlib>
#include <map>
#include <random>
#include <set>
#include <utility>

#include "elf_arm32.h"
#include "elf_arm32_emit.h"
#include "elf_arm32_flow.h"
#include "elf_arm32_functions.h"
#include "elf_arm_exidx.h"
#include "elf_writer.h"

namespace ObfuGuard {
namespace {

using arm32::Carry;
using arm32::Flow;
using arm32::Mode;
using arm32::Step;
using arm32::Use;
using arm32::Walk;

// What a body may grow to when blocks are written out again behind every block that hands them its flags.
constexpr std::size_t kMostCopies = 4;
constexpr std::size_t kMaxBlocks = 2048;

// Where a block goes when it is done: to another block, or to an address that runs where it always did.
struct Exit {
    bool inside = false;
    std::size_t block = 0;
    uint64_t addr = 0;
};

enum class End : uint8_t {
    Stops,      // the last instruction leaves for good and is kept
    Goes,       // one successor
    Splits,     // the last instruction chooses between two
};

struct Block {
    uint64_t start = 0, stop = 0;
    std::vector<const Step*> steps;
    End end = End::Stops;
    Exit next;
    Exit taken;
    bool joined = false;        // written out behind whatever leads to it, and reached through no dispatcher
    uint32_t state = 0;
    uint64_t at = 0;            // where it lands
};

// The blocks of a walk, in the order they were written. What stays where it is belongs to none of them.
std::vector<Block> blocks_of(const Walk& walk) {
    std::vector<Block> blocks;
    std::map<uint64_t, std::size_t> starting;
    for (auto it = walk.runs.begin(); it != walk.runs.end();) {
        if (walk.kept.count(it->first)) { ++it; continue; }
        Block b;
        b.start = it->first;
        do {
            b.steps.push_back(it->second);
            b.stop = it->second->end();
            ++it;
        } while (b.steps.back()->flow == Flow::Next && it != walk.runs.end() && it->first == b.stop && !walk.leaders.count(b.stop) && !walk.kept.count(b.stop));
        starting[b.start] = blocks.size();
        blocks.push_back(std::move(b));
    }
    const auto leads_to = [&](uint64_t addr) {
        const auto it = starting.find(addr);
        return it == starting.end() ? Exit{false, 0, addr} : Exit{true, it->second, addr};
    };
    for (Block& b : blocks) {
        const Step& last = *b.steps.back();
        switch (last.flow) {
        case Flow::Jump:
            b.end = End::Goes;
            b.next = leads_to(last.to);
            break;
        case Flow::JumpIf:
            b.end = End::Splits;
            b.taken = leads_to(last.to);
            b.next = leads_to(b.stop);
            break;
        case Flow::Next:
            b.end = End::Goes;
            b.next = leads_to(b.stop);
            break;
        default:
            break;
        }
    }
    return blocks;
}

// What a block needs from before it, and which register is free for its number.
class Demands {
public:
    Demands(arm32::Wants& wants, std::vector<Block>& blocks) : wants_(wants), blocks_(blocks) {}

    // The dispatcher compares, so it destroys the flags. A block that reads them before setting them cannot come after one, and is written out again behind each block that leads to it. That includes a block that only passes them on.
    void join() {
        for (bool more = true; more;) {
            more = false;
            for (Block& b : blocks_)
                if (!b.joined && takes(b, arm32::kFlags)) b.joined = more = true;
        }
    }

    // A register nothing entered through the dispatcher takes from before it. The first block may want it, as one that puts lr away does, when nothing leads back there: it is entered directly then.
    [[nodiscard]] bool carrier(unsigned& reg) {
        const bool again = std::any_of(blocks_.begin(), blocks_.end(), [](const Block& b) {
            return (b.end != End::Stops && b.next.inside && b.next.block == 0) || (b.end == End::Splits && b.taken.inside && b.taken.block == 0);
        });
        for (const unsigned r : {12u, 14u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 3u, 2u, 1u, 0u}) {
            bool free = true;
            for (std::size_t b = again && !blocks_[0].joined ? 0 : 1; b < blocks_.size() && free; ++b) free = blocks_[b].joined || !takes(blocks_[b], r);
            if (!free) continue;
            reg = r;
            if (!again && !blocks_[0].joined && takes(blocks_[0], r)) blocks_[0].joined = true;
            return true;
        }
        return false;
    }

private:
    bool takes(const Block& b, unsigned what) {
        std::set<std::size_t> seen;
        return takes(b, what, seen);
    }

    bool takes(const Block& b, unsigned what, std::set<std::size_t>& seen) {
        if (!seen.insert(static_cast<std::size_t>(&b - blocks_.data())).second) return false;
        for (const Step* const s : b.steps) {
            const Use use = wants_.of(*s, what);
            if (use != Use::Untouched) return use == Use::Taken;
        }
        const auto beyond = [&](const Exit& e) { return e.inside ? blocks_[e.block].joined && takes(blocks_[e.block], what, seen) : wants_.from(e.addr, what); };
        return b.end != End::Stops && (beyond(b.next) || (b.end == End::Splits && beyond(b.taken)));
    }

    arm32::Wants& wants_;
    std::vector<Block>& blocks_;
};

// Writes the new copy, front to back, with every branch in it aimed once all of it has a place.
class Emitter {
public:
    Emitter(const ElfWriter& w, Mode mode, uint64_t va, unsigned reg, std::vector<Block>& blocks)
        : w_(w), mode_(mode), va_(va), reg_(reg), blocks_(blocks), places_(blocks.size() + 1, 0) {}

    [[nodiscard]] bool write(const std::vector<std::size_t>& order, std::size_t most_steps) {
        left_ = most_steps;
        if (blocks_[0].joined) {
            run(0);
            flush(false);
        } else {
            go({true, 0, 0});
        }
        place(dispatcher());
        for (const std::size_t b : order) {
            arm32::append(out_, arm32::test_state(mode_, reg_, blocks_[b].state));
            aim_later(0, b);                                                     // eq
        }
        arm32::append_trap(mode_, out_);
        for (const std::size_t b : order) {
            place(b);
            blocks_[b].at = here();
            run(b);
            flush(false);
        }
        for (const Later& l : later_) {
            uint32_t word = 0;
            const uint64_t at = va_ + l.at, to = l.addr ? l.addr : va_ + places_[l.place];
            ok_ = ok_ && (l.cond == arm32::kAlways ? arm32::jump(mode_, at, to, word) : arm32::jump_if(mode_, l.cond, at, to, word));
            arm32::replace(out_, l.at, word);
        }
        return ok_;
    }

    [[nodiscard]] const std::vector<uint8_t>& bytes() const noexcept { return out_; }

private:
    struct Later {
        std::size_t at;
        unsigned cond;
        std::size_t place;
        uint64_t addr;
    };
    struct Constant {
        std::size_t at;             // the load
        std::vector<uint8_t> value;
    };

    [[nodiscard]] uint64_t here() const noexcept { return va_ + out_.size(); }
    [[nodiscard]] std::size_t dispatcher() const noexcept { return blocks_.size(); }
    void place(std::size_t p) { places_[p] = out_.size(); }
    std::size_t new_place() {
        places_.push_back(0);
        return places_.size() - 1;
    }

    void aim_later(unsigned cond, std::size_t place, uint64_t addr = 0) {
        later_.push_back({out_.size(), cond, place, addr});
        arm32::append(out_, 0);
    }

    // To the block a state names, or straight to an address.
    void go(const Exit& e) {
        if (!e.inside) {
            aim_later(arm32::kAlways, 0, e.addr);
        } else if (blocks_[e.block].joined) {
            run(e.block);
        } else {
            arm32::append(out_, arm32::put_state(mode_, arm32::kAlways, reg_, blocks_[e.block].state));
            aim_later(arm32::kAlways, dispatcher());
        }
    }

    [[nodiscard]] bool dispatched(const Exit& e) const { return e.inside && !blocks_[e.block].joined; }

    // A block, and behind it whatever it hands its flags to.
    void run(std::size_t index) {
        const Block& b = blocks_[index];
        if (std::find(inside_.begin(), inside_.end(), index) != inside_.end() || left_ < b.steps.size()) { ok_ = false; return; }
        inside_.push_back(index);
        left_ -= b.steps.size();
        const bool drop = b.steps.back()->flow == Flow::Jump || b.steps.back()->flow == Flow::JumpIf;
        for (std::size_t k = 0; k + (drop ? 1 : 0) < b.steps.size() && ok_; ++k) carry(*b.steps[k]);
        if (b.end == End::Goes) go(b.next);
        if (b.end == End::Splits) split(b, *b.steps.back());
        inside_.pop_back();
    }

    void split(const Block& b, const Step& last) {
        const std::size_t taken = new_place();
        if (last.zero >= 0) {
            // cbz tests without touching the flags, so it is kept, and reaches over one way out to the other.
            const bool near = dispatched(b.next) || !b.next.inside;
            const std::size_t over = b.next.inside && near ? 8 : 4;
            arm32::append_half(out_, arm32::branch_on_zero(last.cond != 0, static_cast<unsigned>(last.zero), static_cast<uint32_t>(over - 2)));
            if (near) {
                go(b.next);
                go(b.taken);
                return;
            }
            const std::size_t next = new_place();
            aim_later(arm32::kAlways, next);
            go(b.taken);
            place(next);
            go(b.next);
            return;
        }
        if (dispatched(b.next) && dispatched(b.taken)) {
            arm32::append(out_, arm32::put_state(mode_, arm32::kAlways, reg_, blocks_[b.next.block].state));
            if (mode_ == Mode::Thumb) arm32::append_half(out_, arm32::it(last.cond));
            arm32::append(out_, arm32::put_state(mode_, last.cond, reg_, blocks_[b.taken.block].state));
            aim_later(arm32::kAlways, dispatcher());
            return;
        }
        aim_later(last.cond, taken);
        go(b.next);
        place(taken);
        go(b.taken);
    }

    // One step at its new place. Under an it everything stays one instruction, so the it goes on covering what it covered.
    void carry(const Step& s) {
        if (!constants_.empty() && out_.size() + s.size + 32 + 8 * constants_.size() > reach_) flush(true);
        for (const arm32::Insn& i : s.parts) {
            const bool narrow = i.in->size == 2;
            uint32_t word = i.word;
            switch (i.carry) {
            case Carry::AsIs:
                if (narrow) arm32::append_half(out_, word);
                else arm32::append(out_, word);
                break;
            case Carry::Branch:
                ok_ = ok_ && (i.in->id == ARM_INS_B ? arm32::jump(mode_, here(), i.names, word)
                                                    : arm32::call(mode_, i.cond, i.in->id == ARM_INS_BLX, here(), i.names, word));
                arm32::append(out_, word);
                break;
            case Carry::Literal: {
                Constant c{out_.size(), w_.read(i.names, i.width)};
                ok_ = ok_ && c.value.size() == i.width;
                c.value.resize(i.width > 4 ? 8 : 4, 0);
                if (mode_ == Mode::Thumb && narrow) word = 0xF8DFu | (word >> 8 & 7) << 28;
                arm32::append(out_, word);
                // A doubleword or a double is loaded from a quarter as far away as a word, and ARM's halfwords from a quarter of that.
                const bool far = mode_ == Mode::Thumb ? (word & 0xFE1Fu) == 0xF81Fu : (word & 0x0F3F0000u) == 0x051F0000u;
                const bool short_hop = mode_ == Mode::Arm && (word & 0x0F6F0090u) == 0x014F0090u;
                reach_ = std::min(reach_, c.at + (far ? 4000 : short_hop ? 240 : 1000));
                constants_.push_back(std::move(c));
                break;
            }
            case Carry::PcSum:
                if (narrow) arm32::append_half(out_, word);
                else arm32::append(out_, word);
                ok_ = ok_ && arm32::append_subtract(mode_, i.cond, i.rd, moved_by(i, narrow ? 2 : 4), out_);
                break;
            case Carry::PcLoad:
                arm32::append(out_, i.cond << 28 | 0x008F0000u | i.rd << 12 | (word & 0xFFF));
                ok_ = ok_ && arm32::append_subtract(mode_, i.cond, i.rd, moved_by(i, 4), out_);
                arm32::append(out_, i.cond << 28 | 0x05900000u | (word & 0x00400000u) | i.rd << 16 | i.rd << 12);
                break;
            case Carry::Address:
                ok_ = ok_ && arm32::append_address(mode_, i.cond, i.rd, here(), i.names, out_);
                break;
            case Carry::Stays:
                ok_ = false;
                break;
            }
        }
    }

    // How far the instruction just written is from where it was.
    [[nodiscard]] uint32_t moved_by(const arm32::Insn& i, std::size_t size) const noexcept { return static_cast<uint32_t>(here() - size - i.in->address); }

    // The constants loaded since the last time, right here. In the middle of a block the code has to step over them.
    void flush(bool step_over) {
        if (constants_.empty()) return;
        const std::size_t after = new_place();
        if (step_over) aim_later(arm32::kAlways, after);
        if (out_.size() % 4) arm32::append_half(out_, 0);
        std::map<std::vector<uint8_t>, std::size_t> placed;
        for (const Constant& c : constants_) {
            const auto [it, fresh] = placed.emplace(c.value, out_.size());
            if (fresh) out_.insert(out_.end(), c.value.begin(), c.value.end());
            aim_load(c.at, it->second);
        }
        constants_.clear();
        reach_ = SIZE_MAX;
        place(after);
    }

    // The distance a load counts from the pc, which is now always forwards.
    void aim_load(std::size_t at, std::size_t to) {
        uint32_t word = static_cast<uint32_t>(out_[at]) | static_cast<uint32_t>(out_[at + 1]) << 8 | static_cast<uint32_t>(out_[at + 2]) << 16 | static_cast<uint32_t>(out_[at + 3]) << 24;
        uint32_t most = 1020, field = 0;
        if (mode_ == Mode::Thumb) {
            const uint32_t by = static_cast<uint32_t>(to - ((at + 4) & ~std::size_t{3}));
            const bool far = (word & 0xFE1Fu) == 0xF81Fu;
            if (far) most = 4095;
            field = (far ? by : by / 4) << 16;
            word = (word & (far ? 0xF000FFFFu : 0xFF00FFFFu)) | 0x80u | field;
            ok_ = ok_ && by <= most;
        } else {
            const uint32_t by = static_cast<uint32_t>(to - (at + 8));
            if ((word & 0x0F3F0000u) == 0x051F0000u) {
                most = 4095;
                word = (word & 0xFFFFF000u) | by;
            } else if ((word & 0x0F3F0E00u) == 0x0D1F0A00u) {
                word = (word & 0xFFFFFF00u) | by / 4;
            } else {
                most = 255;
                word = (word & 0xFFFFF0F0u) | (by & 0xF0) << 4 | (by & 15);
            }
            word |= 0x00800000u;
            ok_ = ok_ && by <= most;
        }
        arm32::replace(out_, at, word);
    }

    const ElfWriter& w_;
    Mode mode_;
    uint64_t va_;
    unsigned reg_;
    std::vector<Block>& blocks_;
    std::vector<std::size_t> places_;
    std::vector<Later> later_;
    std::vector<Constant> constants_;
    std::vector<std::size_t> inside_;
    std::vector<uint8_t> out_;
    std::size_t reach_ = SIZE_MAX;
    std::size_t left_ = 0;
    bool ok_ = true;
};

// Every number one instruction of this set can hold, shuffled.
std::vector<uint32_t> numbers(Mode mode, std::mt19937_64& rng) {
    std::set<uint32_t> all;
    for (uint32_t b = 1; b < 256; ++b) {
        for (unsigned low = 0; low < 25; ++low)
            if (arm32::holds(mode, b << low)) all.insert(b << low);
        for (const uint32_t n : {b | b << 16, b << 8 | b << 24, b * 0x01010101u})
            if (arm32::holds(mode, n)) all.insert(n);
    }
    std::vector<uint32_t> out(all.begin(), all.end());
    std::shuffle(out.begin(), out.end(), rng);
    return out;
}

// One body, taken apart.
struct Flat {
    const ExidxEntry* entry = nullptr;
    uint64_t start = 0, new_va = 0, new_size = 0;
    Mode mode = Mode::Unknown;
    std::vector<uint8_t> trampoline;
    std::vector<std::pair<uint64_t, uint64_t>> landings;
};

} // namespace

ElfArm32CffReport elf_arm32_flatten(const std::string& in_path, const std::string& out_path, const ElfArm32CffOptions& opts) {
    ElfArm32CffReport rep;

    ArmExidxIndex idx(in_path);
    if (!idx.ok()) { rep.error = idx.error(); return rep; }
    if (idx.machine() != EM_ARM) {
        rep.error = "this engine emits 32-bit ARM, and this image is not";
        return rep;
    }

    ElfWriter w(in_path);
    if (!w.ok()) { rep.error = w.error(); return rep; }
    if (w.is_elf64()) {
        rep.error = "this engine reads ELF32, and this image is ELF64";
        return rep;
    }
    if (!w.arm_exidx_size()) {
        rep.error = "this image has no PT_ARM_EXIDX, so a rebuilt unwind index would be read by nothing";
        return rep;
    }
    if (w.statically_linked()) {
        rep.error = "this image is statically linked, so a rebuilt unwind index would be read by nothing: such a program finds .ARM.exidx through linker symbols instead";
        return rep;
    }

    arm32::Decoders dec;
    if (!arm32::open_decoders(dec)) {
        rep.error = "capstone would not open for ARM: this build has no arm support";
        return rep;
    }

    const char* seed_text = std::getenv("OBFUGUARD_SEED");
    std::mt19937_64 rng(seed_text ? std::strtoull(seed_text, nullptr, 10) : 0x5eed5eed5eedULL);

    const arm32::Functions program = arm32::find_functions(dec, w, idx);
    const arm32::Entrances entrances(dec, w, program.all);
    arm32::Wants wants_thumb(dec, w, Mode::Thumb, program.known), wants_arm(dec, w, Mode::Arm, program.known);
    arm32::Reading read_thumb(dec, w, Mode::Thumb), read_arm(dec, w, Mode::Arm);

    std::vector<Flat> done;
    std::vector<uint8_t> region;
    const uint64_t code_va = w.next_section_vaddr(16);
    for (const arm32::Function& f : program.all) {
        if (opts.max_functions && done.size() >= opts.max_functions) break;
        const ExidxEntry& e = *f.entry;
        const Mode mode = f.mode;
        if (e.cls == ExidxClass::HasPersonality || e.cls == ExidxClass::Malformed) { ++rep.rejected_personality; continue; }
        if (mode == Mode::Unknown) { ++rep.rejected_mode; continue; }
        if (f.size < opts.min_size) { ++rep.rejected_small; continue; }
        const std::vector<uint8_t> body = w.read(f.start, f.size);
        if (body.size() != f.size) { ++rep.rejected_shape; continue; }

        // The branches that lead back into the copy are four bytes each. Only what the one at the top overwrites has to belong to this function and no other.
        const uint64_t lo = f.start, hi = f.start + f.size, new_va = code_va + region.size();
        const std::size_t top = arm32::trampoline_size_for(lo, new_va, mode);
        if (top > f.size) { ++rep.rejected_small; continue; }
        if (arm32::head_is_shared(dec, idx, entrances, mode, body, lo, top)) { ++rep.rejected_interior_entry; continue; }
        // The jump that reaches further goes through r12, which a caller may do to any function but not to a piece the compiler cut out of several.
        if (top > arm32::short_trampoline_size() && (mode == Mode::Thumb ? wants_thumb : wants_arm).from(lo, 12)) { ++rep.rejected_register; continue; }
        ++rep.eligible;

        arm32::Wants& wants = mode == Mode::Thumb ? wants_thumb : wants_arm;
        wants.rest();
        arm32::Reading& code = mode == Mode::Thumb ? read_thumb : read_arm;
        if (code.remembered() > 20000) code.forget();
        Walk walk = arm32::walk_from(code, w, mode, lo, hi, program.known);
        if (walk.lost) { ++rep.rejected_indirect; continue; }
        // The jump at the top goes over whatever is there, and what stays has to be there still.
        if (walk.tangled || walk.runs.empty() || (!walk.kept.empty() && *walk.kept.begin() < lo + top)) { ++rep.rejected_shape; continue; }
        const std::vector<uint64_t> ways_in = entrances.into(lo, f.size);
        for (const uint64_t in : ways_in)
            if (walk.runs.count(in)) walk.leaders.insert(in);
        // And a place the function comes back to there is gone for whatever of it goes on running where it was.
        if (const auto inner = walk.leaders.upper_bound(lo); inner != walk.leaders.end() && *inner < lo + top && (!walk.kept.empty() || !ways_in.empty())) { ++rep.rejected_shape; continue; }

        std::vector<Block> blocks = blocks_of(walk);
        if (blocks.size() < opts.min_blocks || blocks.size() > kMaxBlocks) { ++rep.rejected_blocks; continue; }
        // Something inside the jump at the top is only reached through the copy, which has it, unless it is reached from a part that stays.
        if (blocks[0].start != lo) { ++rep.rejected_shape; continue; }

        wants.learn(walk);
        Demands demands(wants, blocks);
        demands.join();
        unsigned reg = 0;
        if (!demands.carrier(reg)) { ++rep.rejected_register; continue; }

        std::vector<std::size_t> order;
        for (std::size_t b = 0; b < blocks.size(); ++b)
            if (!blocks[b].joined) order.push_back(b);
        if (order.size() < 2) { ++rep.rejected_flags; continue; }
        const std::vector<uint32_t> states = numbers(mode, rng);
        for (std::size_t k = 0; k < order.size(); ++k) blocks[order[k]].state = states[k];
        std::shuffle(order.begin(), order.end(), rng);

        Emitter out(w, mode, new_va, reg, blocks);
        if (!out.write(order, kMostCopies * walk.runs.size() + 64)) { ++rep.rejected_reach; continue; }

        Flat flat;
        flat.entry = &e;
        flat.start = lo;
        flat.new_va = new_va;
        flat.new_size = out.bytes().size();
        flat.mode = mode;
        if (!arm32::trampoline(lo, new_va, mode, flat.trampoline)) { ++rep.rejected_reach; continue; }
        for (const std::size_t b : order)
            if (blocks[b].start >= lo + top && blocks[b].stop - blocks[b].start >= 4) flat.landings.emplace_back(blocks[b].start, blocks[b].at);
        region.insert(region.end(), out.bytes().begin(), out.bytes().end());
        region.resize((region.size() + 15) & ~std::size_t{15}, 0);
        done.push_back(std::move(flat));
    }
    arm32::close_decoders(dec);

    if (done.empty()) { rep.error = "no function could be flattened"; return rep; }
    w.add_section(".0flat", region, /*executable=*/true);

    std::vector<arm32::MovedBody> described;
    described.reserve(done.size());
    for (const Flat& f : done) described.push_back({f.entry, f.new_va, f.new_size});
    if (!arm32::rebuild_exidx(w, idx, described)) {
        rep.error = "the unwind index could not be rebuilt";
        return rep;
    }

    // The jump at the top, and at the head of every block that now lives somewhere else a branch to where that is: whatever still arrives in the middle goes on from there, and read from the top the old bytes are no longer the function.
    for (const Flat& f : done) {
        if (!w.patch(f.start, f.trampoline)) continue;
        for (const auto& [from, to] : f.landings) {
            uint32_t word = 0;
            if (!arm32::jump(f.mode, from, to, word)) continue;
            std::vector<uint8_t> bytes;
            arm32::append(bytes, word);
            (void)w.patch(from, bytes);
        }
        ++rep.flattened;
        rep.moves.emplace_back(f.start, f.new_va);
    }

    if (!w.save(out_path)) { rep.error = w.error(); return rep; }
    return rep;
}

} // namespace ObfuGuard

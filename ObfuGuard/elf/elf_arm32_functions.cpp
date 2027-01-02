// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm32_functions.h"

#include <algorithm>
#include <cstring>
#include <map>

#include "elf_writer.h"

namespace ObfuGuard::arm32 {
namespace {

// Nothing a compiler writes, in either set. Bytes of one set read as the other are full of these.
bool is_odd(const Insn& i) noexcept {
    for (const char* const never : {"svc", "cdp", "ldc", "stc", "mcr", "mrrc", "rfe", "srs", "cps", "setend", "smc", "hvc", "msr", "mrs", "bkpt", "bxj", "rsc", "hint", "dbg", "ldrt", "ldrht", "ldrbt", "ldrsbt", "ldrsht", "strt", "strht", "strbt", "svcs"})
        if (std::strncmp(i.in->mnemonic, never, std::strlen(never)) == 0) return true;
    return false;
}

class Finder {
public:
    Finder(const Decoders& d, const ElfWriter& w, const ArmExidxIndex& idx) : w_(w), idx_(idx), thumb_(d, w, Mode::Thumb), arm_(d, w, Mode::Arm) {}

    Functions find() {
        for (const ExidxEntry& e : idx_.entries()) {
            if (!e.size || !w_.in_primary_code(e.start, e.size)) continue;
            found_[e.start].entry = &e;
            out_.known.starts.insert(e.start);
            out_.known.named.insert(e.start);
        }
        for (const auto& [at, thumb] : idx_.symbols()) {
            tell(at, thumb ? Mode::Thumb : Mode::Arm);
            out_.known.named.insert(at);
        }
        if (idx_.entry()) tell(idx_.entry() & ~uint64_t{1}, idx_.entry() & 1 ? Mode::Thumb : Mode::Arm);
        for (const uint64_t at : w_.relative_pointers()) {
            if (at & 1) tell(at & ~uint64_t{1}, Mode::Thumb);
            // An even one is an ARM function or a piece of data among the code. Only a place the index names is the first.
            else if (found_.count(at)) tell(at, Mode::Arm);
        }
        follow();

        // What is left is in the set of the functions on either side of it, when those agree and it can be read that way. The bytes on their own are not enough: a few halfwords of Thumb make a good ARM instruction or two, and of the 34,936 functions in three libraries whose set is known that answer was wrong for 90. This one was wrong for none of 35,591.
        for (auto it = found_.begin(); it != found_.end(); ++it) {
            if (it->second.mode != Mode::Unknown || it->second.torn) continue;
            const Mode mode = between(it);
            if (mode == Mode::Unknown || !reads_as(mode, *it->second.entry)) continue;
            tell(it->first, mode);
            follow();
        }

        for (auto it = found_.begin(); it != found_.end(); ++it) {
            const Start& s = it->second;
            const auto next = std::next(it);
            uint64_t end = s.entry->start + s.entry->size;
            if (next != found_.end()) end = std::min(end, next->first);
            out_.all.push_back({s.entry, it->first, end - it->first, s.torn ? Mode::Unknown : s.mode});
        }
        return std::move(out_);
    }

private:
    struct Start {
        const ExidxEntry* entry = nullptr;
        Mode mode = Mode::Unknown;
        bool torn = false;              // told both, so neither is believed
    };

    void tell(uint64_t at, Mode mode) {
        if (at % (mode == Mode::Thumb ? 2 : 4)) return;
        auto it = found_.find(at);
        if (it == found_.end()) {
            // The entry it is in, when there is one.
            it = found_.upper_bound(at);
            if (it == found_.begin()) return;
            const ExidxEntry* const e = std::prev(it)->second.entry;
            if (at >= e->start + e->size || e->cls == ExidxClass::HasPersonality || e->cls == ExidxClass::Malformed) return;
            it = found_.emplace(at, Start{e, Mode::Unknown, false}).first;
            out_.known.starts.insert(at);
        }
        Start& s = it->second;
        if (s.mode == mode) return;
        if (s.mode != Mode::Unknown) { s.torn = true; return; }
        s.mode = mode;
        todo_.push_back(at);
    }

    Reading& reading(Mode mode) noexcept { return mode == Mode::Thumb ? thumb_ : arm_; }

    void follow() {
        while (!todo_.empty()) {
            const uint64_t at = todo_.back();
            todo_.pop_back();
            const Start s = found_.at(at);
            if (s.torn) continue;
            Reading& code = reading(s.mode);
            if (code.remembered() > 20000) code.forget();
            const Walk walk = walk_from(code, w_, s.mode, at, s.entry->start + s.entry->size, out_.known);
            for (const auto& [from, width] : walk.constants) out_.known.add_constant(from, width);
            const Mode other = s.mode == Mode::Thumb ? Mode::Arm : Mode::Thumb;
            for (const auto& [from, step] : walk.runs)
                for (const Insn& i : step->parts) {
                    if (i.carry != Carry::Branch || !w_.in_primary_code(i.names, 2)) continue;
                    if (i.in->id == ARM_INS_BL) tell(i.names, s.mode);
                    else if (i.in->id == ARM_INS_BLX) tell(i.names, other);
                    // A branch goes to another function at its end, or to the rest of this one somewhere else. Where the index has an entry it is the start of something either way.
                    else if (const auto it = found_.find(i.names); it != found_.end() && it->second.entry->start == i.names) tell(i.names, s.mode);
                }
        }
    }

    [[nodiscard]] Mode between(std::map<uint64_t, Start>::const_iterator at) const {
        Mode before = Mode::Unknown, after = Mode::Unknown;
        for (auto it = at; it != found_.begin() && before == Mode::Unknown;) before = (--it)->second.mode;
        for (auto it = std::next(at); it != found_.end() && after == Mode::Unknown; ++it) after = it->second.mode;
        return before == after ? before : Mode::Unknown;
    }

    // Whether everything that runs from an entry, read in one set, is code a compiler could have written and comes to an end.
    bool reads_as(Mode mode, const ExidxEntry& e) {
        if (e.start % (mode == Mode::Thumb ? 2 : 4)) return false;
        Reading& code = reading(mode);
        if (code.remembered() > 20000) code.forget();
        const Walk walk = walk_from(code, w_, mode, e.start, e.start + e.size, out_.known);
        if (walk.runs.empty() || walk.unread || walk.tangled || walk.lost) return false;
        bool ends = false;
        for (const auto& [at, s] : walk.runs) {
            for (const Insn& i : s->parts) {
                if (is_odd(i) || i.carry == Carry::Stays) return false;
                if (i.carry == Carry::Branch && !goes_somewhere(i.names, e)) return false;
            }
            ends = ends || s->flow == Flow::Leaves || (s->flow == Flow::Jump && (s->to < e.start || s->to >= e.start + e.size)) || out_.known.starts.count(s->end());
        }
        return ends;
    }

    bool goes_somewhere(uint64_t to, const ExidxEntry& e) const { return (to >= e.start && to < e.start + e.size) || out_.known.starts.count(to) || (w_.is_mapped(to) && !w_.in_primary_code(to, 2)); }

    const ElfWriter& w_;
    const ArmExidxIndex& idx_;
    Reading thumb_, arm_;
    std::map<uint64_t, Start> found_;
    std::vector<uint64_t> todo_;
    Functions out_;
};

} // namespace

Functions find_functions(const Decoders& d, const ElfWriter& w, const ArmExidxIndex& idx) { return Finder(d, w, idx).find(); }

} // namespace ObfuGuard::arm32

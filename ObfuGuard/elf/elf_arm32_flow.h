// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <capstone/capstone.h>

#include "elf_arm32.h"

namespace ObfuGuard {

class ElfWriter;

namespace arm32 {

// What control does after an instruction.
enum class Flow : uint8_t {
    Next,       // goes on, a call that comes back included, and a return under a condition
    Jump,       // to an address the instruction names
    JumpIf,     // the same, or on
    Leaves,     // for somewhere only known at run time, or for good: a return, a jump through a register, a trap
    Table,      // to one of several addresses counted from the pc: tbb, tbh, and ARM's add and ldr into the pc
};

// What it takes to run an instruction at another address.
enum class Carry : uint8_t {
    AsIs,
    Branch,     // bl, blx, or a b under an it: aimed at the same place again
    Literal,    // a load from the pc and a distance: the constant comes along
    PcSum,      // add rD, pc: the sum is off by how far it was moved, which comes off again
    PcLoad,     // ldr rD, [pc, rM]: that sum, and then the load
    Address,    // adr, or mov rD, pc: the address is made from the new place
    Stays,      // it cannot be
};

struct Insn {
    const cs_insn* in = nullptr;
    uint32_t word = 0;              // its bits, the first halfword low
    Carry carry = Carry::AsIs;
    unsigned cond = 14;
    unsigned rd = 0;                // what a PcSum, a PcLoad or an Address writes
    uint64_t names = 0;             // where a Branch goes, a Literal reads, or what an Address is
    uint8_t width = 0;              // how much a Literal reads
    bool leaves = false;            // writes the pc, or never comes back
};

// One instruction, or an it and everything it covers, which are not to be parted.
struct Step {
    uint64_t at = 0;
    uint32_t size = 0;
    std::vector<Insn> parts;
    Flow flow = Flow::Next;
    bool stays = false;             // some part of it can only run where it is
    uint64_t to = 0;                // for Jump and JumpIf
    int zero = -1;                  // the register a cbz or cbnz tests
    unsigned cond = 14;             // what a JumpIf takes the branch on; eq for cbz, ne for cbnz
    bool falls = true;              // whether what follows can be next

    [[nodiscard]] uint64_t end() const noexcept { return at + size; }
    [[nodiscard]] bool calls() const noexcept { return parts[0].in->id == ARM_INS_BL || parts[0].in->id == ARM_INS_BLX; }
};

// r0 to r12 and lr by their numbers, and the condition flags, which a block can hand to the next one just the same.
constexpr unsigned kLr = 14;
constexpr unsigned kFlags = 16;

// What is known about an image besides its bytes: where functions begin, and which halfwords are constants some instruction loads. Code runs into neither.
struct Landmarks {
    std::unordered_set<uint64_t> starts;
    std::set<uint64_t> named;           // those the index or a symbol says are functions. A pointer that only looks like one to a function can be a label in a table of them
    std::unordered_set<uint64_t> constants;

    [[nodiscard]] bool stop_at(uint64_t addr, uint32_t size) const;
    void add_constant(uint64_t addr, uint32_t size);
};

// The instructions of an image, read where something is known to run and nowhere else. A body holds its constants among its code and a switch its table, and read straight through those come out as instructions that are not there.
class Reading {
public:
    Reading(const Decoders& d, const ElfWriter& w, Mode mode);

    // What starts at an address, or null when that is not an instruction.
    [[nodiscard]] const Step* at(uint64_t addr);

    // Whether what follows a call is nothing it could come back to: constants, another function, the filler between two, or no instruction at all. Then it does not come back.
    [[nodiscard]] bool ends_at_call(const Step& s, const Landmarks& known);

    // Forget what was read, which is a few kilobytes an instruction. Every Step handed out is gone after this.
    void forget() { steps_.clear(); }
    [[nodiscard]] std::size_t remembered() const noexcept { return steps_.size(); }

private:
    struct Held {
        Step step;
        std::unique_ptr<cs_insn, void (*)(cs_insn*)> owner;
    };

    csh cs_;
    const ElfWriter& w_;
    Mode mode_;
    std::unordered_map<uint64_t, Held> steps_;
};

// Where a Table step goes, or nothing when that cannot be said. `before` is the run of steps in front of it, the nearest last: how many entries a table has is written nowhere but in the compare that guards it, and a table read past its end is code read as addresses.
[[nodiscard]] std::vector<uint64_t> table_of(const ElfWriter& w, Mode mode, const Step& s, const std::vector<const Step*>& before);

// What the entry of a function reaches by branches that name their target and tables whose length is known.
struct Walk {
    std::map<uint64_t, const Step*> runs;
    std::set<uint64_t> leaders;
    std::set<uint64_t> kept;            // steps that go on running where they are
    std::map<uint64_t, std::vector<uint64_t>> tables;           // where each Table step goes
    std::vector<std::pair<uint64_t, uint32_t>> constants;       // what it loads from among its code
    bool lost = false;                  // a table that could not be followed
    bool tangled = false;               // two readings of the same bytes
    bool unread = false;                // it ran into something that is no instruction
};
[[nodiscard]] Walk walk_from(Reading& code, const ElfWriter& w, Mode mode, uint64_t lo, uint64_t hi, const Landmarks& known);

enum class Use : uint8_t { Untouched, Taken, Gone };

// What code goes on needing: a register a block reads before it writes it, or flags it tests before it sets them, has to have come from the block before, and there is a dispatcher in between now.
class Wants {
public:
    Wants(const Decoders& d, const ElfWriter& w, Mode mode, const Landmarks& known);

    // One step: whether it takes `what` from before it, makes an end of it, or neither. When in doubt it takes it, which costs a register and never a program.
    [[nodiscard]] Use of(const Step& s, unsigned what);

    // The same for everything that can run from an address on, until every path has made an end of `what`.
    [[nodiscard]] bool from(uint64_t addr, unsigned what);

    // Where the tables of a body lead. Seen from one of its blocks the compare that says how long a table is can be out of sight.
    void learn(const Walk& walk) { tables_.insert(walk.tables.begin(), walk.tables.end()); }

    // Between bodies. What was answered stays answered.
    void rest() {
        if (read_.remembered() > 20000) read_.forget();
        if (other_.remembered() > 20000) other_.forget();
    }

private:
    [[nodiscard]] Use of(const Step& s, unsigned what, bool anywhere);
    [[nodiscard]] bool called(uint64_t addr, bool exchanged, unsigned what);

    // Whether something in the function around an address takes `what` from before it, when a jump through a register may land on any of it. A tail call through a pointer looks the same as a goto through a table of labels, and for that one what is in r12 at the jump can be the table.
    [[nodiscard]] bool jumped(uint64_t from, unsigned what);

    // Except where the straight line down to the jump says that it goes to another function: the return address has just been taken off the stack again, or it is what a linker writes to reach further than a branch does.
    [[nodiscard]] bool tail_call(uint64_t at);
    [[nodiscard]] bool veneer(uint64_t at);

    // Whether some path from one of these takes `what`. With `anywhere`, whatever a jump through a register could land on is among them already, so that such a jump adds nothing.
    [[nodiscard]] bool any_path(std::vector<uint64_t> todo, unsigned what, bool anywhere);

    const ElfWriter& w_;
    Mode mode_;
    Reading read_, other_;          // in the set the body is in, and in the one a blx goes to
    const Landmarks& known_;
    std::set<uint64_t> begins_;     // where functions do, and where the code ends
    std::set<uint64_t> starts_;     // the same with everything in it that may be one
    std::map<std::pair<uint64_t, unsigned>, bool> calls_, paths_, jumps_;
    std::map<uint64_t, bool> tails_;
    std::map<uint64_t, std::vector<uint64_t>> tables_;
};

} // namespace arm32
} // namespace ObfuGuard

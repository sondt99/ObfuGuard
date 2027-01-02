// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <capstone/capstone.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <utility>
#include <vector>

#include "elf_writer.h"

namespace ObfuGuard::arm64 {

// Moving a body on aarch64, and what stops it.
//
// The shape of the problem is not the one x86-64 has. There every branch, call and RIP-relative operand carries a 32-bit displacement, so a body can be put anywhere within 2 GB and every reference still reaches. Here the displacement is part of a 4-byte instruction and there is no room to widen it: b and bl reach 128 MB, b.cond, cbz, adr and a literal ldr reach 1 MB, and tbz reaches 32 KB.
//
// What makes the job tractable is that most of those never have to reach further than they already do. A branch to a label INSIDE the body keeps its displacement when the whole body moves, because both ends moved by the same amount. Measured over 11226 bodies in eight aarch64 Android libraries, no conditional branch leaves its body at all -- compilers keep them inside the function -- so the forms that cannot reach are also the forms that do not need to.
//
// What stops the rest is not a form that cannot be repaired but WHERE the repaired code lands. Moved bodies go in one region appended after the image, so a body from the start of .text travels furthest. In libc++_shared.so that is 0.82 MB, and an adr in such a body naming something a few hundred KB the other way then needs 1.1 MB against a reach of 1.0 MB -- the single reason every body this engine still refuses for reach is refused. A body from the END of .text moves only 0.13 MB and keeps every reference it had.
//
// So the ceiling is placement, not encoding, and lifting it means putting code within 1 MB of where it started. This writer appends and never relocates the image, deliberately, which is what makes that a design question rather than a patch.
//
// adrp is the exception, and it is the common case: 32030 of them in that measurement. It names a 4 KB page relative to the page the instruction itself sits in, so moving the instruction changes what it computes even though its target has not moved. Every one must be recomputed.
//
// What that recomputation does NOT need is the `add` that usually follows it. adrp gives the page, the add gives the low 12 bits of the same address, and those 12 bits do not change when the code moves. So the pair never has to be matched up: the adrp alone carries everything needed to repair it.

// Where an indirect branch gets its address, which is what decides whether moving the code around it changes where it goes.
//
// Refusing every `br` was the same over-caution that once refused every `blr`. Measured over 8586 bodies in seven real Android aarch64 libraries, 696 hold a br, and 71% of those branches come from somewhere that moving the body cannot disturb. binary_test/survey_aarch64.py applies this same rule and prints the result: bodies that move with no machinery at all go from 20.7% to 22.0% of 32492 once a br stops being refused on sight.
//
//   FromMemory    the address was loaded at run time -- a vtable slot, a GOT
//                 entry, a function pointer in a struct. 65.4% of them. The
//                 load reads the same place and finds the same value wherever
//                 the instruction doing the loading happens to sit.
//   BaseInBody    an `adr` naming a byte inside this body. 5.8%. This is the
//                 switch dispatch: the table in .rodata holds offsets from
//                 that byte, and when the whole body moves verbatim the base
//                 and the cases move together, so the sum is unchanged.
//                 Taking the body APART breaks it, so only moving is safe.
//   Unknown       everything else, which stays refused.
//
// Nothing in that measurement computed its address from a base OUTSIDE the body -- the shape that would genuinely need the table rebuilt. It is left unimplemented rather than guessed at.
enum class IndirectKind {
    Unknown = 0,   // not proven safe: refuse
    FromMemory,    // a run-time pointer; moving and flattening both keep it
    BaseInBody,    // an adr inside the body; safe to move, not to take apart
};

// Walks back from the branch at `idx` to find what defined its register.
//
// The walk has to stay on a stretch that certainly ran just before the branch, or it can report a definition from a path that was never taken. So it stops at any branch -- which also ends it at a call, whose clobber of the caller-saved registers would make an earlier definition meaningless -- and at any instruction something else in the body can jump to.
[[nodiscard]] IndirectKind classify_indirect(csh cs, const cs_insn* insn, std::size_t n,
                                             std::size_t idx, uint64_t lo, uint64_t hi) noexcept;

enum class FixResult {
    Ok = 0,
    Undecodable,      // the bytes are not all instructions: a literal pool
    OutOfRange,       // a reference leaving the body cannot reach from the new address
    IndirectBranch,   // a br whose address this could not account for
    NotCode,          // a repaired reference points at nothing the image maps
};

[[nodiscard]] const char* to_string(FixResult r) noexcept;

// Rewrites `body`, already read from `old_va`, so that every reference that leaves it still names what it named before once the bytes live at `old_va + delta`. Returns Ok only when every one of them does.
[[nodiscard]] FixResult fix_body(csh cs, const ElfWriter& w, std::vector<uint8_t>& body,
                                 uint64_t old_va, int64_t delta);

// The bytes that replace a body that moved away. `b` reaches 128 MB, which is further than any appended region this writer produces, so one instruction is usually the whole trampoline.
//
// When the body began with a BTI landing pad, that exact instruction is kept at the front of the trampoline. It is there because something reaches this function with an indirect branch, and a processor with BTI enabled faults on an indirect branch into anything else. Which pad matters: `bti c` accepts the blr of a call and `bti j` the br of a tail call, so writing one where the other stood turns a working jump into a fault. Copying the original decides nothing and is right in every case.
//
// `keep` is the first four bytes of the body when they are a landing pad, and 0 when they are not.
[[nodiscard]] bool trampoline(uint64_t at, uint64_t to, uint32_t keep,
                              std::vector<uint8_t>& out);

// How big that trampoline is, so a body too small to hold one can be refused before it is read.
[[nodiscard]] std::size_t trampoline_size(uint32_t keep) noexcept;

// The body's first instruction if it is a BTI landing pad, else 0.
[[nodiscard]] uint32_t leading_bti(const std::vector<uint8_t>& body) noexcept;

// --------------------------------------------------------------------------- Flattening: what the dispatcher costs on this machine.
//
// A block ends by writing the number of the next one into a register and branching to the dispatcher, and the dispatcher counts that number down and branches where it reaches zero. There is no call between the two, so the register only has to be nobody's for that long: it does not matter that a call would destroy it, and inside a block it is the function's again. What rules a register out is a block that reads it before writing it, because that block wants what another one left there.
//
//   leaving a block    movz wR, #state
//                      b dispatcher
//   dispatcher arm     sub wR, wR, #step     or add, when the next state is the smaller one
//                      cbz wR, block
//
// None of the four touches the flags or the stack, so a comparison in one block is still good in the next, and every rule the FDE set is still true at every instruction.
//
// This used to compare, which clobbers the flags, and so kept them in x17 with mrs and msr and refused every function that used x16 or x17 anywhere. It was twice the code for the same dispatcher.

// The registers worth trying, in order. x16 and x17 belong to the linker's veneers, so no argument travels in them and nobody keeps anything there for long. The temporaries below them are only taken where no call could be handed one; x9 is left out because that is where code that does hand one over most often puts it.
constexpr unsigned kCarriers[] = {16, 17, 15, 14, 13, 12, 11, 10};

// sub and add take a 12-bit immediate, and two states are never further apart than the largest of them.
constexpr uint32_t kMaxState = 0xFFF;

// movz wR, #state
[[nodiscard]] uint32_t put_state(unsigned reg, uint32_t state) noexcept;

// sub wR, wR, #by, or the add that a negative `by` is.
[[nodiscard]] uint32_t count_down(unsigned reg, int64_t by) noexcept;

// cbz wR, to. False when `to` is more than 1 MB from `at`.
[[nodiscard]] bool branch_if_zero(unsigned reg, uint64_t at, uint64_t to, uint32_t& word) noexcept;

// b to. False when `to` is more than 128 MB from `at`.
[[nodiscard]] bool branch_to(uint64_t at, uint64_t to, uint32_t& word) noexcept;

// The two instructions that put an address in xR from anywhere within 4 GB: adrp, then the add that an adr did not need. False when it is further than that.
[[nodiscard]] bool address_pair(unsigned reg, uint64_t at, uint64_t to, uint32_t& page, uint32_t& low) noexcept;

// Whether an instruction reads register number `reg` in either width. When in doubt it says yes, which costs a register and never a program.
[[nodiscard]] bool reads_register(const cs_insn& in, unsigned reg) noexcept;

// Whether what register number `reg` held is certainly gone after an instruction that does not read it. A call is not enough: one to code the compiler outlined leaves the temporaries alone, and its caller goes on using them.
[[nodiscard]] bool writes_register(const cs_insn& in, unsigned reg) noexcept;

// What a branch at `at` does, as the flattener needs to know it.
enum class Branch {
    None,          // not a branch
    Uncond,        // b
    Call,          // bl
    Conditional,   // b.cond, cbz, cbnz, tbz, tbnz -- two successors
    Return,        // ret, and anything else that ends a block without a target
    Indirect,      // br: refused
};

// What the code a body calls takes from it that the calling convention does not mention.
//
// A function takes its arguments and nothing else. Code the compiler outlined -- a sequence two functions had in common, made into one and called from both -- goes on using whatever its callers had in hand. It is cut from inside one basic block, so it is a straight line, and reading stops at the first conditional.
class Callees {
public:
    // `starts` is where every function of the image begins, in order. A body that ends in a call is one whose last call does not return, and without knowing that the next address belongs to somebody else the reading would go on into the next function, and the one after it.
    Callees(csh cs, const ElfWriter& w, std::vector<uint64_t> starts) : cs_(cs), w_(w), starts_(std::move(starts)) {}

    // Whether what `in` calls reads register number `reg` before writing it.
    [[nodiscard]] bool want(const cs_insn& in, unsigned reg);

    // The same, for a function that is at a known address.
    [[nodiscard]] bool want_called(uint64_t at, unsigned reg);

    // Whether what register number `reg` holds may still be read by code that is branched to, not called. That is either another function, which takes nothing there, or a part of this one that was split off and goes on with everything in hand; which of the two is not written down anywhere, so every path is followed until it writes the register or leaves for somewhere only known at run time.
    [[nodiscard]] bool want_at(uint64_t at, unsigned reg);

private:
    [[nodiscard]] bool called(uint64_t at, unsigned reg);

    // Whether an instruction is a call with somebody else's function right behind it, which makes it one that does not return.
    [[nodiscard]] bool ends_in_a_call(const cs_insn& in, Branch b) const;

    // Up to this many instructions from `at`, ending sooner where the image or the code does.
    [[nodiscard]] std::size_t decode(uint64_t at, std::size_t count, cs_insn** out) const;

    csh cs_;
    const ElfWriter& w_;
    std::vector<uint64_t> starts_;
    std::map<std::pair<uint64_t, unsigned>, bool> calls_, jumps_;
};

// Classifies `in` and, for everything but None/Return/Indirect, hands back the address it names.
[[nodiscard]] Branch branch_of(const cs_insn& in, uint64_t& target) noexcept;

// Re-encodes one PC-relative instruction that has moved to `new_pc` while the address it names stayed put. `word` is read and written in place.
[[nodiscard]] FixResult retarget(const cs_insn& in, uint64_t new_pc, uint32_t& word) noexcept;

// Re-encodes the branch `in`, now sitting at `at`, to name `to` instead of what it named before. False when `to` is beyond that form's reach -- which for a tbz is 32 KB, so the flattener keeps its thunks adjacent.
[[nodiscard]] bool set_branch_target(const cs_insn& in, uint64_t at, uint64_t to,
                                     uint32_t& word) noexcept;

// True when this instruction names an address at all -- a branch, an adr, an adrp, or a literal load.
[[nodiscard]] bool is_pc_relative(const cs_insn& in) noexcept;

// The four bytes at `at` in `body`, and writing them back.
[[nodiscard]] uint32_t word_of(const std::vector<uint8_t>& body, std::size_t at) noexcept;
void set_word(std::vector<uint8_t>& body, std::size_t at, uint32_t w) noexcept;

} // namespace ObfuGuard::arm64

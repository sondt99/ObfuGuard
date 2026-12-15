// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <capstone/capstone.h>

#include <cstdint>
#include <vector>

#include "elf_writer.h"

namespace ObfuGuard::arm64 {

// Moving a body on aarch64, and what stops it.
//
// The shape of the problem is not the one x86-64 has. There every branch,
// call and RIP-relative operand carries a 32-bit displacement, so a body can
// be put anywhere within 2 GB and every reference still reaches. Here the
// displacement is part of a 4-byte instruction and there is no room to widen
// it: b and bl reach 128 MB, b.cond, cbz, adr and a literal ldr reach 1 MB,
// and tbz reaches 32 KB.
//
// What makes the job tractable is that most of those never have to reach
// further than they already do. A branch to a label INSIDE the body keeps its
// displacement when the whole body moves, because both ends moved by the same
// amount. Measured over 11226 bodies in eight aarch64 Android libraries, no
// conditional branch leaves its body at all -- compilers keep them inside the
// function -- so the forms that cannot reach are also the forms that do not
// need to.
//
// adrp is the exception, and it is the common case: 32030 of them in that
// measurement. It names a 4 KB page relative to the page the instruction
// itself sits in, so moving the instruction changes what it computes even
// though its target has not moved. Every one must be recomputed.
//
// What that recomputation does NOT need is the `add` that usually follows it.
// adrp gives the page, the add gives the low 12 bits of the same address, and
// those 12 bits do not change when the code moves. So the pair never has to
// be matched up: the adrp alone carries everything needed to repair it.

enum class FixResult {
    Ok = 0,
    Undecodable,      // the bytes are not all instructions: a literal pool
    OutOfRange,       // a reference leaving the body cannot reach from the new address
    IndirectBranch,   // br or blr, and no table this can account for
    NotCode,          // a repaired reference points at nothing the image maps
};

[[nodiscard]] const char* to_string(FixResult r) noexcept;

// Rewrites `body`, already read from `old_va`, so that every reference that
// leaves it still names what it named before once the bytes live at
// `old_va + delta`. Returns Ok only when every one of them does.
[[nodiscard]] FixResult fix_body(csh cs, const ElfWriter& w, std::vector<uint8_t>& body,
                                 uint64_t old_va, int64_t delta);

// The bytes that replace a body that moved away. `b` reaches 128 MB, which is
// further than any appended region this writer produces, so one instruction is
// usually the whole trampoline.
//
// When the body began with a BTI landing pad, that exact instruction is kept
// at the front of the trampoline. It is there because something reaches this
// function with an indirect branch, and a processor with BTI enabled faults
// on an indirect branch into anything else. Which pad matters: `bti c`
// accepts the blr of a call and `bti j` the br of a tail call, so writing one
// where the other stood turns a working jump into a fault. Copying the
// original decides nothing and is right in every case.
//
// `keep` is the first four bytes of the body when they are a landing pad, and
// 0 when they are not.
[[nodiscard]] bool trampoline(uint64_t at, uint64_t to, uint32_t keep,
                              std::vector<uint8_t>& out);

// How big that trampoline is, so a body too small to hold one can be refused
// before it is read.
[[nodiscard]] std::size_t trampoline_size(uint32_t keep) noexcept;

// The body's first instruction if it is a BTI landing pad, else 0.
[[nodiscard]] uint32_t leading_bti(const std::vector<uint8_t>& body) noexcept;

// ---------------------------------------------------------------------------
// Flattening: what the dispatcher costs on this machine.
//
// The x86-64 flattener has nowhere free to keep the state and the flags, so
// it writes them into the red zone -- the 128 bytes below RSP that System V
// requires signal delivery to leave alone. AAPCS64 has no red zone. The
// bytes below SP belong to nobody, and a signal handler may land on them.
//
// What it has instead is better. x16 and x17 are IP0 and IP1, reserved for
// the veneers a linker inserts between a call and its target, and a function
// that uses neither hands over two whole registers for nothing: x16 carries
// the dispatcher state, x17 the saved NZCV. No stack, no store, no CFI rule
// changes, and SP never moves -- so every rule the original FDE set is still
// true at every point in the flattened body.
//
// Measured over 11212 bodies in seven real Android aarch64 libraries, 90.3%
// leave both free. binary_test/survey_aarch64.py prints that number.
//
//   transition      mrs x17, nzcv      the flags, which a b.cond may still need
//                   movz w16, #state
//                   b dispatcher
//   dispatcher arm  cmp w16, #state    clobbers the flags, which is why x17
//                   b.ne next_arm
//                   msr nzcv, x17
//                   b block
constexpr std::size_t kTransitionLen = 12;
constexpr std::size_t kArmLen = 16;

// cmp takes a 12-bit unsigned immediate, so that is as many blocks as one
// instruction can tell apart. Nothing this emits comes near it.
constexpr uint32_t kMaxState = 0xFFF;

// Writes the three instructions that leave a block, at `at`, landing on the
// dispatcher. False when the dispatcher is out of reach of a `b`.
[[nodiscard]] bool transition(uint64_t at, uint32_t state, uint64_t dispatch,
                              std::vector<uint8_t>& out);

// Writes the four instructions that test one state and enter its block.
// `next` is the arm to fall to when the state does not match.
[[nodiscard]] bool dispatch_arm(uint64_t at, uint32_t state, uint64_t next, uint64_t block,
                                std::vector<uint8_t>& out);

// True when this instruction reads or writes x16 or x17 in any width, so the
// function cannot lend them to a dispatcher.
[[nodiscard]] bool uses_scratch(csh cs, const cs_insn& in) noexcept;

// What a branch at `at` does, as the flattener needs to know it.
enum class Branch {
    None,          // not a branch
    Uncond,        // b
    Call,          // bl
    Conditional,   // b.cond, cbz, cbnz, tbz, tbnz -- two successors
    Return,        // ret, and anything else that ends a block without a target
    Indirect,      // br: refused
};

// Classifies `in` and, for everything but None/Return/Indirect, hands back
// the address it names.
[[nodiscard]] Branch branch_of(const cs_insn& in, uint64_t& target) noexcept;

// Re-encodes one PC-relative instruction that has moved to `new_pc` while the
// address it names stayed put. `word` is read and written in place.
[[nodiscard]] FixResult retarget(const cs_insn& in, uint64_t new_pc, uint32_t& word) noexcept;

// Re-encodes the branch `in`, now sitting at `at`, to name `to` instead of
// what it named before. False when `to` is beyond that form's reach -- which
// for a tbz is 32 KB, so the flattener keeps its thunks adjacent.
[[nodiscard]] bool set_branch_target(const cs_insn& in, uint64_t at, uint64_t to,
                                     uint32_t& word) noexcept;

// True when this instruction names an address at all -- a branch, an adr, an
// adrp, or a literal load.
[[nodiscard]] bool is_pc_relative(const cs_insn& in) noexcept;

// The four bytes at `at` in `body`, and writing them back.
[[nodiscard]] uint32_t word_of(const std::vector<uint8_t>& body, std::size_t at) noexcept;
void set_word(std::vector<uint8_t>& body, std::size_t at, uint32_t w) noexcept;

} // namespace ObfuGuard::arm64

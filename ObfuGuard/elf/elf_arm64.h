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

} // namespace ObfuGuard::arm64

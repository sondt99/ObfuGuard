// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "../pe/pe.h"
#include "unwind_index.h"

#include <cstdint>
#include <string>
#include <vector>

namespace ObfuGuard {

// Can this function carry a 16-byte dispatcher slot inside its own frame?
//
// Control-flow flattening needs somewhere to keep a state value and the flags
// between basic blocks. Today it uses `push rax; pushfq`, which moves RSP, and
// that is the whole reason the unwind gate refuses any function with prolog
// codes: a stack walk arriving while those two values are pushed reconstructs
// a frame 16 bytes off. 879 of 56244 .pdata ranges in the corpus survive that
// rule -- 1.6%.
//
// The alternative is to widen the frame the function already allocates and
// keep the state there, touching RSP exactly where the function already did.
// `sub rsp, N` becomes `sub rsp, N+16`, the matching `add rsp, N` follows, and
// the UWOP_ALLOC_SMALL code is adjusted to match. The 16 new bytes sit at the
// TOP of the enlarged allocation, at [rsp+N], which was below RSP before and
// therefore belonged to nobody; every local keeps the displacement it had, and
// the callee home space at the bottom is untouched.
//
// What that costs: only displacements that reach ABOVE the old frame -- stack
// arguments and the return address -- move with it, and they need +16.
//
// Measured over the corpus, with every constraint below applied: 28020 of
// 56244 ranges qualify (49.8%), and 16926 of those need no displacement
// adjustment at all.
struct FrameSlotPlan {
    bool usable = false;
    std::string reason;          // why not, when !usable

    uint32_t prolog_size = 0;    // SizeOfProlog: kept byte-identical
    uint32_t alloc_size = 0;     // N, from UWOP_ALLOC_SMALL
    uint32_t unwind_rva = 0;
    uint32_t alloc_code_index = 0;  // which unwind-code slot holds the alloc

    uint32_t sub_offset = 0;              // `sub rsp, N`, inside the prologue
    std::vector<uint32_t> dealloc_offsets;  // every `add rsp, N`
    std::vector<uint32_t> fixup_offsets;    // [rsp+disp], disp >= N: needs +16
};

// Fails closed: any instruction it cannot account for leaves usable == false
// with a reason naming it.
[[nodiscard]] FrameSlotPlan plan_frame_slot(pe64& pe, const UnwindIndex& idx,
                                            uint32_t func_rva, uint32_t func_size);

// The same UNWIND_INFO block with its UWOP_ALLOC_SMALL widened by `extra`
// bytes, ready to be written beside the relocated copy. Empty on any problem,
// and the caller must then refuse to ship the copy: an engine that widened the
// allocation without widening the code has described every frame in that
// function `extra` bytes from where it is.
[[nodiscard]] std::vector<uint8_t> widen_unwind_alloc(pe64& pe, uint32_t unwind_rva,
                                                      uint32_t extra);

// OBFUGUARD_CFF_FRAME: on unless set to 0, false, no or off.
//
// The escape hatch stays because a wrong frame description does not show up as
// a crash in a test run -- it shows up the first time a binary throws -- and
// anyone who hits that needs a way to go back to the old engine in one step
// rather than a rebuild.
[[nodiscard]] bool frame_slot_enabled();

} // namespace ObfuGuard

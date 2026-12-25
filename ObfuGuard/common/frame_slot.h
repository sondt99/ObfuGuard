// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "../pe/pe.h"
#include "unwind_index.h"

#include <cstdint>
#include <string>
#include <vector>

namespace ObfuGuard {

// Can this function carry a 16-byte dispatcher slot inside its own frame?
//
// Control-flow flattening needs somewhere to keep a state value and the flags between basic blocks. Today it uses `push rax; pushfq`, which moves RSP, and that is the whole reason the unwind gate refuses any function with prolog codes: a stack walk arriving while those two values are pushed reconstructs a frame 16 bytes off. 879 of 56244 .pdata ranges in the corpus survive that rule -- 1.6%.
//
// The alternative is to widen the frame the function already allocates and keep the state there, touching RSP exactly where the function already did. `sub rsp, N` becomes `sub rsp, N+16`, the matching `add rsp, N` follows, and the UWOP_ALLOC_SMALL code is adjusted to match. The 16 new bytes sit at the TOP of the enlarged allocation, at [rsp+N], which was below RSP before and therefore belonged to nobody; every local keeps the displacement it had, and the callee home space at the bottom is untouched.
//
// What that costs: only displacements that reach ABOVE the old frame -- stack arguments and the return address -- move with it, and they need +16.
//
// Measured over the corpus, with every constraint below applied: 28020 of 56244 ranges qualify (49.8%), and 16926 of those need no displacement adjustment at all.
//
// The plan holds every change there is to make, down to the byte, and making them is all the flattener does. It used to hold where the changes went and leave the flattener to find them again, and the two did not look for the same thing: this read the instruction and that read the bytes, so a `sub rsp` in its long encoding was accepted here and skipped there, while the `add rsp` that undoes it was not. The function came back with the wrong return address.

// The slot the dispatcher gets, and the amount the frame grows by. 16 keeps the 16-byte stack alignment the ABI requires at every call.
inline constexpr uint32_t FRAME_SLOT_BYTES = 16;

// A new value for one immediate or displacement. It does not change the length of the instruction.
struct FrameEdit {
    uint32_t offset = 0;  // of the instruction, from the start of the function
    uint8_t at = 0;       // of the field, from the start of the instruction
    uint8_t bytes = 0;    // 1 or 4
    int32_t value = 0;
};

struct FrameSlotPlan {
    bool usable = false;
    std::string reason;          // why not, when !usable

    uint32_t prolog_size = 0;    // SizeOfProlog, in the original
    uint32_t alloc_size = 0;     // N, from UWOP_ALLOC_SMALL

    std::vector<FrameEdit> edits;       // in address order
    std::vector<uint32_t> lengthened;   // offsets of the short branches in the prologue, which get their long form
    std::vector<uint32_t> frameless;    // offsets of the instructions that leave no frame behind them, in address order: the dispatcher cannot run there
    std::size_t displacements = 0;      // how many of them are [rsp+disp] operands, and not the frame itself
    std::vector<uint8_t> unwind_info;   // the UNWIND_INFO that describes the function once they are made
};

// Fails closed: any instruction it cannot account for leaves usable == false with a reason naming it.
[[nodiscard]] FrameSlotPlan plan_frame_slot(pe64& pe, const UnwindIndex& idx,
                                            uint32_t func_rva, uint32_t func_size);

// OBFUGUARD_CFF_FRAME: on unless set to 0, false, no or off.
//
// The escape hatch stays because a wrong frame description does not show up as a crash in a test run -- it shows up the first time a binary throws -- and anyone who hits that needs a way to go back to the old engine in one step rather than a rebuild.
[[nodiscard]] bool frame_slot_enabled();

} // namespace ObfuGuard

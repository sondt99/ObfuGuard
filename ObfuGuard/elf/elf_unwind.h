// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <map>
#include <vector>

namespace ObfuGuard {

class ElfIndex;
class ElfWriter;
struct FdeEntry;

// One body that has been copied somewhere else and now needs describing.
struct MovedBody {
    const FdeEntry* fde = nullptr;
    uint64_t new_va = 0;
    // What the copy measures, when that is not what the original measured. Zero keeps the FDE's own range, which is what a body that was moved verbatim wants. Flattening makes a body longer, and the range has to say so or the unwinder stops describing it part-way through.
    uint64_t new_size = 0;
    // A rule program written for the layout the copy is in, replacing the one the FDE carries. Empty keeps the original, which is what a body copied verbatim wants: its rules are offsets from the function's start and a verbatim copy did not change any of them. A body whose blocks were dealt out again did change them, and must say so here or be described wrongly from the first reordered byte on.
    std::vector<uint8_t> cfi{};
};

// Describes the moved bodies to the unwinder, and leaves the ones that did not move described as they were.
//
// This is the half of the ELF work that has nothing to do with the machine the code runs on. DWARF CFI is position-independent by construction: every rule in an FDE is an offset from the function's start, and so is the call-site table in an LSDA, so a body that moves is still described by the same FDE once its initial_location is re-pointed. What has to be rewritten is only the handful of pointers that are relative to where they themselves sit -- initial_location, the LSDA pointer, the CIE's personality routine -- because those bytes are the ones that moved.
//
// An aarch64 image carries all of it in exactly the same shape as an x86-64 one: "zR" augmentation, pointer encoding 0x1B, .eh_frame_hdr version 1 with a 0x3B search table. Measured across the Android NDK's own aarch64 libraries, those FDEs cover 99.7-100% of .text. So this is written once and both engines use it.
//
// Adds .eh_frame.1 and .eh_frame_hdr.1 to the writer and repoints PT_GNU_EH_FRAME at the new header. False means some body could not be described, and then the writer must not be saved: code that has moved and has no unwind rules is worse than no output.
[[nodiscard]] bool rebuild_unwind(ElfWriter& w, const ElfIndex& idx,
                                  const std::vector<MovedBody>& moves);

// Where one saved register lives, at one point in a function.
//
// `Offset` and `ValOffset` carry the factored offset already multiplied by the CIE's data alignment, so nothing downstream has to remember to do it. `Expression` and `ValExpression` carry the DWARF expression verbatim: those bytes describe a computation over registers and never name a code address, so an expression stays true when the code it describes moves, and re-emitting it unchanged is right.
struct RegRule {
    enum class Kind : uint8_t { Undefined, SameValue, Offset, ValOffset, Register, Expression, ValExpression };
    Kind kind = Kind::Undefined;
    int64_t value = 0;                  // the offset in bytes, or the register it was moved to
    std::vector<uint8_t> expr;          // the block, for the two expression kinds
    bool operator==(const RegRule& o) const {
        return kind == o.kind && value == o.value && expr == o.expr;
    }
    bool operator!=(const RegRule& o) const { return !(*this == o); }
};

// The whole frame state at one point: everything an unwinder would know having read the rules up to there.
//
// This is a complete state and not a delta, which is the point of it: a body whose blocks have been reordered needs its state stated outright wherever a block begins, because the bytes before that block in the new layout belong to some other block and left the state somewhere else entirely.
struct CfiState {
    enum class CfaKind : uint8_t { Unset, RegisterOffset, Expression };
    CfaKind cfa_kind = CfaKind::Unset;
    uint64_t cfa_reg = 0;
    int64_t cfa_off = 0;
    std::vector<uint8_t> cfa_expr;
    std::map<uint64_t, RegRule> regs;   // every column any rule in the program touches, so two states are always comparable column by column
    // DW_CFA_GNU_window_save on sparc, DW_CFA_AARCH64_negate_ra_state on aarch64: one opcode, no operand, and a toggle rather than a value. Carried as the flag it toggles so that a state can be written out in full without replaying how it got there.
    bool ra_signed = false;
    // DW_CFA_GNU_args_size. It describes how many bytes of arguments are pushed at a call site, and a personality routine reads it while unwinding through one. It is tracked so that a state comparison can see it, and deliberately not compared when deciding whether a layout can be described: the dispatcher a flattened body is built around holds no call sites for it to be read at.
    uint64_t args_size = 0;

    // Everything but args_size, for the reason above.
    [[nodiscard]] bool same_frame_as(const CfiState& o) const;
};

// The state in force at one offset into the function.
struct CfiRow { uint64_t at = 0; CfiState state; };

// Read a rule program into one row per offset it describes, the CIE's own initial instructions included, so row 0 is the state an unwinder starts an FDE in.
//
// False means some opcode could not be read to the end, or named a column this cannot represent, and then the caller must leave the body alone rather than describe it from a state it only half understands. DW_CFA_set_loc is refused on sight: it names an absolute address, and an absolute address is exactly what stops being true when a body moves.
[[nodiscard]] bool cfi_read_rows(const std::vector<uint8_t>& cie, uint32_t cie_cfi_at,
                                 const std::vector<uint8_t>& fde, uint32_t fde_cfi_at,
                                 uint64_t code_align, int64_t data_align,
                                 std::vector<CfiRow>& out);

// One run of bytes that kept its contents and changed its address: `bytes` of them, which used to sit at `from` and now sit at `at`, both measured from the start of their own function.
//
// `steady` is for bytes an engine wrote itself. They were never at `from`; it only names an instruction whose state holds for all of them. Without it a dispatcher is taken for a copy of whatever followed that instruction, and every rule that happened to fall within its length is applied part-way through it.
struct CfiPiece { uint64_t at = 0; uint64_t from = 0; uint64_t bytes = 0; bool steady = false; };

// A rule program describing `pieces`, in the layout they are now in, given the rows that described them where they were.
//
// The pieces are taken in the order given and must not overlap. Where a piece begins, the state is written out in full as a delta against whatever the program has already said, so a block that landed next to one it never followed is still described correctly. A run of pieces whose state does not change costs nothing beyond the advance.
//
// The bytes an engine wrote itself -- a dispatcher, its arms -- belong to no original instruction, and are described by giving them a steady piece whose `from` names any instruction whose state should hold there. For a flattened body that means any block that arrives at the dispatcher, which is only meaningful once the blocks have been shown to agree about the frame: `cfi_uniform_at` answers that, and it is the caller's job to ask.
//
// False means the program could not be written, and then the body must not be moved.
[[nodiscard]] bool cfi_for_layout(const std::vector<CfiRow>& rows,
                                  const std::vector<CfiPiece>& pieces,
                                  uint64_t code_align, int64_t data_align,
                                  std::vector<uint8_t>& out);

// The earliest offset from which the frame state is the one that describes the most of the body: the end of the prologue, on a function built the ordinary way.
//
// Which state that is, is settled by span, because the state covering more of a body than any other is the one a reordered middle has to share; the earliest row already holding it is then the shortest head that can reach it. This is a candidate and not an answer. Whether the blocks really do all agree about that state is a question about blocks, which this does not know and `cfi_uniform_at` does.
//
// False when the rows describe nothing, which is a body to leave alone rather than to guess a head for.
[[nodiscard]] bool cfi_settled_from(const std::vector<CfiRow>& rows, uint64_t size, uint64_t& out);

// Whether every offset in `at` is described by one and the same frame state, and what that state is.
//
// This is the question that decides whether a body can be flattened at all once its rules are regenerated. Every block of a flattened body leaves through the same dispatcher, and a rule program is indexed by address, so that shared stretch can only be described if the blocks reaching it agree about the frame. args_size is not part of the comparison; see CfiState.
[[nodiscard]] bool cfi_uniform_at(const std::vector<CfiRow>& rows,
                                  const std::vector<uint64_t>& at, CfiState& out);

// How far into a body the last of its CFI rules applies, in bytes. Anything beyond that offset may be reordered; anything at or before it may not.
//
// `code_align` is the CIE's code alignment factor, and it is not optional: every advance_loc is in units of it, so reading the offset as bytes is right on x86-64, where it is 1, and wrong by a factor of four on every aarch64 image, where it is 4.
//
// False means the rules could not be read to the end, and the caller must treat the body as untouchable rather than guess.
[[nodiscard]] bool cfi_last_rule_offset(const std::vector<uint8_t>& fde, uint32_t cfi_at,
                                        uint64_t code_align, uint64_t& out);

} // namespace ObfuGuard

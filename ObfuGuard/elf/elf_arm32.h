// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include <capstone/capstone.h>
#include <keystone/keystone.h>

#include "elf_arm_exidx.h"

namespace ObfuGuard {

class ElfWriter;

namespace arm32 {

// ARM32 is two instruction sets in one image, and which one a body is written in is not recorded anywhere a stripped library keeps.
//
// The ABI's answer is mapping symbols -- $a for ARM, $t for Thumb, $d for data between them -- and they live in .symtab, which stripping removes. Of 32 shipping armeabi-v7a libraries measured, 30 have no .symtab at all. What survives is .dynsym, where the low bit of a function symbol's value is the interworking bit, but that names only exported functions: across 419317 index entries it covers 20.7% of them.
//
// So the rest are decided by decoding. A body is handed to capstone twice, once as Thumb and once as ARM, and the mode is accepted only when exactly one of the two consumes every byte of it. Both decoding, or neither, is not an answer and the body is left alone -- a trampoline written in the wrong instruction set is not a slightly wrong program, it is a branch to an address the caller never meant.
enum class Mode : uint8_t { Unknown = 0, Arm, Thumb };

[[nodiscard]] const char* to_string(Mode m) noexcept;

// Capstone twice, because deciding the mode means decoding both ways and capstone's mode is fixed at open time; keystone twice alongside it, to put a branch back together at the address the body is moving to.
struct Decoders {
    csh arm = 0;
    csh thumb = 0;
    ks_engine* ks_arm = nullptr;
    ks_engine* ks_thumb = nullptr;
    [[nodiscard]] bool ok() const noexcept { return arm && thumb && ks_arm && ks_thumb; }
};

[[nodiscard]] bool open_decoders(Decoders& d);
void close_decoders(Decoders& d);

// Which instruction set the body is written in, given what .dynsym said. `stated` is Mode::Unknown when no symbol named this address.
[[nodiscard]] Mode decide_mode(const Decoders& d, const std::vector<uint8_t>& body,
                               uint64_t addr, Mode stated);

// Which instruction set each entry of the index is written in, in the index's own order. Settled for the whole image before anything reads a branch out of it: decoding Thumb bytes as ARM does not fail, it yields instructions, and many of them look like branches to addresses nothing branches to. Over twelve libraries those phantoms refused 26,486 bodies for being entered below the top where 12,977 are really entered there.
[[nodiscard]] std::vector<Mode> settle_modes(const Decoders& d, const ElfWriter& w,
                                             const ArmExidxIndex& idx);

// Every direct branch in the program's own code, as where it lands and where it came from. A compiler's cold fragment gets an index entry of its own and looks exactly like a small function, but control arrives by a branch at whatever offset that branch names.
class Entrances {
public:
    Entrances(const Decoders& d, const ElfWriter& w, const ArmExidxIndex& idx,
              const std::vector<Mode>& modes);

    // Something outside [start, start + size) branches to an address strictly inside (start, start + reach).
    [[nodiscard]] bool from_outside(uint64_t start, uint64_t size, uint64_t reach) const;
    // Something inside [start, start + size) branches to exactly `at`.
    [[nodiscard]] bool from_within(uint64_t start, uint64_t size, uint64_t at) const;

private:
    std::vector<std::pair<uint64_t, uint64_t>> targets_;
};

// Would the jump left at `start` destroy something other than the function that starts there?
//
// Only the bytes of the jump are overwritten. Whatever lies past them still runs the original instructions at their original addresses, with the frame the rebuilt index goes on describing, so all that has to be asked is who else arrives inside those few bytes. Three things can, and a branch is only one of them:
//
//   - A direct branch from another function.
//   - A symbol. One index entry covers every neighbour whose unwinding is identical, so `bx lr` two bytes long and the exported function straight after it are one entry, and a four-byte jump over the first takes the second one's opening instruction with it. No branch in the image says so: the caller is another library, or a vtable slot whose relocation names the symbol. 81 exported functions across eleven of 23 shipping libraries were being cut this way.
//   - The same neighbour with its symbol stripped, reached through an address the code computes. What gives it away is that the first function has already left before the jump ends, and what follows is neither padding nor somewhere it branches itself.
[[nodiscard]] bool head_is_shared(const Decoders& d, const ArmExidxIndex& idx,
                                  const Entrances& in, Mode mode,
                                  const std::vector<uint8_t>& body, uint64_t start,
                                  std::size_t jump);

// How many bytes at the end of a body are alignment and no part of the function. A Thumb function of an odd number of halfwords is followed by one, inside the extent the index gives it, and it reads as a block that goes nowhere.
[[nodiscard]] std::size_t padding_after(const Decoders& d, Mode mode,
                                        const std::vector<uint8_t>& body, uint64_t start);

enum class FixResult : uint8_t {
    Ok = 0,
    Undecodable,     // capstone could not read every byte in the chosen mode
    IndirectBranch,  // control leaves through a register or a table
    PcRelative,      // a literal outside the body that could not be copied along
    PcUnresolved,    // the PC is read as a plain register, so what it names cannot be said
    OutOfRange,      // a branch out of the body could not be put back together
    ModeUnknown,     // neither decode settled it, so nothing may be written
};

[[nodiscard]] const char* to_string(FixResult r) noexcept;

// Repairs a copy of a body for life at `new_addr`, in place.
//
// ARM32 keeps its constants in literal pools inside the function, so a reference from the body to its own pool means the same thing after the whole body moves as one piece. That is why most of a body needs no work at all.
//
// What does need work is every direct branch that leaves the body. Its immediate is relative to PC, so the same bytes at a new address name a different place -- the old target plus the distance moved. Each one is assembled again for the new address with keystone and written back, and the result is then disassembled and compared against the target it was supposed to get. Anything that will not re-encode to exactly the same number of bytes, or does not come back pointing where it was asked to, refuses the body rather than guessing.
// The body may come back longer than it went in: a literal it reads from a pool outside itself gets a copy on the end, and the load is pointed at the copy. The caller must lay the body out at its returned size.
[[nodiscard]] FixResult fix_body(const Decoders& d, const ElfWriter& w, Mode mode,
                                 std::vector<uint8_t>& body, uint64_t old_addr,
                                 uint64_t new_addr);

// The branch left where the body was. Eight bytes in either mode: a load of the destination straight into PC, with the destination word behind it. Loading an address into PC interworks on bit 0, which is how a Thumb body is still entered in Thumb after it has moved.
//
// `at` has to be four-byte aligned. The Thumb literal load reads from Align(PC, 4), so at an address that is only two-byte aligned the word it would read is not the word written behind it. Refusing is right: function starts are four-byte aligned in practice, and guessing is not.
[[nodiscard]] bool trampoline(uint64_t at, uint64_t to, Mode mode,
                              std::vector<uint8_t>& out);

// Four bytes where a relative branch reaches, twelve where it does not.
//
// Eight was the old answer and it was wrong, not merely small: it held the address the linker chose, and every Android .so is ET_DYN, so the loader adds a bias to everything and a jump naming a link-time address lands in whatever is at that address instead.
//
// A relative branch has no such problem and is shorter than what it replaces -- but Thumb's B.W spans 16 MB and the largest 32-bit ARM library in the corpus would need a trampoline at the start of .text to reach 108 MB. So the long form exists for the bodies the short one cannot reach: load a distance, add the program counter, jump. Twelve bytes, through IP, which AAPCS reserves for exactly this.
//
// Which one a body gets is not known until its new address is, so trampoline_size() is the worst case and callers that have both addresses ask trampoline_size_for().
[[nodiscard]] constexpr std::size_t trampoline_size() noexcept { return 12; }
[[nodiscard]] constexpr std::size_t short_trampoline_size() noexcept { return 4; }

// How many bytes the trampoline from `at` to `to` will actually take.
[[nodiscard]] std::size_t trampoline_size_for(uint64_t at, uint64_t to, Mode mode) noexcept;

// One body that moved, for the table rebuild below.
struct MovedBody {
    const ExidxEntry* entry = nullptr;
    uint64_t new_start = 0;
    uint64_t new_size = 0;
};

// Rebuilds .ARM.exidx so the unwinder can describe code at its new address.
//
// The table is sorted by function address and binary-searched, so a moved body cannot simply have its existing entry re-pointed: the new address is above everything in the image, and an entry naming it has to come last. A whole new table is built instead -- every original entry, then one per moved body in address order -- and PT_ARM_EXIDX is pointed at it.
//
// Every offset in the table is prel31, relative to the word holding it, so no entry survives being moved unchanged. All of them are recomputed.
//
// The entry left behind at the original address is set to EXIDX_CANTUNWIND. That is not a loss of information: what is there now is an eight-byte branch that establishes no frame, and an unwinder that tried to apply the old rules to it would restore registers the trampoline never saved.
[[nodiscard]] bool rebuild_exidx(ElfWriter& w, const ArmExidxIndex& idx,
                                 const std::vector<MovedBody>& moved);

} // namespace arm32
} // namespace ObfuGuard

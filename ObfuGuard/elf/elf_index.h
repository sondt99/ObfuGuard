// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace ObfuGuard {

// The Linux side of the same question the PE engines ask: which function bodies can be moved without lying to the unwinder?
//
// The answer differs in a way worth stating, because it decides how much of the PE design carries over. On x64 Windows, UNWIND_INFO describes a prologue with opcodes at fixed offsets, a handler's scope table holds RVAs of the ORIGINAL body, and a chained entry points at another RUNTIME_FUNCTION by RVA -- which is why 19% of that corpus carries a handler the engines must refuse outright and 15% is chained.
//
// DWARF CFI is position-independent by construction. Every rule in an FDE is an offset from the function's start, and the call-site table in an LSDA is too. Moving a body and re-pointing its FDE's initial_location keeps the description correct. Measured over 200 generated Linux binaries: 119805 of 120063 FDEs (99.8%) carry plain CFI with no handler at all.
//
// What replaces that difficulty: .eh_frame_hdr holds a sorted binary-search table the unwinder depends on, pointers are DW_EH_PE-encoded rather than plain RVAs, and a PIE's .rela.dyn carries R_X86_64_RELATIVE entries that may point into a body being moved.

enum class CfiClass : uint8_t {
    PlainCfi = 0,   // rules only: the copy is described by the same FDE
    // A personality routine and a call-site table come with it, and that table's try and landing-pad ranges are offsets from the start of the function, exactly like the rules above. Moving a body whole keeps them true, so the junk engines take these. No flattener does: it puts the blocks back in a different order, and a range that was contiguous is not any more. That is the answer rather than a gap left open -- it is what "left alone: N with an exception handler" counts, and how large N grows is a property of the language, not of the engine: over org.matrix.rustcomponents:crypto-android, whose Rust unwinds out of nearly everything, it is 13236 bodies on aarch64 against the 4595 flattened. The same sentence sits on ExidxClass::HasPersonality, which is where ARM32 asks the question.
    HasLsda,
    Malformed,      // unreadable: fail closed
};

[[nodiscard]] const char* to_string(CfiClass c) noexcept;

struct FdeEntry {
    uint64_t start = 0;        // virtual address of the function
    uint64_t size = 0;         // address_range from the FDE
    uint64_t fde_offset = 0;   // file offset of the FDE itself
    uint64_t fde_vaddr = 0;    // and where it is mapped
    uint64_t fde_bytes = 0;    // its whole length, header included
    uint64_t cie_offset = 0;
    uint64_t cie_vaddr = 0;
    uint64_t cie_bytes = 0;
    // Offset, within the FDE, of the pointer back to its CIE: four, or twelve when the entry opens with the escape to a 64-bit length.
    uint32_t cie_pointer_at = 4;
    // Offset, within the FDE, of the encoded initial_location field. Copying an FDE to a new address and patching these four bytes is enough to describe a body that moved: every CFI rule after them is an offset from the function's start and does not care where that start is.
    uint32_t initial_loc_at = 0;
    uint8_t fde_enc = 0;       // the DW_EH_PE encoding of that field
    // A body with a handler can move too, as long as the two pointers that travel with it are re-encoded. Both are pcrel in practice, so both change meaning when their bytes land at a new address: the CIE's personality routine, and the FDE's pointer to its LSDA. What the LSDA itself holds does not move -- its call-site table is written in offsets from the function's start, exactly like the CFI rules.
    uint32_t lsda_at = 0;          // offset, within the FDE, of the LSDA pointer; 0 when it is not relative to its own address
    uint8_t lsda_enc = 0;
    uint64_t lsda_addr = 0;
    // Where the rules themselves start, within the FDE. Flattening has to know how far into the body the last of them applies.
    uint32_t cfi_at = 0;
    uint32_t personality_at = 0;   // offset, within the CIE, of its pointer; 0 when it is not relative to its own address
    uint8_t personality_enc = 0;
    uint64_t personality_addr = 0;
    bool cie_has_personality = false;
    // The CIE's code alignment factor. Every advance_loc in the rules is in units of this, not of bytes: it is 1 on x86-64 and 4 on aarch64, so reading an offset into the body without it is wrong by a factor of four on every aarch64 image.
    uint64_t cie_code_align = 1;
    // The CIE's data alignment factor, and where its own initial instructions begin inside it. Reading a body's rules tells you what changed from the state the CIE set up, so a reader that wants the whole state at some offset has to start from those. Both are needed only by the code that rewrites a rule program for a new layout; everything else reads rules as deltas and never asks what they are deltas from.
    int64_t cie_data_align = 0;
    uint32_t cie_cfi_at = 0;
    CfiClass cls = CfiClass::Malformed;
};

// e_machine values the engines are written against. An image of any other machine is read anyway -- .eh_frame says nothing about the instruction set -- and refused by whichever engine was asked for it.
inline constexpr uint16_t EM_386 = 3;
inline constexpr uint16_t EM_X86_64 = 62;
inline constexpr uint16_t EM_AARCH64 = 183;

// Everything the engines need to know about one ELF64 image, read-only.
class ElfIndex {
public:
    explicit ElfIndex(const std::string& path);

    [[nodiscard]] bool ok() const noexcept { return ok_; }
    [[nodiscard]] uint16_t machine() const noexcept { return machine_; }
    // Whether the image is 64-bit. The engines ask, because the trampoline, the pointer width in a rebuilt .eh_frame and the relocation shape all differ.
    [[nodiscard]] bool is_elf64() const noexcept { return elf64_; }
    [[nodiscard]] const std::string& error() const noexcept { return error_; }
    [[nodiscard]] bool is_pie() const noexcept { return pie_; }
    [[nodiscard]] uint64_t entry() const noexcept { return entry_; }
    [[nodiscard]] const std::vector<FdeEntry>& entries() const noexcept { return fdes_; }

    // The FDE whose range starts exactly at this address, or nullptr.
    [[nodiscard]] const FdeEntry* find(uint64_t addr) const;

    // True when some other FDE starts strictly inside [addr, addr+size). The analogue of UnwindIndex::has_inner_entry: a body that contains another described range cannot be moved as one piece.
    [[nodiscard]] bool has_inner_entry(uint64_t addr, uint64_t size) const;

    [[nodiscard]] std::size_t count(CfiClass c) const;

private:
    bool ok_ = false;
    bool elf64_ = true;
    bool pie_ = false;
    uint16_t machine_ = 0;
    uint64_t entry_ = 0;
    std::string error_;
    std::vector<FdeEntry> fdes_;
};

// What the first bytes of a file say it is. Used by main() to pick an engine rather than reporting "Missing MZ signature" at a Linux binary, which is true and useless.
//
// Elf32 is told apart from NotElf because the two deserve different answers: a 32-bit ELF is a Linux or Android binary this build cannot take, and saying it lacks an MZ signature sends the reader looking for a problem that is not there. armeabi-v7a, still a shipping Android ABI, lands here.
enum class ElfKind { NotElf, Elf32, Elf64 };

[[nodiscard]] ElfKind sniff_elf(const std::string& path);

// What a 32-bit ELF says about itself. `valid` is false when the file is not a readable ELF32 at all.
struct Elf32Ident {
    uint16_t machine = 0;
    bool little_endian = false;
    bool valid = false;
};

[[nodiscard]] Elf32Ident elf32_identify(const std::string& path);

// Which machine a 32-bit ELF names, for routing. main() needs it to send an ARM image to the engine that reads it rather than refusing every ELF32 alike: armeabi-v7a has an engine now, and 32-bit x86 does not.
//
// Zero for a big-endian image as well as for a file that is not an ELF32, and that is deliberate: no 32-bit engine reads big-endian, so routing one to an engine by its machine alone would hand it to a reader that assumes the other byte order. A message that wants to name the machine anyway should call elf32_identify, which does not conflate the two.
[[nodiscard]] uint16_t elf32_machine(const std::string& path);

// The e_machine number as a name a reader will recognise, for messages that would otherwise say only that the engine cannot take this image. Covers what the corpus holds; anything else comes back as a hex number, which is still more than nothing.
[[nodiscard]] const char* machine_name(uint16_t machine) noexcept;

[[nodiscard]] inline bool looks_like_elf64(const std::string& path) {
    return sniff_elf(path) == ElfKind::Elf64;
}

} // namespace ObfuGuard

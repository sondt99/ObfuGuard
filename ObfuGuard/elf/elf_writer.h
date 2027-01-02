// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "elf_bounds.h"

namespace ObfuGuard {

// What the appended sections are called.
//
// These were .0cff, .0junk, .0ehfrm and .0ehhdr, which named the engine that wrote them and so told anyone holding only the obfuscated file exactly what had been done to it, from one readelf -S and with no analysis at all. The names below say nothing an ordinary build does not already say.
//
// What this buys, and what it does not. A detector matching known obfuscator section names no longer matches. A detector asking whether an image has an executable section appended past everything else still finds one, because it is still there -- across 4,933 ELF files on one Linux system not one carries a section name containing a digit 0, but neither does one carry a second executable region beyond .text. This defeats a signature, not an anomaly, and the two should not be confused.
//
// Why these particular names: the same 4,933 files were counted. .text.unlikely and .text.cold are what a compiler calls code it expects not to run, so they read as a build that kept its partitions rather than merging them. .eh_frame and .eh_frame_hdr are what the appended unwind data actually is, and every image already has sections by those names, so free_name gives the new ones a suffix.
constexpr const char* kSectionFlattened = ".text.unlikely";
constexpr const char* kSectionRelocated = ".text.cold";
constexpr const char* kSectionUnwindFrame = ".eh_frame";
constexpr const char* kSectionUnwindHeader = ".eh_frame_hdr";

// Gives an ELF image new executable memory without moving anything already in it.
//
// The alternative was measured before this was written. LIEF will add an executable section in three calls and the result runs -- but to make room for one more program header it relocated the whole image: every section of the test binary moved up by 0x1000, and the pointers in .data and .got were rewritten to match. Correct, and the wrong foundation for an obfuscator, because once every address may move, no check can tell a deliberate edit from a mistaken one. The PE engines add a section header and leave the ones already there alone; this is that bargain, kept on Linux.
//
// How the room is found, given that the program header table sits immediately after the ELF header with mapped bytes behind it and cannot simply grow: PT_NOTE describes build-id and ABI-tag data that nothing reads at run time, and the kernel does not require it. One PT_NOTE entry is rewritten in place into the PT_LOAD that maps the appended bytes. Nothing moves; one program header changes meaning. The note SECTIONS are left untouched, so the data is still there for anything reading the file rather than the image.
//
// The one note a loader does read is the GNU property, which is what turns on Intel CET on x86 and BTI on aarch64, and losing it would quietly unharden the library. It is not lost. A loader reads it through PT_GNU_PROPERTY, which this never touches, and the fallback of scanning PT_NOTE for it only matters where that segment is absent. Over 283 libraries -- 248 aarch64, 31 i386, and four x86-64 including this tool's own binary -- the number whose GNU property lives in a PT_NOTE with no PT_GNU_PROPERTY beside it is zero. What a spent PT_NOTE costs is the note's visibility in the mapped image; one third-party analyser reports the sample's operating system as unknown rather than android afterwards, having read the segment rather than the section.
//
// A library built by musl's toolchain or by a BSD one has no PT_NOTE to spend, and there is no slack after the table either -- every linker measured starts the first section at the byte the table ends on. For those, save() copies the whole table into the appended region and adds its entries there, which costs one more thing moving: e_phoff. The bytes of the old table are left where they were. move_phdrs says what that takes.
//
// A program has neither way left once it has been through here and its only PT_NOTE is the segment this added. That segment is on top of everything and holds nothing but code, so the second time it grows over the rest of the file and what comes after: a few hundred bytes of old section headers are mapped along with it and nobody reads them. Before that the junk engine could add nothing to a program the flattener had been over, and --obfuscate said so and wrote the flattened program alone.
//
// The section header table and .shstrtab are not allocated at run time, so they are rewritten at the end of the file to name the new section. That changes no address either.
class ElfWriter {
public:
    explicit ElfWriter(const std::string& path);

    [[nodiscard]] bool ok() const noexcept { return ok_; }
    [[nodiscard]] const std::string& error() const noexcept { return error_; }

    // Appends `content` as a new mapped section and returns the virtual address it will live at, or 0 on failure.
    //
    // All of it shares one segment and is therefore readable and executable whatever the section says, but the section header still has to say what the bytes are: a verifier that disassembles everything marked executable will otherwise read an unwind search table as code and report its contents as wild branches.
    uint64_t add_section(const std::string& name, const std::vector<uint8_t>& content,
                         bool executable);

    // Where the next section added would land. Content that has to name its own address -- an FDE's pcrel initial_location, a search table whose entries are relative to the table itself -- has to be built before it can be handed over, so it needs this first.
    [[nodiscard]] uint64_t next_section_vaddr(uint64_t align = 16) const;

    // Overwrites bytes already in the image, by virtual address. Used for the trampoline that replaces a body that moved.
    //
    // False when the address holds the ELF header or the program headers, whatever section says it is code: those are the tables save() is about to walk and write through, and an image that puts a function there would have the tool choose its own offsets.
    bool patch(uint64_t vaddr, const std::vector<uint8_t>& bytes);

    // True when [vaddr, vaddr+size) lies in the program's own code section. The PE engines learned to ask this the hard way; on ELF the first thing it keeps out is the PLT, whose single FDE covers a run of 16-byte stubs that callers jump into at every offset but the first.
    [[nodiscard]] bool in_primary_code(uint64_t vaddr, uint64_t size) const;

    // That same section, as (address, bytes).
    [[nodiscard]] bool primary_code(uint64_t& addr, std::vector<uint8_t>& bytes) const;

    // True when this address falls inside something the image maps.
    [[nodiscard]] bool is_mapped(uint64_t vaddr) const;

    // Reads bytes back out of the image by virtual address.
    [[nodiscard]] std::vector<uint8_t> read(uint64_t vaddr, uint64_t size) const;

    // Points PT_GNU_EH_FRAME at a new .eh_frame_hdr. The unwinder reaches the search table through that header and nothing else, so a rebuilt table can live in appended memory instead of being squeezed into the old one.
    //
    // False when the image has no such segment, and then nothing is changed. A statically linked program is the case that matters: it has none, its unwinder finds .eh_frame through linker-defined symbols instead, and a rebuilt table would sit in the file being read by nothing at all. That is worse than refusing, because the output looks described and is not.
    bool retarget_eh_frame_hdr(uint64_t vaddr);

    // True when a relative relocation stores a pointer strictly INSIDE [lo, hi) rather than at its first byte.
    //
    // A pointer at a function's start is ordinary: a vtable slot, a static initialiser list, an address taken with &f. 3209 of them across seven real aarch64 libraries. A pointer into the MIDDLE of a function is a different thing -- a table of label addresses, which is what a C computed goto compiles to, read back with a load and entered with a br.
    //
    // Flattening such a function lays its blocks out in a new order while the table goes on naming the old addresses, so it has to be refused. None of those seven libraries holds one, which is why this is insurance rather than a measured cost.
    //
    // What it does not see: the same table in a program that is not position independent, where the addresses are written into the file and no relocation describes them. Finding those would mean reading the table, which means knowing which bytes are one -- the problem this avoids by asking the loader's own record instead. A shared library, which is what this engine is aimed at, always has that record.
    [[nodiscard]] bool relative_pointer_inside(uint64_t lo, uint64_t hi) const;

    // The same pointers, sorted, as the loader writes them: on 32-bit ARM one to a Thumb function is odd.
    [[nodiscard]] const std::vector<uint64_t>& relative_pointers() const noexcept { return stored_; }

    // Whether there is a PT_GNU_EH_FRAME to point anywhere, asked before any work is done rather than after.
    [[nodiscard]] bool has_eh_frame_hdr() const noexcept { return has_eh_frame_hdr_; }

    // Where that segment points in the image as it was read: the table the unwinder uses now, whichever section it is in.
    [[nodiscard]] uint64_t eh_frame_hdr_vaddr() const noexcept { return eh_frame_hdr_vaddr_; }

    // Big-endian ELF exists and ships -- MIPS and PowerPC both -- and an engine that reads words one way only has to be able to ask.
    [[nodiscard]] bool little_endian() const noexcept { return little_endian_; }

    bool save(const std::string& path);

    [[nodiscard]] uint64_t entry() const noexcept { return entry_; }
    [[nodiscard]] uint64_t max_vaddr() const noexcept { return max_vaddr_; }

    // 32-bit images exist and are not a degenerate case: armeabi-v7a is the ABI Android still ships for devices that predate arm64, and every library in it is ELF32. An engine has to know, because the trampoline it writes and the pointers it reads are a different width.
    [[nodiscard]] bool is_elf64() const noexcept { return elf64_; }
    [[nodiscard]] uint16_t machine() const noexcept { return machine_; }

    // ET_DYN, meaning the loader may map the image anywhere. An engine that writes an address into the image it produced has to know, because on some machines the only correct answer depends on it: a trampoline holding a link-time address is right in an ET_EXEC and jumps into nothing in a shared library.
    [[nodiscard]] bool relocatable() const noexcept { return type_ == 3; }

    // ARM's unwind index, as PT_ARM_EXIDX describes it. Zero size means the image has none, which on ARM32 means no engine here can find a function boundary: .eh_frame is empty in every shipping library measured, and this table is what replaces it.
    [[nodiscard]] uint64_t arm_exidx_vaddr() const noexcept { return arm_exidx_vaddr_; }
    [[nodiscard]] uint64_t arm_exidx_size() const noexcept { return arm_exidx_size_; }

    // No dynamic loader will ever map this image: a fixed-address executable with no PT_DYNAMIC, or a static PIE, which has one, says it is a PIE and names no interpreter.
    //
    // It matters on 32-bit ARM because such a program has a PT_ARM_EXIDX like any other and does not use it. Its unwinder is libgcc's, which with no loader to ask reads the table between __exidx_start and __exidx_end, two addresses the linker wrote into the code, so a rebuilt table is read by nothing. The 64-bit engines need no such question: a static program has no PT_GNU_EH_FRAME.
    [[nodiscard]] bool statically_linked() const noexcept { return static_; }

    // Re-points PT_ARM_EXIDX at a rebuilt table, the way retarget_eh_frame_hdr re-points PT_GNU_EH_FRAME. The unwinder finds the table through this segment and nothing else, so a rebuilt one can live in appended memory. False when there is no such segment to re-point.
    bool retarget_arm_exidx(uint64_t vaddr, uint64_t size);

private:
    static constexpr std::size_t kNoSection = static_cast<std::size_t>(-1);

    struct SectionRec {
        std::string name;
        uint32_t type = 0;
        uint64_t flags = 0, addr = 0, offset = 0, size = 0, addralign = 0, entsize = 0;
        uint32_t link = 0, info = 0;
        [[nodiscard]] bool nobits() const { return type == 8; }   // SHT_NOBITS
    };

    bool parse();

    // Decides, once, which section the engines may move code out of.
    //
    // An executable has an entry point and it lands in .text, so the entry point names the section and nothing else has to. A shared library has no entry point -- e_entry is 0 in every .so measured, including all four Android ABIs the NDK emits -- so there the name is what is left to go on. Asking the entry point first keeps executables deciding exactly as they did before.
    void resolve_primary_code();

    [[nodiscard]] bool file_offset_of(uint64_t vaddr, uint64_t size, uint64_t& out) const;

    // A library the dynamic loader maps, which is all four of these together: ET_DYN, a dynamic table to be mapped through, no interpreter of its own, and not a static PIE -- that last one is also an ET_DYN with no PT_INTERP, and the kernel maps it directly.
    [[nodiscard]] bool can_move_phdrs() const noexcept { return relocatable() && dynamic_ && !interpreter_ && !static_; }

    // The name a new section gets: the one asked for, or when the image has a section called that already, that name with .1 after it, then .2, until one is free. An image that comes through twice has .text.cold and .text.cold.1. Nothing in the format requires names to differ, and everything that looks a section up by name expects them to.
    //
    // This counted on the name holding a digit 0 to put the number in until the names stopped holding one. A suffix works whatever the name is, which is the point: what a section is called is now free to be chosen for how it reads.
    [[nodiscard]] std::string free_name(const std::string& name) const;

    // Nothing in a program lies above this. In a 32-bit image it is the last address there is; in a 64-bit one it is 2^62, far past the 2^56 any processor gives a program, and low enough that the distance between two addresses, and that distance added to a third, are numbers a signed 64-bit integer holds.
    [[nodiscard]] uint64_t top_address() const noexcept { return elf64_ ? uint64_t{1} << 62 : 0xFFFFFFFFu; }

    // Reads every relocation that stores a plain address into pointers_, whichever of the four encodings holds it: REL, RELA, RELR or Android's APS2.
    void collect_pointers();

    bool ok_ = false;
    std::string error_;
    std::vector<uint8_t> data_;
    std::vector<SectionRec> sections_;
    SectionMap mapped_;                 // where the original sections' bytes are, by address
    std::vector<std::pair<uint64_t, uint64_t>> occupied_;   // what every section covers, as [first, last] and merged
    std::vector<uint64_t> stored_;      // what collect_pointers found, sorted
    std::vector<uint64_t> pointers_;    // and as addresses, without the bit that is no part of one
    bool pointers_known_ = false;       // false when the machine or a packed stream is not one this reads
    std::vector<uint8_t> appended_;     // new content, page-aligned after the file
    uint64_t append_vaddr_ = 0;         // where appended_ will be mapped
    uint64_t append_offset_ = 0;        // and where it starts in the file
    uint16_t top_load_ = 0;             // the PT_LOAD nothing is mapped above
    bool stretch_ = false;              // and whether that one is to hold the new code as well
    uint64_t entry_ = 0;
    uint64_t max_vaddr_ = 0;
    uint64_t phoff_ = 0;
    uint64_t ph_bytes_ = 0;             // the whole program header table
    // What the loader will be asked to map on, taken from the image rather than assumed: Android builds every segment to 16 KB and a device with 16 KB pages cannot map a segment that is only 4 KB congruent.
    uint64_t load_align_ = 0;
    bool has_eh_frame_hdr_ = false;
    uint64_t eh_frame_hdr_vaddr_ = 0;
    bool static_ = false;
    // PT_INTERP, which is what separates a program the kernel maps from a library the dynamic loader does, and PT_DYNAMIC, without which nothing maps the image as a library at all. save() needs both when it has to move the program header table.
    bool interpreter_ = false;
    bool dynamic_ = false;
    bool little_endian_ = true;
    uint16_t type_ = 0;
    bool elf64_ = true;
    uint16_t machine_ = 0;
    uint64_t arm_exidx_vaddr_ = 0, arm_exidx_size_ = 0;
    uint64_t new_arm_exidx_vaddr_ = 0, new_arm_exidx_size_ = 0;
    std::size_t primary_ = kNoSection;
    uint64_t shstrndx_ = 0;
    uint64_t new_eh_frame_hdr_ = 0;
};

} // namespace ObfuGuard

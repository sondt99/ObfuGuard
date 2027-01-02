// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "elf_bounds.h"

namespace ObfuGuard {

// The same question elf_index asks, for a machine that answers it elsewhere.
//
// Every engine here starts by asking "which bytes are one function body, and what describes them to the unwinder". On x86-64 and aarch64 that is .eh_frame: a CIE and an FDE per body, with the range written into the FDE. ARM32 does not use .eh_frame. It has an exception ABI of its own, and the index it keeps is .ARM.exidx.
//
// This is not a detail that could be worked around. Measured over 32 real armeabi-v7a libraries off Maven Central -- PyTorch, OpenCV, TensorFlow Lite, RocksDB, Realm, SQLCipher, Conscrypt, libtorrent4j and others -- only 2 carry a PT_GNU_EH_FRAME at all, and the .eh_frame of the nine that have one is usually four bytes: the terminator and nothing else. 31 of the 32 carry .ARM.exidx, and between them it holds 410541 entries. An ARM32 engine built on .eh_frame would find no function in almost every library that ships.
//
// What the table is (ARM EHABI, section 5): an array of 8-byte entries, sorted ascending by the address of the function each describes, which is what lets the unwinder binary-search it. The first word is a prel31 offset to the function, relative to the address of that word itself. The second is one of three things -- the sentinel 1, meaning this range cannot be unwound through; a word with bit 31 set, which holds the unwind opcodes inline; or a prel31 offset to an entry in .ARM.extab.
//
// What the table does not say is how long a function is. The extent of an entry runs to the start of the next one, and the last entry runs to the end of the code it describes. That is the same information an FDE's address_range carries, arrived at by subtraction instead of by reading.
//
// What it also does not say is whether the body is Thumb or ARM, which an engine must know before it writes a single byte. Mapping symbols ($a, $t, $d) record it, and they live in .symtab -- which stripping removes, and which 30 of those 32 libraries no longer have. What survives is .dynsym, never stripped, where the low bit of a function symbol's value is the interworking bit: set means Thumb. It covers only exported functions, so bodies it does not name are left with the mode unknown and must be refused rather than guessed.

enum class ExidxClass : uint8_t {
    // Unwind rules and nothing else: the copy is described by the same entry, because the rules are offsets from the function's start.
    PlainUnwind = 0,
    // EXIDX_CANTUNWIND. There are no rules, and an exception crossing this range terminates. Moving such a body changes nothing a unwinder reads, so it is the easiest case rather than the hardest.
    CantUnwind,
    // An .ARM.extab entry naming a personality routine of its own, and beside the routine a scope table whose try and catch ranges are offsets from the start of the function. Moving a body whole keeps those offsets true and the pointer reaching the routine is recomputed with the rebuilt index, so the junk engine takes these. The flattener does not: it puts the blocks back in a different order, and a range that was contiguous is not any more.
    HasPersonality,
    Malformed,
};

[[nodiscard]] const char* to_string(ExidxClass c) noexcept;

struct ExidxEntry {
    uint64_t start = 0;         // virtual address of the function
    uint64_t size = 0;          // to the next entry's start, or the end of the code
    uint64_t entry_vaddr = 0;   // where this 8-byte table entry is mapped
    uint32_t word0 = 0;         // the prel31 to the function, as stored
    uint32_t word1 = 0;         // the sentinel, the inline opcodes, or the prel31
    uint64_t extab_vaddr = 0;   // 0 unless word1 is a pointer to .ARM.extab
    bool thumb = false;         // from .dynsym's interworking bit
    bool mode_known = false;    // false when no exported symbol names this body
    bool from_symbol = false;   // not in the table: derived from a sized .dynsym function inside a span that says it cannot be unwound
    ExidxClass cls = ExidxClass::Malformed;
};

inline constexpr uint16_t EM_ARM = 40;

// EXIDX_CANTUNWIND, the sentinel the ABI gives for "no rules here".
inline constexpr uint32_t kExidxCantUnwind = 1;

// Everything an ARM32 engine needs to know about one ELF32 image, read-only.
class ArmExidxIndex {
public:
    explicit ArmExidxIndex(const std::string& path);

    [[nodiscard]] bool ok() const noexcept { return ok_; }
    [[nodiscard]] const std::string& error() const noexcept { return error_; }
    [[nodiscard]] uint16_t machine() const noexcept { return machine_; }
    [[nodiscard]] uint64_t entry() const noexcept { return entry_; }
    [[nodiscard]] const std::vector<ExidxEntry>& entries() const noexcept { return entries_; }

    // Where the table itself lives, so a rebuilt one can replace it.
    [[nodiscard]] uint64_t table_vaddr() const noexcept { return table_vaddr_; }
    [[nodiscard]] uint64_t table_size() const noexcept { return table_size_; }

    // The entry whose range starts exactly at this address, or nullptr.
    [[nodiscard]] const ExidxEntry* find(uint64_t addr) const;

    // True when another entry starts strictly inside [addr, addr+size). A body that contains another described range cannot be moved as one piece, for the same reason it cannot on the other two machines.
    [[nodiscard]] bool has_inner_entry(uint64_t addr, uint64_t size) const;

    // True when a function symbol names an address strictly inside (lo, hi). One entry covers every neighbour whose unwinding is identical, so the function an entry starts with is often not the only one in it, and a caller holding the symbol of another never branches to it from anywhere in this image.
    [[nodiscard]] bool names_a_function_inside(uint64_t lo, uint64_t hi) const;

    // Every function .dynsym defines, in address order, and whether it is entered as Thumb.
    [[nodiscard]] const std::vector<std::pair<uint64_t, bool>>& symbols() const noexcept { return modes_; }

    [[nodiscard]] std::size_t count(ExidxClass c) const;

    // How many bodies the image exports a symbol for, which is how many have a known instruction set. Reported rather than inferred, because the fraction decides how much of a library an engine can touch.
    [[nodiscard]] std::size_t mode_known_count() const;

private:
    // Only what this reader needs from a section header. Declared here rather than in the .cpp because the symbol pass runs over the same list the extab lookups walk, and both are members.
    struct Section {
        bool is_exidx = false;
        uint32_t type = 0, link = 0;
        uint64_t flags = 0, addr = 0, offset = 0, size = 0, entsize = 0;
    };

    bool parse(const std::string& path);
    // False when the tables claim more bytes than the file has.
    [[nodiscard]] bool read_dynsym_modes();

    // A C library built without exceptions has an index that exists only to say "do not unwind here": libsqlitejdbc for Android arm has seven entries, every one of them EXIDX_CANTUNWIND, and one of those spans 1044616 of its 1044684 bytes of code. Read literally that is a single body the size of the library, which no engine can move, and the library is refused for having nothing eligible.
    //
    // Inside such a span there is no unwind contract to break -- the table already says there are no rules -- so a sized function symbol is a safe place to cut. This splits those spans on .dynsym's sized functions and nowhere else: a span with real unwind rules keeps whatever the table said, because there the table is the authority and a symbol is not. The synthesised entries are EXIDX_CANTUNWIND too, so the rebuilt table means exactly what the original did at every address.
    //
    // Measured over the corpus: 11 of the ARM32 images have a span like this, 4 of them hold sized functions, and it finds 806 bodies -- 592 in libtorrent4j, 123 in opencv ARMv7, 52 in libsqlitejdbc, 39 in libc++_shared.
    void split_cant_unwind_spans();

    // Virtual address to file offset, through the allocated sections. The extab entry a table entry points at is read this way.
    [[nodiscard]] bool file_offset_of(uint64_t vaddr, uint64_t size, uint64_t& out) const;

    bool ok_ = false;
    std::string error_;
    uint16_t machine_ = 0;
    uint64_t entry_ = 0;
    uint64_t table_vaddr_ = 0, table_size_ = 0;
    uint64_t code_start_ = 0;        // first executable byte, bounds the region before the first entry
    uint64_t code_end_ = 0;          // bounds the last entry's extent
    std::vector<uint8_t> data_;
    std::vector<Section> sections_;
    SectionMap mapped_;
    std::vector<ExidxEntry> entries_;
    // address -> thumb, from .dynsym. Kept sorted for a binary search.
    std::vector<std::pair<uint64_t, bool>> modes_;
    // address -> size, for .dynsym functions the symbol table gives an extent. Sorted, and only used to split a span that says it cannot be unwound.
    std::vector<std::pair<uint64_t, uint64_t>> sized_;
};

} // namespace ObfuGuard

// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_arm_exidx.h"

#include "elf_bounds.h"

#include <algorithm>
#include <cstring>
#include <fstream>

namespace ObfuGuard {
namespace {

constexpr uint32_t SHT_SYMTAB = 2, SHT_DYNSYM = 11, SHT_NOBITS = 8;
constexpr uint32_t SHT_ARM_EXIDX = 0x70000001;
constexpr uint32_t PT_ARM_EXIDX = 0x70000001;
constexpr uint64_t SHF_ALLOC = 0x2, SHF_EXECINSTR = 0x4;
constexpr uint8_t STT_FUNC = 2;

uint16_t rd16(const uint8_t* p) { uint16_t v; std::memcpy(&v, p, 2); return v; }
uint32_t rd32(const uint8_t* p) { uint32_t v; std::memcpy(&v, p, 4); return v; }

// prel31: a 31-bit signed offset from the address of the word holding it. The top bit is not part of the number -- in the first word of a table entry it is reserved and zero, and in the second it is the flag that says the word holds opcodes rather than a pointer -- so it is masked off before the sign of bit 30 is extended.
//
// The sum is taken modulo 2^32, which is what an address on this machine is. Left in 64 bits, an offset that reaches below zero becomes an address just under 2^64, and adding a length to that comes round to a small number every bounds check likes.
uint64_t prel31_target(uint32_t word, uint64_t word_vaddr) {
    const uint32_t raw = word & 0x7FFFFFFFu;
    const int32_t offset = (raw & 0x40000000u) ? static_cast<int32_t>(raw | 0x80000000u)
                                               : static_cast<int32_t>(raw);
    return static_cast<uint64_t>(static_cast<int64_t>(word_vaddr) + offset) & 0xFFFFFFFFu;
}

} // namespace

const char* to_string(ExidxClass c) noexcept {
    switch (c) {
        case ExidxClass::PlainUnwind:    return "PlainUnwind";
        case ExidxClass::CantUnwind:     return "CantUnwind";
        case ExidxClass::HasPersonality: return "HasPersonality";
        case ExidxClass::Malformed:      return "Malformed";
    }
    return "Malformed";
}

ArmExidxIndex::ArmExidxIndex(const std::string& path) { ok_ = parse(path); }

bool ArmExidxIndex::parse(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) { error_ = "cannot open " + path; return false; }
    data_.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

    if (data_.size() < 52) { error_ = "shorter than an ELF32 header"; return false; }
    if (!(data_[0] == 0x7F && data_[1] == 'E' && data_[2] == 'L' && data_[3] == 'F')) {
        error_ = "not an ELF image";
        return false;
    }
    if (data_[4] != 1) { error_ = "not ELF32, so it carries no .ARM.exidx this reads"; return false; }
    if (data_[5] != 1) { error_ = "big-endian ARM, which this does not read"; return false; }

    machine_ = rd16(data_.data() + 18);
    entry_ = rd32(data_.data() + 24);
    const uint64_t shoff = rd32(data_.data() + 32);
    const uint16_t shentsize = rd16(data_.data() + 46);
    const uint16_t shnum = rd16(data_.data() + 48);
    const uint16_t shstrndx = rd16(data_.data() + 50);
    if (machine_ != EM_ARM) { error_ = "not an ARM image"; return false; }
    if (!shoff || !shnum || shentsize < 40) { error_ = "no section headers"; return false; }
    if (!table_fits(shoff, shnum, shentsize, data_.size())) {
        error_ = "section headers run past the end of the file";
        return false;
    }
    if (shstrndx >= shnum) { error_ = "bad section-name index"; return false; }

    const auto read_sec = [&](uint16_t i) {
        const uint8_t* p = data_.data() + shoff + static_cast<uint64_t>(i) * shentsize;
        Section s;
        s.type = rd32(p + 4);
        s.flags = rd32(p + 8);
        s.addr = rd32(p + 12);
        s.offset = rd32(p + 16);
        s.size = rd32(p + 20);
        s.link = rd32(p + 24);
        s.entsize = rd32(p + 36);
        return std::pair<uint32_t, Section>{rd32(p), s};
    };

    const Section shstr = read_sec(shstrndx).second;
    if (!span_fits(shstr.offset, shstr.size, data_.size())) { error_ = "section names outside the file"; return false; }

    std::vector<Section> sections;
    sections.reserve(shnum);
    for (uint16_t i = 0; i < shnum; ++i) {
        auto [name_off, s] = read_sec(i);
        s.is_exidx = s.type == SHT_ARM_EXIDX ||
                     name_is(data_.data() + shstr.offset, shstr.size, name_off, ".ARM.exidx");
        sections.push_back(s);
    }
    sections_ = std::move(sections);

    for (const Section& s : sections_)
        if ((s.flags & SHF_ALLOC) && s.type != SHT_NOBITS && s.addr) mapped_.add(s.addr, s.size, s.offset);
    if (!mapped_.settle(data_.size())) { error_ = kSectionsOverlap; return false; }

    // The last entry's extent runs to the end of the code it describes, and the only honest bound on that is the end of the executable bytes. The first byte is wanted for the same reason at the other end: what lies before the first entry is code no entry describes.
    for (const Section& s : sections_) {
        if ((s.flags & SHF_ALLOC) && (s.flags & SHF_EXECINSTR) && s.type != SHT_NOBITS) {
            code_end_ = std::max(code_end_, s.addr + s.size);
            code_start_ = code_start_ ? std::min(code_start_, s.addr) : s.addr;
        }
    }

    const Section* exidx = nullptr;
    for (const Section& s : sections_) {
        if (s.is_exidx) { exidx = &s; break; }
    }
    if (!exidx || exidx->size < 8) {
        error_ = "no .ARM.exidx: this image records no function boundaries that "
                 "any engine here can read";
        return false;
    }
    if (!span_fits(exidx->offset, exidx->size, data_.size())) {
        error_ = ".ARM.exidx runs past the end of the file";
        return false;
    }
    table_vaddr_ = exidx->addr;
    table_size_ = exidx->size;
    uint64_t table_offset = exidx->offset;

    // The section says where the linker put the table and the segment says where the unwinder looks, and it is the unwinder's answer that has to be kept. They part company in an image that has been through this tool once already: the section still holds the table the linker wrote, and the segment names the one that also describes the bodies the first pass moved.
    const uint64_t phoff = rd32(data_.data() + 28);
    const uint16_t phentsize = rd16(data_.data() + 42);
    const uint16_t phnum = rd16(data_.data() + 44);
    if (phentsize >= 32 && table_fits(phoff, phnum, phentsize, data_.size())) {
        for (uint16_t i = 0; i < phnum; ++i) {
            const uint8_t* p = data_.data() + phoff + static_cast<uint64_t>(i) * phentsize;
            if (rd32(p) != PT_ARM_EXIDX) continue;
            const uint64_t vaddr = rd32(p + 8), size = rd32(p + 16);
            if (size < 8 || !file_offset_of(vaddr, size, table_offset)) {
                error_ = "PT_ARM_EXIDX names a table no section holds, so what the unwinder "
                         "reads cannot be read here";
                return false;
            }
            table_vaddr_ = vaddr;
            table_size_ = size;
            break;
        }
    }

    if (!read_dynsym_modes()) {
        error_ = "the symbol tables together are longer than the file, so they overlap and "
                 "cannot both be what they say";
        return false;
    }

    const std::size_t count = static_cast<std::size_t>(table_size_ / 8);
    entries_.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t at = static_cast<std::size_t>(table_offset) + i * 8;
        const uint64_t ventry = table_vaddr_ + i * 8;
        ExidxEntry e;
        e.entry_vaddr = ventry;
        e.word0 = rd32(data_.data() + at);
        e.word1 = rd32(data_.data() + at + 4);
        // Bit 31 of the first word is reserved and must be clear. A set bit means this is not the table this reader thinks it is, and guessing past it would hand an engine addresses out of nowhere.
        if (e.word0 & 0x80000000u) {
            e.cls = ExidxClass::Malformed;
            entries_.push_back(e);
            continue;
        }
        e.start = prel31_target(e.word0, ventry);
        if (e.word1 == kExidxCantUnwind) {
            e.cls = ExidxClass::CantUnwind;
        } else if (e.word1 & 0x80000000u) {
            // Inline compact model: the opcodes are in the word. Nothing points anywhere, so moving the body moves nothing else.
            e.cls = ExidxClass::PlainUnwind;
        } else {
            e.extab_vaddr = prel31_target(e.word1, ventry + 4);
            e.cls = ExidxClass::PlainUnwind;
            // The first word of the extab entry decides. Bit 31 set is the compact model again, with a personality index the runtime already knows; bit 31 clear is a prel31 to a personality routine of the image's own, and that pointer travels with the entry rather than with the body.
            uint64_t off = 0;
            if (file_offset_of(e.extab_vaddr, 4, off)) {
                const uint32_t first = rd32(data_.data() + static_cast<std::size_t>(off));
                if (!(first & 0x80000000u)) e.cls = ExidxClass::HasPersonality;
            } else {
                e.cls = ExidxClass::Malformed;
            }
        }
        entries_.push_back(e);
    }

    // Sorted by construction in every image the ABI allows, but the engines depend on it for both the extent arithmetic and the binary search, so it is checked rather than assumed.
    for (std::size_t i = 1; i < entries_.size(); ++i) {
        if (entries_[i].start < entries_[i - 1].start) {
            error_ = ".ARM.exidx is not sorted by address, so the unwinder's own "
                     "binary search could not work and this reader will not guess";
            return false;
        }
    }

    split_cant_unwind_spans();

    for (std::size_t i = 0; i < entries_.size(); ++i) {
        // A real entry's extent runs to the next REAL entry, which is what the table said before anything was synthesised. Measuring it to the next entry of any kind would shorten it, and a body the engine then moved would be the front of a function rather than a function: on libopencv_java490 for ARMv7 that moved 208 bodies instead of 123 and left branches pointing into the middle of what was left behind.
        uint64_t next = code_end_;
        for (std::size_t j = i + 1; j < entries_.size(); ++j) {
            if (entries_[i].from_symbol || !entries_[j].from_symbol) {
                next = entries_[j].start;
                break;
            }
        }
        // And never past the section it starts in. The last one would otherwise take in .fini and .plt, which no function does, and a body that runs out of .text is one the engines leave alone.
        for (const Section& s : sections_)
            if ((s.flags & SHF_ALLOC) && (s.flags & SHF_EXECINSTR) && s.type != SHT_NOBITS && entries_[i].start >= s.addr && entries_[i].start < s.addr + s.size) next = std::min(next, s.addr + s.size);
        const uint64_t to_next = (next > entries_[i].start) ? next - entries_[i].start : 0;
        // A symbol gives a length and the table does not, so for a synthesised entry the symbol is the authority: otherwise the last one in a span would stretch to the end of the code and claim a megabyte it does not describe.
        entries_[i].size = entries_[i].from_symbol ? std::min(entries_[i].size, to_next) : to_next;
        const auto it = std::lower_bound(
            modes_.begin(), modes_.end(), entries_[i].start,
            [](const std::pair<uint64_t, bool>& m, uint64_t v) { return m.first < v; });
        if (it != modes_.end() && it->first == entries_[i].start) {
            entries_[i].thumb = it->second;
            entries_[i].mode_known = true;
        }
    }
    return true;
}

bool ArmExidxIndex::file_offset_of(uint64_t vaddr, uint64_t size, uint64_t& out) const {
    return mapped_.offset_of(vaddr, size, out);
}

bool ArmExidxIndex::read_dynsym_modes() {
    // .dynsym survives stripping; .symtab usually does not, and with it go the $a/$t mapping symbols that would say this directly. The low bit of a function symbol's value is the interworking bit, and it says the same thing for every function the image exports.
    uint64_t unread = data_.size();
    for (const Section& s : sections_) {
        if (s.type != SHT_DYNSYM && s.type != SHT_SYMTAB) continue;
        if (s.entsize != 16) continue;
        if (!span_fits(s.offset, s.size, data_.size())) continue;
        // Any number of headers can name the same bytes, and reading them once for each is work and memory the size of the file says nothing about.
        if (s.size > unread) return false;
        unread -= s.size;
        const std::size_t n = static_cast<std::size_t>(s.size / 16);
        for (std::size_t i = 0; i < n; ++i) {
            const uint8_t* p = data_.data() + static_cast<std::size_t>(s.offset) + i * 16;
            const uint32_t value = rd32(p + 4);
            const uint8_t info = p[12];
            const uint16_t shndx = rd16(p + 14);
            if ((info & 0xF) != STT_FUNC || shndx == 0 || !value) continue;
            modes_.emplace_back(value & ~uint64_t{1}, (value & 1) != 0);
            // st_size, which the mode pass above has no use for. A symbol without one says nothing about where the function ends, and one too small to hold a trampoline is not worth an entry.
            const uint32_t st_size = rd32(p + 8);
            if (st_size >= 8) sized_.emplace_back(value & ~uint64_t{1}, st_size);
        }
    }
    std::sort(modes_.begin(), modes_.end());
    modes_.erase(std::unique(modes_.begin(), modes_.end(),
                             [](const auto& a, const auto& b) { return a.first == b.first; }),
                 modes_.end());
    std::sort(sized_.begin(), sized_.end());
    sized_.erase(std::unique(sized_.begin(), sized_.end(),
                             [](const auto& a, const auto& b) { return a.first == b.first; }),
                 sized_.end());
    return true;
}

void ArmExidxIndex::split_cant_unwind_spans() {
    // Four kilobytes is not a threshold so much as a statement that one entry is not describing one function. The largest single body the corpus holds is far below it, so a CANT_UNWIND span this size is the compiler saying "none of this unwinds" rather than "here is a function".
    constexpr uint64_t kSpanIsNotOneFunction = 4096;
    if (sized_.empty()) return;

    std::vector<ExidxEntry> added;

    // A synthesized entry says EXIDX_CANTUNWIND, so its class is CantUnwind and not whatever the neighbour it was derived from happens to be. Inheriting that class matters: the junk engine refuses a body whose entry carries a personality routine, so an entry that inherited HasPersonality from the first real entry would be skipped for a reason that was never true of it.
    auto split = [&](uint64_t start, uint64_t end, bool start_has_an_entry) {
        if (end <= start || end - start <= kSpanIsNotOneFunction) return;
        auto it = std::lower_bound(sized_.begin(), sized_.end(), start,
                                   [](const std::pair<uint64_t, uint64_t>& a, uint64_t v) {
                                       return a.first < v;
                                   });
        for (; it != sized_.end() && it->first < end; ++it) {
            // Where the span's own start already has an entry, only what lies strictly inside it is new. A symbol whose extent runs past the span is describing something this split does not understand, and is left alone.
            if (start_has_an_entry && it->first <= start) continue;
            if (it->second > end - it->first) continue;
            ExidxEntry n;
            n.start = it->first;
            n.size = it->second;
            n.word0 = 0;
            n.word1 = kExidxCantUnwind;
            n.entry_vaddr = 0;
            n.extab_vaddr = 0;
            n.cls = ExidxClass::CantUnwind;
            n.from_symbol = true;
            added.push_back(n);
        }
    };

    // Code before the first entry is described by nothing at all, which is a stronger statement than EXIDX_CANTUNWIND and is read the same way: there is no frame to unwind here. Six of the forty 32-bit ARM libraries in the corpus are shaped like this -- one entry near the end of .text and nothing else, which is what a C library built without exceptions looks like when the linker emits a single terminating entry. libwebp-imageio.so for armv7 reaches 0.6% of its own .text that way, while its symbol table sizes 981 functions.
    //
    // Adding entries below the first one cannot make unwinding worse. A search for an address in that region found nothing before and finds a span that says it cannot be unwound now, and both answers refuse.
    if (!entries_.empty())
        split(code_start_, entries_.front().start, false);

    for (std::size_t i = 0; i < entries_.size(); ++i) {
        const ExidxEntry& e = entries_[i];
        if (e.word1 != kExidxCantUnwind) continue;
        const uint64_t end = (i + 1 < entries_.size()) ? entries_[i + 1].start : code_end_;
        split(e.start, end, true);
    }
    if (added.empty()) return;
    entries_.insert(entries_.end(), added.begin(), added.end());
    std::stable_sort(entries_.begin(), entries_.end(),
                     [](const ExidxEntry& a, const ExidxEntry& b) { return a.start < b.start; });
}

const ExidxEntry* ArmExidxIndex::find(uint64_t addr) const {
    const auto it = std::lower_bound(
        entries_.begin(), entries_.end(), addr,
        [](const ExidxEntry& e, uint64_t v) { return e.start < v; });
    if (it != entries_.end() && it->start == addr) return &*it;
    return nullptr;
}

bool ArmExidxIndex::has_inner_entry(uint64_t addr, uint64_t size) const {
    const auto it = std::upper_bound(
        entries_.begin(), entries_.end(), addr,
        [](uint64_t v, const ExidxEntry& e) { return v < e.start; });
    return it != entries_.end() && it->start < addr + size;
}

bool ArmExidxIndex::names_a_function_inside(uint64_t lo, uint64_t hi) const {
    const auto it = std::upper_bound(modes_.begin(), modes_.end(), lo,
                                     [](uint64_t v, const auto& m) { return v < m.first; });
    return it != modes_.end() && it->first < hi;
}

std::size_t ArmExidxIndex::count(ExidxClass c) const {
    return static_cast<std::size_t>(
        std::count_if(entries_.begin(), entries_.end(),
                      [c](const ExidxEntry& e) { return e.cls == c; }));
}

std::size_t ArmExidxIndex::mode_known_count() const {
    return static_cast<std::size_t>(
        std::count_if(entries_.begin(), entries_.end(),
                      [](const ExidxEntry& e) { return e.mode_known; }));
}

} // namespace ObfuGuard

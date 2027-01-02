// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_writer.h"

#include "elf_arm_exidx.h"   // EM_ARM
#include "elf_bounds.h"
#include "elf_index.h"       // EM_386
#include "elf_mips_junk.h"   // EM_MIPS

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <string>

namespace ObfuGuard {
namespace {

// The in-memory shape of all three headers, in the widest form. Nothing outside the four codec functions below knows which class the file is: they are the single place where an address is four bytes or eight.
struct Ehdr {
    uint8_t ident[16];
    uint16_t type = 0, machine = 0;
    uint32_t version = 0;
    uint64_t entry = 0, phoff = 0, shoff = 0;
    uint32_t flags = 0;
    uint16_t ehsize = 0, phentsize = 0, phnum = 0, shentsize = 0, shnum = 0, shstrndx = 0;
};
struct Phdr {
    uint32_t type = 0, flags = 0;
    uint64_t offset = 0, vaddr = 0, paddr = 0, filesz = 0, memsz = 0, align = 0;
};
struct Shdr {
    uint32_t name = 0, type = 0;
    uint64_t flags = 0, addr = 0, offset = 0, size = 0;
    uint32_t link = 0, info = 0;
    uint64_t addralign = 0, entsize = 0;
};

// ELF32 is not ELF64 with the top half cut off. The address fields are four bytes rather than eight, and the program header moves its flags word from second place to second-to-last, which is the one difference that silently produces a plausible wrong answer rather than an obvious one: read an Elf32_Phdr as if the flags came second and the segment type is right, the permissions are the file offset, and nothing complains.
//
// armeabi-v7a is why this exists. It is the ABI Android still ships for devices that predate arm64, and every library in it is ELF32.
constexpr std::size_t kEhdr32 = 52, kEhdr64 = 64;
constexpr std::size_t kPhdr32 = 32, kPhdr64 = 56;
constexpr std::size_t kShdr32 = 40, kShdr64 = 64;

constexpr std::size_t ehdr_size(bool is64) { return is64 ? kEhdr64 : kEhdr32; }
constexpr std::size_t phdr_size(bool is64) { return is64 ? kPhdr64 : kPhdr32; }
constexpr std::size_t shdr_size(bool is64) { return is64 ? kShdr64 : kShdr32; }

uint16_t rd16(const uint8_t* p) { uint16_t v; std::memcpy(&v, p, 2); return v; }
uint32_t rd32(const uint8_t* p) { uint32_t v; std::memcpy(&v, p, 4); return v; }
uint64_t rd64(const uint8_t* p) { uint64_t v; std::memcpy(&v, p, 8); return v; }
void wr16(uint8_t* p, uint16_t v) { std::memcpy(p, &v, 2); }
void wr32(uint8_t* p, uint32_t v) { std::memcpy(p, &v, 4); }
void wr64(uint8_t* p, uint64_t v) { std::memcpy(p, &v, 8); }

// Reads an address-width field and widens it, so the rest of the file can hold every ELF in 64-bit registers whatever the image was.
uint64_t rdw(const uint8_t* p, bool is64) { return is64 ? rd64(p) : rd32(p); }
void wrw(uint8_t* p, bool is64, uint64_t v) {
    if (is64) wr64(p, v); else wr32(p, static_cast<uint32_t>(v));
}

Ehdr read_ehdr(const uint8_t* p, bool is64) {
    Ehdr e{};
    std::memcpy(e.ident, p, 16);
    e.type = rd16(p + 16);
    e.machine = rd16(p + 18);
    e.version = rd32(p + 20);
    const std::size_t w = is64 ? 8 : 4;
    e.entry = rdw(p + 24, is64);
    e.phoff = rdw(p + 24 + w, is64);
    e.shoff = rdw(p + 24 + 2 * w, is64);
    const uint8_t* t = p + 24 + 3 * w;
    e.flags = rd32(t);
    e.ehsize = rd16(t + 4);
    e.phentsize = rd16(t + 6);
    e.phnum = rd16(t + 8);
    e.shentsize = rd16(t + 10);
    e.shnum = rd16(t + 12);
    e.shstrndx = rd16(t + 14);
    return e;
}

void write_ehdr(uint8_t* p, bool is64, const Ehdr& e) {
    std::memcpy(p, e.ident, 16);
    wr16(p + 16, e.type);
    wr16(p + 18, e.machine);
    wr32(p + 20, e.version);
    const std::size_t w = is64 ? 8 : 4;
    wrw(p + 24, is64, e.entry);
    wrw(p + 24 + w, is64, e.phoff);
    wrw(p + 24 + 2 * w, is64, e.shoff);
    uint8_t* t = p + 24 + 3 * w;
    wr32(t, e.flags);
    wr16(t + 4, e.ehsize);
    wr16(t + 6, e.phentsize);
    wr16(t + 8, e.phnum);
    wr16(t + 10, e.shentsize);
    wr16(t + 12, e.shnum);
    wr16(t + 14, e.shstrndx);
}

Phdr read_phdr(const uint8_t* p, bool is64) {
    Phdr h{};
    h.type = rd32(p);
    if (is64) {
        h.flags = rd32(p + 4);
        h.offset = rd64(p + 8);  h.vaddr = rd64(p + 16); h.paddr = rd64(p + 24);
        h.filesz = rd64(p + 32); h.memsz = rd64(p + 40); h.align = rd64(p + 48);
    } else {
        h.offset = rd32(p + 4);  h.vaddr = rd32(p + 8);  h.paddr = rd32(p + 12);
        h.filesz = rd32(p + 16); h.memsz = rd32(p + 20);
        h.flags = rd32(p + 24);  h.align = rd32(p + 28);
    }
    return h;
}

void write_phdr(uint8_t* p, bool is64, const Phdr& h) {
    wr32(p, h.type);
    if (is64) {
        wr32(p + 4, h.flags);
        wr64(p + 8, h.offset);  wr64(p + 16, h.vaddr); wr64(p + 24, h.paddr);
        wr64(p + 32, h.filesz); wr64(p + 40, h.memsz); wr64(p + 48, h.align);
    } else {
        wr32(p + 4, static_cast<uint32_t>(h.offset));
        wr32(p + 8, static_cast<uint32_t>(h.vaddr));
        wr32(p + 12, static_cast<uint32_t>(h.paddr));
        wr32(p + 16, static_cast<uint32_t>(h.filesz));
        wr32(p + 20, static_cast<uint32_t>(h.memsz));
        wr32(p + 24, h.flags);
        wr32(p + 28, static_cast<uint32_t>(h.align));
    }
}

Shdr read_shdr(const uint8_t* p, bool is64) {
    Shdr s{};
    s.name = rd32(p);
    s.type = rd32(p + 4);
    const std::size_t w = is64 ? 8 : 4;
    s.flags = rdw(p + 8, is64);
    s.addr = rdw(p + 8 + w, is64);
    s.offset = rdw(p + 8 + 2 * w, is64);
    s.size = rdw(p + 8 + 3 * w, is64);
    const uint8_t* t = p + 8 + 4 * w;
    s.link = rd32(t);
    s.info = rd32(t + 4);
    s.addralign = rdw(t + 8, is64);
    s.entsize = rdw(t + 8 + w, is64);
    return s;
}

void append_shdr(std::vector<uint8_t>& out, bool is64, const Shdr& s) {
    const std::size_t at = out.size();
    out.resize(at + shdr_size(is64), 0);
    uint8_t* p = out.data() + at;
    wr32(p, s.name);
    wr32(p + 4, s.type);
    const std::size_t w = is64 ? 8 : 4;
    wrw(p + 8, is64, s.flags);
    wrw(p + 8 + w, is64, s.addr);
    wrw(p + 8 + 2 * w, is64, s.offset);
    wrw(p + 8 + 3 * w, is64, s.size);
    uint8_t* t = p + 8 + 4 * w;
    wr32(t, s.link);
    wr32(t + 4, s.info);
    wrw(t + 8, is64, s.addralign);
    wrw(t + 8 + w, is64, s.entsize);
}

// One name out of the section-name table, bounded by the table and not by a NUL the file may not contain. False when it runs off the end: a table that does not end in a NUL is not one the specification allows. An offset past the end of the table names nothing, which is what an unnamed section has.
[[nodiscard]] bool read_name(const uint8_t* table, uint64_t size, uint64_t at, std::string& out) {
    out.clear();
    if (at >= size) return true;
    const uint8_t* const from = table + at;
    const void* const end = std::memchr(from, 0, static_cast<std::size_t>(size - at));
    if (!end) return false;
    out.assign(from, static_cast<const uint8_t*>(end));
    return true;
}

constexpr uint32_t PT_LOAD = 1, PT_DYNAMIC = 2, PT_INTERP = 3;
constexpr uint32_t PT_NOTE = 4, PT_PHDR = 6;
constexpr uint32_t PT_GNU_EH_FRAME = 0x6474E550;
// ARM keeps its unwind index in a segment of its own rather than behind PT_GNU_EH_FRAME, because the table it points at is not an .eh_frame_hdr.
constexpr uint32_t PT_ARM_EXIDX = 0x70000001;
constexpr uint32_t PF_X = 1, PF_R = 4;
constexpr uint32_t SHT_PROGBITS = 1, SHT_NOBITS = 8, SHT_RELA = 4, SHT_REL = 9;
// The two packed forms Android ships: RELR, under its final number and the one the NDK used before there was one, and the older APS2 stream.
constexpr uint32_t SHT_RELR = 19, SHT_ANDROID_RELR = 0x6FFFFF00;
constexpr uint32_t SHT_ANDROID_REL = 0x60000001, SHT_ANDROID_RELA = 0x60000002;
constexpr uint64_t SHF_ALLOC = 0x2, SHF_EXEC = 0x4;
// Section indices from here up are reserved, and an e_shnum that would reach them is written another way that nothing here writes.
constexpr std::size_t SHN_LORESERVE = 0xFF00;
constexpr uint64_t PAGE = 0x1000;

// An image may ask to be mapped on something coarser than a 4 KB page, and Android asks for 16 KB: a device with 16 KB pages refuses a library whose segments are only 4 KB congruent, which is the whole of that compatibility break.
//
// Capped at 64 KB, the largest page size any machine in use actually has. A linker that asks for 2 MB is asking for huge pages, which is a performance hint and not a mapping requirement, and honouring it would pad the output by up to 2 MB of nothing. Being congruent modulo 64 KB is congruent modulo every real page size below it.
constexpr uint64_t MAX_LOAD_ALIGN = 0x10000;   // 64 KB

uint64_t align_up(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }

[[nodiscard]] bool is_power_of_two(uint64_t v) { return v && (v & (v - 1)) == 0; }

constexpr const char* kNoRoomAbove = "the image is mapped up to the end of its address space, "
                                     "which leaves nowhere to put new code";

constexpr uint64_t DT_FLAGS_1 = 0x6FFFFFFB, DF_1_PIE = 0x08000000;

// DT_FLAGS_1 out of the dynamic table, or zero when there is none.
uint64_t dynamic_flags_1(const std::vector<uint8_t>& data, uint64_t offset, uint64_t size,
                         bool is64) {
    if (!span_fits(offset, size, data.size())) return 0;
    const std::size_t width = is64 ? 8 : 4;
    const uint8_t* const p = data.data() + static_cast<std::size_t>(offset);
    for (std::size_t at = 0; at + 2 * width <= size; at += 2 * width) {
        const uint64_t tag = rdw(p + at, is64);
        if (!tag) break;
        if (tag == DT_FLAGS_1) return rdw(p + at + width, is64);
    }
    return 0;
}

// Android's APS2 stream: a count and a first offset, then groups whose header says which of offset, info and addend the whole group shares, everything a signed LEB128. False when it does not read to the end as one.
//
// A group that shares all three spends no bytes on its entries, so ten bytes can ask for 2^62 of them. `most` is how many there could possibly be: each one relocates a word of its own, and the words are in the file.
template <class IsRelative, class PointsAt, class StoredAt>
bool collect_android_packed(const uint8_t* p, std::size_t size, uint64_t most, const IsRelative& is_relative,
                            const PointsAt& points_at, const StoredAt& stored_at) {
    if (size < 4 || std::memcmp(p, "APS2", 4) != 0) return false;
    std::size_t at = 4;
    bool good = true;
    const auto next = [&]() -> uint64_t {
        uint64_t value = 0;
        for (unsigned shift = 0; at < size && shift < 64; shift += 7) {
            const uint8_t byte = p[at++];
            value |= static_cast<uint64_t>(byte & 0x7F) << shift;
            if (byte & 0x80) continue;
            if ((byte & 0x40) && shift + 7 < 64) value |= ~uint64_t{0} << (shift + 7);
            return value;
        }
        good = false;
        return 0;
    };
    constexpr uint64_t kSameInfo = 1, kSameDelta = 2, kSameAddend = 4, kHasAddend = 8;
    uint64_t left = next(), offset = next(), addend = 0;
    if (left > most) return false;
    while (good && left) {
        const uint64_t count = next(), flags = next();
        if (!good || !count || count > left) return false;
        left -= count;
        const uint64_t delta = (flags & kSameDelta) ? next() : 0;
        uint64_t info = (flags & kSameInfo) ? next() : 0;
        if (!(flags & kHasAddend)) addend = 0;
        else if (flags & kSameAddend) addend += next();
        for (uint64_t i = 0; good && i < count; ++i) {
            offset += (flags & kSameDelta) ? delta : next();
            if (!(flags & kSameInfo)) info = next();
            if ((flags & kHasAddend) && !(flags & kSameAddend)) addend += next();
            if (!good || !is_relative(info)) continue;
            if (flags & kHasAddend) points_at(addend); else stored_at(offset);
        }
    }
    return good;
}

// Gives the appended region its PT_LOAD by moving the program header table into that region and adding the entry there, for an image with no PT_NOTE to spare. The reason, or "" when it worked.
//
// musl's toolchain and the BSD ones emit no PT_NOTE at all, and 17 runs over the measured corpus got as far as "Flattened 1755 function(s)" before finding they had nowhere to record where the result was mapped. Growing the table where it sits is not an option either: of 38 libraries checked, every one puts the first section's bytes at the byte after the table ends, so the slack is zero in all of them.
//
// The old table stays exactly where it was, byte for byte, and only e_phoff moves. Every address the image already mapped still holds what it held, which is the bargain the rest of this file keeps.
//
// Two entries go into the copy rather than one. The second is the PT_LOAD. The first is a PT_PHDR, added when the image has none, and it is what makes the move safe rather than a nicety: a loader given no PT_PHDR works the table's address out instead, and Android's takes the first PT_LOAD whose file offset is zero, reads e_phoff out of the ELF header mapped at its start, and adds the two -- an answer that is right only while the table's file offset equals its distance from that segment's address. Moving the table ends that equality. Android then checks the address it computed against the segments and rejects the library, which is better than reading the wrong bytes and no use to anyone either way. Every loader that finds a PT_PHDR takes it over the arithmetic: glibc reads p_vaddr and biases it, Android reads it and checks it falls in a segment, which the new one does. musl ignores PT_PHDR entirely and looks for e_phoff inside some PT_LOAD's file range, which the new segment covers.
//
// A shared library only. A program is mapped by the kernel, which builds AT_PHDR with the same arithmetic Android uses and, before 5.17, consults no PT_PHDR while doing it, so no entry written here could correct it.
std::string move_phdrs(std::vector<uint8_t>& out, Ehdr& eh, bool elf64, uint64_t append_offset,
                       uint64_t append_vaddr, uint64_t load_align, uint64_t top) {
    bool stated = false;
    for (uint16_t i = 0; i < eh.phnum && !stated; ++i)
        stated = read_phdr(out.data() + eh.phoff + static_cast<uint64_t>(i) * eh.phentsize,
                           elf64).type == PT_PHDR;

    const uint16_t added = stated ? 1 : 2;
    if (eh.phnum > 0xFFFFu - added)
        return "the image has as many program headers as the header can count, so none can be added";

    const uint16_t phnum = static_cast<uint16_t>(eh.phnum + added);
    const uint64_t table_off = align_up(out.size(), 16);
    const uint64_t table_bytes = static_cast<uint64_t>(phnum) * eh.phentsize;
    // The whole region, the copy of the table at the top of it included: that is what the new segment has to map.
    const uint64_t region = table_off + table_bytes - append_offset;
    if (!span_fits(append_vaddr, region, top)) return kNoRoomAbove;

    const uint64_t old_at = eh.phoff;
    const uint64_t old_bytes = static_cast<uint64_t>(eh.phnum) * eh.phentsize;
    // An entry going in front of the ones already there, when there was no PT_PHDR: the specification has it precede every loadable segment, and a loader that reads the table in order finds it before it needs it.
    const uint64_t lead = stated ? 0 : eh.phentsize;
    out.resize(static_cast<std::size_t>(table_off + table_bytes), 0);
    std::memcpy(out.data() + table_off + lead, out.data() + old_at,
                static_cast<std::size_t>(old_bytes));

    // Both bases are rounded to the image's own page size and are therefore congruent modulo it; the same distance added to each keeps them congruent, which is what mmap asks.
    const uint64_t table_vaddr = append_vaddr + (table_off - append_offset);
    Phdr self{};
    self.type = PT_PHDR;
    self.flags = PF_R;
    self.offset = table_off;
    self.vaddr = self.paddr = table_vaddr;
    self.filesz = self.memsz = table_bytes;
    self.align = elf64 ? 8 : 4;
    uint64_t self_at = table_off;                  // index 0, where a newly added one goes
    if (stated)
        for (uint16_t i = 0; i < phnum; ++i) {
            const uint64_t at = table_off + static_cast<uint64_t>(i) * eh.phentsize;
            if (read_phdr(out.data() + at, elf64).type == PT_PHDR) { self_at = at; break; }
        }
    write_phdr(out.data() + self_at, elf64, self);

    Phdr load{};
    load.type = PT_LOAD;
    load.flags = PF_R | PF_X;
    load.offset = append_offset;
    load.vaddr = load.paddr = append_vaddr;
    load.filesz = load.memsz = region;
    load.align = load_align;
    // Last, so the loadable segments are still in ascending address order: this one is above everything the image maps.
    write_phdr(out.data() + table_off + static_cast<uint64_t>(phnum - 1) * eh.phentsize, elf64, load);

    eh.phoff = table_off;
    eh.phnum = phnum;
    return "";
}

} // namespace

ElfWriter::ElfWriter(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) { error_ = "cannot open " + path; return; }
    data_.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    ok_ = parse();
}

bool ElfWriter::parse() {
    if (data_.size() < kEhdr32) { error_ = "shorter than an ELF header"; return false; }
    if (!(data_[0] == 0x7F && data_[1] == 'E' && data_[2] == 'L' && data_[3] == 'F')) {
        error_ = "not an ELF image";
        return false;
    }
    if (data_[4] != 1 && data_[4] != 2) { error_ = "neither ELF32 nor ELF64"; return false; }
    elf64_ = data_[4] == 2;
    // EI_DATA. Everything below reads multi-byte fields little-endian, so a big-endian image is recorded here and refused by the engine that would have read it wrong.
    little_endian_ = data_[5] == 1;
    type_ = rd16(data_.data() + 16);
    if (data_[5] != 1) { error_ = "big-endian ELF, which no engine here reads"; return false; }
    if (data_.size() < ehdr_size(elf64_)) { error_ = "shorter than an ELF header"; return false; }
    const Ehdr eh = read_ehdr(data_.data(), elf64_);
    entry_ = eh.entry;
    machine_ = eh.machine;
    shstrndx_ = eh.shstrndx;

    if (eh.phoff == 0 || eh.phnum == 0) { error_ = "no program headers"; return false; }
    if (eh.phentsize < phdr_size(elf64_)) { error_ = "program headers too small"; return false; }
    if (!table_fits(eh.phoff, eh.phnum, eh.phentsize, data_.size())) {
        error_ = "program headers run past the end of the file";
        return false;
    }
    phoff_ = eh.phoff;
    ph_bytes_ = static_cast<uint64_t>(eh.phnum) * eh.phentsize;
    bool says_pie = false, notes = false;
    Phdr top{};
    uint64_t loaded_below = 0;              // where in the file the segments under that one end
    for (uint16_t i = 0; i < eh.phnum; ++i) {
        const Phdr ph = read_phdr(
            data_.data() + eh.phoff + static_cast<uint64_t>(i) * eh.phentsize, elf64_);
        if (ph.type == PT_GNU_EH_FRAME) {
            has_eh_frame_hdr_ = true;
            eh_frame_hdr_vaddr_ = ph.vaddr;
        }
        if (ph.type == PT_INTERP) interpreter_ = true;
        if (ph.type == PT_NOTE) notes = true;
        if (ph.type == PT_DYNAMIC) {
            dynamic_ = true;
            says_pie = dynamic_flags_1(data_, ph.offset, ph.filesz, elf64_) & DF_1_PIE;
        }
        if (ph.type == PT_ARM_EXIDX) {
            arm_exidx_vaddr_ = ph.vaddr;
            arm_exidx_size_ = ph.memsz;
        }
        if (ph.type != PT_LOAD) continue;
        if (!span_fits(ph.vaddr, ph.memsz, top_address())) {
            error_ = "a segment runs past the end of the address space";
            return false;
        }
        if (ph.vaddr + ph.memsz > max_vaddr_) {
            loaded_below = std::max(loaded_below, top.offset + top.filesz);
            max_vaddr_ = ph.vaddr + ph.memsz;
            top = ph;
            top_load_ = i;
        } else {
            loaded_below = std::max(loaded_below, ph.offset + ph.filesz);
        }
        if (is_power_of_two(ph.align) && ph.align <= MAX_LOAD_ALIGN)
            load_align_ = std::max(load_align_, ph.align);
    }
    if (load_align_ < PAGE) load_align_ = PAGE;
    // New code goes above everything the image maps, on the next boundary but one. How much of it there is comes later, and save() asks again.
    if (!span_fits(max_vaddr_, 3 * load_align_, top_address())) { error_ = kNoRoomAbove; return false; }
    constexpr uint16_t ET_EXEC = 2;
    static_ = !interpreter_ && (dynamic_ ? says_pie : type_ == ET_EXEC);
    // A linker puts what can be written on top, so code there, behind everything else in the file as well, is what this added.
    if (!notes && !can_move_phdrs() && loaded_below && top.offset >= loaded_below && top.flags == (PF_R | PF_X) && top.filesz == top.memsz && span_fits(top.offset, top.filesz, data_.size())) {
        stretch_ = true;
        append_offset_ = align_up(data_.size(), load_align_);
        append_vaddr_ = top.vaddr + (append_offset_ - top.offset);
    }

    if (eh.shoff == 0 || eh.shnum == 0) { error_ = "no section headers"; return false; }
    if (!table_fits(eh.shoff, eh.shnum, eh.shentsize, data_.size()) || eh.shentsize < shdr_size(elf64_)) {
        error_ = "section headers run past the end of the file";
        return false;
    }
    // Zero is a legal way to say there are no names, and section zero is where save() would then write the ones it adds.
    if (eh.shstrndx == 0 || eh.shstrndx >= eh.shnum) { error_ = "bad section-name index"; return false; }
    const Shdr strtab = read_shdr(
        data_.data() + eh.shoff + static_cast<uint64_t>(eh.shstrndx) * eh.shentsize, elf64_);
    if (!span_fits(strtab.offset, strtab.size, data_.size())) { error_ = "section names outside the file"; return false; }

    uint64_t names_left = data_.size();
    for (uint16_t i = 0; i < eh.shnum; ++i) {
        const Shdr sh = read_shdr(
            data_.data() + eh.shoff + static_cast<uint64_t>(i) * eh.shentsize, elf64_);
        SectionRec r;
        if (!read_name(data_.data() + strtab.offset, strtab.size, sh.name, r.name)) {
            error_ = "a section name runs past the end of the name table";
            return false;
        }
        // Every section may name the same long string, and each one is copied.
        if (r.name.size() > names_left) { error_ = "the section names are longer than the file holding them"; return false; }
        names_left -= r.name.size();
        r.type = sh.type; r.flags = sh.flags; r.addr = sh.addr; r.offset = sh.offset;
        r.size = sh.size; r.link = sh.link; r.info = sh.info;
        r.addralign = sh.addralign; r.entsize = sh.entsize;
        sections_.push_back(std::move(r));
    }
    for (const SectionRec& s : sections_) {
        if (!s.addr || !s.size) continue;
        if (!span_fits(s.addr, s.size, top_address())) {
            error_ = "a section runs past the end of the address space";
            return false;
        }
        if (!s.nobits()) mapped_.add(s.addr, s.size, s.offset);
        occupied_.emplace_back(s.addr, s.addr + s.size - 1);
    }
    if (!mapped_.settle(data_.size())) { error_ = kSectionsOverlap; return false; }
    std::sort(occupied_.begin(), occupied_.end());
    std::size_t kept = 0;
    for (const auto& [first, last] : occupied_) {
        if (kept && first <= occupied_[kept - 1].second) occupied_[kept - 1].second = std::max(occupied_[kept - 1].second, last);
        else occupied_[kept++] = {first, last};
    }
    occupied_.resize(kept);
    resolve_primary_code();
    collect_pointers();
    return true;
}

void ElfWriter::resolve_primary_code() {
    for (std::size_t i = 0; i < sections_.size(); ++i) {
        const SectionRec& s = sections_[i];
        if (!s.addr || s.nobits()) continue;
        if (entry_ && span_inside(entry_, 1, s.addr, s.size)) { primary_ = i; return; }
    }
    for (std::size_t i = 0; i < sections_.size(); ++i) {
        const SectionRec& s = sections_[i];
        if (s.name == ".text" && s.addr && !s.nobits() && (s.flags & SHF_EXEC)) {
            primary_ = i;
            return;
        }
    }
}

bool ElfWriter::file_offset_of(uint64_t vaddr, uint64_t size, uint64_t& out) const {
    return mapped_.offset_of(vaddr, size, out);
}

std::string ElfWriter::free_name(const std::string& name) const {
    const auto taken = [this](const std::string& want) {
        return std::any_of(sections_.begin(), sections_.end(), [&](const SectionRec& s) { return s.name == want; });
    };
    std::string candidate = name;
    for (unsigned n = 1; taken(candidate); ++n)
        candidate = name + "." + std::to_string(n);
    return candidate;
}

uint64_t ElfWriter::add_section(const std::string& name,
                               const std::vector<uint8_t>& content, bool executable) {
    if (!ok_ || content.empty()) return 0;
    if (append_vaddr_ == 0) {
        // The appended region starts on a page boundary in the file, and at a page-aligned address past everything the image already maps, so the two are congruent modulo the page size -- which is what mmap needs. The page size is the image's own: rounding both to it leaves both at zero modulo it, so the congruence holds whatever it turns out to be.
        append_offset_ = align_up(data_.size(), load_align_);
        append_vaddr_ = align_up(max_vaddr_ + load_align_, load_align_);
    }
    const uint64_t off_in_region = align_up(appended_.size(), 16);
    appended_.resize(off_in_region);
    appended_.insert(appended_.end(), content.begin(), content.end());

    SectionRec r;
    r.name = free_name(name);
    r.type = SHT_PROGBITS;
    r.flags = executable ? (SHF_ALLOC | SHF_EXEC) : SHF_ALLOC;
    r.addr = append_vaddr_ + off_in_region;
    r.offset = append_offset_ + off_in_region;
    r.size = content.size();
    r.addralign = 16;
    // Above everything already there, so the list stays in order.
    occupied_.emplace_back(r.addr, r.addr + r.size - 1);
    sections_.push_back(std::move(r));
    return append_vaddr_ + off_in_region;
}

uint64_t ElfWriter::next_section_vaddr(uint64_t align) const {
    const uint64_t base = append_vaddr_ ? append_vaddr_
                                       : align_up(max_vaddr_ + load_align_, load_align_);
    return base + align_up(appended_.size(), align);
}

bool ElfWriter::patch(uint64_t vaddr, const std::vector<uint8_t>& bytes) {
    if (!ok_ || bytes.empty()) return false;
    uint64_t off = 0;
    if (!file_offset_of(vaddr, bytes.size(), off)) return false;
    const auto touches = [&](uint64_t from, uint64_t size) { return off < from + size && from < off + bytes.size(); };
    if (touches(0, ehdr_size(elf64_)) || touches(phoff_, ph_bytes_)) return false;
    std::memcpy(data_.data() + off, bytes.data(), bytes.size());
    return true;
}

bool ElfWriter::in_primary_code(uint64_t vaddr, uint64_t size) const {
    if (primary_ == kNoSection) return false;
    const SectionRec& s = sections_[primary_];
    return span_inside(vaddr, size, s.addr, s.size);
}

bool ElfWriter::primary_code(uint64_t& addr, std::vector<uint8_t>& bytes) const {
    if (primary_ == kNoSection) return false;
    const SectionRec& s = sections_[primary_];
    if (!span_fits(s.offset, s.size, data_.size())) return false;
    addr = s.addr;
    bytes.assign(data_.begin() + static_cast<std::ptrdiff_t>(s.offset),
                 data_.begin() + static_cast<std::ptrdiff_t>(s.offset + s.size));
    return true;
}

bool ElfWriter::is_mapped(uint64_t vaddr) const {
    const auto after = std::upper_bound(occupied_.begin(), occupied_.end(), vaddr,
                                        [](uint64_t v, const auto& span) { return v < span.first; });
    return after != occupied_.begin() && vaddr <= (after - 1)->second;
}

std::vector<uint8_t> ElfWriter::read(uint64_t vaddr, uint64_t size) const {
    uint64_t off = 0;
    if (!file_offset_of(vaddr, size, off)) return {};
    return std::vector<uint8_t>(data_.begin() + static_cast<std::ptrdiff_t>(off),
                                data_.begin() + static_cast<std::ptrdiff_t>(off + size));
}

bool ElfWriter::retarget_eh_frame_hdr(uint64_t vaddr) {
    if (!has_eh_frame_hdr_) return false;
    new_eh_frame_hdr_ = vaddr;
    return true;
}

bool ElfWriter::save(const std::string& path) {
    if (!ok_) return false;
    if (!appended_.empty() && !span_fits(append_vaddr_, appended_.size(), top_address())) {
        error_ = kNoRoomAbove;
        return false;
    }
    if (sections_.size() >= SHN_LORESERVE) {
        error_ = "the image has as many sections as a section table can count, so none can be added";
        return false;
    }

    std::vector<uint8_t> out = data_;
    Ehdr eh = read_ehdr(out.data(), elf64_);

    if (!appended_.empty()) {
        out.resize(append_offset_, 0);
        out.insert(out.end(), appended_.begin(), appended_.end());

        // One PT_NOTE becomes the PT_LOAD that maps all of it. Nothing moves; a single program header changes meaning. The note sections stay where they are, so a reader of the file still finds the build id.
        bool converted = false;
        for (uint16_t i = 0; i < eh.phnum && !converted; ++i) {
            const uint64_t at = eh.phoff + static_cast<uint64_t>(i) * eh.phentsize;
            Phdr ph = read_phdr(out.data() + at, elf64_);
            if (ph.type != PT_NOTE) continue;
            ph.type = PT_LOAD;
            ph.flags = PF_R | PF_X;
            ph.offset = append_offset_;
            ph.vaddr = ph.paddr = append_vaddr_;
            ph.filesz = ph.memsz = appended_.size();
            ph.align = load_align_;
            write_phdr(out.data() + at, elf64_, ph);
            converted = true;
        }
        if (stretch_) {
            const uint64_t at = eh.phoff + static_cast<uint64_t>(top_load_) * eh.phentsize;
            Phdr ph = read_phdr(out.data() + at, elf64_);
            ph.filesz = ph.memsz = out.size() - ph.offset;
            write_phdr(out.data() + at, elf64_, ph);
        } else if (!converted) {
            // No note segment to spend, so the table itself moves and grows. See move_phdrs for why nothing the kernel maps can be told where its table went.
            if (!can_move_phdrs()) {
                error_ = "no PT_NOTE to convert, and this is a program rather than a library: "
                         "the kernel works out where the program header table is from its file "
                         "offset alone, so a table moved anywhere else would be read at the "
                         "wrong address";
                return false;
            }
            const std::string why = move_phdrs(out, eh, elf64_, append_offset_, append_vaddr_,
                                               load_align_, top_address());
            if (!why.empty()) { error_ = why; return false; }
        }
    }

    if (new_eh_frame_hdr_) {
        bool done = false;
        for (uint16_t i = 0; i < eh.phnum && !done; ++i) {
            const uint64_t at = eh.phoff + static_cast<uint64_t>(i) * eh.phentsize;
            Phdr ph = read_phdr(out.data() + at, elf64_);
            if (ph.type != PT_GNU_EH_FRAME) continue;
            for (const SectionRec& s : sections_) {
                if (s.addr == new_eh_frame_hdr_) {
                    ph.offset = s.offset;
                    ph.vaddr = ph.paddr = s.addr;
                    ph.filesz = ph.memsz = s.size;
                    break;
                }
            }
            write_phdr(out.data() + at, elf64_, ph);
            done = true;
        }
    }

    // The same move for ARM's index. A moved body's entry has to be found by the unwinder at its new address, and the unwinder reaches the table only through this segment.
    if (new_arm_exidx_size_) {
        // The section list, not file_offset_of: that helper bounds its answer by the size of the file as it was read, and the rebuilt table lives in the appended region, which is past the end of it. Asking it here returned false for every address in the new region, the loop broke, and PT_ARM_EXIDX went on pointing at the original table -- a library whose moved bodies were described by an index nothing read. retarget_eh_frame_hdr looks the section up this way for the same reason.
        bool done = false;
        for (uint16_t i = 0; i < eh.phnum && !done; ++i) {
            const uint64_t at = eh.phoff + static_cast<uint64_t>(i) * eh.phentsize;
            Phdr ph = read_phdr(out.data() + at, elf64_);
            if (ph.type != PT_ARM_EXIDX) continue;
            for (const SectionRec& s : sections_) {
                if (s.addr != new_arm_exidx_vaddr_) continue;
                ph.offset = s.offset;
                ph.vaddr = ph.paddr = s.addr;
                ph.filesz = ph.memsz = s.size;
                write_phdr(out.data() + at, elf64_, ph);
                done = true;
                break;
            }
        }
        if (!done) {
            error_ = "the rebuilt .ARM.exidx could not be pointed at: PT_ARM_EXIDX "
                     "still names the old table, and the moved bodies would be "
                     "described by an index nothing reads";
            return false;
        }
    }

    // .shstrtab and the section header table are not allocated at run time, so rewriting them at the end of the file changes no address.
    std::vector<uint8_t> shstr;
    shstr.push_back(0);
    std::vector<uint32_t> name_off;
    for (const SectionRec& s : sections_) {
        if (s.name.empty()) { name_off.push_back(0); continue; }
        name_off.push_back(static_cast<uint32_t>(shstr.size()));
        shstr.insert(shstr.end(), s.name.begin(), s.name.end());
        shstr.push_back(0);
    }
    const uint64_t shstr_off = align_up(out.size(), 8);
    out.resize(shstr_off, 0);
    out.insert(out.end(), shstr.begin(), shstr.end());

    const uint64_t sht_off = align_up(out.size(), 8);
    out.resize(sht_off, 0);
    for (std::size_t i = 0; i < sections_.size(); ++i) {
        const SectionRec& s = sections_[i];
        Shdr sh{};
        sh.name = name_off[i];
        sh.type = s.type; sh.flags = s.flags; sh.addr = s.addr;
        sh.offset = (i == shstrndx_) ? shstr_off : s.offset;
        sh.size = (i == shstrndx_) ? shstr.size() : s.size;
        sh.link = s.link; sh.info = s.info;
        sh.addralign = s.addralign; sh.entsize = s.entsize;
        append_shdr(out, elf64_, sh);
    }

    eh.shoff = sht_off;
    eh.shnum = static_cast<uint16_t>(sections_.size());
    eh.shentsize = static_cast<uint16_t>(shdr_size(elf64_));
    write_ehdr(out.data(), elf64_, eh);

    std::ofstream o(path, std::ios::binary | std::ios::trunc);
    if (!o) { error_ = "cannot write " + path; return false; }
    o.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size()));
    return o.good();
}

bool ElfWriter::relative_pointer_inside(uint64_t lo, uint64_t hi) const {
    // Something here could not be read, so nothing can be said about what points where. The caller treats a true as "do not move this body", which is the safe answer.
    if (!pointers_known_) return true;
    // Strictly inside: the first byte is the function itself, and a pointer to it is ordinary -- a vtable slot, an &f taken. A pointer into the middle is a table of labels.
    const auto it = std::upper_bound(pointers_.begin(), pointers_.end(), lo);
    return it != pointers_.end() && *it < hi;
}

void ElfWriter::collect_pointers() {
    // Every address a relocation makes the loader write down without naming a symbol, read once. It used to be read again for every body asked about, which on a library with tens of thousands of both was most of the run.
    //
    // The number differs per machine and nothing else does. Getting it wrong does not fail: it matches no relocation, the scan reports that nothing points into the body, and a jump table in .data.rel.ro keeps pointing at bytes that have been overwritten with a trampoline.
    constexpr uint32_t R_X86_64_RELATIVE = 8, R_AARCH64_RELATIVE = 1027, R_ARM_RELATIVE = 23,
                       R_386_RELATIVE = 8, R_MIPS_REL32 = 3;
    // R_MIPS_REL32 is also what the loader uses for an ordinary symbol reference, so a hit there is read exactly as it is elsewhere.
    uint32_t relative = 0;
    if (machine_ == EM_AARCH64) relative = R_AARCH64_RELATIVE;
    else if (machine_ == EM_X86_64) relative = R_X86_64_RELATIVE;
    else if (machine_ == EM_ARM) relative = R_ARM_RELATIVE;
    else if (machine_ == EM_386) relative = R_386_RELATIVE;
    else if (machine_ == EM_MIPS) relative = R_MIPS_REL32;
    else return;                      // pointers_known_ stays false
    pointers_known_ = true;

    const std::size_t width = elf64_ ? 8 : 4;
    const auto is_relative = [&](uint64_t info) {
        // MIPS64 packs r_info unlike anything else: the symbol index is the low four bytes and the relocation is three one-byte types above it, applied in order, with the first of them in the highest byte. Reading the low byte, which is what every other 64-bit machine here wants, finds 0 on every entry.
        if (machine_ == EM_MIPS && elf64_) return ((info >> 56) & 0xFF) == relative;
        return (elf64_ ? (info & 0xFFFFFFFFu) : (info & 0xFFu)) == relative;
    };
    const auto points_at = [&](uint64_t target) {
        // One per word of the file is as many as there can be. RELR asks for sixty-three with every eight bytes, and nothing stops it asking for the same sixty-three again.
        if (stored_.size() >= data_.size() / width) { pointers_known_ = false; return; }
        stored_.push_back(target);
    };
    // REL and RELR have no addend: the value the loader will bias is already sitting at the place the relocation names.
    const auto stored_at = [&](uint64_t where) {
        uint64_t slot = 0;
        if (file_offset_of(where, width, slot))
            points_at(rdw(data_.data() + static_cast<std::size_t>(slot), elf64_));
    };

    uint64_t unread = data_.size();
    for (const SectionRec& s : sections_) {
        if (s.nobits()) continue;
        if (!span_fits(s.offset, s.size, data_.size())) continue;
        const bool holds_relocations = s.type == SHT_REL || s.type == SHT_RELA || s.type == SHT_RELR ||
                                       s.type == SHT_ANDROID_RELR || s.type == SHT_ANDROID_REL ||
                                       s.type == SHT_ANDROID_RELA;
        if (!holds_relocations) continue;
        // Any number of headers can name the same bytes, and reading them once for each is work the size of the file says nothing about.
        if (s.size > unread) { pointers_known_ = false; break; }
        unread -= s.size;
        const uint8_t* const base = data_.data() + static_cast<std::size_t>(s.offset);
        const std::size_t size = static_cast<std::size_t>(s.size);

        if (s.type == SHT_REL || s.type == SHT_RELA) {
            // The size is the file's, not this compiler's: an entsize that disagrees means these are not the entries this reads.
            const std::size_t entry = width * (s.type == SHT_RELA ? 3 : 2);
            if (s.entsize != entry) continue;
            for (std::size_t at = 0; at + entry <= size; at += entry) {
                if (!is_relative(rdw(base + at + width, elf64_))) continue;
                if (s.type == SHT_RELA) points_at(rdw(base + at + 2 * width, elf64_));
                else stored_at(rdw(base + at, elf64_));
            }
        } else if (s.type == SHT_RELR || s.type == SHT_ANDROID_RELR) {
            // Relative relocations and nothing else, packed. An even word is an address to relocate; an odd one is a bitmap over the words that follow the last address, one bit each above the marker.
            uint64_t next = 0;
            for (std::size_t at = 0; at + width <= size; at += width) {
                const uint64_t word = rdw(base + at, elf64_);
                if (!(word & 1)) {
                    stored_at(word);
                    next = word + width;
                    continue;
                }
                for (std::size_t bit = 1; bit < width * 8; ++bit)
                    if ((word >> bit) & 1) stored_at(next + (bit - 1) * width);
                next += (width * 8 - 1) * width;
            }
        } else if (s.type == SHT_ANDROID_REL || s.type == SHT_ANDROID_RELA) {
            if (!collect_android_packed(base, size, data_.size() / width, is_relative, points_at, stored_at))
                pointers_known_ = false;
        }
    }
    const auto in_order = [](std::vector<uint64_t>& v) {
        std::sort(v.begin(), v.end());
        v.erase(std::unique(v.begin(), v.end()), v.end());
    };
    in_order(stored_);
    // Bit 0 of a pointer to ARM code says which instruction set it is entered in and is no part of the address. Left in, every pointer to a Thumb function reads as a pointer one byte inside it, and every function with its address taken was refused as holding a label table.
    pointers_ = stored_;
    if (machine_ == EM_ARM) {
        for (uint64_t& at : pointers_) at &= ~uint64_t{1};
        in_order(pointers_);
    }
}

bool ElfWriter::retarget_arm_exidx(uint64_t vaddr, uint64_t size) {
    if (!arm_exidx_size_) return false;
    new_arm_exidx_vaddr_ = vaddr;
    new_arm_exidx_size_ = size;
    return true;
}

} // namespace ObfuGuard

// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_writer.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>

namespace ObfuGuard {
namespace {

#pragma pack(push, 1)
struct Ehdr {
    uint8_t ident[16];
    uint16_t type, machine;
    uint32_t version;
    uint64_t entry, phoff, shoff;
    uint32_t flags;
    uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
};
struct Phdr {
    uint32_t type, flags;
    uint64_t offset, vaddr, paddr, filesz, memsz, align;
};
struct Shdr {
    uint32_t name, type;
    uint64_t flags, addr, offset, size;
    uint32_t link, info;
    uint64_t addralign, entsize;
};
#pragma pack(pop)

constexpr uint32_t PT_LOAD = 1;
constexpr uint32_t PT_NOTE = 4;
constexpr uint32_t PT_GNU_EH_FRAME = 0x6474E550;
constexpr uint32_t PF_X = 1, PF_R = 4;
constexpr uint32_t SHT_PROGBITS = 1, SHT_NOBITS = 8, SHT_RELA = 4;
constexpr uint64_t SHF_ALLOC = 0x2, SHF_EXEC = 0x4;
constexpr uint64_t PAGE = 0x1000;

// An image may ask to be mapped on something coarser than a 4 KB page, and
// Android asks for 16 KB: a device with 16 KB pages refuses a library whose
// segments are only 4 KB congruent, which is the whole of that compatibility
// break.
//
// Capped at 64 KB, the largest page size any machine in use actually has. A
// linker that asks for 2 MB is asking for huge pages, which is a performance
// hint and not a mapping requirement, and honouring it would pad the output
// by up to 2 MB of nothing. Being congruent modulo 64 KB is congruent modulo
// every real page size below it.
constexpr uint64_t MAX_LOAD_ALIGN = 0x10000;   // 64 KB

uint64_t align_up(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }

[[nodiscard]] bool is_power_of_two(uint64_t v) { return v && (v & (v - 1)) == 0; }

} // namespace

ElfWriter::ElfWriter(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) { error_ = "cannot open " + path; return; }
    data_.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    ok_ = parse();
}

bool ElfWriter::parse() {
    if (data_.size() < sizeof(Ehdr)) { error_ = "shorter than an ELF header"; return false; }
    Ehdr eh{};
    std::memcpy(&eh, data_.data(), sizeof(eh));
    if (!(eh.ident[0] == 0x7F && eh.ident[1] == 'E' && eh.ident[2] == 'L' &&
          eh.ident[3] == 'F' && eh.ident[4] == 2)) {
        error_ = "not an ELF64 image";
        return false;
    }
    entry_ = eh.entry;
    machine_ = eh.machine;
    shstrndx_ = eh.shstrndx;

    if (eh.phoff == 0 || eh.phnum == 0) { error_ = "no program headers"; return false; }
    if (eh.phoff + static_cast<uint64_t>(eh.phnum) * eh.phentsize > data_.size()) {
        error_ = "program headers run past the end of the file";
        return false;
    }
    for (uint16_t i = 0; i < eh.phnum; ++i) {
        Phdr ph{};
        std::memcpy(&ph, data_.data() + eh.phoff + static_cast<uint64_t>(i) * eh.phentsize, sizeof(ph));
        if (ph.type == PT_GNU_EH_FRAME) has_eh_frame_hdr_ = true;
        if (ph.type != PT_LOAD) continue;
        max_vaddr_ = std::max(max_vaddr_, ph.vaddr + ph.memsz);
        if (is_power_of_two(ph.align) && ph.align <= MAX_LOAD_ALIGN)
            load_align_ = std::max(load_align_, ph.align);
    }
    if (load_align_ < PAGE) load_align_ = PAGE;

    if (eh.shoff == 0 || eh.shnum == 0) { error_ = "no section headers"; return false; }
    const uint64_t sh_end = eh.shoff + static_cast<uint64_t>(eh.shnum) * eh.shentsize;
    if (sh_end > data_.size() || eh.shentsize < sizeof(Shdr)) {
        error_ = "section headers run past the end of the file";
        return false;
    }
    if (eh.shstrndx >= eh.shnum) { error_ = "bad section-name index"; return false; }
    Shdr strtab{};
    std::memcpy(&strtab, data_.data() + eh.shoff + static_cast<uint64_t>(eh.shstrndx) * eh.shentsize,
                sizeof(strtab));
    if (strtab.offset + strtab.size > data_.size()) { error_ = "section names outside the file"; return false; }

    for (uint16_t i = 0; i < eh.shnum; ++i) {
        Shdr sh{};
        std::memcpy(&sh, data_.data() + eh.shoff + static_cast<uint64_t>(i) * eh.shentsize, sizeof(sh));
        SectionRec r;
        if (sh.name < strtab.size)
            r.name = reinterpret_cast<const char*>(data_.data() + strtab.offset + sh.name);
        r.type = sh.type; r.flags = sh.flags; r.addr = sh.addr; r.offset = sh.offset;
        r.size = sh.size; r.link = sh.link; r.info = sh.info;
        r.addralign = sh.addralign; r.entsize = sh.entsize;
        sections_.push_back(std::move(r));
    }
    resolve_primary_code();
    return true;
}

void ElfWriter::resolve_primary_code() {
    for (std::size_t i = 0; i < sections_.size(); ++i) {
        const SectionRec& s = sections_[i];
        if (!s.addr || s.nobits()) continue;
        if (entry_ && entry_ >= s.addr && entry_ < s.addr + s.size) { primary_ = i; return; }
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
    for (const SectionRec& s : sections_) {
        if (!s.addr || s.type == SHT_NOBITS) continue;
        if (vaddr >= s.addr && vaddr + size <= s.addr + s.size) {
            out = s.offset + (vaddr - s.addr);
            return out + size <= data_.size();
        }
    }
    return false;
}

uint64_t ElfWriter::add_section(const std::string& name,
                               const std::vector<uint8_t>& content, bool executable) {
    if (!ok_ || content.empty()) return 0;
    if (append_vaddr_ == 0) {
        // The appended region starts on a page boundary in the file, and at a
        // page-aligned address past everything the image already maps, so the
        // two are congruent modulo the page size -- which is what mmap needs.
        // The page size is the image's own: rounding both to it leaves both at
        // zero modulo it, so the congruence holds whatever it turns out to be.
        append_offset_ = align_up(data_.size(), load_align_);
        append_vaddr_ = align_up(max_vaddr_ + load_align_, load_align_);
    }
    const uint64_t off_in_region = align_up(appended_.size(), 16);
    appended_.resize(off_in_region);
    appended_.insert(appended_.end(), content.begin(), content.end());

    SectionRec r;
    r.name = name;
    r.type = SHT_PROGBITS;
    r.flags = executable ? (SHF_ALLOC | SHF_EXEC) : SHF_ALLOC;
    r.addr = append_vaddr_ + off_in_region;
    r.offset = append_offset_ + off_in_region;
    r.size = content.size();
    r.addralign = 16;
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
    std::memcpy(data_.data() + off, bytes.data(), bytes.size());
    return true;
}

bool ElfWriter::in_primary_code(uint64_t vaddr, uint64_t size) const {
    if (primary_ == kNoSection) return false;
    const SectionRec& s = sections_[primary_];
    return vaddr >= s.addr && vaddr + size <= s.addr + s.size;
}

bool ElfWriter::primary_code(uint64_t& addr, std::vector<uint8_t>& bytes) const {
    if (primary_ == kNoSection) return false;
    const SectionRec& s = sections_[primary_];
    if (s.offset + s.size > data_.size()) return false;
    addr = s.addr;
    bytes.assign(data_.begin() + static_cast<std::ptrdiff_t>(s.offset),
                 data_.begin() + static_cast<std::ptrdiff_t>(s.offset + s.size));
    return true;
}

bool ElfWriter::is_mapped(uint64_t vaddr) const {
    for (const SectionRec& s : sections_)
        if (s.addr && vaddr >= s.addr && vaddr < s.addr + s.size) return true;
    return false;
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

    std::vector<uint8_t> out = data_;
    Ehdr eh{};
    std::memcpy(&eh, out.data(), sizeof(eh));

    if (!appended_.empty()) {
        out.resize(append_offset_, 0);
        out.insert(out.end(), appended_.begin(), appended_.end());

        // One PT_NOTE becomes the PT_LOAD that maps all of it. Nothing moves;
        // a single program header changes meaning. The note sections stay
        // where they are, so a reader of the file still finds the build id.
        bool converted = false;
        for (uint16_t i = 0; i < eh.phnum && !converted; ++i) {
            const uint64_t at = eh.phoff + static_cast<uint64_t>(i) * eh.phentsize;
            Phdr ph{};
            std::memcpy(&ph, out.data() + at, sizeof(ph));
            if (ph.type != PT_NOTE) continue;
            ph.type = PT_LOAD;
            ph.flags = PF_R | PF_X;
            ph.offset = append_offset_;
            ph.vaddr = ph.paddr = append_vaddr_;
            ph.filesz = ph.memsz = appended_.size();
            ph.align = load_align_;
            std::memcpy(out.data() + at, &ph, sizeof(ph));
            converted = true;
        }
        if (!converted) {
            error_ = "no PT_NOTE to convert: this image has no spare program header, "
                     "and growing the table would move mapped bytes";
            return false;
        }
    }

    if (new_eh_frame_hdr_) {
        bool done = false;
        for (uint16_t i = 0; i < eh.phnum && !done; ++i) {
            const uint64_t at = eh.phoff + static_cast<uint64_t>(i) * eh.phentsize;
            Phdr ph{};
            std::memcpy(&ph, out.data() + at, sizeof(ph));
            if (ph.type != PT_GNU_EH_FRAME) continue;
            for (const SectionRec& s : sections_) {
                if (s.addr == new_eh_frame_hdr_) {
                    ph.offset = s.offset;
                    ph.vaddr = ph.paddr = s.addr;
                    ph.filesz = ph.memsz = s.size;
                    break;
                }
            }
            std::memcpy(out.data() + at, &ph, sizeof(ph));
            done = true;
        }
    }

    // .shstrtab and the section header table are not allocated at run time, so
    // rewriting them at the end of the file changes no address.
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
        // Copied through a byte array rather than by walking a reinterpreted
        // pointer: the arithmetic was correct, but "pointer + sizeof" is the
        // shape of a real bug often enough that a scanner flags it, and the
        // version that cannot be misread costs nothing.
        std::array<uint8_t, sizeof(Shdr)> raw{};
        std::memcpy(raw.data(), &sh, sizeof(sh));
        out.insert(out.end(), raw.begin(), raw.end());
    }

    eh.shoff = sht_off;
    eh.shnum = static_cast<uint16_t>(sections_.size());
    eh.shentsize = sizeof(Shdr);
    std::memcpy(out.data(), &eh, sizeof(eh));

    std::ofstream o(path, std::ios::binary | std::ios::trunc);
    if (!o) { error_ = "cannot write " + path; return false; }
    o.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size()));
    return o.good();
}

bool ElfWriter::relative_pointer_inside(uint64_t lo, uint64_t hi) const {
    // The one relocation that stores a plain address with no symbol: the
    // loader adds the load bias to the addend and writes it down. Every other
    // kind names a symbol, and a symbol names a function's start.
    constexpr uint32_t R_X86_64_RELATIVE = 8;
    constexpr uint32_t R_AARCH64_RELATIVE = 1027;
    const uint32_t want = (machine_ == 0xB7) ? R_AARCH64_RELATIVE : R_X86_64_RELATIVE;

    struct Rela { uint64_t offset, info, addend; };
    // The size is the file's, not this compiler's: an entsize that disagrees
    // means these are not the entries this reads, and the section is skipped.
    constexpr uint64_t kRelaSize = 24;
    static_assert(sizeof(Rela) == kRelaSize, "Elf64_Rela is three 8-byte fields");

    for (const SectionRec& s : sections_) {
        if (s.type != SHT_RELA || s.entsize != kRelaSize || s.nobits()) continue;
        // Both halves matter. The first keeps the start inside the file; the
        // second is written as a subtraction so a huge sh_size cannot wrap.
        if (s.offset > data_.size() || s.size > data_.size() - s.offset) continue;

        const std::size_t base = static_cast<std::size_t>(s.offset);
        const std::size_t count = static_cast<std::size_t>(s.size / kRelaSize);
        for (std::size_t i = 0; i < count; ++i) {
            const std::size_t at = base + i * kRelaSize;   // a byte offset, not an index
            Rela r{};
            std::memcpy(&r, data_.data() + at, kRelaSize);
            if (static_cast<uint32_t>(r.info & 0xFFFFFFFFu) != want) continue;
            // Strictly inside: the first byte is the function itself, and a
            // pointer to it is ordinary -- a vtable slot, an &f taken.
            if (r.addend > lo && r.addend < hi) return true;
        }
    }
    return false;
}

} // namespace ObfuGuard

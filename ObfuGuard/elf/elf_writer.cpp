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
constexpr uint32_t SHT_PROGBITS = 1, SHT_NOBITS = 8;
constexpr uint64_t SHF_ALLOC = 0x2, SHF_EXEC = 0x4;
constexpr uint64_t PAGE = 0x1000;

uint64_t align_up(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }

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
    shstrndx_ = eh.shstrndx;

    if (eh.phoff == 0 || eh.phnum == 0) { error_ = "no program headers"; return false; }
    if (eh.phoff + static_cast<uint64_t>(eh.phnum) * eh.phentsize > data_.size()) {
        error_ = "program headers run past the end of the file";
        return false;
    }
    for (uint16_t i = 0; i < eh.phnum; ++i) {
        Phdr ph{};
        std::memcpy(&ph, data_.data() + eh.phoff + static_cast<uint64_t>(i) * eh.phentsize, sizeof(ph));
        if (ph.type == PT_LOAD) max_vaddr_ = std::max(max_vaddr_, ph.vaddr + ph.memsz);
    }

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
    return true;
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
        append_offset_ = align_up(data_.size(), PAGE);
        append_vaddr_ = align_up(max_vaddr_ + PAGE, PAGE);
    }
    const uint64_t off_in_region = align_up(appended_.size(), 16);
    (void)0;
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
    const uint64_t base = append_vaddr_ ? append_vaddr_ : align_up(max_vaddr_ + PAGE, PAGE);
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
    for (const SectionRec& s : sections_) {
        if (!s.addr || s.type == SHT_NOBITS) continue;
        if (entry_ >= s.addr && entry_ < s.addr + s.size)
            return vaddr >= s.addr && vaddr + size <= s.addr + s.size;
    }
    return false;
}

bool ElfWriter::primary_code(uint64_t& addr, std::vector<uint8_t>& bytes) const {
    for (const SectionRec& s : sections_) {
        if (!s.addr || s.nobits()) continue;
        if (entry_ >= s.addr && entry_ < s.addr + s.size) {
            if (s.offset + s.size > data_.size()) return false;
            addr = s.addr;
            bytes.assign(data_.begin() + static_cast<std::ptrdiff_t>(s.offset),
                         data_.begin() + static_cast<std::ptrdiff_t>(s.offset + s.size));
            return true;
        }
    }
    return false;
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
            ph.align = PAGE;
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

} // namespace ObfuGuard

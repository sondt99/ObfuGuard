// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_writer.h"

#include "elf_arm_exidx.h"   // EM_ARM
#include "elf_index.h"       // EM_386
#include "elf_mips_junk.h"   // EM_MIPS

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>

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

constexpr uint32_t PT_LOAD = 1;
constexpr uint32_t PT_NOTE = 4;
constexpr uint32_t PT_GNU_EH_FRAME = 0x6474E550;
// ARM keeps its unwind index in a segment of its own rather than behind PT_GNU_EH_FRAME, because the table it points at is not an .eh_frame_hdr.
constexpr uint32_t PT_ARM_EXIDX = 0x70000001;
constexpr uint32_t PF_X = 1, PF_R = 4;
constexpr uint32_t SHT_PROGBITS = 1, SHT_NOBITS = 8, SHT_RELA = 4;
constexpr uint64_t SHF_ALLOC = 0x2, SHF_EXEC = 0x4;
constexpr uint64_t PAGE = 0x1000;

// An image may ask to be mapped on something coarser than a 4 KB page, and Android asks for 16 KB: a device with 16 KB pages refuses a library whose segments are only 4 KB congruent, which is the whole of that compatibility break.
//
// Capped at 64 KB, the largest page size any machine in use actually has. A linker that asks for 2 MB is asking for huge pages, which is a performance hint and not a mapping requirement, and honouring it would pad the output by up to 2 MB of nothing. Being congruent modulo 64 KB is congruent modulo every real page size below it.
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
    if (eh.phoff + static_cast<uint64_t>(eh.phnum) * eh.phentsize > data_.size()) {
        error_ = "program headers run past the end of the file";
        return false;
    }
    for (uint16_t i = 0; i < eh.phnum; ++i) {
        const Phdr ph = read_phdr(
            data_.data() + eh.phoff + static_cast<uint64_t>(i) * eh.phentsize, elf64_);
        if (ph.type == PT_GNU_EH_FRAME) has_eh_frame_hdr_ = true;
        if (ph.type == PT_ARM_EXIDX) {
            arm_exidx_vaddr_ = ph.vaddr;
            arm_exidx_size_ = ph.memsz;
        }
        if (ph.type != PT_LOAD) continue;
        max_vaddr_ = std::max(max_vaddr_, ph.vaddr + ph.memsz);
        if (is_power_of_two(ph.align) && ph.align <= MAX_LOAD_ALIGN)
            load_align_ = std::max(load_align_, ph.align);
    }
    if (load_align_ < PAGE) load_align_ = PAGE;

    if (eh.shoff == 0 || eh.shnum == 0) { error_ = "no section headers"; return false; }
    const uint64_t sh_end = eh.shoff + static_cast<uint64_t>(eh.shnum) * eh.shentsize;
    if (sh_end > data_.size() || eh.shentsize < shdr_size(elf64_)) {
        error_ = "section headers run past the end of the file";
        return false;
    }
    if (eh.shstrndx >= eh.shnum) { error_ = "bad section-name index"; return false; }
    const Shdr strtab = read_shdr(
        data_.data() + eh.shoff + static_cast<uint64_t>(eh.shstrndx) * eh.shentsize, elf64_);
    if (strtab.offset + strtab.size > data_.size()) { error_ = "section names outside the file"; return false; }

    for (uint16_t i = 0; i < eh.shnum; ++i) {
        const Shdr sh = read_shdr(
            data_.data() + eh.shoff + static_cast<uint64_t>(i) * eh.shentsize, elf64_);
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
        // The appended region starts on a page boundary in the file, and at a page-aligned address past everything the image already maps, so the two are congruent modulo the page size -- which is what mmap needs. The page size is the image's own: rounding both to it leaves both at zero modulo it, so the congruence holds whatever it turns out to be.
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
    // ARM32 uses REL, not RELA: there is no addend field, and the value the loader will bias is already sitting at the place the relocation points to. So the question is the same but the answer is read from a different place, and that is handled below rather than here.
    if (!elf64_) return elf32_relative_pointer_inside(lo, hi);
    if (machine_ == EM_MIPS) return mips64_relative_pointer_inside(lo, hi);

    // The one relocation that stores a plain address with no symbol: the loader adds the load bias to the addend and writes it down. Every other kind names a symbol, and a symbol names a function's start.
    constexpr uint32_t R_X86_64_RELATIVE = 8;
    constexpr uint32_t R_AARCH64_RELATIVE = 1027;
    const uint32_t want = (machine_ == 0xB7) ? R_AARCH64_RELATIVE : R_X86_64_RELATIVE;

    struct Rela { uint64_t offset, info, addend; };
    // The size is the file's, not this compiler's: an entsize that disagrees means these are not the entries this reads, and the section is skipped.
    constexpr uint64_t kRelaSize = 24;
    static_assert(sizeof(Rela) == kRelaSize, "Elf64_Rela is three 8-byte fields");

    for (const SectionRec& s : sections_) {
        if (s.type != SHT_RELA || s.entsize != kRelaSize || s.nobits()) continue;
        // Both halves matter. The first keeps the start inside the file; the second is written as a subtraction so a huge sh_size cannot wrap.
        if (s.offset > data_.size() || s.size > data_.size() - s.offset) continue;

        const std::size_t base = static_cast<std::size_t>(s.offset);
        const std::size_t count = static_cast<std::size_t>(s.size / kRelaSize);
        for (std::size_t i = 0; i < count; ++i) {
            const std::size_t at = base + i * kRelaSize;   // a byte offset, not an index
            Rela r{};
            std::memcpy(&r, data_.data() + at, kRelaSize);
            if (static_cast<uint32_t>(r.info & 0xFFFFFFFFu) != want) continue;
            // Strictly inside: the first byte is the function itself, and a pointer to it is ordinary -- a vtable slot, an &f taken.
            if (r.addend > lo && r.addend < hi) return true;
        }
    }
    return false;
}

bool ElfWriter::mips64_relative_pointer_inside(uint64_t lo, uint64_t hi) const {
    // MIPS64 packs r_info unlike anything else: the symbol index is the low four bytes and the relocation is three one-byte types above it, applied in order, with the first of them in the highest byte. Reading the low byte -- which is what every other 64-bit machine here wants -- finds 0 on every entry and reports that nothing points anywhere.
    //
    // It is also REL and not RELA at this width, so there is no addend and the value the loader will bias is sitting at the address the entry names, as on ARM32 and i386.
    constexpr uint32_t R_MIPS_REL32 = 3;
    constexpr uint32_t SHT_REL = 9;
    constexpr uint64_t kRelSize = 16;

    for (const SectionRec& s : sections_) {
        if (s.type != SHT_REL || s.entsize != kRelSize || s.nobits()) continue;
        if (s.offset > data_.size() || s.size > data_.size() - s.offset) continue;

        const std::size_t base = static_cast<std::size_t>(s.offset);
        const std::size_t count = static_cast<std::size_t>(s.size / kRelSize);
        for (std::size_t i = 0; i < count; ++i) {
            const std::size_t at = base + i * static_cast<std::size_t>(kRelSize);
            uint64_t offset = 0, info = 0;
            std::memcpy(&offset, data_.data() + at, 8);
            std::memcpy(&info, data_.data() + at + 8, 8);
            if (static_cast<uint32_t>((info >> 56) & 0xFF) != R_MIPS_REL32) continue;
            uint64_t slot = 0;
            if (!file_offset_of(offset, 8, slot)) continue;
            uint64_t stored = 0;
            std::memcpy(&stored, data_.data() + static_cast<std::size_t>(slot), 8);
            // Strictly inside: a pointer to the first byte is an address taken, a pointer into the middle is a table of labels.
            if (stored > lo && stored < hi) return true;
        }
    }
    return false;
}

bool ElfWriter::elf32_relative_pointer_inside(uint64_t lo, uint64_t hi) const {
    // The relative relocation with no symbol is the only kind that names an address rather than a symbol, and it is what the two 64-bit cases above look for as well. REL has no addend field: the value to be biased is stored at the address the relocation points at, so it is read out of the image rather than out of the relocation.
    //
    // The number differs per machine and nothing else does. Getting it wrong does not fail: it matches no relocation, the scan reports that nothing points into the body, and a jump table in .data.rel.ro keeps pointing at bytes that have been overwritten with a trampoline.
    constexpr uint32_t R_ARM_RELATIVE = 23;
    constexpr uint32_t R_386_RELATIVE = 8;
    constexpr uint32_t SHT_REL = 9;
    constexpr uint64_t kRelSize = 8;

    // R_MIPS_REL32 is MIPS's relative relocation, and unlike the other two it is also what the loader uses for an ordinary symbol reference, so a hit here is read exactly as it is elsewhere: a pointer into the middle of a body means that body does not move.
    constexpr uint32_t R_MIPS_REL32 = 3;

    uint32_t relative = 0;
    if (machine_ == EM_ARM) relative = R_ARM_RELATIVE;
    else if (machine_ == EM_386) relative = R_386_RELATIVE;
    else if (machine_ == EM_MIPS) relative = R_MIPS_REL32;
    // An ELF32 machine this does not know the number for. Saying so beats guessing: the caller treats a true as "do not move this body", which is the safe answer.
    else return true;

    for (const SectionRec& s : sections_) {
        if (s.type != SHT_REL || s.entsize != kRelSize || s.nobits()) continue;
        if (s.offset > data_.size() || s.size > data_.size() - s.offset) continue;

        const std::size_t base = static_cast<std::size_t>(s.offset);
        const std::size_t count = static_cast<std::size_t>(s.size / kRelSize);
        for (std::size_t i = 0; i < count; ++i) {
            const std::size_t at = base + i * static_cast<std::size_t>(kRelSize);
            const uint32_t where = rd32(data_.data() + at);
            const uint32_t info = rd32(data_.data() + at + 4);
            if ((info & 0xFFu) != relative) continue;
            uint64_t slot = 0;
            if (!file_offset_of(where, 4, slot)) continue;
            const uint64_t target = rd32(data_.data() + static_cast<std::size_t>(slot));
            // Strictly inside, for the same reason as above: a pointer to the first byte is an address taken, a pointer into the middle is a table of labels.
            if (target > lo && target < hi) return true;
        }
    }
    return false;
}

bool ElfWriter::retarget_arm_exidx(uint64_t vaddr, uint64_t size) {
    if (!arm_exidx_size_) return false;
    new_arm_exidx_vaddr_ = vaddr;
    new_arm_exidx_size_ = size;
    return true;
}

} // namespace ObfuGuard

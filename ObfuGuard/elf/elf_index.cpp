// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_index.h"

#include "elf_bounds.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>

namespace ObfuGuard {
namespace {

// ELF64 header and section header, by the spec rather than by <elf.h>, so this compiles the same on a host that has no ELF headers at all -- which is the Windows build.
#pragma pack(push, 1)
// One shape for both widths. The fields are the ELF64 ones because they are the wider of the two; an ELF32 image is read into the same shape with narrower loads. ELF32's header is 52 bytes against 64, its section header 40 against 64, and its e_entry, e_phoff and e_shoff are four bytes rather than eight -- so a memcpy of the ELF64 struct over an ELF32 file does not fail, it reads the wrong fields and keeps going.
[[nodiscard]] inline uint16_t rd16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}
[[nodiscard]] inline uint32_t rd32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
[[nodiscard]] inline uint64_t rd64(const uint8_t* p) {
    return static_cast<uint64_t>(rd32(p)) | (static_cast<uint64_t>(rd32(p + 4)) << 32);
}
[[nodiscard]] inline uint64_t rdw(const uint8_t* p, bool is64) {
    return is64 ? rd64(p) : rd32(p);
}

struct Elf64Header {
    uint8_t  ident[16];
    uint16_t type;
    uint16_t machine;
    uint32_t version;
    uint64_t entry;
    uint64_t phoff;
    uint64_t shoff;
    uint32_t flags;
    uint16_t ehsize;
    uint16_t phentsize;
    uint16_t phnum;
    uint16_t shentsize;
    uint16_t shnum;
    uint16_t shstrndx;
};
struct Elf64Section {
    uint32_t name;
    uint32_t type;
    uint64_t flags;
    uint64_t addr;
    uint64_t offset;
    uint64_t size;
    uint32_t link;
    uint32_t info;
    uint64_t addralign;
    uint64_t entsize;
};
#pragma pack(pop)

constexpr uint16_t ET_DYN = 3;

// DW_EH_PE pointer encodings, the subset GCC and clang actually emit.
constexpr uint8_t DW_EH_PE_omit    = 0xFF;
constexpr uint8_t DW_EH_PE_uleb128 = 0x01;
constexpr uint8_t DW_EH_PE_udata2  = 0x02;
constexpr uint8_t DW_EH_PE_udata4  = 0x03;
constexpr uint8_t DW_EH_PE_udata8  = 0x04;
constexpr uint8_t DW_EH_PE_sleb128 = 0x09;
constexpr uint8_t DW_EH_PE_sdata2  = 0x0A;
constexpr uint8_t DW_EH_PE_sdata4  = 0x0B;
constexpr uint8_t DW_EH_PE_sdata8  = 0x0C;
constexpr uint8_t DW_EH_PE_pcrel   = 0x10;

// Reads forward through [at, end) of a section and never past `end`. An entry of .eh_frame gets a reader that stops where the entry does, so a length in one cannot make it read, or describe, the bytes of the next.
class Reader {
public:
    Reader(const uint8_t* p, std::size_t at, std::size_t end) : p_(p), n_(end), at_(at) {}
    [[nodiscard]] std::size_t left() const { return n_ - at_; }
    [[nodiscard]] std::size_t at() const { return at_; }
    // Forward only, and only as far as there is: the length being skipped is a number out of the file.
    [[nodiscard]] bool skip(uint64_t k) {
        if (k > left()) return false;
        at_ += static_cast<std::size_t>(k);
        return true;
    }

    template <typename T>
    bool read(T& out) {
        if (sizeof(T) > left()) return false;
        std::memcpy(&out, p_ + at_, sizeof(T));
        at_ += sizeof(T);
        return true;
    }
    bool byte(uint8_t& out) { return read(out); }

    bool uleb(uint64_t& out) {
        out = 0;
        unsigned shift = 0;
        for (;;) {
            uint8_t b = 0;
            if (!byte(b)) return false;
            if (shift < 64) out |= static_cast<uint64_t>(b & 0x7F) << shift;
            if ((b & 0x80) == 0) return true;
            shift += 7;
            if (shift > 70) return false;
        }
    }
    bool sleb(int64_t& out) {
        uint64_t v = 0;
        unsigned shift = 0;
        uint8_t b = 0;
        do {
            if (!byte(b)) return false;
            if (shift < 64) v |= static_cast<uint64_t>(b & 0x7F) << shift;
            shift += 7;
            if (shift > 70) return false;
        } while (b & 0x80);
        if (shift < 64 && (b & 0x40)) v |= ~uint64_t{0} << shift;
        out = static_cast<int64_t>(v);
        return true;
    }

    // Decodes one DW_EH_PE-encoded pointer. `base` is the virtual address of the byte being read, needed for the pcrel forms -- which is how a position-independent image encodes nearly everything.
    bool encoded(uint8_t enc, uint64_t base, uint64_t& out) {
        if (enc == DW_EH_PE_omit) { out = 0; return true; }
        const std::size_t here = at_;
        uint64_t raw = 0;
        int64_t sraw = 0;
        bool is_signed = false;
        switch (enc & 0x0F) {
        case DW_EH_PE_uleb128: if (!uleb(raw)) return false; break;
        case DW_EH_PE_sleb128: if (!sleb(sraw)) return false; is_signed = true; break;
        case DW_EH_PE_udata2: { uint16_t v; if (!read(v)) return false; raw = v; break; }
        case DW_EH_PE_udata4: { uint32_t v; if (!read(v)) return false; raw = v; break; }
        case DW_EH_PE_udata8: { uint64_t v; if (!read(v)) return false; raw = v; break; }
        case DW_EH_PE_sdata2: { int16_t v; if (!read(v)) return false; sraw = v; is_signed = true; break; }
        case DW_EH_PE_sdata4: { int32_t v; if (!read(v)) return false; sraw = v; is_signed = true; break; }
        case DW_EH_PE_sdata8: { int64_t v; if (!read(v)) return false; sraw = v; is_signed = true; break; }
        case 0x00: {                                     // absptr: as wide as the image
            if (ptr_bytes_ == 4) { uint32_t v; if (!read(v)) return false; raw = v; }
            else { uint64_t v; if (!read(v)) return false; raw = v; }
            break;
        }
        default: return false;
        }
        const uint64_t value = is_signed ? static_cast<uint64_t>(sraw) : raw;
        // Zero is no pointer at all, whatever it would be relative to: an FDE whose CIE promises an LSDA says it has none this way, and every unwinder tests for it before adding anything.
        out = (value && (enc & 0x70) == DW_EH_PE_pcrel) ? (base + here + value) : value;
        // An address in a 32-bit image is 32 bits, so a distance that wraps there has to wrap here.
        if (ptr_bytes_ == 4) out &= 0xFFFFFFFFu;
        return true;
    }

    void set_pointer_width(unsigned bytes) { ptr_bytes_ = bytes; }

private:
    const uint8_t* p_;
    std::size_t n_;
    std::size_t at_;
    unsigned ptr_bytes_ = 8;
};

constexpr std::size_t kEhdr32 = 52, kEhdr64 = 64;
constexpr std::size_t kShdr32 = 40, kShdr64 = 64;

Elf64Header read_ehdr(const uint8_t* p, bool is64) {
    Elf64Header e{};
    std::memcpy(e.ident, p, 16);
    e.type = rd16(p + 16);
    e.machine = rd16(p + 18);
    e.version = rd32(p + 20);
    const std::size_t w = is64 ? 8 : 4;
    e.entry = rdw(p + 24, is64);
    e.phoff = rdw(p + 24 + w, is64);
    e.shoff = rdw(p + 24 + 2 * w, is64);
    const uint8_t* q = p + 24 + 3 * w;
    e.flags = rd32(q);
    e.ehsize = rd16(q + 4);
    e.phentsize = rd16(q + 6);
    e.phnum = rd16(q + 8);
    e.shentsize = rd16(q + 10);
    e.shnum = rd16(q + 12);
    e.shstrndx = rd16(q + 14);
    return e;
}

Elf64Section read_shdr(const uint8_t* p, bool is64) {
    Elf64Section s{};
    s.name = rd32(p);
    s.type = rd32(p + 4);
    if (is64) {
        s.flags = rd64(p + 8);  s.addr = rd64(p + 16); s.offset = rd64(p + 24);
        s.size = rd64(p + 32);  s.link = rd32(p + 40); s.info = rd32(p + 44);
        s.addralign = rd64(p + 48); s.entsize = rd64(p + 56);
    } else {
        s.flags = rd32(p + 8);  s.addr = rd32(p + 12); s.offset = rd32(p + 16);
        s.size = rd32(p + 20);  s.link = rd32(p + 24); s.info = rd32(p + 28);
        s.addralign = rd32(p + 32); s.entsize = rd32(p + 36);
    }
    return s;
}

// Bits 4 to 6 of a pointer encoding say what the number is measured from, and 1 is its own address.
bool relative_to_itself(uint8_t enc) { return (enc & 0x70) == 0x10; }

} // namespace

const char* to_string(CfiClass c) noexcept {
    switch (c) {
    case CfiClass::PlainCfi: return "plain CFI (no handler)";
    case CfiClass::HasLsda:  return "personality routine and LSDA";
    default:                 return "malformed CFI";
    }
}

ElfKind sniff_elf(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return ElfKind::NotElf;
    uint8_t magic[5] = {};
    in.read(reinterpret_cast<char*>(magic), 5);
    if (in.gcount() != 5 || magic[0] != 0x7F || magic[1] != 'E' ||
        magic[2] != 'L' || magic[3] != 'F')
        return ElfKind::NotElf;
    if (magic[4] == 2) return ElfKind::Elf64;   // ELFCLASS64
    if (magic[4] == 1) return ElfKind::Elf32;   // ELFCLASS32
    return ElfKind::NotElf;
}

ElfIndex::ElfIndex(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) { error_ = "cannot open " + path; return; }
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(in)),
                             std::istreambuf_iterator<char>());
    if (buf.size() < kEhdr32) { error_ = "file is shorter than an ELF header"; return; }
    if (!(buf[0] == 0x7F && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F')) {
        error_ = "not an ELF image";
        return;
    }
    if (buf[4] != 1 && buf[4] != 2) { error_ = "not an ELF32 or ELF64 image"; return; }
    // Little-endian only, and said rather than assumed. Every byte read below is assembled little-endian, so a big-endian image would parse into plausible nonsense instead of failing.
    if (buf[5] != 1) { error_ = "this reads little-endian images, and this one is not"; return; }
    elf64_ = (buf[4] == 2);
    if (buf.size() < (elf64_ ? kEhdr64 : kEhdr32)) {
        error_ = "file is shorter than an ELF header";
        return;
    }

    const Elf64Header eh = read_ehdr(buf.data(), elf64_);
    // The machine is recorded, not judged. Nothing below this line reads instructions: .eh_frame describes where functions begin and end and how to unwind out of them, in a form that is the same on every machine. The engines ask what machine it is and refuse what they cannot write.
    machine_ = eh.machine;
    pie_ = (eh.type == ET_DYN);
    entry_ = eh.entry;

    if (eh.shoff == 0 || eh.shnum == 0) { error_ = "no section headers"; return; }
    if (!table_fits(eh.shoff, eh.shnum, eh.shentsize, buf.size()) ||
        eh.shentsize < (elf64_ ? kShdr64 : kShdr32)) {
        error_ = "section table runs past the end of the file";
        return;
    }

    auto section = [&](uint16_t i) {
        return read_shdr(buf.data() + eh.shoff + static_cast<std::size_t>(i) * eh.shentsize,
                         elf64_);
    };
    if (eh.shstrndx >= eh.shnum) { error_ = "bad section-name index"; return; }
    const Elf64Section shstr = section(eh.shstrndx);
    if (!span_fits(shstr.offset, shstr.size, buf.size())) { error_ = "section names outside the file"; return; }
    const uint8_t* const names = buf.data() + shstr.offset;

    Elf64Section ehframe{};
    bool found = false;
    for (uint16_t i = 0; i < eh.shnum; ++i) {
        const Elf64Section s = section(i);
        if (name_is(names, shstr.size, s.name, ".eh_frame")) { ehframe = s; found = true; break; }
    }
    if (!found) {
        // Not a failure: an image with no .eh_frame has nothing to invalidate, exactly as a PE with no exception directory has nothing.
        ok_ = true;
        return;
    }
    if (!span_fits(ehframe.offset, ehframe.size, buf.size())) {
        error_ = ".eh_frame runs past the end of the file";
        return;
    }

    const uint8_t* const frames = buf.data() + ehframe.offset;
    const std::size_t frames_size = static_cast<std::size_t>(ehframe.size);
    // Per CIE: the FDE pointer encoding, and whether an LSDA travels with it.
    struct CieInfo { std::size_t at = 0; bool ok = false; bool has_data = false;
                     uint8_t fde_enc = 0x00; uint8_t lsda_enc = 0x00;
                     bool has_lsda = false;
                     bool has_personality = false; uint64_t bytes = 0;
                     uint64_t code_align = 1;
                     int64_t data_align = 0; uint32_t cfi_at = 0;
                     uint32_t personality_at = 0; uint8_t personality_enc = 0;
                     uint64_t personality_addr = 0; };
    std::vector<CieInfo> cies;                       // in the order they appear, so sorted by `at`

    // Everything a CIE says, or false when it does not say it inside its own bytes. The FDEs that name it are malformed then, and left alone.
    const auto read_cie = [&](Reader& r, std::size_t entry_at, CieInfo& info) {
        uint8_t version = 0;
        // 1 is what every toolchain writes into .eh_frame and 3 differs only in how the return address column is spelled, which is read below. A version this does not know has fields this does not know.
        if (!r.byte(version) || (version != 1 && version != 3)) return false;
        std::string aug;
        for (;;) {
            uint8_t c = 0;
            if (!r.byte(c)) return false;
            if (c == 0) break;
            aug.push_back(static_cast<char>(c));
        }
        uint64_t code_align = 0, ra = 0;
        int64_t data_align = 0;
        uint8_t ra_byte = 0;
        if (!r.uleb(code_align) || !r.sleb(data_align)) return false;
        if (!(version == 1 ? r.byte(ra_byte) : r.uleb(ra))) return false;
        if (code_align) info.code_align = code_align;
        info.data_align = data_align;
        info.cfi_at = static_cast<uint32_t>(r.at() - entry_at);
        if (aug.empty()) return true;
        // Without the z there is no length to say how much the letters after it carry.
        if (aug[0] != 'z') return false;
        info.has_data = true;
        uint64_t aug_len = 0;
        if (!r.uleb(aug_len) || aug_len > r.left()) return false;
        const std::size_t aug_end = r.at() + static_cast<std::size_t>(aug_len);
        for (std::size_t k = 1; k < aug.size(); ++k) {
            if (aug[k] == 'R') {
                if (!r.byte(info.fde_enc)) return false;
            } else if (aug[k] == 'L') {
                if (!r.byte(info.lsda_enc)) return false;
                info.has_lsda = true;
            } else if (aug[k] == 'P') {
                if (!r.byte(info.personality_enc)) return false;
                // Remember where it is and what it means: a personality pointer is pcrel, so copying the CIE elsewhere changes what it points at unless these bytes are rewritten. One measured from anywhere else would be wrong once rewritten, so where it sits is not recorded and the engines leave its functions alone.
                if (relative_to_itself(info.personality_enc))
                    info.personality_at = static_cast<uint32_t>(r.at() - entry_at);
                // The reader adds its own position, so the base is where .eh_frame itself is mapped.
                if (!r.encoded(info.personality_enc, ehframe.addr, info.personality_addr)) return false;
                info.has_personality = true;
            } else if (aug[k] != 'S' && aug[k] != 'B' && aug[k] != 'G') {
                // A signal frame, a pointer-authentication key and memory tagging are flags and carry nothing. A letter this does not know may carry anything, and every field after it would be read from the wrong place.
                return false;
            }
        }
        if (r.at() > aug_end) return false;
        // Past the augmentation data is where the initial instructions start, whatever the letters in between turned out to say.
        info.cfi_at = static_cast<uint32_t>(aug_end - entry_at);
        return true;
    };

    for (std::size_t entry_at = 0; frames_size - entry_at >= 4;) {
        Reader head(frames, entry_at, frames_size);
        uint32_t len32 = 0;
        if (!head.read(len32) || len32 == 0) break;  // the terminator
        uint64_t len = len32;
        // The escape to a 64-bit length. The CIE pointer behind it stays four bytes wide: in .eh_frame, unlike .debug_frame, only the length grows.
        if (len32 == 0xFFFFFFFFu && !head.read(len)) len = ~uint64_t{0};
        // Compared against what is left, so an entry can only ever end further on than it began. A 64-bit length added to a position and tested against the end of the section can come round to a position already read, and the walk then never finishes. Stopping quietly here is not an answer either: whatever follows would be bodies nothing knows about, and a body that holds the start of another cannot be recognised without it.
        if (len > head.left()) {
            error_ = ".eh_frame has an entry whose length runs past the end of the section";
            return;
        }
        const std::size_t body_at = head.at();
        const std::size_t next = body_at + static_cast<std::size_t>(len);
        Reader r(frames, body_at, next);
        r.set_pointer_width(elf64_ ? 8u : 4u);

        uint32_t id = 0;
        if (!r.read(id)) {
            error_ = ".eh_frame has an entry too short to say whether it is a CIE or an FDE";
            return;
        }

        if (id == 0) {                                // CIE
            CieInfo info;
            info.ok = read_cie(r, entry_at, info);
            info.at = entry_at;
            info.bytes = next - entry_at;
            cies.push_back(info);
        } else {
            // FDE: `id` is how far back the CIE sits from the id field itself.
            const std::size_t cie_at = body_at - id;
            const auto named = std::lower_bound(cies.begin(), cies.end(), cie_at,
                                                [](const CieInfo& c, std::size_t at) { return c.at < at; });
            const CieInfo info = (named != cies.end() && named->at == cie_at) ? *named : CieInfo{};
            FdeEntry e;
            e.fde_offset = ehframe.offset + entry_at;
            e.fde_vaddr = ehframe.addr + entry_at;
            e.fde_bytes = next - entry_at;
            e.cie_offset = ehframe.offset + cie_at;
            e.cie_vaddr = ehframe.addr + cie_at;
            e.cie_bytes = info.bytes;
            e.cie_pointer_at = static_cast<uint32_t>(body_at - entry_at);
            e.cie_has_personality = info.has_personality;
            e.cie_code_align = info.code_align;
            e.cie_data_align = info.data_align;
            e.cie_cfi_at = info.cfi_at;
            e.fde_enc = info.fde_enc;
            e.personality_at = info.personality_at;
            e.personality_enc = info.personality_enc;
            e.personality_addr = info.personality_addr;
            e.initial_loc_at = static_cast<uint32_t>(r.at() - entry_at);
            uint64_t start = 0, range = 0, aug_len = 0;
            bool good = info.ok && r.encoded(info.fde_enc, ehframe.addr, start) &&
                        r.encoded(static_cast<uint8_t>(info.fde_enc & 0x0F), 0, range);
            if (good && info.has_data) {
                good = r.uleb(aug_len) && aug_len <= r.left();
                const std::size_t rules_at = r.at() + static_cast<std::size_t>(good ? aug_len : 0);
                // The LSDA pointer is the first thing in the FDE's own augmentation data.
                if (good && info.has_lsda && aug_len > 0) {
                    if (relative_to_itself(info.lsda_enc)) e.lsda_at = static_cast<uint32_t>(r.at() - entry_at);
                    e.lsda_enc = info.lsda_enc;
                    good = r.encoded(info.lsda_enc, ehframe.addr, e.lsda_addr) && r.at() <= rules_at;
                }
                if (good) e.cfi_at = static_cast<uint32_t>(rules_at - entry_at);
            } else if (good) {
                e.cfi_at = static_cast<uint32_t>(r.at() - entry_at);
            }
            if (good) {
                e.start = start;
                e.size = range;
                e.cls = info.has_lsda ? CfiClass::HasLsda : CfiClass::PlainCfi;
            } else {
                e.lsda_at = 0;
                e.cfi_at = 0;
            }
            fdes_.push_back(e);
        }
        entry_at = next;
    }

    std::sort(fdes_.begin(), fdes_.end(),
              [](const FdeEntry& a, const FdeEntry& b) { return a.start < b.start; });
    ok_ = true;
}

const FdeEntry* ElfIndex::find(uint64_t addr) const {
    auto it = std::lower_bound(fdes_.begin(), fdes_.end(), addr,
                               [](const FdeEntry& e, uint64_t a) { return e.start < a; });
    if (it != fdes_.end() && it->start == addr) return &*it;
    return nullptr;
}

bool ElfIndex::has_inner_entry(uint64_t addr, uint64_t size) const {
    // The first one that starts after addr is the only one that can answer, because the list is sorted. Walking all of it for every body asked about is the square of a number the file chooses.
    const auto it = std::upper_bound(fdes_.begin(), fdes_.end(), addr,
                                     [](uint64_t a, const FdeEntry& e) { return a < e.start; });
    return it != fdes_.end() && it->start - addr < size;
}

std::size_t ElfIndex::count(CfiClass c) const {
    std::size_t n = 0;
    for (const FdeEntry& e : fdes_) if (e.cls == c) ++n;
    return n;
}

const char* machine_name(uint16_t machine) noexcept {
    switch (machine) {
    case 3:   return "i386";
    case 8:   return "MIPS";
    case 18:  return "SPARC32PLUS";
    case 20:  return "PowerPC";
    case 21:  return "PowerPC64";
    case 22:  return "S/390";
    case 40:  return "ARM";
    case 62:  return "x86-64";
    case 183: return "AArch64";
    case 243: return "RISC-V";
    case 258: return "LoongArch";
    default:  break;
    }
    // Not a name, but the number is what a reader needs to look it up, and it is stable for the life of the process.
    static thread_local char hex[16];
    std::snprintf(hex, sizeof hex, "e_machine %u", static_cast<unsigned>(machine));
    return hex;
}

Elf32Ident elf32_identify(const std::string& path) {
    Elf32Ident id;
    std::ifstream in(path, std::ios::binary);
    if (!in) return id;
    uint8_t head[20]{};
    in.read(reinterpret_cast<char*>(head), sizeof(head));
    if (in.gcount() != static_cast<std::streamsize>(sizeof(head))) return id;
    if (!(head[0] == 0x7F && head[1] == 'E' && head[2] == 'L' && head[3] == 'F')) return id;
    if (head[4] != 1) return id;                  // ELF32
    id.valid = true;
    id.little_endian = head[5] == 1;
    // e_machine is stored in the file's own byte order, so reading it one way only reports 0 for every big-endian image -- which is how a SPARC library came to be refused as "e_machine 0".
    id.machine = id.little_endian
                     ? static_cast<uint16_t>(head[18] | (head[19] << 8))
                     : static_cast<uint16_t>((head[18] << 8) | head[19]);
    return id;
}

uint16_t elf32_machine(const std::string& path) {
    const Elf32Ident id = elf32_identify(path);
    return (id.valid && id.little_endian) ? id.machine : 0;
}

} // namespace ObfuGuard

// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "pdata_builder.h"
#include "../constants.h"

#include <cstdio>

#include "pe_format.h"

#include <algorithm>
#include <compare>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <system_error>

namespace ObfuGuard {
namespace {

// Named apart from winnt.h's UNW_FLAG_* macros on purpose: <Windows.h> is included above, so those spellings are already macros here and cannot be redeclared. See the longer note in unwind_index.cpp.
constexpr uint8_t UNWIND_FLAG_EHANDLER = 0x1;
constexpr uint8_t UNWIND_FLAG_UHANDLER = 0x2;
constexpr uint8_t UNWIND_FLAG_CHAININFO = 0x4;
constexpr uint32_t RUNTIME_FUNCTION_SIZE = 12;
constexpr const char* PDATA_SECTION_NAME = ObfuGuard::PDATA_REBUILD_SECTION_NAME;

struct RuntimeFunction {
    uint32_t begin;
    uint32_t end;
    uint32_t unwind;

    // By begin first, which is what the format asks for, and then by the rest so that the order is a total one. See the note in unwind_index.h.
    friend auto operator<=>(const RuntimeFunction&, const RuntimeFunction&) = default;
};

// The entry the unwinder finds for `rva`, by the search RtlLookupFunctionEntry makes. Where entries do not overlap any search finds the same one. Where they do, the answer depends on which it comes to first, and so on how many entries there are.
[[nodiscard]] const RuntimeFunction* look_up(const std::vector<RuntimeFunction>& table, uint32_t rva) {
    std::size_t low = 0;
    std::size_t high = table.size();   // one past the last candidate
    while (low < high) {
        const std::size_t middle = (low + high - 1) / 2;
        if (rva < table[middle].begin)
            high = middle;
        else if (rva >= table[middle].end)
            low = middle + 1;
        else
            return &table[middle];
    }
    return nullptr;
}

// The addresses at which an answer of look_up() can change.
[[nodiscard]] std::vector<uint32_t> edges(const std::vector<RuntimeFunction>& table) {
    std::vector<uint32_t> out;
    out.reserve(table.size() * 2);
    for (const RuntimeFunction& rf : table) {
        out.push_back(rf.begin);
        out.push_back(rf.end);
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

// Of several entries with one begin, those the unwinder never arrives at in the table as it stands. The new table is longer, and it might arrive at them there.
[[nodiscard]] std::vector<RuntimeFunction> without_shadowed(const std::vector<RuntimeFunction>& table,
                                                            const std::vector<uint32_t>& probes) {
    std::vector<RuntimeFunction> found;
    for (const uint32_t rva : probes) {
        if (const RuntimeFunction* rf = look_up(table, rva))
            found.push_back(*rf);
    }
    std::sort(found.begin(), found.end());

    std::vector<RuntimeFunction> kept = table;
    std::sort(kept.begin(), kept.end());
    kept.erase(std::unique(kept.begin(), kept.end()), kept.end());
    std::vector<RuntimeFunction> out;
    out.reserve(kept.size());
    for (std::size_t i = 0; i < kept.size(); ++i) {
        const bool shares = (i > 0 && kept[i - 1].begin == kept[i].begin) ||
                            (i + 1 < kept.size() && kept[i + 1].begin == kept[i].begin);
        if (!shares || std::binary_search(found.begin(), found.end(), kept[i]))
            out.push_back(kept[i]);
    }
    return out;
}

// A file-layout view: unlike pe64 this works on raw file bytes, because the junk pipeline hands us a finished LIEF-built image.
struct FileImage {
    std::vector<uint8_t> bytes;
    IMAGE_DOS_HEADER* dos = nullptr;
    IMAGE_NT_HEADERS64* nt = nullptr;
    IMAGE_SECTION_HEADER* sections = nullptr;
    uint16_t section_count = 0;

    [[nodiscard]] const IMAGE_SECTION_HEADER* section_of_rva(uint32_t rva) const {
        for (uint16_t i = 0; i < section_count; ++i) {
            const auto& s = sections[i];
            const uint32_t span = (std::max)(s.Misc.VirtualSize, s.SizeOfRawData);
            if (span != 0 && rva >= s.VirtualAddress &&
                rva - s.VirtualAddress < span) {
                return &s;
            }
        }
        return nullptr;
    }

    // RVA -> file offset, or SIZE_MAX when unmapped or past end of file.
    [[nodiscard]] std::size_t rva_to_offset(uint32_t rva) const {
        const IMAGE_SECTION_HEADER* s = section_of_rva(rva);
        if (!s)
            return SIZE_MAX;
        // section_of_rva() matches the VIRTUAL span, which may exceed SizeOfRawData. Converting such an RVA through PointerToRawData returns the NEXT section's bytes, so the UNWIND_INFO header read below would test handler flags against unrelated data and could emit a relocated entry for a function that actually carries a handler scope table.
        if (rva - s->VirtualAddress >= s->SizeOfRawData)
            return SIZE_MAX;
        const std::size_t off = static_cast<std::size_t>(s->PointerToRawData) +
                                (rva - s->VirtualAddress);
        return off < bytes.size() ? off : SIZE_MAX;
    }

    [[nodiscard]] bool read_at_rva(uint32_t rva, void* out, std::size_t n) const {
        const std::size_t off = rva_to_offset(rva);
        if (off == SIZE_MAX || off + n > bytes.size())
            return false;
        std::memcpy(out, bytes.data() + off, n);
        return true;
    }
};

[[nodiscard]] uint32_t align_up(uint32_t value, uint32_t alignment) {
    if (alignment == 0)
        return value;
    const uint32_t rem = value % alignment;
    return rem == 0 ? value : value + (alignment - rem);
}

[[nodiscard]] bool load_image(const std::string& path, FileImage& img, std::string& error) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        error = "cannot open " + path;
        return false;
    }
    img.bytes.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());

    if (img.bytes.size() < sizeof(IMAGE_DOS_HEADER)) {
        error = "file too small for a DOS header";
        return false;
    }
    img.dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.bytes.data());
    if (img.dos->e_magic != IMAGE_DOS_SIGNATURE) {
        error = "missing MZ signature";
        return false;
    }
    if (img.dos->e_lfanew < 0 ||
        static_cast<std::size_t>(img.dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > img.bytes.size()) {
        error = "e_lfanew out of bounds";
        return false;
    }

    img.nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.bytes.data() + img.dos->e_lfanew);
    if (img.nt->Signature != IMAGE_NT_SIGNATURE) {
        error = "missing PE signature";
        return false;
    }
    if (img.nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        error = "not a PE32+ image";
        return false;
    }

    img.section_count = img.nt->FileHeader.NumberOfSections;
    if (img.section_count == 0) {
        error = "image has no sections";
        return false;
    }

    img.sections = IMAGE_FIRST_SECTION(img.nt);
    const auto* table_end = reinterpret_cast<const uint8_t*>(img.sections) +
                            static_cast<std::size_t>(img.section_count) * sizeof(IMAGE_SECTION_HEADER);
    if (table_end > img.bytes.data() + img.bytes.size()) {
        error = "section table out of bounds";
        return false;
    }
    return true;
}

// Writes `bytes` to `path` through a temporary file, so a failure mid-write cannot leave a half-rewritten executable behind.
[[nodiscard]] bool write_atomically(const std::string& path,
                                    const std::vector<uint8_t>& bytes,
                                    std::string& error) {
    const std::filesystem::path target(path);
    std::filesystem::path temp = target;
    temp += ".pdata.tmp";

    {
        std::ofstream out(temp, std::ios::binary | std::ios::trunc);
        if (!out) {
            error = "cannot create temporary file " + temp.string();
            return false;
        }
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
        if (!out) {
            error = "write failed for " + temp.string();
            std::error_code ignored;
            std::filesystem::remove(temp, ignored);
            return false;
        }
    }

    std::error_code ec;
    std::filesystem::rename(temp, target, ec);
    if (ec) {
        std::filesystem::remove(target, ec);
        std::filesystem::rename(temp, target, ec);
        if (ec) {
            error = "cannot replace " + path + ": " + ec.message();
            std::error_code ignored;
            std::filesystem::remove(temp, ignored);
            return false;
        }
    }
    return true;
}

} // namespace

bool rebuild_exception_directory(const std::string& pe_path,
                                 const std::vector<MovedFunction>& moved,
                                 PdataRebuildStats& stats,
                                 std::string& error) {
    stats = PdataRebuildStats{};
    error.clear();

    if (moved.empty())
        return true;  // nothing was relocated; the existing table still describes everything

    FileImage img;
    if (!load_image(pe_path, img, error))
        return false;

    // The DataDirectory array is only NumberOfRvaAndSizes entries long. Indexing slot 3 of a shorter one reads -- and later WRITES -- over the start of the section header table, corrupting the first section of the file we are about to hand back as the finished product.
    if (img.nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        error = "optional header has no exception data directory slot "
                "(NumberOfRvaAndSizes <= " +
                std::to_string(IMAGE_DIRECTORY_ENTRY_EXCEPTION) + ")";
        return false;
    }

    auto& dir = img.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (dir.VirtualAddress == 0 || dir.Size < RUNTIME_FUNCTION_SIZE) {
        // No exception directory at all: nothing referenced the original code through unwind data, so the relocated copies need none either.
        return true;
    }

    // ---- read the existing table -------------------------------------------
    std::vector<RuntimeFunction> entries;
    entries.reserve(dir.Size / RUNTIME_FUNCTION_SIZE);
    for (uint32_t i = 0; i < dir.Size / RUNTIME_FUNCTION_SIZE; ++i) {
        RuntimeFunction rf{};
        if (!img.read_at_rva(dir.VirtualAddress + i * RUNTIME_FUNCTION_SIZE, &rf, sizeof(rf))) {
            error = "exception directory is not fully mapped";
            return false;
        }
        if (rf.begin == 0 && rf.end == 0 && rf.unwind == 0)
            continue;  // the table is zero-padded to the section's raw size
        entries.push_back(rf);
    }
    stats.original_entries = entries.size();
    if (entries.empty())
        return true;

    std::map<uint32_t, RuntimeFunction> by_begin;
    for (const auto& rf : entries)
        by_begin.emplace(rf.begin, rf);

    // ---- derive an entry for every relocated body --------------------------
    std::vector<RuntimeFunction> added;
    added.reserve(moved.size());
    std::vector<std::size_t> override_index;        // into `added`
    std::vector<std::vector<uint8_t>> overrides;    // the replacement blocks

    for (const auto& mv : moved) {
        auto it = by_begin.find(mv.old_rva);
        if (it == by_begin.end()) {
            ++stats.skipped_no_entry;  // genuine leaf: needs no unwind data
            continue;
        }
        const RuntimeFunction& src = it->second;

        uint8_t unwind_header[4] = {};
        if (src.unwind == 0 || !img.read_at_rva(src.unwind, unwind_header, sizeof(unwind_header))) {
            ++stats.skipped_handler;
            continue;
        }
        const uint8_t flags = static_cast<uint8_t>(unwind_header[0] >> 3);
        if (flags & (UNWIND_FLAG_EHANDLER | UNWIND_FLAG_UHANDLER | UNWIND_FLAG_CHAININFO)) {
            // Handler scope tables and chained entries hold RVAs of the old body; copying the entry would point them at destroyed code.
            ++stats.skipped_handler;
            continue;
        }

        if (src.end <= src.begin) {
            ++stats.skipped_handler;
            continue;
        }
        // The mover knows how long the COPY is; the original entry only knows how long the ORIGINAL was. Identical for a verbatim relocation, and different the moment an engine rewrites the body -- where an entry sized from the original leaves the tail of the copy outside any RUNTIME_FUNCTION, which is a leaf frame in the middle of a function.
        const uint32_t length = mv.size != 0 ? mv.size : (src.end - src.begin);
        if (mv.new_rva > UINT32_MAX - length) {
            error = "relocated function range overflows at RVA";
            return false;
        }

        // UNWIND_INFO is position independent: prolog codes are offsets inside the function, so the original block describes the copy as well -- unless the mover says otherwise, which it does when it changed the frame. Those get a block of their own, placed after the table.
        added.push_back(RuntimeFunction{mv.new_rva, mv.new_rva + length, src.unwind});
        if (!mv.unwind_override.empty()) {
            override_index.push_back(added.size() - 1);
            overrides.push_back(mv.unwind_override);
        }
    }

    if (added.empty())
        return true;

    // ---- place the table in a new read-only section -------------------------
    if (img.section_count >= ObfuGuard::PE_MAX_SECTIONS) {
        error = "no section slot left for the rebuilt exception directory";
        return false;
    }

    auto* new_header = &img.sections[img.section_count];
    const auto header_end = reinterpret_cast<const uint8_t*>(new_header) + sizeof(IMAGE_SECTION_HEADER);
    if (header_end > img.bytes.data() + img.bytes.size()) {
        error = "section table would run past the end of the file";
        return false;
    }
    const auto header_end_offset =
        static_cast<uint32_t>(header_end - reinterpret_cast<const uint8_t*>(img.bytes.data()));

    const uint32_t section_alignment = img.nt->OptionalHeader.SectionAlignment
        ? img.nt->OptionalHeader.SectionAlignment : ObfuGuard::PE_SECTION_ALIGNMENT;
    const uint32_t file_alignment = img.nt->OptionalHeader.FileAlignment
        ? img.nt->OptionalHeader.FileAlignment : ObfuGuard::PE_FILE_ALIGNMENT;

    // Header space for one more IMAGE_SECTION_HEADER. Failing outright here threw away a fully built binary -- save_pe() deletes the output when this returns false -- even when the first section's raw data left plenty of room. MSVC's default SizeOfHeaders is 0x400 while junk mode can add up to 80 section headers (~3.2 KB), so this was reachable, not theoretical.
    if (header_end_offset > img.nt->OptionalHeader.SizeOfHeaders) {
        const uint32_t grown = align_up(header_end_offset, file_alignment);
        uint32_t ceiling = 0;
        for (uint16_t i = 0; i < img.section_count; ++i) {
            const uint32_t praw = img.sections[i].PointerToRawData;
            if (praw != 0 && (ceiling == 0 || praw < ceiling))
                ceiling = praw;
        }
        if (grown == 0 || (ceiling != 0 && grown > ceiling)) {
            error = "not enough PE header space for another section header "
                    "(first section's raw data begins at " + std::to_string(ceiling) + ")";
            return false;
        }
        img.nt->OptionalHeader.SizeOfHeaders = grown;
    }

    uint32_t highest_rva_end = 0;
    uint32_t highest_raw_end = 0;
    for (uint16_t i = 0; i < img.section_count; ++i) {
        const auto& s = img.sections[i];
        const uint64_t rva_end = static_cast<uint64_t>(s.VirtualAddress) +
                                 (std::max)(s.Misc.VirtualSize, s.SizeOfRawData);
        const uint64_t raw_end = static_cast<uint64_t>(s.PointerToRawData) + s.SizeOfRawData;
        if (rva_end > UINT32_MAX || raw_end > UINT32_MAX) {
            error = "section layout arithmetic would overflow";
            return false;
        }
        highest_rva_end = (std::max)(highest_rva_end, static_cast<uint32_t>(rva_end));
        highest_raw_end = (std::max)(highest_raw_end, static_cast<uint32_t>(raw_end));
    }

    // `added` is above everything the input has, so what overlaps in this is what overlapped before.
    const std::vector<uint32_t> probes = edges(entries);
    std::vector<RuntimeFunction> combined = without_shadowed(entries, probes);

    // Layout: the table first, then any replacement UNWIND_INFO blocks, each 4-byte aligned because that is what a RUNTIME_FUNCTION's UnwindInfoAddress requires.
    const uint32_t table_size =
        static_cast<uint32_t>((combined.size() + added.size()) * RUNTIME_FUNCTION_SIZE);
    std::vector<uint32_t> override_offset(overrides.size(), 0);
    uint32_t blob_cursor = align_up(table_size, 4u);
    for (std::size_t i = 0; i < overrides.size(); ++i) {
        override_offset[i] = blob_cursor;
        blob_cursor = align_up(blob_cursor + static_cast<uint32_t>(overrides[i].size()), 4u);
    }
    const uint32_t payload_size = blob_cursor;
    const uint32_t new_rva = align_up(highest_rva_end, section_alignment);

    // The blocks' RVAs are known only now, so the entries that point at them are patched here -- before the table is sorted, while `added` indices still mean something.
    for (std::size_t i = 0; i < overrides.size(); ++i)
        added[override_index[i]].unwind = new_rva + override_offset[i];

    // ---- combine, sort, and ask the new table what the unwinder will ask it ---
    combined.insert(combined.end(), added.begin(), added.end());
    std::sort(combined.begin(), combined.end());

    // Two answers for one address used to be looked for as two equal begins next to each other, and to cost the whole output when the input came with them. Both missed the point. An input may hold what it likes, as long as Windows finds there what it found before, and finds the new entries as well.
    const auto finds = [&combined](uint32_t rva, const RuntimeFunction& wanted) {
        const RuntimeFunction* rf = look_up(combined, rva);
        return rf && *rf == wanted;
    };
    for (const uint32_t rva : probes) {
        const RuntimeFunction* before = look_up(entries, rva);
        if (before && !finds(rva, *before)) {
            char buf[128];
            std::snprintf(buf, sizeof(buf),
                          "the exception directory has overlapping entries at RVA 0x%X, and a longer "
                          "table would answer for it differently", rva);
            error = buf;
            return false;
        }
    }
    for (const RuntimeFunction& rf : added) {
        if (!finds(rf.begin, rf) || !finds(rf.end - 1, rf)) {
            char buf[128];
            std::snprintf(buf, sizeof(buf),
                          "an entry of the exception directory covers the relocated code at RVA 0x%X", rf.begin);
            error = buf;
            return false;
        }
    }

    const uint32_t new_raw = align_up((std::max)(highest_raw_end,
                                                 static_cast<uint32_t>(img.bytes.size())),
                                      file_alignment);
    const uint32_t new_raw_size = align_up(payload_size, file_alignment);

    if (static_cast<uint64_t>(new_rva) + payload_size > ObfuGuard::MAX_PE_IMAGE_SIZE) {
        error = "rebuilt exception directory would exceed the maximum image size";
        return false;
    }

    // Grow the buffer *before* touching any header, then re-derive every pointer: resize may reallocate, which would dangle new_header, img.nt and the `dir` reference taken above.
    const std::size_t required = static_cast<std::size_t>(new_raw) + new_raw_size;
    if (img.bytes.size() < required)
        img.bytes.resize(required, 0);

    img.dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.bytes.data());
    img.nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.bytes.data() + img.dos->e_lfanew);
    img.sections = IMAGE_FIRST_SECTION(img.nt);
    new_header = &img.sections[img.section_count];
    auto& exception_dir = img.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];

    // Every new RVA sits above the original ones, so appending keeps the table sorted relative to the sections it describes.
    std::memset(new_header->Name, 0, IMAGE_SIZEOF_SHORT_NAME);
    // A fresh name per rebuild: .0Pdata, .1Pdata, ...
    //
    // This always appends a section rather than reusing one, so chaining a second pass over output that already carries a rebuilt directory produced TWO sections called .0Pdata. Nothing in the format forbids duplicate names, and the loader does not care -- but every tool that looks a section up BY name then gets whichever it happens to find first, including the structural verifier, which compared the original .0Pdata against the new one and reported 103 bytes of a read-only section as overwritten.
    char pdata_name[9] = { '.', '0', 'P', 'd', 'a', 't', 'a', '\0', '\0' };
    {
        int existing = 0;
        for (uint16_t i = 0; i < img.section_count; ++i) {
            const char* nm = reinterpret_cast<const char*>(img.sections[i].Name);
            if (nm[0] == '.' && nm[1] >= '0' && nm[1] <= '9' &&
                std::strncmp(nm + 2, "Pdata", 5) == 0)
                ++existing;
        }
        if (existing > 9) {
            error = "this image already carries ten rebuilt exception directories";
            return false;
        }
        pdata_name[1] = static_cast<char>('0' + existing);
    }
    const char* section_name = pdata_name;
    std::memcpy(new_header->Name, section_name,
                (std::min)(std::strlen(section_name),
                           static_cast<std::size_t>(IMAGE_SIZEOF_SHORT_NAME)));
    new_header->Misc.VirtualSize = payload_size;
    new_header->VirtualAddress = new_rva;
    new_header->SizeOfRawData = new_raw_size;
    new_header->PointerToRawData = new_raw;
    new_header->PointerToRelocations = 0;
    new_header->PointerToLinenumbers = 0;
    new_header->NumberOfRelocations = 0;
    new_header->NumberOfLinenumbers = 0;
    new_header->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    img.nt->FileHeader.NumberOfSections = static_cast<WORD>(img.section_count + 1);
    img.nt->OptionalHeader.SizeOfImage = align_up(new_rva + payload_size, section_alignment);

    exception_dir.VirtualAddress = new_rva;
    // The directory covers the TABLE only. Sizing it to the whole payload would make the unwinder read the UNWIND_INFO blocks after it as more entries.
    exception_dir.Size = table_size;

    // A section header, section data, NumberOfSections, SizeOfImage and a data directory have all been rewritten since LIEF computed this. A stale checksum is a hard load failure for drivers and for DLLs loaded into protected processes, and a trivially detectable tamper signal everywhere else. Zero is the value linkers emit for images that do not require one, and is what the loader accepts for ordinary user-mode executables.
    img.nt->OptionalHeader.CheckSum = 0;

    std::memcpy(img.bytes.data() + new_raw, combined.data(), table_size);
    for (std::size_t i = 0; i < overrides.size(); ++i) {
        std::memcpy(img.bytes.data() + new_raw + override_offset[i],
                    overrides[i].data(), overrides[i].size());
    }

    if (!write_atomically(pe_path, img.bytes, error))
        return false;

    stats.emitted = added.size();
    return true;
}

} // namespace ObfuGuard

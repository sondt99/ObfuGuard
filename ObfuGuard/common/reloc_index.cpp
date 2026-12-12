// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "reloc_index.h"

#include <algorithm>
#include <cstring>

namespace ObfuGuard {
namespace {

constexpr uint16_t RELOC_TYPE_SHIFT = 12;
constexpr uint16_t RELOC_OFFSET_MASK = 0x0FFF;
constexpr std::size_t RELOC_BLOCK_HEADER_SIZE = sizeof(IMAGE_BASE_RELOCATION); // 8

} // namespace

RelocIndex::RelocIndex(pe64& pe) {
    PIMAGE_NT_HEADERS nt = pe.get_nt();
    if (!nt) {
        malformed_ = true;
        return;
    }

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_BASERELOC) {
        malformed_ = true;
        return;
    }

    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (dir.VirtualAddress == 0 || dir.Size == 0)
        return;  // image is not relocatable; nothing to clone and nothing to break

    std::vector<uint8_t>* buffer = pe.get_buffer();
    if (!buffer) {
        malformed_ = true;
        return;
    }
    const uint8_t* image = buffer->data();
    const std::size_t image_size = buffer->size();

    if (static_cast<std::size_t>(dir.VirtualAddress) + dir.Size > image_size) {
        malformed_ = true;
        return;
    }

    available_ = true;

    std::size_t offset = 0;
    while (offset + RELOC_BLOCK_HEADER_SIZE <= dir.Size) {
        IMAGE_BASE_RELOCATION block{};
        std::memcpy(&block, image + dir.VirtualAddress + offset, sizeof(block));

        // A zero or under-sized SizeOfBlock would loop forever; an over-sized one
        // would read past the directory.
        if (block.SizeOfBlock < RELOC_BLOCK_HEADER_SIZE ||
            offset + block.SizeOfBlock > dir.Size) {
            malformed_ = true;
            break;
        }

        const std::size_t entry_count =
            (block.SizeOfBlock - RELOC_BLOCK_HEADER_SIZE) / sizeof(uint16_t);
        const uint8_t* entries =
            image + dir.VirtualAddress + offset + RELOC_BLOCK_HEADER_SIZE;

        for (std::size_t i = 0; i < entry_count; ++i) {
            uint16_t raw = 0;
            std::memcpy(&raw, entries + i * sizeof(uint16_t), sizeof(raw));
            const uint16_t type = static_cast<uint16_t>(raw >> RELOC_TYPE_SHIFT);
            if (type == IMAGE_REL_BASED_ABSOLUTE)
                continue;  // padding to keep blocks DWORD-aligned
            sites_.push_back(block.VirtualAddress + (raw & RELOC_OFFSET_MASK));
        }

        offset += block.SizeOfBlock;
    }

    std::sort(sites_.begin(), sites_.end());
    sites_.erase(std::unique(sites_.begin(), sites_.end()), sites_.end());
}

uint32_t RelocIndex::first_site(uint32_t rva, uint32_t size) const {
    if (size == 0 || sites_.empty())
        return 0;

    const uint64_t limit = static_cast<uint64_t>(rva) + size;
    auto it = std::lower_bound(sites_.begin(), sites_.end(), rva);
    if (it == sites_.end() || static_cast<uint64_t>(*it) >= limit)
        return 0;
    return *it;
}

bool RelocIndex::covers(uint32_t rva, uint32_t size) const {
    return first_site(rva, size) != 0;
}

} // namespace ObfuGuard

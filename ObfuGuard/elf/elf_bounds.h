// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace ObfuGuard {

// Every offset, size and address in an ELF header is a number somebody else wrote, and in a 64-bit image each is a full 64-bit field. `offset + size > total` is therefore not a bounds check: with an offset of 2^64 - 8 and a size of 16 the sum is 8, the test passes, and the pointer formed next lands before the buffer. These two are the same questions asked by subtraction, which cannot wrap, and every reader of an ELF asks them here rather than writing the addition again.

// [offset, offset + size) lies inside something `total` long.
[[nodiscard]] constexpr bool span_fits(uint64_t offset, uint64_t size, uint64_t total) noexcept {
    return offset <= total && size <= total - offset;
}

// [at, at + size) lies inside [base, base + extent).
[[nodiscard]] constexpr bool span_inside(uint64_t at, uint64_t size, uint64_t base,
                                         uint64_t extent) noexcept {
    return at >= base && span_fits(at - base, size, extent);
}

// A table of `count` entries of `stride` bytes at `offset` lies inside something `total` long. The product is of two 16-bit header fields, so it is the one sum here that cannot be made to wrap.
[[nodiscard]] constexpr bool table_fits(uint64_t offset, uint16_t count, uint16_t stride,
                                        uint64_t total) noexcept {
    return span_fits(offset, static_cast<uint64_t>(count) * stride, total);
}

// Whether the name at `at` is exactly this one, its closing NUL included. Compared over the bytes the table has, never by looking for a NUL that a damaged file need not contain.
template <std::size_t N>
[[nodiscard]] bool name_is(const uint8_t* table, uint64_t size, uint64_t at,
                           const char (&want)[N]) noexcept {
    return span_fits(at, N, size) && std::memcmp(table + at, want, N) == 0;
}

// Which bytes of the file a virtual address names, through the sections that have both. Looked up rather than walked: the question is asked once per relocation and once per index entry, and how many sections there are is the file's choice as well.
class SectionMap {
public:
    void add(uint64_t addr, uint64_t size, uint64_t offset) {
        if (size) spans_.push_back({addr, size, offset});
    }

    // Called once, after the last add. False when two sections claim one address, or one runs off the end of the address space: then there is no single answer to give, and which of the two bytes the loader would see is not something a section header decides. No image among the 3,502 surveyed does either.
    [[nodiscard]] bool settle(uint64_t file_size) {
        file_size_ = file_size;
        std::sort(spans_.begin(), spans_.end(),
                  [](const Span& a, const Span& b) { return a.addr < b.addr; });
        for (std::size_t i = 0; i < spans_.size(); ++i) {
            const uint64_t room = (i + 1 < spans_.size() ? spans_[i + 1].addr : ~uint64_t{0}) - spans_[i].addr;
            if (spans_[i].size > room) return false;
        }
        return true;
    }

    // False when nothing is there, and when the section says something is and the file ends before it.
    [[nodiscard]] bool offset_of(uint64_t vaddr, uint64_t size, uint64_t& out) const {
        const auto after = std::upper_bound(spans_.begin(), spans_.end(), vaddr,
                                            [](uint64_t v, const Span& s) { return v < s.addr; });
        if (after == spans_.begin()) return false;
        const Span& s = *(after - 1);
        if (!span_inside(vaddr, size, s.addr, s.size)) return false;
        if (!span_fits(s.offset, vaddr - s.addr, file_size_)) return false;
        out = s.offset + (vaddr - s.addr);
        return span_fits(out, size, file_size_);
    }

private:
    struct Span { uint64_t addr, size, offset; };
    std::vector<Span> spans_;
    uint64_t file_size_ = 0;
};

inline constexpr const char* kSectionsOverlap = "two sections claim the same addresses, so which bytes are mapped there cannot be said";

} // namespace ObfuGuard

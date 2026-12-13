// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Large and variable stack frames, and a lot of them at once -- pathfinding and
// scene traversal, which is where a game's stack actually gets deep.
//
// Two prologue shapes the rest of the corpus never produces:
//
//   - A frame larger than one page. MSVC cannot just subtract from RSP for
//     those: it must call __chkstk to touch each guard page in order, so the
//     prologue contains a CALL. The unwind codes for such a frame are
//     UWOP_ALLOC_LARGE, which encodes the size in one or two extra slots.
//   - A frame whose size is not known until run time, which forces a frame
//     pointer (UWOP_SET_FPREG) because RSP moves after the prologue.
//
// Both are prolog-class unwind data, so both are legal to relocate -- the codes
// describe offsets, not addresses. That is exactly why they are worth testing:
// a gate that refused them would be over-cautious, and a relocation that copies
// the body but not the whole body leaves a __chkstk call reaching the wrong
// place. Depth is kept to 150 frames so the program stays far from the 1 MB
// default stack even with the large frames below.

#include <cstdint>
#include <cstdio>
#include <vector>

namespace {

uint64_t g_mix = 1469598103934665603ull;

void mix(uint64_t v) { g_mix = g_mix * 1099511628211ull ^ v; }

#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

// 8 KB of locals: two pages past the one-page threshold, so the prologue has
// to probe the stack rather than simply move it.
NOINLINE uint64_t wide_frame(uint32_t seed, int depth) {
    volatile uint32_t scratch[2048];
    for (int i = 0; i < 2048; i += 64)
        scratch[i] = seed + static_cast<uint32_t>(i * depth);
    uint64_t acc = 0;
    for (int i = 0; i < 2048; i += 64)
        acc = acc * 31u + scratch[i];
    return acc;
}

// A small frame, recursed deeply: 150 live frames the unwinder would have to
// walk if anything threw here.
NOINLINE uint64_t descend(int depth, int limit, uint32_t seed) {
    uint32_t local[8];
    for (int i = 0; i < 8; ++i)
        local[i] = seed ^ static_cast<uint32_t>(i * depth);
    if (depth >= limit) {
        mix(local[7]);
        return static_cast<uint64_t>(local[0]) + depth;
    }
    const uint64_t below = descend(depth + 1, limit, seed * 1664525u + 1013904223u);
    mix(below ^ local[3]);
    return below * 3u + local[1];
}

// A run-time sized frame. MSVC keeps a frame pointer for this, because RSP is
// no longer a fixed distance from the frame base after the allocation.
NOINLINE uint64_t variable_frame(std::size_t n, uint32_t seed) {
    std::vector<uint32_t> dynamic(n);
    for (std::size_t i = 0; i < n; ++i)
        dynamic[i] = static_cast<uint32_t>(i) * seed + 7u;
    uint64_t acc = 0;
    for (std::size_t i = 0; i < n; i += 3)
        acc = acc * 131u + dynamic[i];
    return acc;
}

} // namespace

int main() {
    uint64_t wide = 0, deep = 0, variable = 0;

    for (int i = 0; i < 48; ++i)
        wide += wide_frame(0xDEADBEEFu + static_cast<uint32_t>(i), i + 1);

    for (int i = 0; i < 24; ++i)
        deep += descend(0, 150, 0x1000003u + static_cast<uint32_t>(i) * 977u);

    for (int i = 1; i <= 64; ++i)
        variable += variable_frame(static_cast<std::size_t>(i) * 37u,
                                   0xFEEDu + static_cast<uint32_t>(i));

    std::printf("wide        %016llx\n", static_cast<unsigned long long>(wide));
    std::printf("deep        %016llx\n", static_cast<unsigned long long>(deep));
    std::printf("variable    %016llx\n", static_cast<unsigned long long>(variable));
    std::printf("mix         %016llx\n", static_cast<unsigned long long>(g_mix));
    return 0;
}

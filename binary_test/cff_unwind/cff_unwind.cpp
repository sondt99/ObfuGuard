// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Exceptions and stack walks driven THROUGH frames the flattener is allowed to
// touch.
//
// Nothing in the corpus tests this, and it is not an oversight: control-flow
// flattening currently refuses any function whose UNWIND_INFO has prolog codes,
// so the only functions it rewrites are ones no unwinder ever has to describe.
// The moment that gate is relaxed -- and it should be, it costs 98% of the
// corpus -- the first question is whether a frame the flattener rewrote can
// still be unwound, and there is no program here that asks it.
//
// This is that program, written before the change rather than after, so it can
// fail on the version that needs fixing instead of being tuned to pass on the
// version that shipped.
//
// What makes a bad frame visible:
//
//   * destructor counts. A frame whose unwind data is wrong does not run its
//     destructors -- the unwinder walks past it, or lands somewhere arbitrary.
//     Every RAII object here records itself, so a skipped frame changes a
//     number rather than merely crashing some of the time.
//   * rethrow at depth. Each level catches, does work, and rethrows, so the
//     stack is unwound in pieces instead of once.
//   * a stack walk from the deepest frame, where the unwinder is asked to
//     describe every frame below it without any exception in flight.
//   * values live across the throw in callee-saved registers, which is what
//     the prolog unwind codes exist to restore.

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

uint64_t g_trace = 1469598103934665603ull;
int g_destroyed = 0;
int g_caught = 0;
int g_rethrown = 0;

void mix(uint64_t v) {
    g_trace = (g_trace ^ v) * 1099511628211ull;
}

// Records its own destruction. If a frame is unwound incorrectly this object's
// destructor never runs, and the count at the end says so.
struct Marker {
    int id;
    uint64_t payload;
    explicit Marker(int i) : id(i), payload(0x9E3779B97F4A7C15ull * static_cast<uint64_t>(i + 1)) {
        mix(0x1000u + static_cast<uint64_t>(id));
    }
    ~Marker() {
        ++g_destroyed;
        mix(0x2000u + static_cast<uint64_t>(id) + payload);
    }
};

struct Failure : std::runtime_error {
    int depth;
    Failure(int d, const std::string& what) : std::runtime_error(what), depth(d) {}
};

// A frame with locals, a call, and values the compiler must keep live across
// the call -- which is what forces a prologue with unwind codes rather than a
// leaf.
uint64_t descend(int depth, int limit, uint64_t carried);

uint64_t work(int depth, uint64_t carried) {
    // Enough live state to make the compiler spill into callee-saved registers,
    // which the prolog unwind codes are responsible for restoring.
    uint64_t a = carried ^ (0x5851F42D4C957F2Dull * static_cast<uint64_t>(depth + 1));
    uint64_t b = (a >> 7) | (a << 57);
    uint64_t c = a + b * 0x2545F4914F6CDD1Dull;
    for (int i = 0; i < 8; ++i)
        c = (c ^ (c >> 11)) * 0xBF58476D1CE4E5B9ull + static_cast<uint64_t>(i);
    mix(c);
    return c;
}

uint64_t descend(int depth, int limit, uint64_t carried) {
    Marker here(depth);
    const uint64_t local = work(depth, carried);

    if (depth >= limit)
        throw Failure(depth, "bottom reached at depth " + std::to_string(depth));

    try {
        return descend(depth + 1, limit, local);
    }
    catch (const Failure& f) {
        ++g_caught;
        mix(0x3000u + static_cast<uint64_t>(f.depth));
        // Every other level rethrows, so the stack unwinds in pieces and each
        // piece crosses a different set of frames.
        if ((depth & 1) == 0) {
            ++g_rethrown;
            throw;
        }
        return local ^ static_cast<uint64_t>(f.depth);
    }
}

#if defined(_WIN32)
// Ask the OS to describe every frame below this one. A frame whose unwind data
// is wrong either truncates the walk or stops it dead; both change the count.
uint64_t walk_the_stack(int depth, int limit) {
    if (depth < limit) {
        Marker here(1000 + depth);
        const uint64_t deeper = walk_the_stack(depth + 1, limit);
        return deeper ^ (0x100000001B3ull * static_cast<uint64_t>(depth));
    }
    void* frames[64];
    const USHORT n = CaptureStackBackTrace(0, 64, frames, nullptr);
    mix(0x4000u + n);
    return n;
}
#else
uint64_t walk_the_stack(int depth, int limit) {
    if (depth < limit) {
        Marker here(1000 + depth);
        return walk_the_stack(depth + 1, limit) ^ (0x100000001B3ull * static_cast<uint64_t>(depth));
    }
    mix(0x4000u);
    return 0;
}
#endif

} // namespace

int main() {
    uint64_t result = 0;

    for (int limit = 3; limit <= 9; ++limit) {
        g_destroyed = 0;
        g_caught = 0;
        g_rethrown = 0;
        try {
            result ^= descend(0, limit, static_cast<uint64_t>(limit));
        }
        catch (const Failure& f) {
            mix(0x5000u + static_cast<uint64_t>(f.depth));
            result ^= static_cast<uint64_t>(f.depth);
        }
        // One Marker per frame entered, every one of them destroyed.
        std::printf("limit %-2d destroyed %-3d caught %-3d rethrown %-3d\n",
                    limit, g_destroyed, g_caught, g_rethrown);
        if (g_destroyed != limit + 1)
            std::printf("  MISMATCH: %d frames entered, %d destructors ran\n",
                        limit + 1, g_destroyed);
    }

    const uint64_t frames = walk_the_stack(0, 12);
    std::printf("stack walk  %s\n", frames ? "frames captured" : "unavailable");

    // Nested, with a destructor that itself calls a function that throws and
    // catches: unwinding re-entered while unwinding.
    g_destroyed = 0;
    try {
        Marker outer(900);
        try {
            Marker inner(901);
            throw Failure(0, "inner");
        }
        catch (const Failure&) {
            ++g_caught;
            try {
                throw std::logic_error("during handling");
            }
            catch (const std::logic_error&) {
                ++g_caught;
                mix(0x6000u);
            }
            throw;
        }
    }
    catch (const Failure&) {
        mix(0x7000u);
    }
    std::printf("nested      destroyed %d\n", g_destroyed);

    std::printf("result      %016llx\n", static_cast<unsigned long long>(result));
    std::printf("trace       %016llx\n", static_cast<unsigned long long>(g_trace));
    return 0;
}

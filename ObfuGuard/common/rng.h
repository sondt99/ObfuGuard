// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
#pragma once

#include <cstdint>
#include <iterator>
#include <random>

namespace ObfuGuard {

// Every random choice the tool makes comes from here, so that a run can be repeated exactly.
//
// Both engines are random by design -- flattening shuffles the dispatcher's comparison order and junk mode picks its filler at random -- which means two runs over the same input produce different bytes. That is the point of the obfuscation and a serious problem for everything else: CI cannot diff output, a bug that fires once cannot be made to fire again, and "it worked on my machine" is unanswerable.
//
// Setting OBFUGUARD_SEED pins the stream. The seed actually used is printed on every run, including when it came from the system, so a failing run can be reproduced from its own log.
//
// Determinism here is deliberately stronger than "same program, same machine". std::shuffle, std::uniform_int_distribution and std::default_random_engine are all implementation-defined: libstdc++ and MSVC disagree about every one of them, so leaning on the standard library would give a seed that means something different on each host. The generator below is std::mt19937, whose output sequence IS specified, and the two things built on it -- a bounded draw and a Fisher-Yates shuffle -- are written out here rather than borrowed. The result is that a seed reproduces the same output on Linux and on Windows, which is what makes a Windows-only failure something a Linux machine can investigate.
class Rng {
public:
    explicit Rng(uint64_t seed_value) : engine_(seed_from(seed_value)) {}
    Rng() : Rng(0) {}

    // Raw draw. Specified by the standard for mt19937, hence portable. mt19937::result_type is uint_fast32_t, which is 64 bits wide on LP64 -- but the engine is defined to produce values below 2^32, so the narrowing is exact. Saying so keeps the promise visible on both hosts.
    uint32_t next() { return static_cast<uint32_t>(engine_()); }

    // Uniform in [0, bound). Rejection sampling on a power-of-two mask: the obvious `next() % bound` is biased whenever bound is not a power of two, and std::uniform_int_distribution is portable in its *distribution* but not in the particular values it draws.
    uint32_t bounded(uint32_t bound) {
        if (bound <= 1)
            return 0;
        uint32_t mask = bound - 1;
        mask |= mask >> 1;
        mask |= mask >> 2;
        mask |= mask >> 4;
        mask |= mask >> 8;
        mask |= mask >> 16;
        for (;;) {
            const uint32_t candidate = next() & mask;
            if (candidate < bound)
                return candidate;
        }
    }

    // Uniform in [low, high], inclusive, to match the interface it replaces.
    int uniform(int low, int high) {
        if (high <= low)
            return low;
        return low + static_cast<int>(
            bounded(static_cast<uint32_t>(high - low + 1)));
    }

    // Fisher-Yates. std::shuffle would do, except that libstdc++ and MSVC produce different permutations from the same engine state.
    template <typename RandomIt>
    void shuffle(RandomIt first, RandomIt last) {
        const auto count = last - first;
        if (count < 2)
            return;
        for (auto i = count - 1; i > 0; --i) {
            const auto j = static_cast<decltype(i)>(bounded(static_cast<uint32_t>(i + 1)));
            if (i != j) {
                using std::swap;
                swap(first[i], first[j]);
            }
        }
    }

private:
    static std::mt19937 seed_from(uint64_t site);
    std::mt19937 engine_;
};

// The seed this process is using. Read from OBFUGUARD_SEED once, or drawn from the system when that is unset or unreadable. Announced on first use.
uint64_t base_seed();

// Distinct streams for distinct decisions: seeding every generator with the same value would have the dispatcher shuffle and the junk filler walking one sequence together, so a change to one would move the other.
//
// 0x2 was the flattener's filler and is left out rather than reused: the engine no longer writes over the old body past its jump, and giving the number to something else would silently change what every other site draws for a seed somebody recorded.
enum : uint64_t {
    RNG_SITE_CFF_SHUFFLE = 0x1,
    RNG_SITE_JUNK        = 0x3,
};

} // namespace ObfuGuard

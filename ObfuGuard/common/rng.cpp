// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
#include "rng.h"

#include <cstdlib>
#include <iostream>
#include <string>

namespace ObfuGuard {

namespace {

// Parses OBFUGUARD_SEED, or draws one. Called once, by the function below.
uint64_t read_seed(bool& from_environment, bool& malformed) {
    from_environment = false;
    malformed = false;
#if defined(_MSC_VER)
    // getenv is deprecated under MSVC's secure-CRT warnings; _dupenv_s is the
    // sanctioned form and hands back an allocation to free.
    char* raw = nullptr;
    size_t raw_len = 0;
    const bool present = _dupenv_s(&raw, &raw_len, "OBFUGUARD_SEED") == 0 && raw != nullptr;
    const std::string text = present ? std::string(raw) : std::string();
    std::free(raw);
    if (!present || text.empty())
#else
    const char* raw = std::getenv("OBFUGUARD_SEED");
    const std::string text = raw ? std::string(raw) : std::string();
    if (text.empty())
#endif
    {
        std::random_device device;
        // random_device yields 32 bits; the seed is 64 so that two runs an hour
        // apart are not quietly sharing a birthday-sized space.
        return (static_cast<uint64_t>(device()) << 32) | device();
    }

    try {
        size_t consumed = 0;
        // base 0: 0x1234 and 1234 both work, because a seed copied out of a log
        // should paste back in whatever form it was printed.
        const unsigned long long value = std::stoull(text, &consumed, 0);
        if (consumed == text.size()) {
            from_environment = true;
            return static_cast<uint64_t>(value);
        }
    }
    catch (const std::exception&) {
        // falls through to the malformed path
    }

    malformed = true;
    std::random_device device;
    return (static_cast<uint64_t>(device()) << 32) | device();
}

} // namespace

uint64_t base_seed() {
    static bool from_environment = false;
    static bool malformed = false;
    static const uint64_t seed = read_seed(from_environment, malformed);
    static const bool announced = [] {
        if (malformed) {
            // Loudly, because the whole reason to set this variable is to get a
            // repeatable run, and silently ignoring a typo would hand back a
            // random one that looks repeatable until it is not.
            std::cerr << "Warning: OBFUGUARD_SEED is not a number; ignoring it "
                         "and using a random seed.\n";
        }
        std::cout << "[seed] " << seed
                  << (from_environment
                          ? " (from OBFUGUARD_SEED)\n"
                          : " (random; set OBFUGUARD_SEED to this value to repeat"
                            " this run)\n");
        return true;
    }();
    (void)announced;
    return seed;
}

std::mt19937 Rng::seed_from(uint64_t site) {
    const uint64_t base = base_seed();
    // seed_seq rather than a plain integer: mt19937 seeded from a small value
    // starts out poorly mixed, and the four words below keep the base seed and
    // the site identifier from cancelling each other.
    std::seed_seq sequence{
        static_cast<uint32_t>(base & 0xFFFFFFFFu),
        static_cast<uint32_t>(base >> 32),
        static_cast<uint32_t>(site & 0xFFFFFFFFu),
        static_cast<uint32_t>(site >> 32),
    };
    return std::mt19937(sequence);
}

} // namespace ObfuGuard

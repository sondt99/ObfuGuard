// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// A binary that is large because it has a great many distinct functions, which
// is the axis the rest of the corpus does not cover.
//
// Every other program here is between 140 KB and 300 KB with 400 to 900 .pdata
// ranges, and almost all of that is the CRT. The parts that belong to the
// program are a few dozen functions. That says nothing about what happens when
// an engine meets a real release binary, where the interesting counts are in
// the thousands and where the section budget, the branch distances and the
// relocation table all start to matter at once.
//
// What this brings:
//
//   * ~1000 distinct functions, each with a real frame, each actually called.
//     Template expansion rather than copy-paste, but every instantiation gets
//     a different constant and a different shape so /OPT:ICF cannot fold them
//     into one.
//   * a dispatch table of 1000 function pointers in .rdata, which is 1000 base
//     relocations pointing at code -- the exact thing junk mode must not break
//     when it moves a body.
//   * dense switches on top of that, so MSVC emits real jump tables.
//   * call chains deep enough that a mis-relocated branch lands somewhere
//     visible instead of somewhere harmless.
//
// Deterministic: one checksum line, no input, no clock, no randomness.

#include <array>
#include <cstdint>
#include <cstdio>
#include <utility>

namespace {

constexpr int kFunctions = 2500;

uint64_t mix(uint64_t h, uint64_t v) {
    return (h ^ v) * 1099511628211ull;
}

// Each instantiation is a different function: the constants come from N, and
// the control flow it takes depends on N as well, so none of them are
// byte-identical and the linker cannot fold them.
template <int N>
uint64_t step(uint64_t x) {
    constexpr uint64_t kA = 0x9E3779B97F4A7C15ull + static_cast<uint64_t>(N) * 0x100000001B3ull;
    constexpr uint64_t kB = 0xBF58476D1CE4E5B9ull ^ (static_cast<uint64_t>(N) << 17);
    constexpr int kShift = 7 + (N % 23);

    uint64_t a = x ^ kA;
    uint64_t b = (a << kShift) | (a >> (64 - kShift));

    // A switch dense enough for a jump table, with arms that differ per N.
    switch (static_cast<int>(a % 12)) {
    case 0:  b += kB; break;
    case 1:  b ^= kB >> 3; break;
    case 2:  b *= 0x2545F4914F6CDD1Dull; break;
    case 3:  b -= kA; break;
    case 4:  b = (b >> 11) | (b << 53); break;
    case 5:  b += static_cast<uint64_t>(N) * 7u; break;
    case 6:  b ^= (a * kB); break;
    case 7:  b = ~b + kA; break;
    case 8:  b += (a >> 5) ^ kB; break;
    case 9:  b *= (static_cast<uint64_t>(N) | 1u); break;
    case 10: b ^= 0xFF51AFD7ED558CCDull; break;
    default: b += (a ^ kB) >> 2; break;
    }

    // A loop whose trip count depends on N, so the bodies differ in length too.
    for (int i = 0; i < 3 + (N % 5); ++i)
        b = mix(b, static_cast<uint64_t>(i) + kA);

    return b;
}

using Fn = uint64_t (*)(uint64_t);

// The table: 1000 pointers to code, in read-only data. On an ASLR image every
// one of them is a base relocation into .text.
template <int... Is>
constexpr auto make_table(std::integer_sequence<int, Is...>) {
    return std::array<Fn, sizeof...(Is)>{ &step<Is>... };
}

const auto g_table = make_table(std::make_integer_sequence<int, kFunctions>{});

} // namespace

int main() {
    uint64_t h = 1469598103934665603ull;

    // Every function in the table, called through the pointer, so none of them
    // can be inlined away and all 1000 bodies are reachable at run time.
    for (int round = 0; round < 3; ++round) {
        for (int i = 0; i < kFunctions; ++i)
            h = mix(h, g_table[i](h + static_cast<uint64_t>(round)));
    }

    // Again through a switch on the index, so the jump tables are exercised
    // rather than merely present.
    uint64_t g = 0;
    for (int i = 0; i < kFunctions; i += 7) {
        switch (i % 8) {
        case 0: g += g_table[i](h); break;
        case 1: g ^= g_table[i](h >> 1); break;
        case 2: g += g_table[i](h << 1); break;
        case 3: g ^= g_table[i](~h); break;
        case 4: g += g_table[i](h * 3); break;
        case 5: g ^= g_table[i](h + i); break;
        case 6: g += g_table[i](h - i); break;
        default: g ^= g_table[i](h ^ i); break;
        }
    }

    std::printf("functions   %d\n", kFunctions);
    std::printf("rolling     %016llx\n", static_cast<unsigned long long>(h));
    std::printf("gathered    %016llx\n", static_cast<unsigned long long>(g));
    return 0;
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target: branches that do not land on a function entry.
//
// The bodies below are long enough that MSVC emits `jmp rel32` for the local
// jumps, and several of them end identically so /OPT:ICF can fold the tails.
// Both patterns produce a branch whose destination is in the *middle* of a
// function. An obfuscator that keeps a trampoline only at the entry and fills
// the rest with junk will send control flow into that junk.

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

static int classify(int v) {
    // Unsigned on purpose: `acc << 3` and `acc += v` would both overflow a signed
    // int here, which is undefined behaviour -- and a regression target whose
    // baseline is undefined cannot be an oracle for anything. Unsigned arithmetic
    // wraps by definition, so the original and the obfuscated build are required
    // to agree on an answer that is actually specified.
    std::uint32_t acc = 0;
    const std::uint32_t uv = static_cast<std::uint32_t>(v);
    // Long enough to push the loop-back edge past rel8 range.
    for (std::uint32_t i = 0; i < 64; ++i) {
        acc += (uv ^ i) & 0x3Fu;
        acc ^= (acc << 3) | (acc >> 5);
        acc &= 0x7FFFFFFFu;
        if (acc % 7u == 0) acc += uv;
        if (acc % 11u == 0) acc -= i;
        if (acc % 13u == 0) acc ^= 0x5A5Au;
    }
    return static_cast<int>(acc & 0xFFFFu);
}

static int summarize_a(const std::vector<int>& xs) {
    int total = 0;
    for (int x : xs) total += classify(x);
    return total % 9973;
}

static int summarize_b(const std::vector<int>& xs) {
    int total = 0;
    for (int x : xs) total += classify(x);
    return total % 9973;  // identical tail to summarize_a -> ICF candidate
}

static const char* bucket(int v) {
    switch (v % 5) {
    case 0: return "zero";
    case 1: return "one";
    case 2: return "two";
    case 3: return "three";
    default: return "many";
    }
}

// Seeds come from stdin when there are any, so different inputs take different
// paths through classify()'s branch soup and through the jump table in bucket().
// A stdout comparison on one canned input cannot distinguish an obfuscator that
// corrupted a rarely-taken branch from one that did not; this is what
// match_check.py's inputs/ directory exists to vary.
int main() {
    std::vector<int> xs;
    int seed = 0;
    while (std::cin >> seed) xs.push_back(seed);
    if (xs.empty())
        for (int i = 1; i <= 40; ++i) xs.push_back(i * 37);

    const int a = summarize_a(xs);
    const int b = summarize_b(xs);
    std::cout << "a=" << a << " b=" << b << " equal=" << (a == b ? "yes" : "no") << "\n";
    for (int i = 0; i < 5; ++i)
        std::cout << i << " -> " << bucket(i) << "\n";
    std::cout << "classify(12345)=" << classify(12345) << "\n";
    return a == b ? 0 : 1;
}

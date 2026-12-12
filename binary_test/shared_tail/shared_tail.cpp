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

#include <iostream>
#include <string>
#include <vector>

static int classify(int v) {
    int acc = 0;
    // Long enough to push the loop-back edge past rel8 range.
    for (int i = 0; i < 64; ++i) {
        acc += (v ^ i) & 0x3F;
        acc ^= (acc << 3) | (acc >> 5);
        acc &= 0x7FFFFFFF;
        if (acc % 7 == 0) acc += v;
        if (acc % 11 == 0) acc -= i;
        if (acc % 13 == 0) acc ^= 0x5A5A;
    }
    return acc & 0xFFFF;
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

int main() {
    std::vector<int> xs;
    for (int i = 1; i <= 40; ++i) xs.push_back(i * 37);

    const int a = summarize_a(xs);
    const int b = summarize_b(xs);
    std::cout << "a=" << a << " b=" << b << " equal=" << (a == b ? "yes" : "no") << "\n";
    for (int i = 0; i < 5; ++i)
        std::cout << i << " -> " << bucket(i) << "\n";
    std::cout << "classify(12345)=" << classify(12345) << "\n";
    return a == b ? 0 : 1;
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <random>
#include <array>
int main() {
    std::mt19937 rng(777u);
    std::uniform_int_distribution<int> d6(1, 6);
    std::array<int, 7> hist{};
    for (int i = 0; i < 600; ++i) ++hist[static_cast<std::size_t>(d6(rng))];
    for (int f = 1; f <= 6; ++f) std::cout << f << ": " << hist[static_cast<std::size_t>(f)] << '\n';
    return 0;
}

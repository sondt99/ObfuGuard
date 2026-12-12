// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
static constexpr int kLimit = 25;
static constexpr double kRatio = 1.6180339887;
static int square(int v) { return v * v; }
int main() {
    constexpr int table[] = {1, 2, 4, 8, 16, 32};
    for (int v : table) std::cout << v << "^2=" << square(v) << ' ';
    std::cout << "\nlimit=" << kLimit << " ratio=" << kRatio << '\n';
    const int* p = table;
    for (int i = 0; i < 6; ++i) std::cout << p[i] << ' ';
    std::cout << '\n';
    return 0;
}

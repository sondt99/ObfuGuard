// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
int main() {
    long long x = 0, y = 0;
    if (!(std::cin >> x >> y)) { x = 5; y = 7; }
    long long r = 1; for (long long i = 0; i < y; ++i) r *= x;
    std::cout << x << '^' << y << " = " << r << '\n';
    return 0;
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <iomanip>
int main() {
    double p = 1000.0, r = 0.05;
    std::cout << std::fixed << std::setprecision(4);
    for (int y = 1; y <= 20; ++y) { p *= (1.0 + r); std::cout << "year " << y << ": " << p << '\n'; }
    return 0;
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <iomanip>
int main() {
    std::cout << std::fixed << std::setprecision(4);
    for (double a = -3; a <= 3; a += 1.5)
        for (double b = -4; b <= 4; b += 2.0) {
            if (a == 0.0) std::cout << "a=0 b=" << b << (b == 0.0 ? " infinite\n" : " no solution\n");
            else          std::cout << a << "x+" << b << "=0 -> x=" << -b / a << '\n';
        }
    return 0;
}

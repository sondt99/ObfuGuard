// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
int main() {
    std::string x = "alpha", y = "beta";
    std::cout << (x < y) << (x == y) << (x > y) << '\n';
    for (int a = -2; a <= 2; ++a)
        for (int b = -2; b <= 2; ++b)
            std::cout << a << (a < b ? '<' : a > b ? '>' : '=') << b << ' ';
    std::cout << '\n';
    return 0;
}

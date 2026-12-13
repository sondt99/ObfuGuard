// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
int main() {
    int a = 0, b = 0;
    if (!(std::cin >> a >> b)) { a = 42; b = 17; }
    std::cout << (a > b ? a : b) << " is larger\n";
    std::cout << (a < b ? a : b) << " is smaller\n";
    return 0;
}

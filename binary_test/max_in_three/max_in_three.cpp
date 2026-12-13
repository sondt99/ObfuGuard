// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <algorithm>
int main() {
    int a = 0, b = 0, c = 0;
    if (!(std::cin >> a >> b >> c)) { a = 3; b = 9; c = 5; }
    std::cout << "max=" << std::max({a, b, c}) << " min=" << std::min({a, b, c}) << '\n';
    return 0;
}

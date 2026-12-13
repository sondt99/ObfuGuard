// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
int main() {
    const int n = 9;
    for (int i = 1; i <= n; i += 2) std::cout << std::string((n - i) / 2, ' ') << std::string(i, '*') << '\n';
    for (int i = n - 2; i >= 1; i -= 2) std::cout << std::string((n - i) / 2, ' ') << std::string(i, '*') << '\n';
    return 0;
}

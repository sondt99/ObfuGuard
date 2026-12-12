// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
int main() {
    for (int i = 1; i <= 10; ++i) std::cout << std::string(i, '*') << '\n';
    for (int i = 10; i >= 1; --i) std::cout << std::string(i, '#') << '\n';
    return 0;
}

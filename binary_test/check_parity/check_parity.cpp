// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
int main() {
    for (int i = -5; i <= 5; ++i) std::cout << i << ": " << (i % 2 == 0 ? "even" : "odd") << '\n';
    return 0;
}

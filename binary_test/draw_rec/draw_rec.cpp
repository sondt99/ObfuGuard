// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
int main() {
    for (int h = 2; h <= 6; ++h) {
        int w = h * 2;
        for (int r = 0; r < h; ++r) std::cout << std::string(w, r == 0 || r == h - 1 ? '#' : '.') << '\n';
        std::cout << '\n';
    }
    return 0;
}

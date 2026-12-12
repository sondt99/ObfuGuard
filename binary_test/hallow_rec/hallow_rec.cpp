// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
int main() {
    const int w = 12, h = 6;
    for (int r = 0; r < h; ++r) {
        for (int c = 0; c < w; ++c)
            std::cout << ((r == 0 || r == h - 1 || c == 0 || c == w - 1) ? '*' : ' ');
        std::cout << '\n';
    }
    return 0;
}

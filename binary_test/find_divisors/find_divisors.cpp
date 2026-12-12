// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
int main() {
    for (int n : {1, 12, 36, 97, 360, 1024}) {
        std::cout << n << ':';
        for (int d = 1; d <= n; ++d) if (n % d == 0) std::cout << ' ' << d;
        std::cout << '\n';
    }
    return 0;
}

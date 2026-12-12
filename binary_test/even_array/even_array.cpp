// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <vector>
int main() {
    std::vector<int> v; for (int i = 0; i < 50; ++i) v.push_back(i * 7 % 23);
    int e = 0, o = 0;
    for (int x : v) { if (x % 2 == 0) { ++e; std::cout << x << ' '; } else ++o; }
    std::cout << "\neven=" << e << " odd=" << o << '\n';
    return 0;
}

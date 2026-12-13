// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <vector>
#include <algorithm>
int main() {
    std::vector<int> a, b;
    for (int i = 0; i < 20; ++i) a.push_back(i * 2);
    for (int i = 0; i < 20; ++i) b.push_back(i * 3 + 1);
    std::vector<int> m(a.size() + b.size());
    std::merge(a.begin(), a.end(), b.begin(), b.end(), m.begin());
    for (int x : m) std::cout << x << ' ';
    std::cout << "\nsize=" << m.size() << '\n';
    return 0;
}

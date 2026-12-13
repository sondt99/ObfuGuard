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
    std::vector<int> v; for (int i = 0; i < 25; ++i) v.push_back(i * 3);
    std::reverse(v.begin(), v.end());
    for (int x : v) std::cout << x << ' ';
    std::cout << '\n';
    for (std::size_t i = 0, j = v.size() - 1; i < j; ++i, --j) std::swap(v[i], v[j]);
    for (int x : v) std::cout << x << ' ';
    std::cout << '\n';
    return 0;
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <vector>
int main() {
    std::vector<int> v; for (int i = 0; i < 37; ++i) v.push_back((i * 31 + 11) % 101);
    std::size_t bi = 0; for (std::size_t i = 1; i < v.size(); ++i) if (v[i] > v[bi]) bi = i;
    std::cout << "largest=" << v[bi] << " at index " << bi << '\n';
    return 0;
}

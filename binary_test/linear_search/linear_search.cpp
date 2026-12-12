// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <vector>
int main() {
    std::vector<int> v; for (int i = 0; i < 60; ++i) v.push_back((i * 17) % 59);
    for (int key : {0, 17, 34, 58, 100}) {
        int found = -1;
        for (std::size_t i = 0; i < v.size(); ++i) if (v[i] == key) { found = int(i); break; }
        std::cout << "key " << key << " -> " << found << '\n';
    }
    return 0;
}

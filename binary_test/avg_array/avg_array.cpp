// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <iomanip>
#include <vector>
int main() {
    std::vector<int> v;
    for (int i = 1; i <= 40; ++i) v.push_back(i * i % 97);
    long long s = 0; for (int x : v) s += x;
    std::cout << std::fixed << std::setprecision(5);
    std::cout << "n=" << v.size() << " sum=" << s << " avg=" << double(s) / double(v.size()) << '\n';
    return 0;
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
int main() {
    long long acc = 0;
    for (int i = 1; i <= 1000; ++i) { acc += i; if (i % 97 == 0) acc -= i / 2; }
    int i = 0; while (i < 10) { std::cout << i << ' '; ++i; }
    std::cout << "\nacc=" << acc << '\n';
    do { --i; } while (i > 5);
    std::cout << "i=" << i << '\n';
    return 0;
}

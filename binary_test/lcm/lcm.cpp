// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
static long long gcd(long long a, long long b) { while (b) { long long t = a % b; a = b; b = t; } return a; }
int main() {
    for (long long a = 4; a <= 40; a += 6)
        for (long long b = 6; b <= 36; b += 5)
            std::cout << "lcm(" << a << ',' << b << ")=" << a / gcd(a, b) * b << '\n';
    return 0;
}

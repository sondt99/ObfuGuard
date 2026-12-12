// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
static int digits(long long v) { int s = 0; if (v < 0) v = -v; while (v) { s += int(v % 10); v /= 10; } return s; }
int main() {
    long long v = 0;
    if (!(std::cin >> v)) v = 987654321;
    std::cout << v << " -> " << digits(v) << '\n';
    for (long long x = 1; x <= 1000000; x *= 7) std::cout << x << " -> " << digits(x) << '\n';
    return 0;
}

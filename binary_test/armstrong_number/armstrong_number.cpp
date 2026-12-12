// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
static bool armstrong(int v) {
    int n = 0, t = v; while (t) { ++n; t /= 10; }
    long long s = 0; t = v;
    while (t) { long long d = t % 10, p = 1; for (int i = 0; i < n; ++i) p *= d; s += p; t /= 10; }
    return s == v;
}
int main() { for (int v = 1; v <= 10000; ++v) if (armstrong(v)) std::cout << v << '\n'; return 0; }

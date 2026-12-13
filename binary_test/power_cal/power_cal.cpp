// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
static long long ipow(long long b, int e) { long long r = 1; while (e-- > 0) r *= b; return r; }
int main() { for (int e = 0; e <= 12; ++e) std::cout << "2^" << e << "=" << ipow(2, e) << " 3^" << e << "=" << ipow(3, e) << '\n'; return 0; }

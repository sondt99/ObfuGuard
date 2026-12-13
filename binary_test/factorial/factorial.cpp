// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
static unsigned long long fact(unsigned n) { return n < 2 ? 1 : n * fact(n - 1); }
int main() { for (unsigned n = 0; n <= 20; ++n) std::cout << n << "! = " << fact(n) << '\n'; return 0; }

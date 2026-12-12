// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
int main() {
    long long n = 0;
    if (!(std::cin >> n)) n = 100;
    long long s = 0; for (long long i = 1; i <= n; ++i) s += i;
    std::cout << "sum(1.." << n << ") = " << s << " closed=" << n * (n + 1) / 2 << '\n';
    return 0;
}

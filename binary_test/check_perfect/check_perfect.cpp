// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
int main() {
    for (int n = 2; n <= 10000; ++n) {
        int s = 1;
        for (int d = 2; d * d <= n; ++d) if (n % d == 0) { s += d; if (d != n / d) s += n / d; }
        if (s == n) std::cout << n << " is perfect\n";
    }
    return 0;
}

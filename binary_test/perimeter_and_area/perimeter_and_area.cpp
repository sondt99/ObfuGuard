// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <iomanip>
int main() {
    std::cout << std::fixed << std::setprecision(3);
    for (double w = 1.5; w <= 10.0; w += 2.25)
        for (double h = 2.0; h <= 8.0; h += 3.0)
            std::cout << w << 'x' << h << " perim=" << 2*(w+h) << " area=" << w*h << '\n';
    return 0;
}

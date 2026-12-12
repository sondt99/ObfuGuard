// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
int main() {
    for (int v = -3; v <= 3; ++v) {
        if (v < 0)        std::cout << v << " negative\n";
        else if (v == 0)  std::cout << v << " zero\n";
        else if (v % 2)   std::cout << v << " positive odd\n";
        else              std::cout << v << " positive even\n";
    }
    return 0;
}

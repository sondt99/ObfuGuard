// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
int main() {
    for (int w : {10, 20, 40, 60}) { std::cout << std::string(w, '-') << '\n'; std::cout << std::string(w, '=') << '\n'; }
    return 0;
}

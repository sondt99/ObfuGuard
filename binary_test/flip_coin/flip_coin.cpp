// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <random>
int main() {
    // Fixed seed: the obfuscated build must print exactly the same sequence.
    std::mt19937 rng(20251212u);
    std::bernoulli_distribution coin(0.5);
    int heads = 0;
    for (int i = 0; i < 100; ++i) { bool h = coin(rng); heads += h; std::cout << (h ? 'H' : 'T'); }
    std::cout << "\nheads=" << heads << '\n';
    return 0;
}

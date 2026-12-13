// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <random>
int main() {
    std::mt19937 rng(0xC0FFEEu);
    const char* names[] = {"red","green","blue","cyan","magenta","yellow"};
    for (int i = 0; i < 20; ++i) {
        unsigned v = rng() & 0xFFFFFFu;
        std::cout << names[v % 6] << " #" << std::hex << v << std::dec << '\n';
    }
    return 0;
}

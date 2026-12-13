// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
int main() {
    const char* st[] = {"RED", "GREEN", "YELLOW"};
    const int dur[] = {30, 25, 5};
    int clock = 0;
    for (int cycle = 0; cycle < 4; ++cycle)
        for (int i = 0; i < 3; ++i) { std::cout << clock << "s " << st[i] << " for " << dur[i] << "s\n"; clock += dur[i]; }
    std::cout << "total=" << clock << "s\n";
    return 0;
}

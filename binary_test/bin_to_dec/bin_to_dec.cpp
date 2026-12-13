// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
int main() {
    const char* cases[] = {"0","1","1010","11111111","100000000000","1101011"};
    for (const char* c : cases) {
        unsigned long long v = 0;
        for (const char* p = c; *p; ++p) v = v * 2 + unsigned(*p - '0');
        std::cout << c << " = " << v << '\n';
    }
    return 0;
}

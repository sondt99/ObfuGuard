// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
#include <algorithm>
int main() {
    for (const char* c : {"ObfuGuard","portable executable","12345",""}) {
        std::string s(c); std::reverse(s.begin(), s.end());
        std::cout << '"' << c << "\" -> \"" << s << "\"\n";
    }
    return 0;
}

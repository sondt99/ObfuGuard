// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
static bool pal(const std::string& s) { for (std::size_t i = 0, j = s.size(); i + 1 < j; ++i, --j) if (s[i] != s[j-1]) return false; return true; }
int main() {
    for (const char* c : {"level","racecar","obfuguard","abba","x",""})
        std::cout << '"' << c << "\" -> " << (pal(c) ? "yes" : "no") << '\n';
    return 0;
}

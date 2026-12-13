// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
int main() {
    std::string s = "ObfuGuard counts characters deterministically";
    int counts[26] = {0}; int other = 0;
    for (char c : s) { if (c >= 'a' && c <= 'z') ++counts[c - 'a']; else if (c >= 'A' && c <= 'Z') ++counts[c - 'A']; else ++other; }
    for (int i = 0; i < 26; ++i) if (counts[i]) std::cout << char('a' + i) << ':' << counts[i] << ' ';
    std::cout << "\nother=" << other << '\n';
    return 0;
}

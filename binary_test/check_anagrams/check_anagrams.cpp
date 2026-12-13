// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
#include <algorithm>
static bool ana(std::string a, std::string b) { std::sort(a.begin(), a.end()); std::sort(b.begin(), b.end()); return a == b; }
int main() {
    const char* pairs[][2] = {{"listen","silent"},{"hello","world"},{"evil","vile"},{"abc","abcd"}};
    for (auto& p : pairs) std::cout << p[0] << " / " << p[1] << " -> " << (ana(p[0], p[1]) ? "anagram" : "no") << '\n';
    return 0;
}

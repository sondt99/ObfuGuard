// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <map>
#include <string>
int main() {
    std::string s = "the quick brown fox jumps over the lazy dog the end";
    std::map<std::string, int> freq;
    std::string w;
    for (char c : s + " ") { if (c == ' ') { if (!w.empty()) { ++freq[w]; w.clear(); } } else w += c; }
    for (const auto& kv : freq) std::cout << kv.first << '=' << kv.second << '\n';
    return 0;
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
static std::string shift(const std::string& s, int k) {
    std::string o; o.reserve(s.size());
    for (char c : s) {
        if (c >= 'a' && c <= 'z')      o += char('a' + ((c - 'a' + k) % 26 + 26) % 26);
        else if (c >= 'A' && c <= 'Z') o += char('A' + ((c - 'A' + k) % 26 + 26) % 26);
        else                           o += c;
    }
    return o;
}
int main() {
    const std::string msg = "Attack at dawn, ObfuGuard!";
    for (int k = 1; k <= 25; k += 6) {
        std::string e = shift(msg, k);
        std::cout << k << ": " << e << " | " << shift(e, -k) << '\n';
    }
    return 0;
}

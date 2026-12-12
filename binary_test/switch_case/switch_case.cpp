// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
static const char* grade(int s) {
    switch (s / 10) {
    case 10: case 9: return "A";
    case 8:  return "B";
    case 7:  return "C";
    case 6:  return "D";
    default: return "F";
    }
}
int main() {
    for (int s = 0; s <= 100; s += 7) std::cout << s << " -> " << grade(s) << '\n';
    return 0;
}

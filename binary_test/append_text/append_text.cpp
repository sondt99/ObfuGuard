// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <fstream>
#include <string>
int main() {
    const char* path = "append_text.out.txt";
    { std::ofstream f(path, std::ios::trunc); if (!f) { std::cerr << "cannot create\n"; return 1; } f << "line 0\n"; }
    for (int i = 1; i <= 5; ++i) { std::ofstream f(path, std::ios::app); if (!f) return 1; f << "line " << i << '\n'; }
    std::ifstream in(path);
    if (!in) { std::cerr << "cannot read\n"; return 1; }
    std::string l; int n = 0;
    while (std::getline(in, l)) { std::cout << n++ << ": " << l << '\n'; }
    in.close();
    std::remove(path);
    std::cout << "lines=" << n << '\n';
    return 0;
}

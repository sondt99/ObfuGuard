// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
#include <vector>
#include <algorithm>
struct Point { int x, y; };
struct Named { std::string name; Point p; int weight; };
int main() {
    std::vector<Named> v{{"origin",{0,0},3},{"east",{5,0},1},{"north",{0,7},2},{"far",{9,9},5}};
    std::sort(v.begin(), v.end(), [](const Named& a, const Named& b){ return a.weight < b.weight; });
    for (const auto& n : v) std::cout << n.name << " (" << n.p.x << ',' << n.p.y << ") w=" << n.weight << '\n';
    long long dot = 0; for (const auto& n : v) dot += 1LL * n.p.x * n.p.y;
    std::cout << "dot=" << dot << '\n';
    return 0;
}

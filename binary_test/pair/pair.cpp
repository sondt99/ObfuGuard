// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <utility>
#include <vector>
#include <algorithm>
int main() {
    std::vector<std::pair<int,std::string>> v{{3,"three"},{1,"one"},{4,"four"},{1,"uno"},{5,"five"}};
    std::stable_sort(v.begin(), v.end(), [](auto& a, auto& b){ return a.first < b.first; });
    for (auto& p : v) std::cout << p.first << "=>" << p.second << '\n';
    auto mm = std::minmax_element(v.begin(), v.end(), [](auto& a, auto& b){ return a.first < b.first; });
    std::cout << "min=" << mm.first->second << " max=" << mm.second->second << '\n';
    return 0;
}

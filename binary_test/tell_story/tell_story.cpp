// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
#include <vector>
int main() {
    std::vector<std::string> who{"A linker", "A loader", "An unwinder"};
    std::vector<std::string> did{"relocated a section", "resolved an import", "walked a frame"};
    std::vector<std::string> end{"and the program ran.", "and nothing crashed.", "and .pdata agreed."};
    for (std::size_t i = 0; i < who.size(); ++i)
        for (std::size_t j = 0; j < did.size(); ++j)
            std::cout << who[i] << ' ' << did[j] << ' ' << end[(i + j) % end.size()] << '\n';
    return 0;
}

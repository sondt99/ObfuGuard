// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <vector>
// Branch-dense on purpose: this is the target that stresses control flow
// flattening hardest, so the .0Cff reservation and the rel8->rel32 widening
// path both get exercised.
static int classify(int v) {
    int s = 0;
    for (int i = 0; i < 24; ++i) {
        if ((v ^ i) & 1) s += i;
        if ((v + i) % 3 == 0) s -= 1;
        if ((v * i) % 5 == 0) s += 2;
        if ((v - i) % 7 == 0) s ^= i;
        if (s < 0) s = -s;
        if (s > 1000) s %= 1000;
    }
    return s;
}
int main() {
    std::vector<int> out;
    for (int v = 0; v < 120; ++v) out.push_back(classify(v));
    long long t = 0; for (int x : out) t += x;
    for (std::size_t i = 0; i < out.size(); i += 10) std::cout << out[i] << ' ';
    std::cout << "\ntotal=" << t << '\n';
    return 0;
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
int main() {
    for (long s : {0L, 59L, 60L, 3599L, 3600L, 86399L, 86400L, 123456L}) {
        long h = s / 3600, m = (s % 3600) / 60, sec = s % 60;
        std::cout << s << "s = " << h << "h " << m << "m " << sec << "s\n";
    }
    return 0;
}

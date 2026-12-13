// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
static void by_value(int v) { v += 100; }
static void by_ref(int& v) { v += 100; }
static void by_ptr(int* v) { if (v) *v += 100; }
int main() {
    int a = 1, b = 1, c = 1;
    by_value(a); by_ref(b); by_ptr(&c);
    std::cout << a << ' ' << b << ' ' << c << '\n';
    int arr[5] = {1,2,3,4,5};
    for (int& x : arr) x *= 2;
    for (int x : arr) std::cout << x << ' ';
    std::cout << '\n';
    return 0;
}

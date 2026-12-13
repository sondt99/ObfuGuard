// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
static int add(int a, int b) { return a + b; }
static int mul(int a, int b) { return a * b; }
static int apply(int (*f)(int, int), int a, int b) { return f(a, b); }
static int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
int main() {
    std::cout << apply(add, 3, 4) << ' ' << apply(mul, 3, 4) << '\n';
    for (int i = 0; i <= 20; ++i) std::cout << fib(i) << ' ';
    std::cout << '\n';
    return 0;
}

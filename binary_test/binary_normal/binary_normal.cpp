// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <vector>
#include <string>
// A mixed workload: loops, branches, a switch, recursion, strings and a struct.
// This is the "ordinary program" baseline the benchmark compares against.
struct Rec { int id; std::string tag; };
static int collatz(long long n) { int s = 0; while (n != 1) { n = (n % 2) ? 3 * n + 1 : n / 2; ++s; } return s; }
int main() {
    long long acc = 0;
    for (int i = 1; i <= 500; ++i) { if (i % 3 == 0) acc += i; else if (i % 5 == 0) acc -= i; else acc ^= i; }
    std::cout << "acc=" << acc << '\n';
    for (long long n = 1; n <= 20; ++n) std::cout << n << ':' << collatz(n) << ' ';
    std::cout << '\n';
    std::vector<Rec> rs;
    for (int i = 0; i < 12; ++i) rs.push_back({i, std::string(1, char('a' + i % 26))});
    for (const auto& r : rs) {
        switch (r.id % 4) {
        case 0: std::cout << '[' << r.tag << ']'; break;
        case 1: std::cout << '{' << r.tag << '}'; break;
        case 2: std::cout << '(' << r.tag << ')'; break;
        default: std::cout << '<' << r.tag << '>'; break;
        }
    }
    std::cout << '\n';
    return 0;
}

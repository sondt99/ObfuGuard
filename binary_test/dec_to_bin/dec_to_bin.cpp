// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target for ObfuGuard. Deterministic by construction: match_check.py
// compares stdout, stderr and exit code between the original and each obfuscated
// variant, so nothing here may depend on time, address layout or an unseeded RNG.

#include <iostream>
#include <string>
static std::string tobin(unsigned v) { if (!v) return "0"; std::string s; while (v) { s += char('0' + (v & 1)); v >>= 1; } return std::string(s.rbegin(), s.rend()); }
int main() { for (unsigned v = 0; v <= 64; ++v) std::cout << v << " = " << tobin(v) << '\n'; return 0; }

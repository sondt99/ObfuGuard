// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target: unwinding through relocated frames.
//
// Each level holds an RAII object, so throwing from level3 forces the x64
// unwinder to walk level3 -> level2 -> level1 and run three destructors. If an
// obfuscator moves any of these functions without emitting a matching
// RUNTIME_FUNCTION, RtlVirtualUnwind treats the moved frame as a leaf and the
// process dies instead of printing the "leave ..." lines.

#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>

struct Tracer {
    std::string name;
    explicit Tracer(std::string n) : name(std::move(n)) {
        std::cout << "enter " << name << "\n";
    }
    ~Tracer() { std::cout << "leave " << name << "\n"; }
};

static int level3(int x) {
    Tracer t("level3");
    if (x > 2)
        throw std::runtime_error("value too large: " + std::to_string(x));
    return x * 2;
}

static int level2(int x) {
    Tracer t("level2");
    return level3(x) + 1;
}

static int level1(int x) {
    Tracer t("level1");
    return level2(x) + 1;
}

int main() {
    int caught = 0;
    for (int i = 1; i <= 4; ++i) {
        try {
            std::cout << "result " << i << " = " << level1(i) << "\n";
        } catch (const std::exception& e) {
            ++caught;
            std::cout << "caught: " << e.what() << "\n";
        }
    }
    std::cout << "caught " << caught << " exception(s)\n";
    return caught == 2 ? 0 : 1;
}

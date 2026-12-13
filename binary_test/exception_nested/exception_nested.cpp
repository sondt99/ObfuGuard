// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Regression target: nested handlers, rethrow and catch-by-type.
//
// Exercises UNW_FLAG_EHANDLER frames and catch funclets, which MSVC emits as
// separate RUNTIME_FUNCTION entries inside the parent's PDB range. An
// obfuscator that moves the parent but strands the funclet corrupts handler
// dispatch rather than merely unwinding wrongly.

#include <iostream>
#include <stdexcept>
#include <string>

struct ResourceError : std::runtime_error {
    int code;
    ResourceError(const std::string& what, int c) : std::runtime_error(what), code(c) {}
};

struct Guard {
    const char* label;
    explicit Guard(const char* l) : label(l) {}
    ~Guard() { std::cout << "  release " << label << "\n"; }
};

static void inner(int mode) {
    Guard g("inner");
    if (mode == 1)
        throw ResourceError("resource busy", 42);
    if (mode == 2)
        throw std::logic_error("bad state");
    std::cout << "  inner ok\n";
}

static void middle(int mode) {
    Guard g("middle");
    try {
        inner(mode);
    } catch (const ResourceError& e) {
        std::cout << "  middle saw ResourceError code=" << e.code << ", rethrowing\n";
        throw;  // rethrow keeps the original exception object alive across frames
    }
}

int main() {
    int handled = 0;
    for (int mode = 0; mode <= 2; ++mode) {
        std::cout << "mode " << mode << "\n";
        try {
            middle(mode);
        } catch (const ResourceError& e) {
            ++handled;
            std::cout << "  outer: ResourceError(" << e.code << "): " << e.what() << "\n";
        } catch (const std::exception& e) {
            ++handled;
            std::cout << "  outer: " << e.what() << "\n";
        }
    }
    std::cout << "handled " << handled << "\n";
    return handled == 2 ? 0 : 1;
}

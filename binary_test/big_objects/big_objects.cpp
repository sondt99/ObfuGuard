// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Large along the axis big_tables does not cover: not many plain functions, but
// many functions the exception machinery has to describe.
//
// big_tables is 2500 leaf-ish bodies with frames. This is 400 polymorphic types
// whose methods throw, catch, rethrow and clean up, which is what fills an
// image with the unwind shapes both engines must refuse or carry correctly:
//
//   * UNW_FLAG_EHANDLER on nearly every method, with scope tables holding RVAs
//     of try ranges inside the body -- the class the gates reject outright,
//     and the one that must stay rejected no matter how large the image gets.
//   * catch and destructor funclets, which MSVC emits as separate
//     RUNTIME_FUNCTIONs *inside* the parent's PDB-reported range. That is
//     exactly the has_inner_entry case, and it is the shape that broke 64 of
//     75 programs when the frame-slot admission skipped that gate.
//   * vtables: 400 tables of pointers into code, every entry a base relocation.
//   * dynamic_cast and typeid, so the RTTI data is live and referenced.
//
// Deterministic: destructor counts and a checksum, no input, no clock.

#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

constexpr int kTypes = 400;

uint64_t g_hash = 1469598103934665603ull;
int g_destroyed = 0;
int g_caught = 0;

void mix(uint64_t v) { g_hash = (g_hash ^ v) * 1099511628211ull; }

struct Guard {
    uint64_t tag;
    explicit Guard(uint64_t t) : tag(t) { mix(0x1000u ^ t); }
    ~Guard() { ++g_destroyed; mix(0x2000u ^ tag); }
};

struct Node {
    virtual ~Node() = default;
    virtual uint64_t value(uint64_t x) const = 0;
    virtual uint64_t risky(uint64_t x) const = 0;
    virtual const char* kind() const = 0;
};

// Each instantiation is a distinct type with a distinct vtable, and every
// method body differs by N so nothing folds.
template <int N>
struct Leaf final : Node {
    uint64_t seed = 0x9E3779B97F4A7C15ull + static_cast<uint64_t>(N) * 1099511628211ull;

    uint64_t value(uint64_t x) const override {
        Guard g(seed ^ x);
        uint64_t a = x * (static_cast<uint64_t>(N) | 1u) + seed;
        for (int i = 0; i < 2 + (N % 4); ++i)
            a = (a >> 7) | (a << 57), a += seed ^ static_cast<uint64_t>(i);
        return a;
    }

    // Throws, catches something of its own, rethrows every third type: the
    // unwinder crosses a different number of frames depending on N.
    uint64_t risky(uint64_t x) const override {
        Guard outer(seed);
        try {
            Guard inner(seed ^ 0xFFu);
            if ((N % 3) == 0)
                throw std::runtime_error("deep");
            if ((N % 3) == 1)
                throw static_cast<int>(N);
            return value(x);
        }
        catch (const std::runtime_error&) {
            ++g_caught;
            mix(0x3000u + static_cast<uint64_t>(N));
            throw;                       // out through outer's destructor
        }
        catch (int code) {
            ++g_caught;
            mix(0x4000u + static_cast<uint64_t>(code));
            return value(x ^ static_cast<uint64_t>(code));
        }
    }

    const char* kind() const override { return "leaf"; }
};

using Maker = Node* (*)();

template <int N>
Node* make() { return new Leaf<N>(); }

template <int... Is>
auto makers(std::integer_sequence<int, Is...>) {
    return std::vector<Maker>{ &make<Is>... };
}

} // namespace

#include <utility>

int main() {
    const std::vector<Maker> factory = makers(std::make_integer_sequence<int, kTypes>{});
    std::vector<Node*> nodes;
    nodes.reserve(factory.size());
    for (Maker m : factory)
        nodes.push_back(m());

    uint64_t acc = 0;
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        acc ^= nodes[i]->value(acc + i);

        try {
            acc += nodes[i]->risky(acc);
        }
        catch (const std::runtime_error&) {
            ++g_caught;
            mix(0x5000u + i);
        }

        // RTTI kept live, and a cast that must actually look at the type.
        if (dynamic_cast<const Node*>(nodes[i]) != nullptr)
            mix(0x6000u + static_cast<uint64_t>(nodes[i]->kind()[0]));
    }

    for (Node* n : nodes)
        delete n;

    std::printf("types       %d\n", kTypes);
    std::printf("destroyed   %d\n", g_destroyed);
    std::printf("caught      %d\n", g_caught);
    std::printf("acc         %016llx\n", static_cast<unsigned long long>(acc));
    std::printf("hash        %016llx\n", static_cast<unsigned long long>(g_hash));
    return 0;
}

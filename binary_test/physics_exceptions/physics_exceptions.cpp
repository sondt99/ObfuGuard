// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Exceptions thrown through many RAII frames, caught, translated and rethrown
// -- the error handling a game's asset pipeline and physics solver actually
// use, as opposed to a single throw/catch pair.
//
// Every frame unwound here is a frame whose UNWIND_INFO the OS must be able to
// find and trust. A function carrying UNW_FLAG_EHANDLER has a scope table full
// of RVAs describing where its try blocks start and end IN THE ORIGINAL BODY,
// so such a function can never be relocated -- the table would still describe
// the old address. ObfuGuard is supposed to refuse them; this program is what
// notices if it stops, because the damage only appears when an exception
// actually crosses one of those frames, which no smoke test does.
//
// The nesting is deliberate: a throw from depth 12 unwinds through a dozen
// destructors, two catch-and-rethrow sites and a catch-by-base before it is
// handled, so one mis-described frame anywhere in the chain is fatal.

#include <cstdint>
#include <cstdio>
#include <exception>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

uint64_t g_checksum = 1469598103934665603ull;

void mix(uint64_t v) { g_checksum = g_checksum * 1099511628211ull ^ v; }

// A destructor with observable effect, so an unwind that skips it changes the
// output instead of passing silently.
class Tracer {
public:
    explicit Tracer(uint32_t tag) : tag_(tag) { mix(tag_ * 3u + 1u); }
    ~Tracer() { mix(tag_ * 7u + 2u); }
    Tracer(const Tracer&) = delete;
    Tracer& operator=(const Tracer&) = delete;

private:
    uint32_t tag_;
};

class SolverError : public std::runtime_error {
public:
    SolverError(const std::string& what, int32_t body)
        : std::runtime_error(what), body_(body) {}
    int32_t body() const { return body_; }

private:
    int32_t body_;
};

class AssetError : public std::runtime_error {
public:
    AssetError(const std::string& what, uint32_t id)
        : std::runtime_error(what), id_(id) {}
    uint32_t id() const { return id_; }

private:
    uint32_t id_;
};

// Deep, and throwing from the bottom: each level holds a Tracer and a buffer
// so the frame is real rather than elided.
void descend(int depth, int limit, uint32_t seed) {
    Tracer t(static_cast<uint32_t>(depth) * 101u + (seed & 0xFFu));
    std::vector<uint32_t> scratch(8u + static_cast<std::size_t>(depth));
    for (std::size_t i = 0; i < scratch.size(); ++i)
        scratch[i] = static_cast<uint32_t>(i) * seed;
    mix(scratch[scratch.size() - 1]);

    if (depth >= limit) {
        // Three outcomes, so none of the counters below is dead: a solver error
        // that may survive the whole chain, an asset error that never does, and
        // a plain return that unwinds nothing at all.
        if ((seed & 3u) == 3u)
            return;
        if ((seed & 1u) != 0)
            throw SolverError("solver diverged at depth " + std::to_string(depth),
                              static_cast<int32_t>(seed & 0x7Fu));
        throw AssetError("asset missing at depth " + std::to_string(depth), seed);
    }

    try {
        descend(depth + 1, limit, seed * 1664525u + 1013904223u);
    }
    catch (const SolverError& e) {
        mix(static_cast<uint64_t>(e.body()) * 13u);
        // Keyed on the exception, not the depth: a depth-based rule means every
        // chain long enough passes a translating level, and SolverError could
        // never reach the top. This way some chains rethrow the whole way up,
        // unwinding the same object through a dozen frames twice over.
        // body is always odd here (it is only thrown when seed is odd), so a
        // test on body % 4 can never fire -- shift past that bit first.
        if (((e.body() >> 1) & 3) == 0)
            throw;
        throw AssetError(std::string("translated: ") + e.what(),
                         static_cast<uint32_t>(depth));
    }
}

uint32_t run_one(uint32_t seed, int limit) {
    try {
        Tracer outer(0xA5A5u);
        descend(0, limit, seed);
    }
    catch (const AssetError& e) {
        mix(e.id() * 17u);
        return 1;
    }
    catch (const SolverError& e) {
        mix(static_cast<uint64_t>(e.body()) * 19u);
        return 2;
    }
    catch (const std::exception&) {
        return 3;
    }
    return 0;
}

} // namespace

int main() {
    uint32_t asset = 0, solver = 0, other = 0, clean = 0;
    uint32_t seed = 0x13572468u;

    for (int i = 0; i < 600; ++i) {
        seed = seed * 1103515245u + 12345u;
        const int limit = 4 + (i % 9);
        switch (run_one(seed, limit)) {
        case 1: ++asset; break;
        case 2: ++solver; break;
        case 3: ++other; break;
        default: ++clean; break;
        }
    }

    // An uncaught-then-caught round trip across a noexcept-free boundary.
    uint32_t nested = 0;
    for (int i = 0; i < 64; ++i) {
        try {
            try {
                throw SolverError("inner", i);
            }
            catch (const SolverError&) {
                throw AssetError("outer", static_cast<uint32_t>(i));
            }
        }
        catch (const AssetError& e) {
            nested += e.id();
        }
    }

    std::printf("asset       %u\n", asset);
    std::printf("solver      %u\n", solver);
    std::printf("other       %u\n", other);
    std::printf("clean       %u\n", clean);
    std::printf("nested      %u\n", nested);
    std::printf("checksum    %016llx\n", static_cast<unsigned long long>(g_checksum));
    return 0;
}

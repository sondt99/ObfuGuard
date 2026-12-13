// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// An asset registry built out of the standard library: strings, maps, sets,
// sorting, hashing. Not interesting as a program -- interesting as a BINARY.
//
// Every container instantiated here drags in template code, and MSVC emits that
// code as dozens of small functions with /OPT:ICF folding the identical ones
// onto shared addresses. The result is the shape of a real release build rather
// than of a teaching example:
//
//   - hundreds of RUNTIME_FUNCTION entries, many for functions under 16 bytes
//   - several functions sharing one address after ICF, so one .pdata entry
//     describes code reached from unrelated call sites
//   - comparison and hash functors inlined into their callers, leaving .pdata
//     boundaries that match no source-level function
//   - exception-handling frames from std::string and std::vector allocation
//     interleaved with leaf frames that have no unwind data at all
//
// A binary with 60 functions does not exercise the obfuscator's bookkeeping.
// One with 900 does, and its section budget runs out, which is its own path.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

struct Asset {
    std::string name;
    std::string category;
    uint64_t bytes = 0;
    uint32_t refs = 0;
    uint32_t checksum = 0;
};

uint32_t fnv32(const std::string& s) {
    uint32_t h = 2166136261u;
    for (char c : s) {
        h ^= static_cast<uint32_t>(static_cast<unsigned char>(c));
        h *= 16777619u;
    }
    return h;
}

std::string make_name(uint32_t i) {
    static const char* kCategories[] = {"mesh", "tex", "snd", "anim", "shader", "lut"};
    std::string s = kCategories[i % 6];
    s += '/';
    s += std::to_string(i);
    s += '_';
    // A tail whose length varies, so the small-string optimisation boundary is
    // crossed in both directions across the corpus of names.
    for (uint32_t k = 0; k < (i % 23); ++k)
        s += static_cast<char>('a' + (i + k) % 26);
    return s;
}

class Registry {
public:
    void insert(const Asset& a) {
        by_name_[a.name] = a;
        by_category_[a.category].push_back(a.name);
        sizes_.insert(a.bytes);
        hashes_[fnv32(a.name)] += 1;
    }

    void touch(const std::string& name) {
        auto it = by_name_.find(name);
        if (it != by_name_.end())
            ++it->second.refs;
    }

    uint64_t total_bytes() const {
        uint64_t n = 0;
        for (const auto& kv : by_name_)
            n += kv.second.bytes;
        return n;
    }

    std::vector<std::string> hottest(std::size_t count) const {
        std::vector<const Asset*> all;
        all.reserve(by_name_.size());
        for (const auto& kv : by_name_)
            all.push_back(&kv.second);
        // Sorted on (refs desc, name asc): a total order, so the result does not
        // depend on which sort the standard library happens to use.
        std::sort(all.begin(), all.end(), [](const Asset* a, const Asset* b) {
            return a->refs != b->refs ? a->refs > b->refs : a->name < b->name;
        });
        std::vector<std::string> out;
        for (std::size_t i = 0; i < count && i < all.size(); ++i)
            out.push_back(all[i]->name);
        return out;
    }

    std::size_t assets() const { return by_name_.size(); }
    std::size_t categories() const { return by_category_.size(); }
    std::size_t distinct_sizes() const { return sizes_.size(); }

    uint32_t collisions() const {
        uint32_t n = 0;
        for (const auto& kv : hashes_)
            if (kv.second > 1) n += kv.second - 1;
        return n;
    }

private:
    std::map<std::string, Asset> by_name_;
    std::map<std::string, std::vector<std::string>> by_category_;
    std::set<uint64_t> sizes_;
    std::unordered_map<uint32_t, uint32_t> hashes_;
};

} // namespace

int main() {
    Registry reg;
    uint32_t seed = 0x2468ACE0u;

    for (uint32_t i = 0; i < 4000u; ++i) {
        seed = seed * 1664525u + 1013904223u;
        Asset a;
        a.name = make_name(i);
        a.category = a.name.substr(0, a.name.find('/'));
        a.bytes = 512u + (seed >> 13) % 1048576u;
        a.checksum = fnv32(a.name) ^ static_cast<uint32_t>(a.bytes);
        reg.insert(a);
    }

    for (uint32_t i = 0; i < 20000u; ++i) {
        seed = seed * 1103515245u + 12345u;
        reg.touch(make_name((seed >> 11) % 4000u));
    }

    const std::vector<std::string> hot = reg.hottest(5);

    std::printf("assets      %zu\n", reg.assets());
    std::printf("categories  %zu\n", reg.categories());
    std::printf("sizes       %zu\n", reg.distinct_sizes());
    std::printf("collisions  %u\n", reg.collisions());
    std::printf("total bytes %llu\n", static_cast<unsigned long long>(reg.total_bytes()));
    for (std::size_t i = 0; i < hot.size(); ++i)
        std::printf("hot[%zu]      %s\n", i, hot[i].c_str());
    return 0;
}

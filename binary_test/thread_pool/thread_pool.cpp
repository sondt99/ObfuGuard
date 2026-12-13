// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Worker threads, thread-local storage and atomics -- a job system, which is
// how every game since about 2008 runs its frame.
//
// `thread_local` is the part that matters to an obfuscator. On Windows it adds
// an IMAGE_DIRECTORY_ENTRY_TLS, and that directory holds four absolute 64-bit
// addresses -- start and end of the TLS template, the index slot, and the
// callback array -- plus a null-terminated list of callback POINTERS. All of
// them are fixed up by the loader through .reloc, and all of them are read
// before a single instruction of main() runs. An obfuscator that moves a
// section without keeping that directory intact produces a binary that dies at
// load time, with no stack to look at and no exception to catch.
//
// The output is made deterministic by construction: each worker computes a
// result that depends only on its own index, and the totals are combined in
// worker order rather than completion order, so thread scheduling cannot change
// what is printed.

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <thread>
#include <vector>

namespace {

// One instance per thread, with a non-trivial destructor so the TLS teardown
// callback is really needed.
struct WorkerState {
    uint64_t hash = 1469598103934665603ull;
    uint32_t jobs = 0;
    ~WorkerState() = default;
};

thread_local WorkerState t_state;
thread_local uint64_t t_counter = 0;

std::atomic<uint64_t> g_jobs_done{0};
std::mutex g_log_mutex;
uint64_t g_log_mix = 0;

uint64_t simulate(uint32_t job, uint32_t worker) {
    uint64_t v = job * 2654435761u + worker * 40503u;
    for (int i = 0; i < 64; ++i) {
        v ^= v >> 12;
        v ^= v << 25;
        v ^= v >> 27;
        v *= 0x2545F4914F6CDD1Dull;
    }
    return v;
}

void worker_main(uint32_t index, uint32_t jobs, uint64_t* out) {
    for (uint32_t j = 0; j < jobs; ++j) {
        const uint64_t v = simulate(j, index);
        t_state.hash = t_state.hash * 1099511628211ull ^ v;
        ++t_state.jobs;
        t_counter += v & 0xFFu;
        g_jobs_done.fetch_add(1, std::memory_order_relaxed);
    }
    {
        // Order-independent on purpose: xor and add commute, so what the log
        // accumulates does not depend on which worker got the lock first.
        std::lock_guard<std::mutex> lock(g_log_mutex);
        g_log_mix += t_counter;
    }
    *out = t_state.hash ^ (static_cast<uint64_t>(t_state.jobs) << 32);
}

} // namespace

int main() {
    constexpr uint32_t kWorkers = 4;
    constexpr uint32_t kJobs = 2000;

    std::vector<uint64_t> results(kWorkers, 0);
    std::vector<std::thread> pool;
    pool.reserve(kWorkers);
    for (uint32_t i = 0; i < kWorkers; ++i)
        pool.emplace_back(worker_main, i, kJobs, &results[i]);
    for (std::thread& t : pool)
        t.join();

    // Combined in worker order, not completion order.
    uint64_t combined = 1469598103934665603ull;
    for (uint32_t i = 0; i < kWorkers; ++i)
        combined = combined * 1099511628211ull ^ results[i];

    // The main thread has its own copy of the thread_local, untouched by the
    // workers: if TLS were broken into one shared slot this would not be zero.
    std::printf("workers     %u\n", kWorkers);
    std::printf("jobs done   %llu\n",
                static_cast<unsigned long long>(g_jobs_done.load()));
    std::printf("main jobs   %u\n", t_state.jobs);
    std::printf("main count  %llu\n", static_cast<unsigned long long>(t_counter));
    std::printf("combined    %016llx\n", static_cast<unsigned long long>(combined));
    std::printf("log mix     %016llx\n", static_cast<unsigned long long>(g_log_mix));
    return 0;
}

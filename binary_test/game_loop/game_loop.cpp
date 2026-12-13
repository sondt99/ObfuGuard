// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// A game's actual shape, minus the window: a fixed-timestep simulation loop
// driving a few hundred entities through spawn, integrate, collide and despawn,
// with every random choice coming from a seeded xorshift so the frame-by-frame
// output is identical on every run.
//
// What this costs the obfuscator that the rest of the corpus does not:
//
//   - a hot loop that runs 20000 times, so any instruction the obfuscator
//     damages is executed rather than merely present
//   - float arithmetic kept in XMM registers across calls, which is what makes
//     MSVC emit UWOP_SAVE_XMM128 prologue unwind codes
//   - small functions that /O2 inlines into one large body and /OPT:ICF folds
//     with their neighbours, so the .pdata entry boundaries stop matching the
//     source-level functions
//   - an entity array indexed through computed offsets rather than constants
//
// A smoke test that prints "hello" exercises none of it.

#include <cstdint>
#include <cstdio>
#include <vector>

namespace {

// xorshift64*: deterministic, and small enough that /O2 inlines it everywhere,
// which is the point -- the call sites disappear into their callers.
class Rng {
public:
    explicit Rng(uint64_t seed) : state_(seed ? seed : 0x9E3779B97F4A7C15ull) {}

    uint64_t next() {
        state_ ^= state_ >> 12;
        state_ ^= state_ << 25;
        state_ ^= state_ >> 27;
        return state_ * 0x2545F4914F6CDD1Dull;
    }

    float unit() {
        // 24 bits of mantissa, so the result is exactly representable and the
        // sum below is reproducible rather than merely close.
        return static_cast<float>((next() >> 40) & 0xFFFFFF) / 16777216.0f;
    }

    float range(float lo, float hi) { return lo + (hi - lo) * unit(); }

private:
    uint64_t state_;
};

struct Vec2 {
    float x = 0.0f;
    float y = 0.0f;
};

Vec2 operator+(Vec2 a, Vec2 b) { return Vec2{a.x + b.x, a.y + b.y}; }
Vec2 operator*(Vec2 a, float s) { return Vec2{a.x * s, a.y * s}; }

float dot(Vec2 a, Vec2 b) { return a.x * b.x + a.y * b.y; }

struct Entity {
    Vec2 position;
    Vec2 velocity;
    float radius = 1.0f;
    int32_t health = 0;
    uint32_t id = 0;
    bool alive = false;
};

constexpr float kArena = 256.0f;
constexpr float kStep = 1.0f / 60.0f;
constexpr int kFrames = 8000;
constexpr std::size_t kMaxEntities = 128;

class World {
public:
    explicit World(uint64_t seed) : rng_(seed) { entities_.resize(kMaxEntities); }

    void run() {
        for (int frame = 0; frame < kFrames; ++frame) {
            spawn(frame);
            integrate();
            collide();
            reap();
        }
    }

    void report() const {
        std::printf("frames      %d\n", kFrames);
        std::printf("spawned     %llu\n", static_cast<unsigned long long>(spawned_));
        std::printf("collisions  %llu\n", static_cast<unsigned long long>(collisions_));
        std::printf("reaped      %llu\n", static_cast<unsigned long long>(reaped_));
        std::printf("alive       %llu\n", static_cast<unsigned long long>(alive_count()));
        std::printf("checksum    %016llx\n", static_cast<unsigned long long>(checksum_));
    }

private:
    std::size_t alive_count() const {
        std::size_t n = 0;
        for (const Entity& e : entities_)
            if (e.alive) ++n;
        return n;
    }

    void spawn(int frame) {
        if ((frame & 1) != 0)
            return;
        for (Entity& e : entities_) {
            if (e.alive)
                continue;
            e.position = Vec2{rng_.range(-kArena, kArena), rng_.range(-kArena, kArena)};
            e.velocity = Vec2{rng_.range(-40.0f, 40.0f), rng_.range(-40.0f, 40.0f)};
            e.radius = rng_.range(1.0f, 4.0f);
            e.health = 12 + static_cast<int32_t>(rng_.next() % 24);
            e.id = next_id_++;
            e.alive = true;
            ++spawned_;
            return;
        }
    }

    void integrate() {
        for (Entity& e : entities_) {
            if (!e.alive)
                continue;
            e.position = e.position + e.velocity * kStep;
            // Reflect off the arena walls rather than wrapping: a branch per
            // axis per entity, taken unpredictably, so the obfuscator cannot
            // quietly break one side of it.
            if (e.position.x < -kArena || e.position.x > kArena) {
                e.velocity.x = -e.velocity.x;
                e.position.x = e.position.x < 0 ? -kArena : kArena;
            }
            if (e.position.y < -kArena || e.position.y > kArena) {
                e.velocity.y = -e.velocity.y;
                e.position.y = e.position.y < 0 ? -kArena : kArena;
            }
        }
    }

    void collide() {
        for (std::size_t i = 0; i < entities_.size(); ++i) {
            Entity& a = entities_[i];
            if (!a.alive)
                continue;
            for (std::size_t j = i + 1; j < entities_.size(); ++j) {
                Entity& b = entities_[j];
                if (!b.alive)
                    continue;
                const Vec2 delta{a.position.x - b.position.x, a.position.y - b.position.y};
                const float reach = a.radius + b.radius;
                if (dot(delta, delta) > reach * reach)
                    continue;
                ++collisions_;
                a.health -= 3;
                b.health -= 3;
                const Vec2 swap = a.velocity;
                a.velocity = b.velocity;
                b.velocity = swap;
                checksum_ = checksum_ * 1099511628211ull ^ (a.id * 31u + b.id);
            }
        }
    }

    void reap() {
        for (Entity& e : entities_) {
            if (e.alive && e.health <= 0) {
                e.alive = false;
                ++reaped_;
                checksum_ = checksum_ * 1099511628211ull ^ e.id;
            }
        }
    }

    Rng rng_;
    std::vector<Entity> entities_;
    uint64_t spawned_ = 0;
    uint64_t collisions_ = 0;
    uint64_t reaped_ = 0;
    uint64_t checksum_ = 1469598103934665603ull;
    uint32_t next_id_ = 1;
};

} // namespace

int main() {
    World world(0x5EED1234ABCD0001ull);
    world.run();
    world.report();
    return 0;
}

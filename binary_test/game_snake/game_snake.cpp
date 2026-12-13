// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Snake. A real window on Windows, a real terminal UI on Linux, and a scripted
// deterministic session when something is piping its stdin.
//
// The game is simple on purpose: what this binary contributes to the corpus is
// not arithmetic but SHAPE. It is driven by an OS callback (see
// game_platform.h), it keeps a ring buffer of body segments indexed modulo its
// capacity, and its whole state machine hangs off a switch over direction --
// so every frame walks a jump table, writes through a computed index, and
// returns to code the operating system called.

#include "../game_platform.h"

namespace {

constexpr int kCellW = 8;
constexpr int kCellH = 8;
constexpr int kGridW = 40;
constexpr int kGridH = 25;
constexpr int kScreenW = kGridW * kCellW;      // 320
constexpr int kScreenH = kGridH * kCellH;      // 200

enum class Dir : uint8_t { Up = 0, Down, Left, Right };

struct Cell {
    int16_t x = 0, y = 0;
};

const gameui::Rgb kPalette[16] = {
    {  8, 10, 16}, { 30, 36, 48}, { 70, 200, 90}, { 40, 150, 60},
    {220, 70, 70}, {230, 200, 90}, {120, 120, 140}, {240, 240, 240},
    { 60, 90, 200}, {200, 120, 40}, { 20, 20, 28}, {150, 150, 160},
    { 90, 40, 120}, { 40, 180, 180}, {180, 60, 140}, {255, 255, 255},
};

class Snake : public gameui::Game {
public:
    Snake() { reset(); }

    void reset() {
        if (score_ > best_) best_ = score_;   // survives the life it was scored in
        head_ = 0;
        length_ = 5;
        dir_ = Dir::Right;
        score_ = 0;
        ticks_ = 0;
        dead_ = false;
        rng_ = 0x51ED270Bu;
        for (int i = 0; i < length_; ++i)
            body_[i] = Cell{static_cast<int16_t>(10 - i), 12};
        place_apple();
        // The first apple of a life goes straight ahead. Random placement is
        // the right rule for a player and the wrong one for a scripted test:
        // blind input never found an apple in 1200 frames, so growth, scoring
        // and the self-collision that growth eventually causes were all dead
        // code the checksum could not have noticed losing.
        apple_ = Cell{static_cast<int16_t>(body_[head_].x + 6), body_[head_].y};
    }

    void step(const gameui::Keys& keys) override {
        if (keys.quit) { dead_ = true; return; }
        if (dead_) return;

        // A direction change is refused when it reverses, which is the rule
        // every snake has and the reason this is a switch and not a table.
        if (keys.up    && dir_ != Dir::Down)  dir_ = Dir::Up;
        if (keys.down  && dir_ != Dir::Up)    dir_ = Dir::Down;
        if (keys.left  && dir_ != Dir::Right) dir_ = Dir::Left;
        if (keys.right && dir_ != Dir::Left)  dir_ = Dir::Right;

        if (++ticks_ % 3 != 0)
            return;

        Cell next = body_[head_];
        switch (dir_) {
        case Dir::Up:    next.y = static_cast<int16_t>(next.y - 1); break;
        case Dir::Down:  next.y = static_cast<int16_t>(next.y + 1); break;
        case Dir::Left:  next.x = static_cast<int16_t>(next.x - 1); break;
        case Dir::Right: next.x = static_cast<int16_t>(next.x + 1); break;
        }

        if (next.x < 0 || next.y < 0 || next.x >= kGridW || next.y >= kGridH) {
            deaths_ += 1;
            reset();
            return;
        }
        for (int i = 0; i < length_; ++i) {
            const Cell& c = body_[(head_ - i + kCapacity) % kCapacity];
            if (c.x == next.x && c.y == next.y) {
                deaths_ += 1;
                reset();
                return;
            }
        }

        head_ = (head_ + 1) % kCapacity;
        body_[head_] = next;
        if (next.x == apple_.x && next.y == apple_.y) {
            if (length_ < kCapacity - 1) ++length_;
            score_ += 10;
            eaten_ += 1;
            place_apple();
        }
    }

    void render(gameui::Surface& s) override {
        s.clear(0);
        for (int x = 0; x < kGridW; ++x) {
            s.fill_rect(x * kCellW, 0, kCellW, 2, 6);
            s.fill_rect(x * kCellW, kScreenH - 2, kCellW, 2, 6);
        }
        for (int y = 0; y < kGridH; ++y) {
            s.fill_rect(0, y * kCellH, 2, kCellH, 6);
            s.fill_rect(kScreenW - 2, y * kCellH, 2, kCellH, 6);
        }
        s.fill_rect(apple_.x * kCellW + 1, apple_.y * kCellH + 1,
                    kCellW - 2, kCellH - 2, 4);
        for (int i = 0; i < length_; ++i) {
            const Cell& c = body_[(head_ - i + kCapacity) % kCapacity];
            s.fill_rect(c.x * kCellW + 1, c.y * kCellH + 1,
                        kCellW - 2, kCellH - 2, i == 0 ? 2 : 3);
        }
        char line[64];
        std::snprintf(line, sizeof(line), "SCORE %d LEN %d DEAD %d", score_, length_, deaths_);
        gameui::draw_text(s, 6, 4, line, 7);
    }

    bool finished() const override { return false; }

    // Enough turning to make the snake collide with itself and with the walls,
    // so the death and reset paths are both walked rather than merely present.
    gameui::Keys scripted(int frame) const override {
        // Long straight runs, so the snake actually crosses the board and
        // meets walls, apples and its own tail. Short alternating turns kept it
        // oscillating in place: 1200 frames, nothing eaten, nothing hit, and a
        // checksum that would not have noticed the game logic being gutted.
        gameui::Keys k;
        const int leg = (frame / 31) % 6;
        switch (leg) {
        case 0: k.right = true; break;
        case 1: k.down = true; break;
        case 2: k.left = true; break;
        case 3: k.up = true; break;
        case 4: k.right = true; break;
        default: k.up = true; break;
        }
        return k;
    }

    void report() const override {
        std::printf("score       %d\n", score_);
        std::printf("best        %d\n", best_ > score_ ? best_ : score_);
        std::printf("eaten       %d\n", eaten_);
        std::printf("deaths      %d\n", deaths_);
        std::printf("length      %d\n", length_);
    }

private:
    void place_apple() {
        for (int attempt = 0; attempt < 256; ++attempt) {
            rng_ = rng_ * 1664525u + 1013904223u;
            const int16_t x = static_cast<int16_t>(1 + (rng_ >> 16) % (kGridW - 2));
            rng_ = rng_ * 1664525u + 1013904223u;
            const int16_t y = static_cast<int16_t>(1 + (rng_ >> 16) % (kGridH - 2));
            bool clash = false;
            for (int i = 0; i < length_ && !clash; ++i) {
                const Cell& c = body_[(head_ - i + kCapacity) % kCapacity];
                clash = (c.x == x && c.y == y);
            }
            if (!clash) { apple_ = Cell{x, y}; return; }
        }
        apple_ = Cell{1, 1};
    }

    static constexpr int kCapacity = 512;
    Cell body_[kCapacity]{};
    Cell apple_{};
    int head_ = 0;
    int length_ = 5;
    Dir dir_ = Dir::Right;
    int score_ = 0;
    int ticks_ = 0;
    int eaten_ = 0;
    int deaths_ = 0;
    int best_ = 0;
    bool dead_ = false;
    uint32_t rng_ = 0;
};

} // namespace

int main(int argc, char** argv) {
    Snake game;
    return gameui::main_dispatch(
        argc, argv, game, kPalette, kScreenW, kScreenH, 1200,
        L"ObfuGuardSnakeWindow", L"ObfuGuard snake - WASD/arrows, Q to quit",
        "[WASD/arrows turn] [q quit]", 3);
}

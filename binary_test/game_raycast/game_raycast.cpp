// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// A playable fixed-point raycaster, in one translation unit, with a real
// window on Windows and a real terminal UI on Linux.
//
// Why a GAME, when the corpus already has eight programs chosen for their code
// shapes: everything before this is a batch job. It starts, computes, prints,
// exits. A game is a binary the OS calls BACK into -- the window procedure is a
// function pointer handed to user32, and every keystroke and repaint arrives as
// a call from outside the image. That is the one control transfer an obfuscator
// cannot see in any call graph, and nothing in the corpus produced it.
//
// What this costs the obfuscator:
//
//   - WndProc is reached only through a pointer in the window class. If its
//     body moves, the trampoline at the original entry is the ONLY thing
//     keeping the OS's call valid.
//   - A throw inside a message handler unwinds through user32's frames. The OS
//     unwinder walks .pdata for every frame in between, so unwind data that is
//     merely plausible is not enough -- it has to be right.
//   - The inner render loop runs per screen column, per frame, thousands of
//     times a second. Damage anything in it and the picture changes.
//   - Fixed point throughout: 16.16 integers, 64-bit intermediates, shifts and
//     sign-extending multiplies. No sin/cos at run time, which is what makes
//     the rendered frames bit-identical on Linux and on Windows rather than
//     merely similar.
//
// Three ways to run it, and the harness picks the right one by itself:
//
//   no tty on stdin   deterministic self-test: 600 scripted frames, a checksum
//                     per checkpoint, no window. This is what CI compares.
//   a tty             play it. WASD or arrows, Q to quit.
//   --selftest/--play force either.

#include "../game_platform.h"

namespace {

// ---------------------------------------------------------------- fixed point

// 16.16. Every quantity that reaches the checksum is an integer, so a frame
// rendered on Linux and a frame rendered on Windows are the same bits -- which
// is what lets one host investigate the other's failure.
using fix = int32_t;
constexpr int kFracBits = 16;
constexpr fix kOne = 1 << kFracBits;

constexpr fix from_int(int v) { return static_cast<fix>(v) << kFracBits; }
constexpr int to_int(fix v) { return v >> kFracBits; }

// Saturating, not wrapping. A ray that passes almost exactly through a grid
// corner divides by a near-zero distance, and 16.16 has nothing like the range
// for the result: truncating the 64-bit quotient to 32 bits turns a huge
// positive wall height into a negative one, and the renderer then writes rows
// above the top of the framebuffer. Saturation keeps the geometry wrong in a
// bounded way instead of right up until it is catastrophic.
fix saturate(int64_t v) {
    if (v > INT32_MAX) return INT32_MAX;
    if (v < INT32_MIN) return INT32_MIN;
    return static_cast<fix>(v);
}

fix fmul(fix a, fix b) {
    return saturate((static_cast<int64_t>(a) * b) >> kFracBits);
}

fix fdiv(fix a, fix b) {
    if (b == 0)
        return a < 0 ? INT32_MIN : INT32_MAX;
    return saturate((static_cast<int64_t>(a) << kFracBits) / b);
}

fix fabs_(fix v) { return v < 0 ? -v : v; }

// 1024-entry sine table, built once from integer-only Taylor terms so the table
// itself does not depend on the host's libm.
constexpr int kAngleSteps = 1024;
int32_t g_sin[kAngleSteps];

void build_sin_table() {
    // sin(x) for x in [0, 2pi), by the series, in 16.16 with 64-bit terms.
    // 2pi in 16.16 is 411775 (6.28318... * 65536), rounded once here so every
    // host rounds identically.
    const int64_t two_pi = 411775;
    for (int i = 0; i < kAngleSteps; ++i) {
        const int64_t x = (two_pi * i) / kAngleSteps;        // 16.16 radians
        // Reduce to [-pi/2, pi/2] so the short series stays accurate.
        const int64_t pi = two_pi / 2, half_pi = two_pi / 4;
        int64_t t = x;
        int sign = 1;
        if (t > pi) { t -= pi; sign = -1; }
        if (t > half_pi) t = pi - t;
        const int64_t t2 = (t * t) >> kFracBits;
        const int64_t t3 = (t2 * t) >> kFracBits;
        const int64_t t5 = (((t3 * t2) >> kFracBits) * kOne) >> kFracBits;
        const int64_t t7 = (((t5 * t2) >> kFracBits) * kOne) >> kFracBits;
        int64_t v = t - t3 / 6 + t5 / 120 - t7 / 5040;
        g_sin[i] = static_cast<int32_t>(sign * v);
    }
}

fix fsin(int angle) { return g_sin[((angle % kAngleSteps) + kAngleSteps) % kAngleSteps]; }
fix fcos(int angle) { return fsin(angle + kAngleSteps / 4); }

// ---------------------------------------------------------------------- world

constexpr int kMapW = 24;
constexpr int kMapH = 24;

const uint8_t kMap[kMapH][kMapW] = {
    {1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1},
    {1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1},
    {1,0,2,2,2,0,0,0,0,3,3,3,0,0,0,0,4,4,4,0,0,0,0,1},
    {1,0,2,0,0,0,0,0,0,3,0,3,0,0,0,0,4,0,0,0,0,0,0,1},
    {1,0,2,0,0,0,0,0,0,3,0,0,0,0,0,0,4,0,0,0,5,5,0,1},
    {1,0,2,2,2,0,0,0,0,3,0,3,0,0,0,0,4,4,4,0,5,0,0,1},
    {1,0,0,0,0,0,0,0,0,3,3,3,0,0,0,0,0,0,0,0,5,0,0,1},
    {1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,5,5,0,1},
    {1,0,0,6,6,6,6,0,0,0,0,0,0,0,7,7,7,0,0,0,0,0,0,1},
    {1,0,0,6,0,0,0,0,0,0,0,0,0,0,7,0,7,0,0,0,0,0,0,1},
    {1,0,0,6,0,0,0,0,0,0,0,0,0,0,7,0,7,0,0,0,0,0,0,1},
    {1,0,0,6,6,6,6,0,0,0,0,0,0,0,7,7,7,0,0,0,0,0,0,1},
    {1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1},
    {1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1},
    {1,0,8,8,0,0,0,0,0,0,2,2,2,2,0,0,0,0,0,3,3,3,0,1},
    {1,0,8,0,0,0,0,0,0,0,2,0,0,2,0,0,0,0,0,3,0,0,0,1},
    {1,0,8,0,0,0,0,0,0,0,2,0,0,2,0,0,0,0,0,3,0,0,0,1},
    {1,0,8,8,0,0,0,0,0,0,2,2,2,2,0,0,0,0,0,3,3,3,0,1},
    {1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1},
    {1,0,0,0,0,4,4,4,4,0,0,0,0,0,0,5,5,5,0,0,0,0,0,1},
    {1,0,0,0,0,4,0,0,4,0,0,0,0,0,0,5,0,5,0,0,0,0,0,1},
    {1,0,0,0,0,4,0,0,4,0,0,0,0,0,0,5,0,5,0,0,0,0,0,1},
    {1,0,0,0,0,4,4,4,4,0,0,0,0,0,0,5,5,5,0,0,0,0,0,1},
    {1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1},
};

constexpr int kScreenW = 320;
constexpr int kScreenH = 200;

struct Player {
    fix x = from_int(12) + kOne / 2;
    fix y = from_int(12) + kOne / 2;
    int angle = 0;                   // index into the sine table
};

struct Input {
    bool forward = false, back = false, left = false, right = false;
    bool strafe_l = false, strafe_r = false, quit = false;
};

// --------------------------------------------------------------------- render

class Renderer {
public:
    // One column per screen x: the hot loop, run 320 times a frame.
    void draw(gameui::Surface& surface, const Player& p) {
        const fix dir_x = fcos(p.angle);
        const fix dir_y = fsin(p.angle);
        // Camera plane, 0.66 of the direction, rotated a quarter turn.
        const fix plane_x = fmul(-dir_y, 43253);     // 0.66 in 16.16
        const fix plane_y = fmul(dir_x, 43253);

        for (int x = 0; x < kScreenW; ++x) {
            // camera in [-1, 1] across the screen
            const fix camera = from_int(2) * x / kScreenW - kOne;
            const fix ray_x = dir_x + fmul(plane_x, camera);
            const fix ray_y = dir_y + fmul(plane_y, camera);

            int map_x = to_int(p.x);
            int map_y = to_int(p.y);

            const fix delta_x = ray_x == 0 ? INT32_MAX : fabs_(fdiv(kOne, ray_x));
            const fix delta_y = ray_y == 0 ? INT32_MAX : fabs_(fdiv(kOne, ray_y));

            fix side_x, side_y;
            int step_x, step_y;
            if (ray_x < 0) {
                step_x = -1;
                side_x = fmul(p.x - from_int(map_x), delta_x);
            } else {
                step_x = 1;
                side_x = fmul(from_int(map_x + 1) - p.x, delta_x);
            }
            if (ray_y < 0) {
                step_y = -1;
                side_y = fmul(p.y - from_int(map_y), delta_y);
            } else {
                step_y = 1;
                side_y = fmul(from_int(map_y + 1) - p.y, delta_y);
            }

            int side = 0;
            uint8_t hit = 0;
            for (int guard = 0; guard < 128 && hit == 0; ++guard) {
                if (side_x < side_y) {
                    side_x += delta_x;
                    map_x += step_x;
                    side = 0;
                } else {
                    side_y += delta_y;
                    map_y += step_y;
                    side = 1;
                }
                if (map_x < 0 || map_y < 0 || map_x >= kMapW || map_y >= kMapH) {
                    hit = 1;
                    break;
                }
                hit = kMap[map_y][map_x];
            }

            const fix dist = side == 0 ? (side_x - delta_x) : (side_y - delta_y);
            const int height = dist <= 0 ? kScreenH
                                         : to_int(fdiv(from_int(kScreenH), dist));
            // Clamp both ends into the framebuffer, and clamp `top` on BOTH
            // sides: a saturated height still produces a top far outside the
            // screen, and only checking for negative let the ceiling loop run
            // past the end of the buffer.
            int top = kScreenH / 2 - height / 2;
            int bottom = (height >= kScreenH) ? kScreenH : top + height;
            if (top < 0) top = 0;
            if (top > kScreenH) top = kScreenH;
            if (bottom < top) bottom = top;
            if (bottom > kScreenH) bottom = kScreenH;

            // Shade: wall id in the high nibble, darker for the y-side faces.
            // Wall id in the upper bits, the darker face in the low bit, and
            // the whole thing kept inside the 16-entry palette.
            const uint8_t shade = static_cast<uint8_t>(3 + ((((hit & 7u) << 1) | (side ? 1u : 0u)) % 13u));
            for (int y = 0; y < top; ++y)
                surface.put(x, y, 1);                       // ceiling
            for (int y = top; y < bottom; ++y)
                surface.put(x, y, shade);
            for (int y = bottom; y < kScreenH; ++y)
                surface.put(x, y, 2);                       // floor
        }
    }
};

// --------------------------------------------------------------------- motion

bool blocked(fix x, fix y) {
    const int mx = to_int(x), my = to_int(y);
    if (mx < 0 || my < 0 || mx >= kMapW || my >= kMapH)
        return true;
    return kMap[my][mx] != 0;
}

void advance(Player& p, const Input& in) {
    constexpr fix kSpeed = kOne / 8;
    constexpr int kTurn = 8;

    if (in.left)  p.angle -= kTurn;
    if (in.right) p.angle += kTurn;

    fix dx = 0, dy = 0;
    const fix fx = fcos(p.angle), fy = fsin(p.angle);
    if (in.forward) { dx += fmul(fx, kSpeed); dy += fmul(fy, kSpeed); }
    if (in.back)    { dx -= fmul(fx, kSpeed); dy -= fmul(fy, kSpeed); }
    if (in.strafe_l){ dx += fmul(fy, kSpeed); dy -= fmul(fx, kSpeed); }
    if (in.strafe_r){ dx -= fmul(fy, kSpeed); dy += fmul(fx, kSpeed); }

    // Axis-separated, so sliding along a wall works instead of sticking.
    if (!blocked(p.x + dx, p.y)) p.x += dx;
    if (!blocked(p.x, p.y + dy)) p.y += dy;
}

// ---------------------------------------------------------------------- game

const gameui::Rgb kPalette[16] = {
    {  6,  8, 14}, { 36, 48, 68}, { 56, 54, 34}, {210, 210, 210},
    {105, 105, 105}, {210,  80,  80}, {105,  40,  40}, { 80, 210,  90},
    { 40, 105,  45}, { 80,  90, 220}, { 40,  45, 110}, {215, 205,  85},
    {107, 102,  42}, {200,  90, 200}, { 90,  70, 180}, { 70, 200, 205},
};

class Raycast : public gameui::Game {
public:
    void step(const gameui::Keys& keys) override {
        if (keys.quit) { quit_ = true; return; }
        Input in;
        in.forward = keys.up;
        in.back = keys.down;
        in.left = keys.left;
        in.right = keys.right;
        in.strafe_l = keys.alt;
        in.strafe_r = keys.action;
        advance(player_, in);
        ++frames_;
    }

    void render(gameui::Surface& surface) override {
        renderer_.draw(surface, player_);
    }

    bool finished() const override { return quit_; }

    // A fixed walk: forward, turns, strafing and backing up, so the collision
    // slide and every branch of advance() is taken rather than merely present.
    gameui::Keys scripted(int frame) const override {
        gameui::Keys k;
        switch ((frame / 40) % 6) {
        case 0: k.up = true; break;
        case 1: k.up = true; k.right = true; break;
        case 2: k.right = true; break;
        case 3: k.up = true; k.left = true; break;
        case 4: k.action = true; k.up = true; break;
        default: k.down = true; k.left = true; break;
        }
        return k;
    }

    void report() const override {
        std::printf("position    %d,%d\n", to_int(player_.x), to_int(player_.y));
        std::printf("angle       %d\n", player_.angle);
        std::printf("steps       %d\n", frames_);
    }

private:
    Player player_;
    Renderer renderer_;
    int frames_ = 0;
    bool quit_ = false;
};

} // namespace

int main(int argc, char** argv) {
    build_sin_table();
    Raycast game;
    return gameui::main_dispatch(
        argc, argv, game, kPalette, kScreenW, kScreenH, 600,
        L"ObfuGuardRaycastWindow", L"ObfuGuard raycaster - WASD/arrows, Q to quit",
        "[WASD/arrows move] [space/z strafe] [q quit]", 3);
}

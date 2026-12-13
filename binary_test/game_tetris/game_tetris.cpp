// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Tetris. A real window on Windows, a real terminal UI on Linux, and a scripted
// deterministic session when stdin is redirected.
//
// What this one brings that snake and the raycaster do not: static tables that
// the code indexes rather than branches on. The seven pieces are four rotations
// each of four cells, held in a 7x4x4 array of packed coordinates in .rdata,
// and every collision test, lock, rotation and wall kick is a loop over that
// table. MSVC turns the dispatch over piece type into a jump table too, so one
// frame of this game reads immutable data through computed offsets, calls
// through a jump table, and returns to the OS that called it.
//
// The pieces are also what makes the board state a real test: a line clear
// rewrites rows in place, so a damaged inner loop changes the board rather than
// crashing, and only a checksum of the whole board would notice.

#include "../game_platform.h"

namespace {

constexpr int kCols = 10;
constexpr int kRows = 20;
constexpr int kCell = 9;
constexpr int kBoardX = 10;
constexpr int kBoardY = 8;
constexpr int kScreenW = 320;
constexpr int kScreenH = 200;

// Seven pieces, four rotations, four cells each: (x, y) packed into one byte as
// x | (y << 2), which keeps the whole table in 112 bytes of .rdata.
const uint8_t kPieces[7][4][4] = {
    // I
    {{0x01, 0x05, 0x09, 0x0D}, {0x04, 0x05, 0x06, 0x07},
     {0x01, 0x05, 0x09, 0x0D}, {0x04, 0x05, 0x06, 0x07}},
    // J
    {{0x01, 0x05, 0x08, 0x09}, {0x00, 0x04, 0x05, 0x06},
     {0x01, 0x02, 0x05, 0x09}, {0x04, 0x05, 0x06, 0x0A}},
    // L
    {{0x01, 0x05, 0x09, 0x0A}, {0x04, 0x05, 0x06, 0x08},
     {0x00, 0x01, 0x05, 0x09}, {0x02, 0x04, 0x05, 0x06}},
    // O
    {{0x01, 0x02, 0x05, 0x06}, {0x01, 0x02, 0x05, 0x06},
     {0x01, 0x02, 0x05, 0x06}, {0x01, 0x02, 0x05, 0x06}},
    // S
    {{0x01, 0x02, 0x04, 0x05}, {0x00, 0x04, 0x05, 0x09},
     {0x01, 0x02, 0x04, 0x05}, {0x00, 0x04, 0x05, 0x09}},
    // T
    {{0x01, 0x04, 0x05, 0x06}, {0x01, 0x05, 0x06, 0x09},
     {0x04, 0x05, 0x06, 0x09}, {0x01, 0x04, 0x05, 0x09}},
    // Z
    {{0x00, 0x01, 0x05, 0x06}, {0x02, 0x05, 0x06, 0x09},
     {0x00, 0x01, 0x05, 0x06}, {0x02, 0x05, 0x06, 0x09}},
};

const gameui::Rgb kPalette[16] = {
    {  10, 12, 20}, { 60, 200, 210}, { 60,  90, 220}, {230, 150,  50},
    {230, 215,  70}, { 80, 210,  90}, {180,  80, 210}, {220,  70,  70},
    {  40, 44, 60}, {150, 150, 165}, { 24, 26, 36}, {255, 255, 255},
    { 90, 90, 110}, {120, 200, 255}, {255, 180, 120}, {200, 255, 200},
};

class Tetris : public gameui::Game {
public:
    Tetris() { reset(); }

    void reset() {
        std::memset(board_, 0, sizeof(board_));
        rng_ = 0x2B1D5F03u;
        score_ = 0;
        lines_ = 0;
        level_ = 1;
        over_ = false;
        spawn();
    }

    void step(const gameui::Keys& keys) override {
        if (keys.quit) { quit_ = true; return; }
        if (over_) {
            ++game_overs_;
            if (score_ > best_) best_ = score_;
            reset();
            return;
        }

        if (keys.left  && fits(piece_, rot_, px_ - 1, py_)) --px_;
        if (keys.right && fits(piece_, rot_, px_ + 1, py_)) ++px_;
        if (keys.action) rotate();
        if (keys.down && fits(piece_, rot_, px_, py_ + 1)) { ++py_; score_ += 1; }
        if (keys.alt) hard_drop();

        // Gravity: faster as the level rises, which is the only place the
        // level actually does anything, so a broken level counter shows up.
        // Slow enough at level 1 that a piece can be walked across the well
        // before gravity locks it. At 11 frames a piece often locked halfway
        // to where it was aimed, which is indistinguishable from a player who
        // cannot aim.
        const int interval = level_ >= 10 ? 3 : 22 - level_;
        if (++ticks_ % interval == 0) {
            if (fits(piece_, rot_, px_, py_ + 1))
                ++py_;
            else
                lock_piece();
        }
    }

    void render(gameui::Surface& s) override {
        s.clear(10);
        s.frame_rect(kBoardX - 2, kBoardY - 2, kCols * kCell + 4, kRows * kCell + 4, 9);
        for (int y = 0; y < kRows; ++y)
            for (int x = 0; x < kCols; ++x) {
                const uint8_t v = board_[y][x];
                s.fill_rect(kBoardX + x * kCell, kBoardY + y * kCell,
                            kCell - 1, kCell - 1, v ? v : 8);
            }
        if (!over_) {
            for (int i = 0; i < 4; ++i) {
                int cx, cy;
                cell(piece_, rot_, i, cx, cy);
                const int bx = px_ + cx, by = py_ + cy;
                if (by >= 0)
                    s.fill_rect(kBoardX + bx * kCell, kBoardY + by * kCell,
                                kCell - 1, kCell - 1, colour_of(piece_));
            }
        }
        char line[64];
        std::snprintf(line, sizeof(line), "SCORE %d", score_);
        gameui::draw_text(s, kBoardX + kCols * kCell + 14, kBoardY + 6, line, 11);
        std::snprintf(line, sizeof(line), "LINES %d", lines_);
        gameui::draw_text(s, kBoardX + kCols * kCell + 14, kBoardY + 20, line, 13);
        std::snprintf(line, sizeof(line), "LEVEL %d", level_);
        gameui::draw_text(s, kBoardX + kCols * kCell + 14, kBoardY + 34, line, 14);
        std::snprintf(line, sizeof(line), "OVER %d", game_overs_);
        gameui::draw_text(s, kBoardX + kCols * kCell + 14, kBoardY + 48, line, 15);
    }

    bool finished() const override { return quit_; }

    // A scripted PLAYER, not scripted keystrokes. Blind input stacked pieces
    // wherever they fell: 2000 frames, 22 game overs and not one line cleared,
    // so clear_lines() -- the only routine here that rewrites the board in
    // place, and the one whose damage a checksum would actually catch -- was
    // never executed. Walking the piece to a column that marches across the
    // well fills rows instead.
    gameui::Keys scripted(int frame) const override {
        (void)frame;
        gameui::Keys k;
        // Rotate to the flattest orientation for this shape, then stop.
        // Rotating for as long as the piece was above the well spent the
        // entire per-piece frame budget turning it -- gravity gives about
        // twenty frames and the rotation phase used all of them, so pieces
        // were locked wherever they happened to be.
        static const int kFlat[7] = {1, 1, 1, 0, 0, 0, 0};   // I J L O S T Z
        if (rot_ != kFlat[piece_]) {
            k.action = true;
            return k;
        }
        // Pick where to land by trying every column: simulate the drop,
        // count the holes it would bury, and prefer the deepest landing that
        // buries none. Aiming at the shallowest column alone was not enough --
        // a wide piece straddling uneven ground covers a gap, and one buried
        // cell in the last column is all it takes for a row never to complete.
        // 532 pieces, a bottom row filled nine columns out of ten, and zero
        // lines cleared.
        const int target = best_landing();
        if (px_ < target && fits(piece_, rot_, px_ + 1, py_)) k.right = true;
        else if (px_ > target && fits(piece_, rot_, px_ - 1, py_)) k.left = true;
        else k.alt = true;
        return k;
    }

    void report() const override {
        std::printf("score       %d\n", score_);
        std::printf("best        %d\n", best_ > score_ ? best_ : score_);
        std::printf("lines       %d\n", lines_);
        std::printf("locked      %d\n", locked_);
        std::printf("level       %d\n", level_);
        std::printf("game overs  %d\n", game_overs_);
        std::printf("board       %016llx\n",
                    static_cast<unsigned long long>(board_checksum()));
    }

private:
    // Where the piece would come to rest from column `ox`, or -1 if it cannot
    // be there at all.
    int landing_row(int ox) const {
        if (!fits(piece_, rot_, ox, py_))
            return -1;
        int y = py_;
        while (fits(piece_, rot_, ox, y + 1))
            ++y;
        return y;
    }

    // Cells that would be sealed under the piece: empty board squares directly
    // below one of its cells after it lands.
    int holes_under(int ox, int oy) const {
        int deepest[4] = {-1, -1, -1, -1};
        for (int i = 0; i < 4; ++i) {
            int cx, cy;
            cell(piece_, rot_, i, cx, cy);
            if (cy > deepest[cx]) deepest[cx] = cy;
        }
        int holes = 0;
        for (int cx = 0; cx < 4; ++cx) {
            if (deepest[cx] < 0) continue;
            const int x = ox + cx;
            if (x < 0 || x >= kCols) continue;
            for (int y = oy + deepest[cx] + 1; y < kRows; ++y) {
                if (board_[y][x] != 0) break;
                ++holes;
            }
        }
        return holes;
    }

    // The column to aim for: fewest buried cells first, then the deepest
    // landing, then the leftmost. A total order, so the choice does not depend
    // on iteration accidents.
    int best_landing() const {
        int best_px = px_;
        int best_holes = kRows * kCols + 1;
        int best_row = -1;
        for (int ox = -3; ox < kCols; ++ox) {
            const int row = landing_row(ox);
            if (row < 0) continue;
            const int holes = holes_under(ox, row);
            if (holes < best_holes || (holes == best_holes && row > best_row)) {
                best_holes = holes;
                best_row = row;
                best_px = ox;
            }
        }
        return best_px;
    }

    static void cell(int piece, int rot, int index, int& x, int& y) {
        const uint8_t packed = kPieces[piece][rot][index];
        x = packed & 3;
        y = (packed >> 2) & 3;
    }

    static uint8_t colour_of(int piece) { return static_cast<uint8_t>(1 + piece); }

    bool fits(int piece, int rot, int ox, int oy) const {
        for (int i = 0; i < 4; ++i) {
            int cx, cy;
            cell(piece, rot, i, cx, cy);
            const int x = ox + cx, y = oy + cy;
            if (x < 0 || x >= kCols || y >= kRows)
                return false;
            if (y >= 0 && board_[y][x] != 0)
                return false;
        }
        return true;
    }

    void rotate() {
        const int next = (rot_ + 1) & 3;
        // Wall kicks, tried in order: in place, one left, one right, two left.
        const int kicks[4] = {0, -1, 1, -2};
        for (int k : kicks) {
            if (fits(piece_, next, px_ + k, py_)) {
                rot_ = next;
                px_ += k;
                return;
            }
        }
    }

    void hard_drop() {
        int dropped = 0;
        while (fits(piece_, rot_, px_, py_ + 1)) { ++py_; ++dropped; }
        score_ += dropped * 2;
        lock_piece();
    }

    void lock_piece() {
        ++locked_;
        for (int i = 0; i < 4; ++i) {
            int cx, cy;
            cell(piece_, rot_, i, cx, cy);
            const int x = px_ + cx, y = py_ + cy;
            if (y >= 0 && y < kRows && x >= 0 && x < kCols)
                board_[y][x] = colour_of(piece_);
        }
        clear_lines();
        spawn();
    }

    void clear_lines() {
        int cleared = 0;
        for (int y = kRows - 1; y >= 0; --y) {
            bool full = true;
            for (int x = 0; x < kCols && full; ++x)
                full = board_[y][x] != 0;
            if (!full)
                continue;
            // Rewrite the board in place, top row blanked. A damaged loop here
            // leaves a plausible board rather than crashing, which is why the
            // report carries a checksum of the whole thing.
            for (int row = y; row > 0; --row)
                std::memcpy(board_[row], board_[row - 1], sizeof(board_[0]));
            std::memset(board_[0], 0, sizeof(board_[0]));
            ++cleared;
            ++y;                      // re-test the row that moved down into y
        }
        if (cleared > 0) {
            static const int kAward[5] = {0, 100, 300, 500, 800};
            score_ += kAward[cleared > 4 ? 4 : cleared] * level_;
            lines_ += cleared;
            level_ = 1 + lines_ / 10;
        }
    }

    void spawn() {
        rng_ = rng_ * 1664525u + 1013904223u;
        piece_ = static_cast<int>((rng_ >> 16) % 7u);
        rot_ = 0;
        px_ = kCols / 2 - 2;
        py_ = -1;
        if (!fits(piece_, rot_, px_, py_))
            over_ = true;
    }

    uint64_t board_checksum() const {
        uint64_t h = 1469598103934665603ull;
        for (int y = 0; y < kRows; ++y)
            for (int x = 0; x < kCols; ++x) {
                h ^= board_[y][x];
                h *= 1099511628211ull;
            }
        return h;
    }

    uint8_t board_[kRows][kCols]{};
    int piece_ = 0, rot_ = 0, px_ = 0, py_ = 0;
    int score_ = 0, lines_ = 0, level_ = 1, ticks_ = 0;
    int best_ = 0, game_overs_ = 0, locked_ = 0;
    bool over_ = false, quit_ = false;
    uint32_t rng_ = 0;
};

} // namespace

int main(int argc, char** argv) {
    Tetris game;
    return gameui::main_dispatch(
        argc, argv, game, kPalette, kScreenW, kScreenH, 2000,
        L"ObfuGuardTetrisWindow", L"ObfuGuard tetris - arrows, space rotate, z drop, Q quit",
        "[left/right move] [space rotate] [down soft] [z hard drop] [q quit]", 3);
}

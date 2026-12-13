// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// The window, the terminal and the self-test harness the game programs share.
//
// Each game is one translation unit, as build_tests.ps1 requires, and includes
// this header; the platform code is therefore compiled separately into every
// game binary rather than linked from a library. That is deliberate. These are
// obfuscation targets, and what is interesting about them is the shape of the
// code inside each image -- an OS callback, a message pump, a blit -- not where
// the source lived.
//
// Three ways to run every game, chosen without a command-line argument because
// the harnesses run these with none:
//
//   stdin is not a tty  the deterministic self-test. Scripted input, checksums
//                       on stdout, no window. This is what CI compares.
//   stdin is a tty      play it, in a real window on Windows and in the
//                       terminal on Linux.
//   --selftest/--play   force either.
#pragma once

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
// Every Windows call below is the explicit -W form, but the RESOURCE macros
// are not spelled that way: IDC_ARROW expands through MAKEINTRESOURCE, which
// is the -A form unless UNICODE is defined, so LoadCursorW(nullptr, IDC_ARROW)
// is a type error rather than a cursor. Defining it here, before windows.h and
// before anything else can include it, makes the generic macros agree with the
// functions they are passed to.
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
// build_tests.ps1 links with no explicit libraries, and neither user32 nor
// gdi32 is among the CRT's defaults for a console application. Without these
// the games compile and fail at link, so the request travels with the code
// that needs it rather than living in the build script.
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#else
#include <unistd.h>
#include <termios.h>
#include <sys/select.h>
#endif

namespace gameui {

// ------------------------------------------------------------------- surface

// Palette-indexed, because an 8-bit index is the same byte on every host: the
// checksum of a frame is then a property of the game's logic rather than of the
// colour conversion.
struct Rgb {
    uint8_t r = 0, g = 0, b = 0;
};

class Surface {
public:
    Surface(int width, int height)
        : w_(width), h_(height), px_(static_cast<std::size_t>(width) * height, 0) {}

    int width() const { return w_; }
    int height() const { return h_; }
    const std::vector<uint8_t>& pixels() const { return px_; }
    std::vector<uint8_t>& pixels() { return px_; }

    void clear(uint8_t colour) { std::fill(px_.begin(), px_.end(), colour); }

    void put(int x, int y, uint8_t colour) {
        if (x < 0 || y < 0 || x >= w_ || y >= h_)
            return;
        px_[static_cast<std::size_t>(y) * w_ + x] = colour;
    }

    uint8_t at(int x, int y) const {
        if (x < 0 || y < 0 || x >= w_ || y >= h_)
            return 0;
        return px_[static_cast<std::size_t>(y) * w_ + x];
    }

    void fill_rect(int x, int y, int rw, int rh, uint8_t colour) {
        for (int j = 0; j < rh; ++j)
            for (int i = 0; i < rw; ++i)
                put(x + i, y + j, colour);
    }

    void frame_rect(int x, int y, int rw, int rh, uint8_t colour) {
        for (int i = 0; i < rw; ++i) { put(x + i, y, colour); put(x + i, y + rh - 1, colour); }
        for (int j = 0; j < rh; ++j) { put(x, y + j, colour); put(x + rw - 1, y + j, colour); }
    }

    uint64_t checksum() const {
        uint64_t h = 1469598103934665603ull;
        for (uint8_t v : px_) {
            h ^= v;
            h *= 1099511628211ull;
        }
        return h;
    }

private:
    int w_, h_;
    std::vector<uint8_t> px_;
};

// A 16-entry palette is enough for every game here and keeps the terminal
// renderer's colour lookup a table index rather than a computation.
using Palette = Rgb[16];

// ------------------------------------------------------------------- 4x6 font

// Enough glyphs for scores and labels. Each column is a bitmask of six rows.
inline const uint8_t* glyph(char c) {
    static const uint8_t digits[10][3] = {
        {0x3E,0x22,0x3E},{0x00,0x3F,0x00},{0x3A,0x2A,0x2E},{0x2A,0x2A,0x3E},{0x0E,0x08,0x3E},
        {0x2E,0x2A,0x3A},{0x3E,0x2A,0x3A},{0x02,0x02,0x3E},{0x3E,0x2A,0x3E},{0x2E,0x2A,0x3E},
    };
    static const uint8_t letters[26][3] = {
        {0x3C,0x0A,0x3C},{0x3F,0x2A,0x1C},{0x1E,0x21,0x21},{0x3F,0x21,0x1E},{0x3F,0x2D,0x21},
        {0x3F,0x0D,0x01},{0x1E,0x21,0x3A},{0x3F,0x04,0x3F},{0x21,0x3F,0x21},{0x18,0x20,0x1F},
        {0x3F,0x0C,0x33},{0x3F,0x20,0x20},{0x3F,0x06,0x3F},{0x3F,0x0E,0x3F},{0x1E,0x21,0x1E},
        {0x3F,0x09,0x06},{0x1E,0x31,0x2E},{0x3F,0x19,0x26},{0x26,0x2D,0x19},{0x01,0x3F,0x01},
        {0x1F,0x20,0x1F},{0x0F,0x30,0x0F},{0x3F,0x18,0x3F},{0x33,0x0C,0x33},{0x03,0x3C,0x03},
        {0x31,0x2D,0x23},
    };
    static const uint8_t blank[3] = {0, 0, 0};
    if (c >= '0' && c <= '9') return digits[c - '0'];
    if (c >= 'A' && c <= 'Z') return letters[c - 'A'];
    if (c >= 'a' && c <= 'z') return letters[c - 'a'];
    return blank;
}

inline void draw_text(Surface& s, int x, int y, const char* text, uint8_t colour) {
    for (const char* p = text; *p; ++p, x += 4) {
        if (*p == ' ') continue;
        const uint8_t* g = glyph(*p);
        for (int col = 0; col < 3; ++col)
            for (int row = 0; row < 6; ++row)
                if (g[col] & (1u << row))
                    s.put(x + col, y + row, colour);
    }
}

// --------------------------------------------------------------------- input

struct Keys {
    bool up = false, down = false, left = false, right = false;
    bool action = false, alt = false, quit = false;

    void clear() { *this = Keys{}; }
};

// ---------------------------------------------------------------- game shape

// What a game has to provide. `step` advances one tick, `render` paints the
// current state, and `finished` ends the session.
class Game {
public:
    virtual ~Game() = default;
    virtual void step(const Keys& keys) = 0;
    virtual void render(Surface& surface) = 0;
    virtual bool finished() const { return false; }
    virtual Keys scripted(int frame) const = 0;   // the self-test's input
    virtual void report() const {}                // extra lines after the run
};

// Is standard input a terminal a person is typing at? Everything else -- a
// pipe, a file, the null device -- means a harness is driving, and the game
// must take the deterministic branch.
inline bool stdin_is_tty() {
#if defined(_WIN32)
    // NOT _isatty: on Windows that answers "is this a character device", and
    // NUL is one. `game.exe < NUL` -- the ordinary way to say "no input",
    // and what `< /dev/null` becomes on this platform -- therefore opened a
    // window and waited forever for a keystroke that nothing could send.
    // GetConsoleMode succeeds only for a real console input buffer, which is
    // the question actually being asked.
    const HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    return in != nullptr && in != INVALID_HANDLE_VALUE &&
           GetConsoleMode(in, &mode) != 0;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

// ------------------------------------------------------------ platform: Win32

#if defined(_WIN32)

inline Keys g_keys;
inline uint64_t g_message_mix = 1469598103934665603ull;
inline int g_paint_count = 0;

inline void mix_message(uint64_t v) {
    g_message_mix = (g_message_mix ^ v) * 1099511628211ull;
}

// Thrown and caught inside the window procedure, never allowed to escape it: on
// x64 an exception leaving a window procedure crosses a kernel callback
// boundary, which the OS may treat as fatal. Unwinding our own frames, entered
// by a call from user32, is the part worth exercising -- the OS unwinder reads
// .pdata for frames the obfuscator may have moved.
struct MessageFault {
    unsigned message;
};

inline int key_id(WPARAM key, bool down) {
    switch (key) {
    case 'W': case VK_UP:     g_keys.up = down; return 1;
    case 'S': case VK_DOWN:   g_keys.down = down; return 2;
    case 'A': case VK_LEFT:   g_keys.left = down; return 3;
    case 'D': case VK_RIGHT:  g_keys.right = down; return 4;
    case VK_SPACE: case 'J':  g_keys.action = down; return 5;
    case 'K': case 'Z':       g_keys.alt = down; return 6;
    case 'Q': case VK_ESCAPE: if (down) g_keys.quit = true; return 7;
    default: return 0;
    }
}

// The only function in these binaries that the OS calls rather than the
// program. Its address lives in the window class and nowhere else, so if its
// body moves, the trampoline at its original entry is the only thing keeping
// every keystroke and every repaint working.
inline LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    try {
        switch (msg) {
        case WM_KEYDOWN: mix_message(0x1000u + key_id(wparam, true));  return 0;
        case WM_KEYUP:   mix_message(0x2000u + key_id(wparam, false)); return 0;
        case WM_PAINT: {
            ++g_paint_count;
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(hwnd, &ps);
            if (dc) EndPaint(hwnd, &ps);
            mix_message(0x3000u + static_cast<uint64_t>(g_paint_count));
            return 0;
        }
        case WM_CLOSE:   g_keys.quit = true; mix_message(0x4000u); return 0;
        case WM_DESTROY: PostQuitMessage(0);  mix_message(0x5000u); return 0;
        case WM_TIMER:   mix_message(0x7000u + static_cast<uint64_t>(wparam)); return 0;
        case WM_APP + 1: throw MessageFault{msg};
        default: break;
        }
    }
    catch (const MessageFault& f) {
        mix_message(0x6000u + f.message);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

inline bool register_class(const wchar_t* name) {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = name;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    if (RegisterClassExW(&wc) != 0)
        return true;
    return GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
}

// Drives the real window procedure with no desktop: a message-only window
// accepts and dispatches messages in any session, so CI exercises the same
// callback path a player does rather than skipping it.
inline uint64_t drive_message_only_window(const wchar_t* class_name) {
    if (!register_class(class_name))
        return 0;
    HWND hwnd = CreateWindowExW(0, class_name, L"selftest", 0, 0, 0, 0, 0,
                                HWND_MESSAGE, nullptr,
                                GetModuleHandleW(nullptr), nullptr);
    if (!hwnd)
        return 0;

    const UINT keys[] = {'W', 'A', 'S', 'D', VK_SPACE, 'K', VK_UP, VK_LEFT, 'Q'};
    for (UINT k : keys) {
        SendMessageW(hwnd, WM_KEYDOWN, k, 0);
        SendMessageW(hwnd, WM_KEYUP, k, 0);
    }
    SendMessageW(hwnd, WM_TIMER, 1, 0);
    SendMessageW(hwnd, WM_APP + 1, 0, 0);          // unwinds inside the callback
    SendMessageW(hwnd, WM_APP + 1, 0, 0);
    SendMessageW(hwnd, WM_CLOSE, 0, 0);

    // Posted and then pumped, which reaches the procedure through
    // DispatchMessage -- a different path into our code from SendMessage.
    PostMessageW(hwnd, WM_KEYDOWN, 'W', 0);
    PostMessageW(hwnd, WM_KEYUP, 'W', 0);
    MSG msg;
    while (PeekMessageW(&msg, hwnd, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    DestroyWindow(hwnd);
    while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    g_keys.clear();                     // the scripted keys must not leak out
    return g_message_mix;
}

inline int play_windowed(const wchar_t* class_name, const wchar_t* title,
                         Game& game, const Palette& palette, int w, int h, int scale) {
    if (!register_class(class_name)) {
        std::printf("could not register the window class\n");
        return 1;
    }
    RECT r{0, 0, w * scale, h * scale};
    AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
    HWND hwnd = CreateWindowExW(0, class_name, title, WS_OVERLAPPEDWINDOW,
                                CW_USEDEFAULT, CW_USEDEFAULT,
                                r.right - r.left, r.bottom - r.top,
                                nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!hwnd) {
        std::printf("could not create a window\n");
        return 1;
    }
    ShowWindow(hwnd, SW_SHOW);
    SetTimer(hwnd, 1, 33, nullptr);

    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(bmi.bmiHeader);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    Surface surface(w, h);
    std::vector<uint32_t> rgb(static_cast<std::size_t>(w) * h);
    MSG msg;
    while (!g_keys.quit && !game.finished()) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) { g_keys.quit = true; break; }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        game.step(g_keys);
        game.render(surface);
        const std::vector<uint8_t>& px = surface.pixels();
        for (std::size_t i = 0; i < rgb.size(); ++i) {
            const Rgb& c = palette[px[i] & 15u];
            rgb[i] = (static_cast<uint32_t>(c.r) << 16) |
                     (static_cast<uint32_t>(c.g) << 8) | c.b;
        }
        HDC dc = GetDC(hwnd);
        if (dc) {
            RECT client;
            GetClientRect(hwnd, &client);
            StretchDIBits(dc, 0, 0, client.right, client.bottom, 0, 0, w, h,
                          rgb.data(), &bmi, DIB_RGB_COLORS, SRCCOPY);
            ReleaseDC(hwnd, dc);
        }
        Sleep(33);
    }
    KillTimer(hwnd, 1);
    DestroyWindow(hwnd);
    game.report();
    return 0;
}

#else   // ------------------------------------------------- platform: POSIX tty

// Raw mode, restored on the way out. No curses and no X11: a terminal is a real
// interface, it works over ssh, and it adds nothing to the build.
class RawMode {
public:
    RawMode() {
        if (tcgetattr(STDIN_FILENO, &saved_) != 0)
            return;
        ok_ = true;
        termios raw = saved_;
        raw.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
        raw.c_cc[VMIN] = 0;
        raw.c_cc[VTIME] = 0;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);
        std::fputs("\033[?25l\033[2J", stdout);
    }
    ~RawMode() {
        if (!ok_) return;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved_);
        std::fputs("\033[?25h\033[0m\n", stdout);
    }
    RawMode(const RawMode&) = delete;
    RawMode& operator=(const RawMode&) = delete;

private:
    termios saved_{};
    bool ok_ = false;
};

// Two surface rows per terminal row, using the upper half block: the top row
// becomes the foreground colour and the bottom row the background.
inline void present_terminal(const Surface& s, const Palette& palette,
                             const char* status) {
    const int cols = s.width() > 100 ? 100 : s.width();
    const int rows = 30;
    std::string out;
    out.reserve(static_cast<std::size_t>(cols) * rows * 26 + 256);
    out += "\033[H";
    for (int row = 0; row < rows; ++row) {
        for (int col = 0; col < cols; ++col) {
            const int sx = col * s.width() / cols;
            const Rgb& t = palette[s.at(sx, (row * 2) * s.height() / (rows * 2)) & 15u];
            const Rgb& b = palette[s.at(sx, (row * 2 + 1) * s.height() / (rows * 2)) & 15u];
            char buf[48];
            std::snprintf(buf, sizeof(buf),
                          "\033[38;2;%u;%u;%um\033[48;2;%u;%u;%um\xE2\x96\x80",   // upper half block
                          static_cast<unsigned>(t.r), static_cast<unsigned>(t.g),
                          static_cast<unsigned>(t.b), static_cast<unsigned>(b.r),
                          static_cast<unsigned>(b.g), static_cast<unsigned>(b.b));
            out += buf;
        }
        out += "\033[0m\n";
    }
    out += "\033[0m ";
    out += status;
    out += "\n";
    std::fwrite(out.data(), 1, out.size(), stdout);
    std::fflush(stdout);
}

inline void poll_terminal(Keys& keys) {
    keys.up = keys.down = keys.left = keys.right = keys.action = keys.alt = false;
    char buf[32];
    const ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
    for (ssize_t i = 0; i < n; ++i) {
        const char c = buf[i];
        if (c == '\033' && i + 2 < n && buf[i + 1] == '[') {
            switch (buf[i + 2]) {
            case 'A': keys.up = true; break;
            case 'B': keys.down = true; break;
            case 'C': keys.right = true; break;
            case 'D': keys.left = true; break;
            default: break;
            }
            i += 2;
            continue;
        }
        switch (c) {
        case 'w': case 'W': keys.up = true; break;
        case 's': case 'S': keys.down = true; break;
        case 'a': case 'A': keys.left = true; break;
        case 'd': case 'D': keys.right = true; break;
        case ' ': case 'j': keys.action = true; break;
        case 'k': case 'z': keys.alt = true; break;
        case 'q': case 'Q': case 3: keys.quit = true; break;
        default: break;
        }
    }
}

inline int play_terminal(Game& game, const Palette& palette, int w, int h,
                         const char* help) {
    RawMode raw;
    Surface surface(w, h);
    Keys keys;
    for (int frame = 0; !keys.quit && !game.finished(); ++frame) {
        poll_terminal(keys);
        game.step(keys);
        game.render(surface);
        char status[200];
        std::snprintf(status, sizeof(status), "frame %-6d  %s", frame, help);
        present_terminal(surface, palette, status);
        timeval tv{0, 33000};
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(STDIN_FILENO, &fds);
        select(STDIN_FILENO + 1, &fds, nullptr, nullptr, &tv);
    }
    game.report();
    return 0;
}

#endif  // _WIN32

// ------------------------------------------------------------------- selftest

inline int run_selftest(Game& game, int w, int h, int frames,
                        const wchar_t* class_name) {
    Surface surface(w, h);
    uint64_t rolling = 1469598103934665603ull;
    int ran = 0;
    std::printf("frames      %d\n", frames);
    for (int frame = 0; frame < frames && !game.finished(); ++frame) {
        game.step(game.scripted(frame));
        game.render(surface);
        const uint64_t c = surface.checksum();
        rolling = (rolling ^ c) * 1099511628211ull;
        ++ran;
        const int report_every = frames >= 4 ? frames / 4 : 1;
        if ((frame + 1) % report_every == 0)
            std::printf("frame %-5d %016llx\n", frame + 1,
                        static_cast<unsigned long long>(c));
    }
    std::printf("ran         %d\n", ran);
    std::printf("rolling     %016llx\n", static_cast<unsigned long long>(rolling));
    game.report();

#if defined(_WIN32)
    const uint64_t messages = drive_message_only_window(class_name);
    if (messages != 0)
        std::printf("messages    %016llx\n", static_cast<unsigned long long>(messages));
    else
        std::printf("messages    unavailable (no window station)\n");
#else
    (void)class_name;
    std::printf("messages    n/a (no window procedure on this platform)\n");
#endif
    return 0;
}

// The entry point every game shares: pick a mode and run it.
inline int main_dispatch(int argc, char** argv, Game& game, const Palette& palette,
                         int w, int h, int frames, const wchar_t* class_name,
                         const wchar_t* title, const char* help, int scale) {
    bool force_play = false, force_test = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--play") == 0) force_play = true;
        else if (std::strcmp(argv[i], "--selftest") == 0) force_test = true;
    }
    if (force_test || (!force_play && !stdin_is_tty()))
        return run_selftest(game, w, h, frames, class_name);
#if defined(_WIN32)
    (void)help;
    return play_windowed(class_name, title, game, palette, w, h, scale);
#else
    (void)class_name; (void)title; (void)scale;
    return play_terminal(game, palette, w, h, help);
#endif
}

} // namespace gameui

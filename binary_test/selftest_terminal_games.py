#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""Drive the games' terminal interface through a real pty.

The games choose their mode from isatty(stdin). Every gate that has ever run
them redirected stdin, so every gate took the deterministic self-test branch,
and the interactive half of the program -- raw mode, the ANSI frame writer,
the input decoder, the terminal restore on the way out -- has never once been
executed. A pty is the only way in.

What this asserts, per game:

  * frames arrive, and keep arriving (a loop that renders once is not a game)
  * the picture changes while it runs (a frozen frame is a hang that draws)
  * 'q' is honoured and the process exits 0
  * the cursor is shown again on the way out, so the terminal is usable after

Run it against a build directory, or let it build the games itself:

    python3 selftest_terminal_games.py --build
    python3 selftest_terminal_games.py --games-dir /tmp/built
"""

import argparse
import fcntl
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
GAMES = ("game_raycast", "game_snake", "game_tetris")

# Keys to feed, per game: enough to steer it somewhere different.
KEYS = {
    "game_raycast": b"wwwaawwdd",
    "game_snake": b"ddsswwdd",
    "game_tetris": b"aa  dd w ",
}

CSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]")
HOME = b"\x1b[H"          # present_terminal starts every frame with it
SHOW_CURSOR = b"\x1b[?25h"

MIN_FRAMES = 20
MIN_MOVING_FRAMES = 3
QUIT_TIMEOUT = 5.0
# A redirected stdin must reach the deterministic branch and finish. The
# Windows twin of this check caught a real hang: _isatty() is true for the NUL
# device, so `game.exe < NUL` opened a window and waited for a keystroke that
# nothing could send.
HEADLESS_TIMEOUT = 30.0


class Timeout(Exception):
    pass


def drive(exe: Path, keys: bytes, seconds: float, cols: int, rows: int):
    """Run one game on a pty, feed it keys, then 'q'. Returns (output, exit)."""
    pid, fd = pty.fork()
    if pid == 0:                                    # child: the game
        os.environ["TERM"] = "xterm-256color"
        try:
            os.execv(str(exe), [str(exe), "--play"])
        finally:
            os._exit(127)

    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    chunks = []
    deadline = time.time() + seconds
    sent = 0
    while time.time() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.05)
        if ready:
            try:
                data = os.read(fd, 1 << 16)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
        if sent < len(keys) and time.time() > deadline - seconds + 0.3 + sent * 0.1:
            os.write(fd, keys[sent:sent + 1])
            sent += 1

    os.write(fd, b"q")
    quit_by = time.time() + QUIT_TIMEOUT
    code = None
    while time.time() < quit_by:
        ready, _, _ = select.select([fd], [], [], 0.1)
        if ready:
            try:
                chunks.append(os.read(fd, 1 << 16))
            except OSError:
                # EIO on the master means the child closed its end. That is not
                # the same instant as "already reaped", so block for the status
                # rather than calling a clean exit a hang.
                break
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            os.close(fd)
            return b"".join(chunks), os.waitstatus_to_exitcode(status)

    signal.alarm(int(QUIT_TIMEOUT))
    try:
        _, status = os.waitpid(pid, 0)
        code = os.waitstatus_to_exitcode(status)
    except Timeout:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    finally:
        signal.alarm(0)
    os.close(fd)
    return b"".join(chunks), code


def frames_of(output: bytes):
    """Split the stream into frames and strip the escapes from each."""
    return [CSI.sub(b"", part) for part in output.split(HOME)[1:]]


def check(name: str, exe: Path, seconds: float, cols: int, rows: int) -> bool:
    output, code = drive(exe, KEYS[name], seconds, cols, rows)
    frames = frames_of(output)
    moving = sum(1 for a, b in zip(frames, frames[1:]) if a != b)
    restored = SHOW_CURSOR in output
    glyphs = sum(1 for b in b"".join(frames) if 32 <= b < 127)

    problems = []
    if code != 0:
        problems.append(f"exit {code} (expected 0 after 'q')")
    if len(frames) < MIN_FRAMES:
        problems.append(f"only {len(frames)} frames, wanted >= {MIN_FRAMES}")
    if moving < MIN_MOVING_FRAMES:
        problems.append(f"only {moving} frames differed from the one before")
    if not restored:
        problems.append("the cursor was never shown again; the terminal is left broken")
    if glyphs < 200:
        problems.append(f"only {glyphs} printable characters: nothing was drawn")

    status = "FAIL" if problems else "ok"
    print(f"[{status:4}] {name:14} exit={code} frames={len(frames):4} "
          f"moving={moving:4} glyphs={glyphs:6} cursor-restored={restored}")
    for p in problems:
        print(f"         X {p}")
    return not problems


def check_headless(name: str, exe: Path) -> bool:
    """Redirected stdin must take the deterministic branch, and must finish."""
    problems = []
    for label, kwargs in (("/dev/null", {"stdin": subprocess.DEVNULL}),
                          ("a pipe", {"input": b""})):
        try:
            proc = subprocess.run([str(exe)],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  timeout=HEADLESS_TIMEOUT, **kwargs)
        except subprocess.TimeoutExpired:
            problems.append(f"stdin from {label}: still running after "
                            f"{HEADLESS_TIMEOUT:.0f}s -- it took the interactive branch")
            continue
        if proc.returncode != 0:
            problems.append(f"stdin from {label}: exit {proc.returncode}")
        elif b"rolling" not in proc.stdout:
            problems.append(f"stdin from {label}: no self-test output")

    status = "FAIL" if problems else "ok"
    print(f"[{status:4}] {name:14} redirected stdin reaches the deterministic branch")
    for problem in problems:
        print(f"         X {problem}")
    return not problems


def build(into: Path) -> Path:
    into.mkdir(parents=True, exist_ok=True)
    for name in GAMES:
        source = SCRIPT_DIR / name / f"{name}.cpp"
        if not source.is_file():
            raise SystemExit(f"missing source: {source}")
        subprocess.run(
            ["g++", "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror",
             "-o", str(into / name), str(source)],
            check=True)
    return into


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--games-dir", default="", help="directory holding the built games")
    ap.add_argument("--build", action="store_true", help="build them with g++ first")
    ap.add_argument("--seconds", type=float, default=2.0, help="how long to play each")
    ap.add_argument("--cols", type=int, default=100)
    ap.add_argument("--rows", type=int, default=40)
    args = ap.parse_args()

    if sys.platform == "win32":
        print("skipped: this drives a POSIX pty; the Windows interface is a window")
        return 0

    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(Timeout()))

    temp = None
    if args.build or not args.games_dir:
        temp = tempfile.TemporaryDirectory(prefix="obfu-games-")
        games_dir = build(Path(temp.name))
    else:
        games_dir = Path(args.games_dir).resolve()

    try:
        results = []
        for name in GAMES:
            exe = games_dir / name
            if not exe.is_file():
                print(f"[FAIL] {name:14} not built: {exe}")
                results.append(False)
                continue
            results.append(check_headless(name, exe))
            results.append(check(name, exe, args.seconds, args.cols, args.rows))
    finally:
        if temp:
            temp.cleanup()

    bad = results.count(False)
    print(f"\n{len(results)} check(s) over {len(GAMES)} games, {bad} failing.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

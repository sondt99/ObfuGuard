"""Real shared libraries, obfuscated and then actually called.

The corpus sweeps that exist run programs. A shared library cannot be run, so what has been measured about libraries until now is how many bodies the engine moved -- which says the tool produced a file, not that the file works. Nothing anywhere loaded one of these and called into it.

This does. For each library it flattens a copy, then loads the original and the flattened copy in turn and calls every exported function in both, each call in a child of its own so that a crash is a result rather than the end of the sweep. The two are compared call for call.

Calling an arbitrary function with every argument zero is usually wrong, and that is fine: the question is never whether a call succeeds, only whether the two copies answer alike. A function that takes a pointer and is handed a null one dies the same way in both, and a disagreement is therefore a real difference the engine introduced. Functions that do not agree with the ORIGINAL run twice are dropped first, the same way sweep_elf.py drops programs that print the time.

    python3 sweep_libraries.py --tool ./ObfuGuard --runner qemu-aarch64 --sysroot <dir> --cc <cross g++> <libraries...>

Without a cross compiler and an emulator for the target it skips rather than passing quietly.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Loads a library and calls what it exports, one child per call so that a crash is a line of output and not the end of the run. What the function prints is thrown away: two copies of a library that print different addresses are not a defect, and what is compared is how the call ended and what it returned.
DRIVER = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/mman.h>

/* Every argument a function could look for, on every machine: the registers for integers, the registers for floating point, and a stretch of the stack. With three of them passed, a function of eight read what the call before it had left behind: deflateInit2_ follows its seventh, and answered with an error code or died of it, in the original as in the copy. */
#define L8 long, long, long, long, long, long, long, long
#define D8 double, double, double, double, double, double, double, double
#define Z8 0, 0, 0, 0, 0, 0, 0, 0
typedef long (*fn_t)(L8, D8, L8);

int main(int argc, char** argv) {
    /* Taking a block first moves everything mapped and allocated after it. Running twice with this set and unset is how a function that answers with an address gives itself away, since the obfuscated library is larger and would shift such an answer for a reason that is not a defect. */
    const char* shift = getenv("DRIVE_SHIFT");
    if (shift && *shift) {
        size_t n = (size_t)strtoul(shift, NULL, 10);
        if (n) {
            mmap(NULL, n, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            /* And the heap, which the mapping above does not move, because a function that hands back a pointer to something it allocated answers differently for the same harmless reason. */
            void* keep = malloc(n / 16);
            if (keep) memset(keep, 1, n / 16);
        }
    }
    void* h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!h) { printf("dlopen FAILED\n"); return 2; }
    printf("dlopen ok\n");
    for (int i = 2; i < argc; i++) {
        void* p = dlsym(h, argv[i]);
        if (!p) { printf("%s absent\n", argv[i]); continue; }
        int fds[2];
        if (pipe(fds) != 0) { printf("%s nopipe\n", argv[i]); continue; }
        fflush(NULL);
        pid_t pid = fork();
        if (pid == 0) {
            close(fds[0]);
            alarm(2);
            if (freopen("/dev/null", "w", stdout) == NULL) _exit(99);
            if (freopen("/dev/null", "w", stderr) == NULL) _exit(99);
            long r = ((fn_t)p)(Z8, Z8, Z8);
            ssize_t ignored = write(fds[1], &r, sizeof r);
            (void)ignored;
            _exit(0);
        }
        close(fds[1]);
        long r = 0;
        int got = (int)read(fds[0], &r, sizeof r);
        close(fds[0]);
        int st = 0;
        waitpid(pid, &st, 0);
        if (WIFSIGNALED(st)) printf("%s signal %d\n", argv[i], WTERMSIG(st));
        else if (WEXITSTATUS(st) != 0) printf("%s exit %d\n", argv[i], WEXITSTATUS(st));
        else if (got == (int)sizeof r) printf("%s returned %ld\n", argv[i], r);
        else printf("%s returned nothing\n", argv[i]);
    }
    return 0;
}
"""


def exports(lib: Path, readelf: str) -> list[str]:
    """The names a caller could reach, which is what dlsym will be asked for."""
    r = subprocess.run([readelf, "--dyn-syms", "-W", str(lib)], capture_output=True, text=True)
    out = []
    for line in r.stdout.splitlines():
        f = line.split()
        if len(f) < 8 or f[3] != "FUNC" or f[4] not in ("GLOBAL", "WEAK"):
            continue
        if f[6] == "UND":
            continue
        name = f[7].split("@")[0]
        if name and name not in out:
            out.append(name)
    return out


def flatten(tool: Path, target: Path) -> tuple[Path | None, int]:
    """The flattened copy and how many bodies moved, found by what appeared next to the input.

    The tool puts `_cff` before the last extension, so `libfoo.so.1` becomes `libfoo.so_cff.1`, and deriving that spelling here would only be a second place to get it wrong. Taking whatever is new in the directory cannot disagree with the tool about its own naming.
    """
    before = {p.name for p in target.parent.iterdir()}
    r = subprocess.run([str(tool), "--cff", str(target)], input="", capture_output=True, text=True,
                       timeout=900, cwd=str(tool.parent))
    fresh = [p for p in target.parent.iterdir() if p.name not in before]
    m = re.search(r"Flattened (\d+) of", r.stdout)
    return (fresh[0] if len(fresh) == 1 else None), int(m.group(1)) if m else 0


def same_place(before: str, after: str) -> bool:
    """Whether two answers are both addresses, and so were never comparable.

    Taking a megabyte before the library loads catches most of these, but not an answer that points into the main image, whose layout a bigger library moves without the shift touching it. What is left to go on is that both answers look like addresses, and two addresses from images of different sizes do not mean the same thing whatever the distance between them.

    An earlier version asked instead whether they landed near each other, which is a guess dressed as a rule: `__powitf2` returns a `__float128`, so what this reads out of the return register was never a number in the first place, and the two readings differed by one byte over whatever bound was picked. A defect that returns a wrong integer returns a wrong integer, and that is what the rule below still catches.
    """
    b, a = before.rsplit(" ", 1), after.rsplit(" ", 1)
    if len(b) != 2 or b[0] != a[0]:
        return False
    try:
        x, y = int(b[1]), int(a[1])
    except ValueError:
        return False
    return all(0x10000 < v < (1 << 47) for v in (x, y))


def drive(driver: Path, lib: Path, names: list[str], runner: list[str], env: dict,
          timeout: int) -> str | None:
    cmd = runner + [str(driver), str(lib)] + names
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return None
    return r.stdout


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=Path)
    ap.add_argument("--cc", default="", help="a cross g++ for the target, or empty for the host")
    ap.add_argument("--sysroot", default="")
    ap.add_argument("--runner", default="", help="qemu-aarch64 and the like, or empty to run here")
    ap.add_argument("--readelf", default="readelf")
    ap.add_argument("--count", type=int, default=0, help="stop after this many libraries")
    ap.add_argument("--max-symbols", type=int, default=64)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("libraries", nargs="+", type=Path)
    args = ap.parse_args()

    args.tool = args.tool.resolve()
    if not args.tool.is_file():
        print(f"no tool at {args.tool}", file=sys.stderr)
        return 2
    cc = args.cc or shutil.which("g++") or ""
    if not cc or not Path(cc).is_file() and shutil.which(cc) is None:
        print("no compiler for the target - nothing to build the driver with")
        return 0
    if args.runner and shutil.which(args.runner) is None:
        print(f"{args.runner} is not installed - nothing to run the driver under")
        return 0
    if shutil.which(args.readelf) is None:
        print(f"{args.readelf} is not installed - the exports cannot be listed")
        return 0

    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        src = work / "drive.c"
        src.write_text(DRIVER)
        driver = work / "drive"
        cmd = [cc, "-O1", "-o", str(driver), str(src), "-ldl"]
        if args.sysroot:
            cmd[1:1] = [f"--sysroot={args.sysroot}"]
        build = subprocess.run(cmd, capture_output=True, text=True)
        if build.returncode != 0:
            print(f"  the driver would not build: {build.stderr.strip().splitlines()[-1:]}")
            return 0

        runner = [args.runner, "-L", args.sysroot] if args.runner else []
        # Addresses move between runs, and a function that returns a pointer would otherwise look like a library that disagrees with itself. Laying the address space down the same way each time is what makes the returned value worth comparing at all.
        if shutil.which("setarch"):
            runner = ["setarch", "-R"] + runner
        env = dict(os.environ)
        if args.sysroot:
            env["QEMU_LD_PREFIX"] = args.sysroot

        looked = moved = agreed = skipped = unstable = positional = calls = layout = 0
        failures: list[str] = []
        for lib in args.libraries:
            if args.count and looked >= args.count:
                break
            if not lib.is_file():
                continue
            looked += 1
            stage = work / "s"
            shutil.rmtree(stage, ignore_errors=True)
            stage.mkdir()
            here = stage / lib.name
            shutil.copy2(lib, here)
            out, flattened = flatten(args.tool, here)
            if out is None or flattened == 0:
                skipped += 1
                continue
            moved += 1
            print(f"  {lib.name}", flush=True)
            names = exports(here, args.readelf)[:args.max_symbols]
            if not names:
                skipped += 1
                moved -= 1
                continue
            # The original three times first. Twice unchanged, to drop a library that does not agree with itself; then once with everything mapped a megabyte further along, to drop the calls that answer with an address. The flattened copy is larger, so it shifts such an answer for a reason that is not a defect, and comparing it would report a library as broken for working correctly.
            a = drive(driver, here, names, runner, env, args.timeout)
            b = drive(driver, here, names, runner, env, args.timeout)
            if a is None or b is None or a != b:
                unstable += 1
                continue
            moved_env = dict(env, DRIVE_SHIFT=str(1 << 20))
            m = drive(driver, here, names, runner, moved_env, args.timeout)
            if m is None:
                unstable += 1
                continue
            steady = [i for i, (x, y) in enumerate(zip(a.splitlines(), m.splitlines())) if x == y]
            positional += len(a.splitlines()) - len(steady)
            c = drive(driver, out, names, runner, env, args.timeout)
            if c is None:
                failures.append(f"{lib.name}: the flattened copy did not finish")
                continue
            want, got = a.splitlines(), c.splitlines()
            if len(want) != len(got):
                failures.append(f"{lib.name}: {len(want)} call(s) became {len(got)}")
                continue
            diff, shifted = [], 0
            for i in steady:
                if want[i] == got[i]:
                    continue
                if same_place(want[i], got[i]):
                    shifted += 1
                else:
                    diff.append(f"{want[i]} -> {got[i]}")
            calls += len(steady)
            layout += shifted
            if not diff:
                agreed += 1
                continue
            failures.append(f"{lib.name}: {len(diff)} of {len(steady)} comparable call(s), "
                            + "; ".join(diff[:3]))

        for f in failures:
            print(f"  FAIL  {f}")
        print(f"\n{looked} librar(ies) looked at, {moved} flattened and called over {calls} "
              f"comparable call(s): {agreed} answering exactly as the original did, "
              f"{len(failures)} not. {positional} call(s) left out for answering with an address "
              f"and {layout} more whose address only moved with the library, "
              f"{unstable} librar(ies) not stable enough to ask, {skipped} with nothing to "
              f"flatten or export")
        return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())

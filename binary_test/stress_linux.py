#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Hostile-environment tests for the Linux build.

selftest_pe_reject.py attacks the *contents* of the input. This attacks
everything around it: the path the tool is given, the directory it has to write
into, the stdin it reads the menu from, the memory it is allowed, and what
happens when several copies run at once.

None of this is exotic. A path with a space in it, an output directory that is
read-only, a pipe that closes early and a second instance started before the
first finished are all ordinary Linux, and all of them reach code that the
Windows corpus never exercises because the corpus only ever hands the tool a
plain readable file in a writable directory.

The rule is the same throughout: the tool may refuse anything here, and should
refuse most of it, but it may not die on a memory-safety signal, hang, trip a
sanitizer, or leave behind a file that is not a readable PE.

Run:  python3 stress_linux.py [path/to/ObfuGuard]
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
SEED = REPO / "binary_exeption" / "test_no_pdb.exe"
TIMEOUT = 120

sys.path.insert(0, str(HERE))

# Signals that always mean a defect in the tool, whatever the provocation. SIGABRT is not among them: an uncaught std::bad_alloc under a hard memory cap is a controlled stop, not a memory-safety failure, and the case that imposes the cap says so for itself.
FATAL_SIGNALS = {
    4: "SIGILL", 6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE", 11: "SIGSEGV",
}


def is_sanitizer_build(tool: Path) -> bool:
    """True when `tool` was built with ASan or UBSan.

    A sanitizer build cannot run under a virtual-memory cap at all: ASan
    reserves tens of terabytes of address space for its shadow map before main()
    is reached, so `ulimit -v` makes it fail to start. That failure says nothing
    about the tool, and reporting it as one would make the whole suite useless
    against exactly the build most worth running it against.
    """
    try:
        blob = tool.read_bytes()
    except OSError:
        return False
    return b"__asan_init" in blob or b"__ubsan_handle" in blob


def tool_path() -> Path:
    # Always absolute. A case that runs the tool from another working directory -- path_relative does, to test a "./t.exe" input -- turns a relative tool path into a FileNotFoundError, and CI invokes these scripts as `./build/ObfuGuard`. Resolving here keeps that from depending on which case happens to run first.
    def resolved(value) -> Path:
        return Path(value).expanduser().resolve()

    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        return resolved(sys.argv[1])
    env = os.environ.get("OBFUGUARD_EXE")
    if env:
        return resolved(env)
    for c in (REPO / "build" / "ObfuGuard", REPO / "build" / "Release" / "ObfuGuard.exe"):
        if c.exists():
            return c.resolve()
    sys.exit("ObfuGuard not found; pass its path or set OBFUGUARD_EXE")


class Case:
    """One hostile setup.

    `build` prepares a directory and returns the arguments to run the tool with
    and the stdin to feed it. Anything else it needs to say about the verdict it
    says through the keyword arguments.
    """

    def __init__(self, name, build, *, allow_abort=False, cwd_is_case=False,
                 wrap=None, expect_output=False, needs_address_space=False):
        self.name = name
        self.build = build
        self.allow_abort = allow_abort
        self.cwd_is_case = cwd_is_case
        self.wrap = wrap                 # extra shell prefix, e.g. a ulimit
        self.expect_output = expect_output
        self.needs_address_space = needs_address_space


_ABSENT = object()


def read_or_none(path: Path):
    """Contents of `path`, or None when it cannot be read.

    path_not_readable chmods its input to 0 on purpose, so this has to be a
    question with an answer rather than one that raises.
    """
    try:
        return path.read_bytes()
    except OSError:
        return None


def pe_is_readable(path: Path) -> str | None:
    """None when `path` is a PE a loader could read, else what is wrong."""
    import verify_pe
    try:
        pe = verify_pe.PE(path)
    except verify_pe.PEError as e:
        return f"does not parse as PE32+: {e}"
    res = verify_pe.Result()
    verify_pe.check_structure(pe, res)
    verify_pe.check_data_directories(pe, res)
    return res.failures[0] if res.failures else None


# -------------------------------------------------------------------------- the cases --------------------------------------------------------------------------

def build_cases(seed: bytes):
    def plant(d: Path, name: str = "t.exe") -> Path:
        p = d / name
        p.write_bytes(seed)
        return p

    # The path is an argument now, so these cases attack argv rather than the prompt. --obfuscate is what the menu's one entry did -- flatten, then inject junk -- and it answers the junk engine's question itself, so there is nothing left to feed it on stdin.
    def simple(name, make_path, flag="--obfuscate", **kw):
        def build(d):
            target = make_path(d, plant)
            return [flag, str(target)], b""
        return Case(name, build, **kw)

    # Every name the tool may write under --obfuscate: each engine's own output, the junk engine's output when it is handed the flattened image, and the one file that is left when it is done.
    output_names = ("t.cff.exe", "t.junk.exe", "t.cff.junk.exe", "t.obf.exe")

    # --- the path the tool is handed ------------------------------------
    yield simple("path_with_spaces",
                 lambda d, plant: plant(d, "a file with spaces.exe"),
                 expect_output=True)
    yield simple("path_unicode",
                 lambda d, plant: plant(d, "tệp_đầu_vào_🔒.exe"),
                 expect_output=True)
    yield simple("path_leading_dash", lambda d, plant: plant(d, "-rf.exe"),
                 expect_output=True)
    yield simple("path_with_a_tab", lambda d, plant: plant(d, "two\tparts.exe"),
                 expect_output=True)

    def deep(d, plant):
        # ~3 KB of path, well inside Linux's 4096 PATH_MAX but far past what a fixed-size buffer would survive.
        cur = d
        while len(str(cur)) < 3000:
            cur = cur / ("x" * 60)
        cur.mkdir(parents=True)
        return plant(cur)
    yield simple("path_very_long", deep, expect_output=True)

    def symlinked(d, plant):
        real = plant(d, "real.exe")
        link = d / "link.exe"
        link.symlink_to(real)
        return link
    yield simple("path_symlink", symlinked, expect_output=True)

    def dotdot(d, plant):
        sub = d / "sub"
        sub.mkdir()
        target = plant(sub)
        return sub / ".." / "sub" / target.name
    yield simple("path_with_dotdot", dotdot, expect_output=True)

    def relative(d, plant):
        plant(d)
        # A string, not a Path: Path("./t.exe") is spelled "t.exe" once it is a string again, and the leading "./" is the thing this case is named for.
        return "./t.exe"
    yield simple("path_relative", relative, cwd_is_case=True, expect_output=True)

    yield simple("path_trailing_slash",
                 lambda d, plant: Path(str(plant(d)) + "/"))
    yield simple("path_is_a_directory", lambda d, plant: d)
    yield simple("path_is_dev_null", lambda d, plant: Path("/dev/null"))
    yield simple("path_does_not_exist", lambda d, plant: d / "nope.exe")

    def unreadable(d, plant):
        p = plant(d)
        p.chmod(0)
        return p
    yield simple("path_not_readable", unreadable)

    def loop(d, plant):
        p = d / "loop.exe"
        p.symlink_to(p)
        return p
    yield simple("path_symlink_loop", loop)

    def fifo(d, plant):
        p = d / "pipe.exe"
        os.mkfifo(p)
        # Without a writer, opening the FIFO blocks forever -- that is the kernel, not the tool. Hand it a short burst and close, which is the case worth testing: a path that opens and then runs out mid-read.
        def feed():
            try:
                with open(p, "wb") as f:
                    f.write(b"MZ" + bytes(510))
            except OSError:
                pass
        threading.Thread(target=feed, daemon=True).start()
        return p
    yield simple("path_is_a_fifo", fifo)

    yield simple("path_empty", lambda d, plant: (plant(d), "")[1])
    yield simple("path_whitespace_only", lambda d, plant: (plant(d), "   ")[1])
    yield simple("path_past_path_max", lambda d, plant: (plant(d), "/" + "z" * 9000)[1])
    # Left at the prompt, because execve cannot carry a NUL inside an argument -- subprocess refuses the call before the tool is started -- so typing it is the only way this path can reach the tool at all.
    yield Case("path_with_embedded_nul",
               lambda d: (plant(d), ([], b"1\n" + str(d / "t.exe").encode()
                                     + b"\x00junk\n"))[1])

    # --- where the output has to go -------------------------------------
    def read_only_dir(d, plant):
        sub = d / "ro"
        sub.mkdir()
        p = plant(sub)
        sub.chmod(stat.S_IRUSR | stat.S_IXUSR)
        return p
    yield simple("output_directory_read_only", read_only_dir)

    def output_taken_by_directory(d, plant):
        p = plant(d)
        for name in output_names:
            (d / name).mkdir()
        return p
    yield simple("output_path_is_a_directory", output_taken_by_directory)

    def output_exists_read_only(d, plant):
        p = plant(d)
        for name in output_names:
            q = d / name
            q.write_bytes(b"old")
            q.chmod(stat.S_IRUSR)
        return p
    yield simple("output_file_read_only", output_exists_read_only)

    # --- stdin ------------------------------------------------------------
    #
    # These run the tool with no arguments on purpose. That is still a supported way in -- it prints the menu, then asks for a path -- and it is the only part of the tool that reads a path from a human rather than from argv, quote-stripping it and stat'ing it through code no argument ever reaches. Pointing these at an option would move them off that code and leave nothing on it.
    yield Case("stdin_empty", lambda d: ([], b""))
    yield Case("stdin_eof_after_menu", lambda d: ([], b"1\n"))
    yield Case("stdin_invalid_menu", lambda d: ([], b"x\ny\nz\n"))
    yield Case("stdin_only_newlines", lambda d: ([], b"\n" * 20000))
    yield Case("stdin_one_megabyte", lambda d: ([], b"A" * (1 << 20)))
    yield Case("stdin_binary_noise",
               lambda d: ([], bytes((i * 37 + 11) & 0xFF for i in range(1 << 16))))
    yield Case("stdin_very_long_line",
               lambda d: ([], b"1\n" + b"q" * (1 << 20) + b"\n"))
    # The one question an option still puts up: the junk engine asks a PE's caller whether to take every eligible function, and it is answered with a line like any other.
    yield Case("stdin_eof_at_the_junk_question",
               lambda d: (["--junk", str(plant(d))], b""))
    yield Case("stdin_junk_question_very_long_line",
               lambda d: (["--junk", str(plant(d))], b"q" * (1 << 20) + b"\n"))

    # --- resource limits --------------------------------------------------- 256 MB of address space against a tool that maps the whole image and builds a second copy of it. An uncaught bad_alloc aborts, which is a controlled stop; a segfault here would mean an allocation failure the code never noticed it had. This used to ask for the junk engine alone; --obfuscate runs both engines and so builds that second copy twice.
    yield Case("memory_capped_256mb",
               lambda d: (["--obfuscate", str(plant(d))], b""),
               wrap="ulimit -v 262144; ", allow_abort=True,
               needs_address_space=True)
    yield Case("no_core_no_files",
               lambda d: (["--obfuscate", str(plant(d))], b""),
               wrap="ulimit -c 0; ulimit -n 32; ", allow_abort=True)


def run_case(tool: Path, case: Case, workroot: Path):
    d = workroot / case.name.replace("/", "_")
    d.mkdir(parents=True)
    args, stdin = case.build(d)
    cwd = d if case.cwd_is_case else None
    # output_file_read_only plants its own .cff.exe/.junk.exe so the tool has something to collide with. Without this snapshot those planted files are read back as the tool's output and reported as a corrupt one.
    planted = {q: read_or_none(q) for q in d.rglob("*.exe") if q.is_file()}

    if case.wrap:
        # "$@" carries the option and the path through bash; without it a wrapped case would reach the tool with no arguments and sit at the menu under a limit meant for the engines.
        argv = ["bash", "-c", f"{case.wrap}exec \"$0\" \"$@\"", str(tool), *args]
    else:
        argv = [str(tool), *args]

    try:
        r = subprocess.run(argv, input=stdin, capture_output=True,
                           timeout=TIMEOUT, cwd=cwd)
    except subprocess.TimeoutExpired:
        return [f"{case.name}: hung >{TIMEOUT}s"], 0

    problems = []
    out = (r.stdout + r.stderr).decode("utf-8", "replace")
    if r.returncode < 0:
        sig = -r.returncode
        if not (sig == 6 and case.allow_abort):
            problems.append(f"{case.name}: died on "
                            f"{FATAL_SIGNALS.get(sig, f'signal {sig}')}")
    if "AddressSanitizer" in out or "runtime error:" in out:
        key = next((l for l in out.splitlines()
                    if "runtime error:" in l or "AddressSanitizer" in l), "")
        problems.append(f"{case.name}: sanitizer :: {key.strip()[:120]}")

    # .obf.exe is what --obfuscate leaves behind; the other two are each engine's own name, and one of those surviving a run that was cut short -- by the memory cap, or by a crash -- is exactly the kind of half-written file worth checking.
    written = sorted(p for p in d.rglob("*.exe")
                     if p.name.endswith((".cff.exe", ".junk.exe", ".obf.exe"))
                     and p.is_file()
                     and planted.get(p, _ABSENT) != read_or_none(p))
    for p in written:
        why = pe_is_readable(p)
        if why:
            problems.append(f"{case.name}: wrote {p.name}, but it {why}")
    if case.expect_output and not written:
        problems.append(f"{case.name}: produced no output from a perfectly good PE")
    return problems, len(written)


def concurrency(tool: Path, workroot: Path, seed: bytes):
    """Several instances at once, which nothing else here covers.

    Two shapes, and the second is the interesting one. Separate copies in one
    directory must all succeed. The SAME input run eight times over must not
    crash either, and whatever survives the race for the shared output name has
    to be a readable PE rather than a half-written one.
    """
    problems = []

    shared = workroot / "parallel_separate"
    shared.mkdir(parents=True)
    targets = []
    for i in range(8):
        p = shared / f"copy{i}.exe"
        p.write_bytes(seed)
        targets.append(p)

    def run_one(target: Path):
        return subprocess.run([str(tool), "--obfuscate", str(target)], input=b"",
                              capture_output=True, timeout=TIMEOUT)

    with ThreadPoolExecutor(max_workers=8) as pool:
        for i, r in enumerate(pool.map(run_one, targets)):
            if r.returncode < 0:
                problems.append(f"parallel_separate[{i}]: died on signal {-r.returncode}")
    for i, t in enumerate(targets):
        out = t.with_suffix(".obf.exe")
        if not out.exists():
            problems.append(f"parallel_separate[{i}]: no output")
            continue
        why = pe_is_readable(out)
        if why:
            problems.append(f"parallel_separate[{i}]: output {why}")

    same = workroot / "parallel_same_file"
    same.mkdir(parents=True)
    one = same / "t.exe"
    one.write_bytes(seed)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: run_one(one), range(8)))
    for i, r in enumerate(results):
        if r.returncode < 0:
            problems.append(f"parallel_same_file[{i}]: died on signal {-r.returncode}")
        out = (r.stdout + r.stderr).decode("utf-8", "replace")
        if "AddressSanitizer" in out or "runtime error:" in out:
            problems.append(f"parallel_same_file[{i}]: sanitizer report")
    winner = same / "t.obf.exe"
    if winner.exists():
        why = pe_is_readable(winner)
        if why:
            problems.append(f"parallel_same_file: the surviving output {why}")
    return problems


def main() -> int:
    tool = tool_path()
    if not SEED.exists():
        sys.exit(f"seed PE missing: {SEED}")
    seed = SEED.read_bytes()

    failures = []
    ran = wrote = 0
    workroot = Path(tempfile.mkdtemp(prefix="obfuguard-stress-"))
    try:
        sanitized = is_sanitizer_build(tool)
        for case in build_cases(seed):
            if case.needs_address_space and sanitized:
                print(f"  skip {case.name} (sanitizer build: the shadow map "
                      f"needs more address space than the cap allows)")
                continue
            ran += 1
            problems, n = run_case(tool, case, workroot)
            wrote += n
            if problems:
                failures.extend(problems)
                print(f"  FAIL {case.name}")
            else:
                print(f"  ok   {case.name}")

        print("  ..   parallel runs")
        problems = concurrency(tool, workroot, seed)
        ran += 16
        if problems:
            failures.extend(problems)
            print("  FAIL parallel runs")
        else:
            print("  ok   parallel runs")
    finally:
        # A read-only directory is one of the cases, so make everything writable again before the tree goes.
        for root, dirs, _files in os.walk(workroot):
            for name in dirs:
                try:
                    os.chmod(Path(root) / name, 0o700)
                except OSError:
                    pass
        shutil.rmtree(workroot, ignore_errors=True)

    print(f"\n{ran} hostile run(s); {wrote} produced an output file")
    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(f"  {f}")
        return 1
    print("the Linux build survived every hostile path, directory, stdin, "
          "resource limit and race")
    return 0


if __name__ == "__main__":
    sys.exit(main())

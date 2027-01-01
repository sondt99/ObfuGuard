#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""An aarch64 body whose handler pointers are eight bytes wide, which then unwinds.

The pointer reaching a personality routine, and the one reaching an LSDA, are written at whatever width the CIE's augmentation says. gcc writes sdata4. clang writes sdata8, and so every library the Android NDK built is the second kind: measured over eight arm64-v8a libraries, 10,807 bodies were refused for no other reason.

gcc cannot produce the shape at any optimisation level or code model, all tried, so the program here is compiled by clang and linked by the cross g++. Without that the sweep would be testing the four-byte path twice and the eight-byte path never, which is what it did.

The encoding is asserted before the program is used. A test that quietly starts exercising sdata4 because a compiler changed its mind is worse than no test, because it still passes.
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SOURCE = r'''
#include <cstdio>

__attribute__((noinline)) int deep(int x) {
    if ((x % 7) == 0) throw x;
    if ((x % 11) == 3) throw static_cast<long>(x);
    return x * 3 + 1;
}

__attribute__((noinline)) int mid(int x) { return deep(x) + deep(x + 1); }
__attribute__((noinline)) int outer(int x) { return mid(x) * 2; }

__attribute__((noinline)) int guarded(int x) {
    try {
        return outer(x);
    } catch (int e) {
        return -e - 1;
    } catch (long v) {
        return -static_cast<int>(v & 0xff) - 2;
    }
}

int main(void) {
    long total = 0;
    for (int v = -30; v <= 30; ++v) {
        std::printf("%d %d\n", v, guarded(v));
        total += guarded(v);
    }
    std::printf("total %ld\n", total);
    return (int)(total & 7);
}
'''


def cxx_includes(sysroot: str, given: str) -> list[str]:
    """Where the aarch64 libstdc++ headers are, as -isystem arguments.

    clang finds them unaided on some layouts and not on others: under --sysroot it looks in <sysroot>/usr/include/c++, and Debian's cross packages put them in <sysroot>/include/c++/<version> with the target's own subdirectory beside. Guessing wrong means the gate skips with 'cstdio not found' and nothing is tested, so the directories are looked for instead.
    """
    if given:
        roots = [Path(given)]
    else:
        roots = []
        for base in (Path(sysroot), Path(sysroot).parent, Path("/usr/aarch64-linux-gnu")):
            found = sorted((base / "include" / "c++").glob("*"))
            found += sorted((base / "usr" / "include" / "c++").glob("*"))
            roots += [d for d in found if d.is_dir()]
    out: list[str] = []
    for root in roots:
        if not root.is_dir():
            continue
        out += ["-isystem", str(root)]
        # The target subdirectory holds bits/c++config.h, and <cstdio> is unusable without it.
        for sub in root.glob("aarch64-*"):
            if sub.is_dir():
                out += ["-isystem", str(sub)]
    return out


def personality_width(readelf: str, path: Path) -> int | None:
    """The low nibble of the P encoding in the first zPLR CIE, or None."""
    got = subprocess.run([readelf, "--debug-dump=frames", str(path)],
                         capture_output=True, text=True)
    if got.returncode != 0:
        return None
    seen_zplr = False
    for line in got.stdout.splitlines():
        if '"zPLR"' in line:
            seen_zplr = True
        elif seen_zplr and "Augmentation data:" in line:
            m = re.search(r"Augmentation data: *([0-9a-f]{2})", line)
            return int(m.group(1), 16) & 0x0F if m else None
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tool", type=Path, required=True)
    ap.add_argument("--clang", default="clang++")
    ap.add_argument("--linker", default="aarch64-linux-gnu-g++")
    ap.add_argument("--readelf", default="readelf")
    ap.add_argument("--qemu", default="qemu-aarch64")
    ap.add_argument("--sysroot", default="/usr/aarch64-linux-gnu")
    ap.add_argument("--cxx-include", default="", help="extra -isystem for libstdc++ headers")
    ap.add_argument("--verifier-python", default=sys.executable)
    args = ap.parse_args()
    # The tool is run with its own directory as the working directory, so a relative --tool would be looked for inside itself.
    args.tool = args.tool.resolve()

    tools = {n: shutil.which(v) for n, v in (("clang", args.clang),
                                             ("linker", args.linker),
                                             ("readelf", args.readelf),
                                             ("qemu", args.qemu))}
    missing = [getattr(args, n) for n, p in tools.items() if not p]
    if missing:
        print(f"skipped: {', '.join(missing)} not installed")
        return 0

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "u.cpp").write_text(SOURCE)
        includes = cxx_includes(args.sysroot, args.cxx_include)
        compile_cmd = ([tools["clang"], "--target=aarch64-linux-gnu",
                        f"--sysroot={args.sysroot}", "-O2", "-c"] + includes +
                       ["-o", str(d / "u.o"), str(d / "u.cpp")])
        built = subprocess.run(compile_cmd, capture_output=True, text=True)
        if built.returncode != 0:
            where = " ".join(includes[1::2]) or "nowhere it would say"
            print(f"skipped: clang would not build for aarch64 here, having looked for "
                  f"libstdc++ in {where}\n{built.stderr.strip()[:400]}")
            return 0
        prog = d / "u"
        linked = subprocess.run([tools["linker"], "-o", str(prog), str(d / "u.o")],
                                capture_output=True, text=True)
        if linked.returncode != 0:
            print(f"skipped: {args.linker} would not link it\n{linked.stderr.strip()[:300]}")
            return 0

        width = personality_width(tools["readelf"], prog)
        if width != 0x0C:
            print(f"skipped: this clang wrote a personality pointer of width "
                  f"{width if width is None else hex(width)}, not sdata8, so there is "
                  f"nothing here the four-byte path does not already cover")
            return 0

        before = subprocess.run([args.qemu, "-L", args.sysroot, str(prog)],
                                capture_output=True, text=True, timeout=300)
        if "total" not in before.stdout:
            print(f"the program does not work before obfuscation: rc={before.returncode} "
                  f"err={before.stderr.strip()[:200]!r}")
            return 1

        got = subprocess.run([str(args.tool), "--junk", str(prog)], input="",
                             capture_output=True, text=True, timeout=600,
                             cwd=str(args.tool.parent))
        text = got.stdout + got.stderr
        out = prog.with_name("u_junk")
        if not out.is_file():
            print(f"the tool wrote no output:\n{text}")
            return 1
        out.chmod(0o755)

        refused = re.search(r"(\d+) with a personality routine", text)
        if refused and int(refused.group(1)):
            print(f"{refused.group(1)} body/bodies were refused for their handler, and "
                  f"eight-byte pointers are the only kind here:\n{got.stdout}")
            return 1
        m = re.search(r"Relocated (\d+) of", text)
        moved = int(m.group(1)) if m else 0
        if moved < 3:
            print(f"only {moved} body/bodies moved, which is too few to have carried a "
                  f"handler:\n{got.stdout}")
            return 1

        after = subprocess.run([args.qemu, "-L", args.sysroot, str(out)],
                               capture_output=True, text=True, timeout=300)
        if after.returncode != before.returncode or after.stdout != before.stdout:
            first = next((i for i, (x, y) in enumerate(
                zip(before.stdout.splitlines(), after.stdout.splitlines())) if x != y), None)
            print(f"the obfuscated program behaves differently: "
                  f"rc {before.returncode} -> {after.returncode}" +
                  (f", first difference on line {first + 1}" if first is not None else "") +
                  f"\n  {after.stderr.strip()[:200]}")
            return 1

        check = subprocess.run([args.verifier_python,
                                str(Path(__file__).with_name("verify_elf.py")),
                                str(prog), str(out)], capture_output=True, text=True)
        if check.returncode != 0:
            head = (check.stdout + check.stderr).strip().splitlines()
            print("it runs the same but does not verify: " + (head[0] if head else "?"))
            return 1

    print(f"aarch64 handler pointers eight bytes wide, exceptions thrown three frames "
          f"deep through {moved} moved body/bodies: identical output, and it verifies")
    return 0


if __name__ == "__main__":
    sys.exit(main())

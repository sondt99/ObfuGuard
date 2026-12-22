#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""Run both ELF engines over real, shipping Android native libraries.

The generated corpus answers "does the tool handle the shapes a compiler
produces". It cannot answer "does it handle the shapes the world ships",
because the generator only emits what it was taught to emit. A library
pulled off Maven Central was built by someone else, years ago, with flags
nobody here chose, and it is the only kind of input that finds the
assumptions this project did not know it was making. The first run of this
script found one: both CFF paths read the engine's write-failure field only
when nothing had been flattened, so four libraries got "Wrote <path>" and
exit 0 with no file on disk.

What it asserts, for every library and both engines:

  * the tool never claims success without producing a file. A run that
    exits 0 must leave a non-empty output behind. This is the invariant
    that broke, and it is the reason this script exists.
  * a refusal says why. Exiting non-zero with nothing on stderr tells a
    caller that something went wrong and nothing about what.
  * every output it does produce passes verify_elf.py, the same structural
    gate the generated corpus goes through.
  * the tool does not crash. A signal, or an exit code no path returns, is
    a failure however the input was shaped.

What it deliberately does not assert is which libraries succeed. A refusal
with a stated reason is a correct answer -- a 32-bit image, or one with no
spare program header, genuinely cannot be taken -- and pinning the list
would turn every honest refusal into a test failure. The floor below is
there instead, so a tool that refuses everything cannot pass.

The archives are data, never code: they are opened with zipfile, only .so
members are extracted, member names are flattened rather than trusted as
paths, and nothing extracted is ever executed. Each artifact is pinned by
sha256, so what CI measures is what was measured here.

Usage:
    python3 mobile_corpus.py --tool ./build/ObfuGuard
    python3 mobile_corpus.py --tool ./build/ObfuGuard --corpus /some/dir --keep
    python3 mobile_corpus.py --tool ./build/ObfuGuard --offline /some/dir
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

MAVEN = "https://repo1.maven.org/maven2"

# Pinned by digest. A version alone is not a pin: Maven Central is immutable
# in policy, and the digest is what makes that a fact rather than a promise.
ARTIFACTS = (
    # group, artifact, version, packaging, sha256, why this one
    ("org.conscrypt", "conscrypt-android", "2.10.0", "aar",
     "ac0f6c1b6ae6625603b8f68bb1dd5b9120115d97f2428e98679bf97c3e520551",
     "Google's BoringSSL JNI bridge, shipped in all four Android ABIs"),
    ("net.zetetic", "sqlcipher-android", "4.9.0", "aar",
     "54654692913a00047c6536845d5085ebf3bc7d29a2f9f6e351e1675b7fd5c0cc",
     "encrypted SQLite, the kind of library an app most wants obfuscated"),
    ("com.bytedance.android", "shadowhook", "1.1.1", "aar",
     "cc1545a950ee42d28862ea1ac49a478a60204a562b7559ae44585423ec8721a3",
     "an inline hook runtime: hand-written aarch64 among the compiler's"),
    ("org.xerial", "sqlite-jdbc", "3.50.3.0", "jar",
     "a3f53a2aa15ae9425a9e793bbe9c8e5288febeb4b65ef5c1a4e80d4c2045cf08",
     "the same sources built for bionic, glibc, musl and FreeBSD"),
)

# A tool that refuses every input would satisfy every invariant above, so the
# run also has to clear a floor. Twelve is what the pinned set produced when
# this was written: six aarch64 libraries and three x86_64 ones, two engines
# each. It is a floor, not an expectation -- raise it when the corpus grows.
MIN_OBFUSCATED = 12

EM = {0x03: "x86", 0x28: "arm", 0x3E: "x86_64", 0xB7: "aarch64",
      0xF3: "riscv64", 0x15: "ppc64", 0x16: "ppc64le"}
ET = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
ENGINES = (("1", "cff", "_cff"), ("2", "junk", "_junk"))


def elf_header(path: pathlib.Path) -> dict | None:
    with open(path, "rb") as fh:
        head = fh.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return None
    end = "<" if head[5] == 1 else ">"
    etype, machine = struct.unpack(end + "HH", head[16:20])
    return {"bits": 64 if head[4] == 2 else 32,
            "type": ET.get(etype, str(etype)),
            "machine": EM.get(machine, hex(machine))}


def download(group: str, artifact: str, version: str, packaging: str,
             digest: str, into: pathlib.Path) -> pathlib.Path:
    """Fetch one artifact into its own empty directory and check its digest."""
    into.mkdir(parents=True, exist_ok=True)
    archive = into / f"{artifact}-{version}.{packaging}"
    if not archive.exists():
        url = (f"{MAVEN}/{group.replace('.', '/')}/{artifact}/{version}/"
               f"{artifact}-{version}.{packaging}")
        with urllib.request.urlopen(url, timeout=180) as r, open(archive, "wb") as fh:
            shutil.copyfileobj(r, fh)
    got = hashlib.sha256(archive.read_bytes()).hexdigest()
    if got != digest:
        raise SystemExit(
            f"{archive.name}: sha256 {got}\n"
            f"  expected {digest}\n"
            "  The pinned artifact is not what arrived. Nothing is extracted.")
    return archive


def extract_shared_objects(archive: pathlib.Path, into: pathlib.Path) -> list[pathlib.Path]:
    """Pull out the .so members, flattening names rather than trusting them."""
    into.mkdir(parents=True, exist_ok=True)
    out = []
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            if info.is_dir() or not info.filename.endswith(".so"):
                continue
            flat = info.filename.replace("/", "__").replace("\\", "__")
            target = into / flat
            with z.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            out.append(target)
    return sorted(out)


def run_engine(tool: str, choice: str, target: pathlib.Path, timeout: int):
    try:
        p = subprocess.run([tool], input=f"{choice}\n{target}\n",
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, ""
    return p.returncode, p.stdout + p.stderr


def verify(python: str, verifier: pathlib.Path, original: pathlib.Path,
           obfuscated: pathlib.Path, timeout: int):
    p = subprocess.run([python, "-I", str(verifier), str(original), str(obfuscated)],
                       capture_output=True, text=True, timeout=timeout)
    tail = ""
    for line in reversed((p.stdout + p.stderr).strip().splitlines()):
        if line.strip():
            tail = line.strip()
            break
    return p.returncode == 0, tail


def last_meaningful_line(output: str) -> str:
    for line in reversed(output.strip().splitlines()):
        stripped = line.strip()
        # The prompt the tool prints before reading the path is not a reason.
        if ":" in stripped:
            stripped = stripped.split("file path:")[-1].split("for CFF:")[-1].strip()
        if stripped and not stripped.startswith("="):
            return stripped
    return ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, help="path to the ObfuGuard binary")
    ap.add_argument("--corpus", default="", help="where to put the downloads")
    ap.add_argument("--offline", default="",
                    help="use an already-populated corpus and download nothing")
    ap.add_argument("--keep", action="store_true", help="keep the corpus afterwards")
    ap.add_argument("--csv", default="", help="write the per-run table here")
    ap.add_argument("--timeout", type=int, default=900, help="seconds per run")
    ap.add_argument("--verifier-python", default=sys.executable,
                    help="interpreter that has pyelftools and capstone")
    ap.add_argument("--min-obfuscated", type=int, default=MIN_OBFUSCATED)
    args = ap.parse_args()

    tool = pathlib.Path(args.tool)
    if not tool.is_file():
        print(f"No tool at {tool}. Build it first.", file=sys.stderr)
        return 2
    verifier = pathlib.Path(__file__).resolve().parent / "verify_elf.py"
    if not verifier.is_file():
        print(f"verify_elf.py is missing beside {__file__}.", file=sys.stderr)
        return 2

    temporary = not (args.corpus or args.offline)
    root = pathlib.Path(args.offline or args.corpus
                        or tempfile.mkdtemp(prefix="obfuguard-mobile-"))

    libraries: list[tuple[str, pathlib.Path]] = []
    if args.offline:
        for so in sorted(root.rglob("*.so")):
            if not so.name.endswith(("_cff.so", "_junk.so")):
                libraries.append((so.name.replace("__", "/"), so))
        if not libraries:
            print(f"No .so under {root}.", file=sys.stderr)
            return 2
    else:
        for group, artifact, version, packaging, digest, why in ARTIFACTS:
            print(f"{group}:{artifact}:{version} -- {why}")
            home = root / f"{artifact}-{version}"
            archive = download(group, artifact, version, packaging, digest, home)
            for so in extract_shared_objects(archive, home / "extracted"):
                libraries.append((so.name.replace("__", "/"), so))
        print()

    rows = []
    failures: list[str] = []
    obfuscated = 0
    for origin, lib in libraries:
        header = elf_header(lib)
        if header is None:
            failures.append(f"{origin}: not an ELF image")
            continue
        print(f"{origin}\n    {header['bits']}-bit {header['machine']} "
              f"{header['type']}  {lib.stat().st_size / 1e6:.2f} MB")
        for choice, kind, suffix in ENGINES:
            produced = lib.with_name(lib.stem + suffix + lib.suffix)
            produced.unlink(missing_ok=True)
            rc, output = run_engine(str(tool), choice, lib, args.timeout)
            size = produced.stat().st_size if produced.exists() else 0
            reason = last_meaningful_line(output)
            checked = ""

            if rc is None:
                verdict = "timeout"
                failures.append(f"{origin} [{kind}]: no answer in {args.timeout}s")
            elif rc < 0:
                verdict = "crash"
                failures.append(f"{origin} [{kind}]: killed by signal {-rc}")
            elif rc == 0:
                verdict = "obfuscated"
                # The invariant the whole script is built around.
                if size == 0:
                    verdict = "CLAIMED"
                    failures.append(
                        f"{origin} [{kind}]: exited 0 and wrote nothing")
                else:
                    obfuscated += 1
                    ok, tail = verify(args.verifier_python, verifier, lib,
                                      produced, args.timeout)
                    checked = "pass" if ok else "FAIL"
                    if not ok:
                        failures.append(f"{origin} [{kind}]: verify_elf said {tail}")
            else:
                verdict = "refused"
                if not reason:
                    failures.append(
                        f"{origin} [{kind}]: exited {rc} without saying why")

            note = f"  {size / 1e6:.2f} MB" if size else f"  {reason[:110]}"
            print(f"      {kind:5} {verdict:11} rc={rc}{note}"
                  + (f"  verify={checked}" if checked else ""))
            rows.append({"library": origin, "bits": header["bits"],
                         "machine": header["machine"], "type": header["type"],
                         "input_bytes": lib.stat().st_size, "engine": kind,
                         "verdict": verdict, "returncode": rc,
                         "output_bytes": size, "verify": checked,
                         "reason": "" if size else reason})

    if args.csv and rows:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
        print(f"\nper-run table -> {args.csv}")

    print(f"\n{len(rows)} run(s) over {len(libraries)} librar(ies): "
          f"{obfuscated} obfuscated and structurally verified, "
          f"{sum(1 for r in rows if r['verdict'] == 'refused')} refused with a reason")

    if temporary and not args.keep:
        shutil.rmtree(root, ignore_errors=True)
    elif not args.offline:
        print(f"corpus kept at {root}")

    if obfuscated < args.min_obfuscated:
        failures.append(f"only {obfuscated} run(s) produced a verified output, "
                        f"and the floor is {args.min_obfuscated}")
    if failures:
        print(f"\nFAILED ({len(failures)}):", file=sys.stderr)
        for f in failures:
            print(f"  {f}", file=sys.stderr)
        return 1
    print("every run either produced a verified output or refused with a reason")
    return 0


if __name__ == "__main__":
    sys.exit(main())

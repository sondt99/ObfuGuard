#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Released binaries, fetched from GitHub and put through both engines.

Everything else this suite measures was either built here or pulled out of an
Android archive. Both are narrow in the same way: one compiler, one set of
flags, one idea of what a function looks like. The binaries below are what
their projects actually ship to users, built by their own release machinery,
and between them they hold the four toolchains whose output differs most:

  * **Rust**, which unwinds out of nearly everything, so a large share of its
    bodies carry a personality routine and a call-site table. The junk engine
    takes those; no flattener does, and the count it leaves behind is a
    property of the language rather than of the engine.
  * **C**, which is the easy case and the control.
  * **Go**, which is the hard one. Go does not use the platform unwinder: it
    keeps its own tables and emits almost no FDEs. Every engine in this tree
    finds the bodies it may move through FDEs, so a Go binary is expected to
    come back almost untouched -- and that expectation is the point of
    including it. A sweep whose corpus cannot produce a refusal has not shown
    that refusals are correct.
  * **A real PE**, shipped by the same project as one of the ELF entries, so
    the Windows path is exercised against something nobody here compiled.

Five machines are covered: x86-64, i386, aarch64, 32-bit ARM, and x86-64 PE.

## These files are data

Every asset is downloaded into its own empty directory, checked against a
digest computed from the bytes that arrived when it was pinned, and opened
with `tarfile` using the `data` filter -- which refuses absolute paths, parent
traversal, device nodes, and links pointing out of the tree. Nothing here is
executed. The tool is run over them; they are never run, not even the ones
built for this machine. What is measured is whether the tool can read and
rewrite them, and whether the result still verifies structurally.

Usage:
    python3 github_corpus.py --tool ../build/ObfuGuard
    python3 github_corpus.py --tool ../build/ObfuGuard --keep   # leave the outputs
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

# owner, repo, tag, asset, sha256, why this one.
# Every digest here was computed from the bytes that arrived, not copied from a page: see tools/gh_pin.py in the measurement notes. A digest nobody has checked against a download is not a pin.
ASSETS = (
    ("BurntSushi", "ripgrep", "16.0.0", "ripgrep-16.0.0-x86_64-unknown-linux-musl.tar.gz",
     "54268ab4643c00a290a29b0086066d64b3f56236dd805ec64629a86f9bd29fd0",
     "Rust on x86-64, linked against musl and static, so the image holds its whole runtime"),
    ("sharkdp", "fd", "v10.5.2", "fd-v10.5.2-aarch64-unknown-linux-gnu.tar.gz",
     "4b144f38bd7352cd4c95020b58e8e575476e60edcdf1dc5e0733e3d01efba6dd",
     "Rust on aarch64, dynamically linked, which is the shape an Android library has"),
    ("sharkdp", "bat", "v0.27.0", "bat-v0.27.0-arm-unknown-linux-gnueabihf.tar.gz",
     "5f448534ecf1175da040c03313b2734932971cee868c9f5f49ac57920e041513",
     "Rust on 32-bit ARM, where the unwind table is .ARM.exidx and an image holds both "
     "instruction sets at once"),
    ("sharkdp", "hyperfine", "v2.0.0", "hyperfine-v2.0.0-i686-unknown-linux-musl.tar.gz",
     "9c5dbdf6385aea4cceb542f61cc6ce5006f81ea71f4e9757cdf91caa821654bf",
     "Rust on i386, the one machine here whose calls read the program counter to find "
     "their own address"),
    ("jqlang", "jq", "jq-1.8.2", "jq-linux-amd64",
     "b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f",
     "C on x86-64, one small binary with no archive around it: the control"),
    ("jqlang", "jq", "jq-1.8.2", "jq-windows-amd64.exe",
     "a6fc67fedaf9128a3309a1e2ebb8b986aeccf70122ee46d2cb4849e423f0c627",
     "the same project's Windows build: a PE this repository did not compile"),
    ("junegunn", "fzf", "v0.77.0", "fzf-0.77.0-linux_amd64.tar.gz",
     "20d43040c0e5f188a0c7b24590dd77b7a8ad511dadd37407312ecbdeb7a28831",
     "Go, which keeps its own unwind tables and emits almost no FDEs. Expected to come "
     "back nearly untouched, which is why it is here"),
    ("upx", "upx", "v5.3.1", "upx-5.3.1-amd64_linux.tar.xz",
     "a559745c9de96101f77cab4a71c396556181b748fcade73e51cc5a6268dcecad",
     "C++ with exceptions, so a large share of its bodies carry a personality routine and a "
     "call-site table: the junk engine takes those and no flattener does"),
    ("denoland", "deno", "v2.9.10", "deno-x86_64-unknown-linux-gnu.zip",
     "8ce63c0f2940d01c56d01c24669876398f2308ace98791f0648e882e09cb2b63",
     "Rust at forty megabytes, which is the heavy end: a single image with a JavaScript engine "
     "inside it"),
    ("Kitware", "CMake", "v4.5.2", "cmake-4.5.2-linux-x86_64.tar.gz",
     "0a00a79ae6bf9f829d9b88a9b1a770db7a5d6fc188cc18cdec698916ec9c257a",
     "C++, one tarball holding four separate programs built the same way"),
    ("BurntSushi", "ripgrep", "16.0.0", "ripgrep-16.0.0-x86_64-pc-windows-msvc.zip",
     "f418ae83e63046a94a7b5f3a44bf3a169f66e689164856ecee02547131c73931",
     "the same project's MSVC build: a PE whose unwind data is .pdata, not .eh_frame"),
    ("sharkdp", "fd", "v10.5.2", "fd-v10.5.2-x86_64-pc-windows-msvc.zip",
     "7edac75ef96b7e9a01ebb251a21ee86ea365a09adcfb865f1ec3346a906153b6",
     "a second MSVC PE, so a refusal on one is not mistaken for a property of that project"),
    ("jesseduffield", "lazygit", "v0.69.0", "lazygit_0.69.0_linux_x86_64.tar.gz",
     "d4455e225c3bf0647175fec5469ba0bd0e356f165d6606c0ea7691d7d1f08108",
     "Go a second time, so its refusal is shown to be a property of the language rather than "
     "of one project"),
    ("jesseduffield", "lazygit", "v0.69.0", "lazygit_0.69.0_darwin_arm64.tar.gz",
     "244401b25c72483ca2dba9d82d0f1bcc966d8a9447416248e40fcfda02afd71c",
     "a real Mach-O. No engine here can take one, and this is where that is stated with a "
     "file rather than left to be assumed"),
    # The three below are the macOS builds of projects whose Linux and Windows builds are already in this list, at the same version. lazygit's macOS build reports zero FDEs for two reasons at once -- a Mach-O describes a function in __unwind_info rather than __eh_frame, and Go does not use the platform unwinder at all -- and one sample cannot tell those apart. With the language held fixed and only the container changing, it can.
    ("BurntSushi", "ripgrep", "16.0.0", "ripgrep-16.0.0-aarch64-apple-darwin.tar.gz",
     "5a145656d5067144001bfce6648767fd3254599aa736f1ffdb7fb907760b8ca1",
     "Rust as a Mach-O, against the same version's Linux build above: whatever differs is the "
     "container and not the language"),
    ("sharkdp", "fd", "v10.5.2", "fd-v10.5.2-aarch64-apple-darwin.tar.gz",
     "81bf98a16d3d7230e4a9123fcede243d71ea31a577113476ed43f1cdf4773162",
     "a second Rust Mach-O, so the first is not read as a property of one project"),
    ("jqlang", "jq", "jq-1.8.2", "jq-macos-arm64",
     "2d75340ba57a4b4b4c8708a21c2dc8e958a48aaa8bba13b27f77f6e4c0eca07e",
     "C as a Mach-O. The same project and version already appear here as an ELF and as a PE, "
     "which makes this the one row in the list where only the container differs"),
    # The machines the list was missing. i386 was here only as a static musl build, which is refused for want of a note segment and so never reaches an engine; MIPS was not here at all, and the two entries with no engine are how a refusal on an unsupported machine gets checked rather than assumed.
    ("BurntSushi", "ripgrep", "16.0.0", "ripgrep-16.0.0-i686-unknown-linux-gnu.tar.gz",
     "fee567ba05a983438bcb601cf7fd6217ce0bd274354563e9cc36e9a022ed7a37",
     "i386 linked against glibc, so unlike the musl build above it carries a note segment and "
     "reaches the engines at all"),
    ("BurntSushi", "ripgrep", "16.0.0", "ripgrep-16.0.0-i686-pc-windows-msvc.zip",
     "13516d80b8851949e5929b27accfa07b5df2228791f93f8422a6c7a25b7b2980",
     "a 32-bit PE. Every PE engine here was written for the 64-bit form, and this is where that "
     "is stated by a file rather than left as an assumption"),
    ("shadowsocks", "shadowsocks-rust", "v1.25.0",
     "shadowsocks-v1.25.0.mipsel-unknown-linux-gnu.tar.xz",
     "7c294c009567413340b112fcb425a2df6d5ee6af79b744ab3be53c92cf4d7ab3",
     "Rust on MIPS, little endian: the machine the mobile corpus cannot reach, because Android "
     "stopped shipping it"),
    ("shadowsocks", "shadowsocks-rust", "v1.25.0",
     "shadowsocks-v1.25.0.mips-unknown-linux-gnu.tar.xz",
     "25bbc0ee8f76e1a4bc76b93e01b7080313ea60b948e16ca7deede1c8fccb9196",
     "the same at the same version, big endian. Byte order is read from the header and acted on "
     "in every structure the engines touch, so one endianness passing says nothing about the other"),
    ("shadowsocks", "shadowsocks-rust", "v1.25.0",
     "shadowsocks-v1.25.0.mips64el-unknown-linux-gnuabi64.tar.xz",
     "a3c9e0e67d643b6f7f95ec3008bb5e825699528211e7ffaf2fc419ef1347443b",
     "MIPS64, which is a different ABI and not merely a wider MIPS"),
    ("BurntSushi", "ripgrep", "16.0.0", "ripgrep-16.0.0-riscv64gc-unknown-linux-gnu.tar.gz",
     "fb151edb904ee874346678ef5bc6985dbb042230d3e2531091d9e4dcafb68e5f",
     "riscv64, which has no engine. A refusal is the right answer and this is what checks that "
     "the answer given is a refusal and not a wrong image"),
    ("BurntSushi", "ripgrep", "16.0.0", "ripgrep-16.0.0-s390x-unknown-linux-gnu.tar.gz",
     "ef1deed920962602a1209ff6817be05e3aa46715d3eb8ff9a8fd7cf198e4240a",
     "s390x: no engine, and big endian as well, so a reader that guessed at byte order would "
     "produce nonsense here rather than a refusal"),
)

RELEASES = "https://github.com/{owner}/{repo}/releases/download/{tag}/{asset}"

ENGINES = (("--obfuscate", "obf", "_obf"), ("--cff", "cff", "_cff"), ("--junk", "junk", "_junk"))

# A tool that refuses everything satisfies every other check here. Four of the seven assets are Rust or C on a machine with an engine, and each goes through three modes, so a working tool clears this comfortably; Go and the PE are deliberately not counted on, because what they are here to show is that a refusal can happen and be correct.
MIN_OBFUSCATED = 8

ELF_MACHINES = {0x03: "i386", 0x28: "arm", 0x3E: "x86-64", 0xB7: "aarch64", 0x08: "mips",
                0xF3: "riscv64", 0x16: "s390x", 0x15: "ppc64"}


# One emulator per machine, and the sysroot its dynamic loader needs. A statically linked image needs no sysroot, which is why the value may be empty: qemu is still required, because the host cannot start a foreign image at all.
EMULATORS = {
    "aarch64": ("qemu-aarch64", "tools/a64tc/aarch64--glibc--stable-2025.08-1/"
                                "aarch64-buildroot-linux-gnu/sysroot"),
    "arm": ("qemu-arm", "tools/armtc/armv7-eabihf--glibc--stable-2025.08-1/"
                        "arm-buildroot-linux-gnueabihf/sysroot"),
    "i386": ("qemu-i386", "tools/x86-i686tc/x86-i686--glibc--stable-2025.08-1/"
                          "i686-buildroot-linux-gnu/sysroot"),
    "mipsel": ("qemu-mipsel", ""),
    "mips": ("qemu-mips", ""),
    "mips64el": ("qemu-mips64el", ""),
    "mips64": ("qemu-mips64", ""),
    "riscv64": ("qemu-riscv64", ""),
    "s390x": ("qemu-s390x", ""),
    "x86-64": ("", ""),
}

# Arguments that make a command-line program print something and stop. Tried in order; the first that the ORIGINAL answers without failing is the one both images are judged on, so a program that has no --version is not counted as broken.
PROBE_ARGS = (["--version"], ["--help"], ["-h"], [])


def emulator_for(machine: str, bench_root: pathlib.Path):
    """(argv prefix, why not) for running an image of this machine here."""
    if machine not in EMULATORS:
        return None, f"no emulator configured for {machine}"
    exe, sysroot = EMULATORS[machine]
    if not exe:
        return [], ""            # native
    found = shutil.which(exe)
    if not found:
        return None, f"{exe} is not installed"
    prefix = [found]
    if sysroot:
        root = bench_root / sysroot
        if not root.is_dir():
            return None, f"no sysroot at {root}, so a dynamically linked image cannot start"
        prefix += ["-L", str(root)]
    return prefix, ""


_NETNS: list | None = None


def network_prefix(wanted: bool) -> list[str]:
    """The argv that drops the network, if this machine will allow it.

    Probed once, with something that cannot fail for any other reason. On a host
    where unprivileged user namespaces are off, `unshare -r -n` fails while
    writing uid_map -- and prefixing every run with a command that fails would
    have made every binary look broken rather than unrun. So the answer is
    found out rather than assumed, and said out loud when it is no.

    This was never a sandbox and is not claimed to be one. It removes the one
    thing a command-line tool asked for --version has no business doing.
    """
    global _NETNS
    if not wanted:
        return []
    if _NETNS is None:
        argv = ["unshare", "-r", "-n", "--", "/bin/true"]
        try:
            ok = shutil.which("unshare") is not None and subprocess.run(
                argv, capture_output=True, timeout=30).returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            ok = False
        _NETNS = ["unshare", "-r", "-n", "--"] if ok else []
        if not _NETNS:
            print("  note: this host will not give an unprivileged network namespace, so the "
                  "downloaded binaries are run with the network as it is. --run was still asked "
                  "for, so they are run.")
    return _NETNS


def execute(prefix: list[str], target: pathlib.Path, probe: list[str], timeout: int,
            no_network: bool):
    """Run one image once and return what it did, or None if it could not be run."""
    argv = network_prefix(no_network) + list(prefix) + [str(target)] + probe
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=timeout, cwd=str(target.parent))
    except (subprocess.TimeoutExpired, OSError):
        return None
    return r.returncode, r.stdout, r.stderr


def parse_args():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", required=True, type=pathlib.Path)
    ap.add_argument("--root", type=pathlib.Path, default=None,
                    help="where to keep the downloads (default: a directory beside this script)")
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--max-mb", type=float, default=64.0,
                    help="skip a binary larger than this, naming it (default: 64). The heavy "
                         "end is part of the point, so raise it rather than trimming the list")
    ap.add_argument("--verifier-python", default=sys.executable,
                    help="the interpreter that has pyelftools and capstone")
    ap.add_argument("--csv", type=pathlib.Path, default=None)
    ap.add_argument("--keep", action="store_true",
                    help="leave the obfuscated outputs on disk for the benchmark to measure")
    ap.add_argument("--run", action="store_true",
                    help="also RUN each image and its obfuscated copy, under qemu where the "
                         "machine is not this one, and compare what they print. This executes "
                         "binaries downloaded from the internet, which is why it is off by "
                         "default and why it is the one thing here that is opt-in")
    ap.add_argument("--allow-network", action="store_true",
                    help="do not drop the network when running them (--run only)")
    ap.add_argument("--bench-root", type=pathlib.Path,
                    default=pathlib.Path.home() / ".cache" / "og-bench",
                    help="where the cross sysroots live, for qemu's -L")
    return ap.parse_args()


def download(owner: str, repo: str, tag: str, asset: str, digest: str,
             into: pathlib.Path) -> pathlib.Path:
    """Fetch one release asset into its own empty directory and check its digest."""
    into.mkdir(parents=True, exist_ok=True)
    path = into / asset
    if not path.exists():
        url = RELEASES.format(owner=owner, repo=repo, tag=tag, asset=asset)
        # GitHub refuses a request with no User-Agent, and its release downloads redirect to a CDN that refuses the one urllib sends. The name says what the client is and nothing about whose machine it runs on.
        request = urllib.request.Request(url, headers={"User-Agent": "corpus-fetch/1"})
        with urllib.request.urlopen(request, timeout=300) as r, open(path, "wb") as fh:
            shutil.copyfileobj(r, fh)
    got = hashlib.sha256(path.read_bytes()).hexdigest()
    if got != digest:
        raise SystemExit(
            f"{asset}: sha256 {got}\n"
            f"  expected {digest}\n"
            "  The pinned asset is not what arrived. Nothing is extracted and nothing is run.")
    return path


def binaries_from(path: pathlib.Path, into: pathlib.Path) -> list[pathlib.Path]:
    """Every PE or ELF the asset holds, unpacked if it needs unpacking.

    An archive is opened with the `data` filter, which is what refuses an entry
    whose name escapes the directory it is being written into. These files come
    from a release page and are treated as data the whole way through, so the
    refusal is the library's and not a check written here that could be
    forgotten.
    """
    into.mkdir(parents=True, exist_ok=True)
    if path.suffixes[-2:] in ([".tar", ".gz"], [".tar", ".xz"]) or path.suffix == ".tgz":
        # filter="data" is what refuses an entry whose name escapes the directory, a device node, or a link pointing out of the tree. These files came off a release page and are data the whole way through, so the refusal is the library's rather than a check written here that could be forgotten.
        with tarfile.open(path, "r:*") as tf:
            tf.extractall(into, filter="data")
    elif path.suffix == ".zip":
        with zipfile.ZipFile(path) as zf:
            for entry in zf.infolist():
                name = pathlib.PurePosixPath(entry.filename)
                # zipfile has no filter= to do this, so the same rule is written out: no absolute path, no traversal out of the tree.
                if name.is_absolute() or ".." in name.parts:
                    print(f"    refusing an entry named {entry.filename!r}")
                    continue
                zf.extract(entry, into)
    else:
        # A bare binary: jq ships one file per platform with no archive at all.
        target = into / path.name
        if not target.exists():
            shutil.copy2(path, target)
    found = []
    for p in sorted(into.rglob("*")):
        if not p.is_file() or p.is_symlink() or not kind_of(p):
            continue
        # An output left by an earlier --keep run is itself an ELF or a PE, so it would be picked up as an input and obfuscated again. The second run would then be measuring obfuscated code against twice-obfuscated code and reporting it under the same heading.
        if is_output(p):
            continue
        found.append(p)
    return found


def is_output(path: pathlib.Path) -> bool:
    """Whether this file is something the tool wrote, in either format's naming."""
    name = path.name
    return (any(name.endswith(s) for s in ("_obf", "_cff", "_junk"))
            or any(f".{k}." in name for k in ("obf", "cff", "junk")))


# Mach-O, both byte orders and the fat wrapper. 64-bit only: nothing ships 32-bit Mach-O any more and an engine would not start there.
MACHO_MAGIC = (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")


def kind_of(path: pathlib.Path) -> str | None:
    """elf, pe, macho, or None -- read from the first bytes, never from the name."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return None
    if head[:2] == b"\x7fE" and head[2:4] == b"LF":
        return "elf"
    if head[:2] == b"MZ":
        return "pe"
    if head in MACHO_MAGIC:
        return "macho"
    return None


# cputype values from Apple's <mach/machine.h>; the 0x01000000 bit is what makes one 64-bit.
MACHO_CPU = {0x01000007: "x86-64", 0x0100000C: "aarch64", 0x00000007: "i386", 0x0000000C: "arm"}


def macho_machine(path: pathlib.Path) -> str:
    """Which machine a Mach-O is for. Saying x86-64 for everything that is not an ELF put an aarch64 image under the wrong heading, which is the kind of wrong a table cannot show."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
    except OSError:
        return "?"
    if len(head) < 8:
        return "?"
    if head[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        return "universal"
    little = head[:4] == b"\xcf\xfa\xed\xfe"
    cpu = struct.unpack("<I" if little else ">I", head[4:8])[0]
    return MACHO_CPU.get(cpu, f"cputype 0x{cpu:x}")


def survey_macho(python: str, survey: pathlib.Path, target: pathlib.Path, timeout: int) -> str:
    """What an engine would face on this image, since there is none to run.

    Counted rather than asserted: every engine in this tree finds the bodies it
    may move through the FDEs of a DWARF unwind table, and a Mach-O keeps
    almost none -- Apple's linker describes a function in __TEXT,__unwind_info
    and emits an FDE only where that compact form cannot. The survey is what
    turns "no engine yet" into a number.
    """
    if not survey.is_file():
        return "survey_macho.py is not beside this script"
    try:
        p = subprocess.run([python, "-I", str(survey), str(target)],
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return f"the survey did not finish within {timeout}s"
    return last_meaningful_line(p.stdout + p.stderr) or "the survey said nothing"


def elf_machine(path: pathlib.Path) -> str:
    """The machine, and for MIPS the width and byte order with it.

    MIPS is e_machine 0x08 whichever way round it is and whichever width, so a
    table keyed on the machine alone would hand a big-endian MIPS64 image to
    qemu-mipsel and call the resulting nonsense a failure of the engine. Every
    other machine here is one shape, which is why only this one splits.
    """
    try:
        with open(path, "rb") as fh:
            ident = fh.read(20)
    except OSError:
        return "?"
    if len(ident) < 20:
        return "?"
    little = ident[5] == 1
    wide = ident[4] == 2
    machine = struct.unpack("<H" if little else ">H", ident[18:20])[0]
    if machine == 0x08:
        return ("mips64el" if little else "mips64") if wide else ("mipsel" if little else "mips")
    return ELF_MACHINES.get(machine, f"machine 0x{machine:x}")


def verifier_for(fmt: str, machine: str, kind: str) -> str:
    """Which verifier reads this kind of output on this machine.

    `obf` is read by the flattener's verifier. That image was flattened and then
    injected, so neither verifier covers all of it: the one for relocated bodies
    would report every flattened body as broken, while this one checks the
    flattened bodies and passes over the relocated ones. On x86-64 and aarch64
    the question does not arise, because verify_elf.py reads both kinds.
    """
    if fmt == "pe":
        return "pe"
    flattened = kind in ("cff", "obf")
    if machine == "arm":
        return "arm32_cff" if flattened else "arm32"
    if machine.startswith("mips"):
        return "mips_cff" if flattened else "mips"
    if machine == "i386" and flattened:
        return "i386_cff"
    return "elf"


def run_engine(tool: pathlib.Path, option: str, target: pathlib.Path, timeout: int, fmt: str):
    # On PE the junk engine asks which functions to take, and an ELF never reaches that question. Answering "" made it report "Failed to read input" and refuse, which looked exactly like a refusal by the engine and was a refusal by this script.
    answer = "1\n" if (fmt == "pe" and option == "--junk") else ""
    try:
        p = subprocess.run([str(tool), option, str(target)], input=answer, capture_output=True,
                           text=True, timeout=timeout, cwd=str(tool.parent))
    except subprocess.TimeoutExpired:
        return None, f"the tool did not finish within {timeout}s"
    return p.returncode, p.stdout + p.stderr


def last_meaningful_line(output: str) -> str:
    for line in reversed(output.strip().splitlines()):
        line = line.strip()
        if line and not line.startswith("="):
            return line
    return ""


def verify(python: str, verifier: pathlib.Path, original: pathlib.Path,
           obfuscated: pathlib.Path, timeout: int):
    if not verifier.is_file():
        return None, "no verifier for this format"
    try:
        p = subprocess.run([python, "-I", str(verifier), str(original), str(obfuscated)],
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, f"the verifier did not finish within {timeout}s"
    return p.returncode == 0, last_meaningful_line(p.stdout + p.stderr)


def compare_behaviour(original: pathlib.Path, obfuscated: pathlib.Path, fmt: str,
                      machine: str, bench_root: pathlib.Path, timeout: int,
                      no_network: bool) -> tuple[str, str]:
    """Run both and say whether they did the same thing.

    A structural check has passed images that did not run. This is the check
    that cannot be satisfied by an image that is merely well-formed, and it is
    the only one here that says the word "works".

    The probe argument is chosen by what the ORIGINAL answers, not by what the
    obfuscated copy answers: choosing it from the copy would quietly pick
    whichever argument happened to survive.
    """
    if fmt == "pe":
        # Running a PE needs Windows. The CI job that has one runs the PE gates there; here it would need wine, and a difference under wine would be a fact about wine.
        return "", "a PE is not run here"
    prefix, why = emulator_for(machine, bench_root)
    if prefix is None:
        return "", why
    for probe in PROBE_ARGS:
        before = execute(prefix, original, probe, timeout, no_network)
        if before is None or before[0] != 0:
            continue
        after = execute(prefix, obfuscated, probe, timeout, no_network)
        if after is None:
            return "differs", "the obfuscated copy did not finish"
        if after == before:
            return "same", ""
        what = []
        if after[0] != before[0]:
            what.append(f"exit {before[0]} -> {after[0]}")
        if after[1] != before[1]:
            what.append(f"stdout {len(before[1])} -> {len(after[1])} bytes")
        if after[2] != before[2]:
            what.append(f"stderr {len(before[2])} -> {len(after[2])} bytes")
        return "differs", ", ".join(what)
    return "", "the original answered none of the probe arguments, so there is nothing to compare"


def main() -> int:
    args = parse_args()
    if not args.tool.is_file():
        print(f"no tool at {args.tool}")
        return 2
    here = pathlib.Path(__file__).resolve().parent
    root = args.root or (here / "github_corpus_files")
    # A flattened image and a relocated one need different verifiers, and giving one the other's output is not a near miss: verify_arm32.py holds a body's branches to being the same branches afterwards, which is right for a body moved whole and wrong for one the flattener took apart. It reported bat's flattened armeabi build as broken here, on an image verify_arm32_cff.py then read without a single problem across 266 bodies. mobile_corpus.py carries a comment recording the same mistake being made and fixed there; this script made it again, which is an argument for the rule living in one place.
    verifiers = {
        "elf": here / "verify_elf.py", "pe": here / "verify_pe.py",
        "arm32": here / "verify_arm32.py", "arm32_cff": here / "verify_arm32_cff.py",
        "mips": here / "verify_mips.py", "mips_cff": here / "verify_mips_cff.py",
        "i386_cff": here / "verify_i386_cff.py",
    }
    missing = [v.name for v in verifiers.values() if not v.is_file()]
    if missing:
        print(f"missing beside {__file__}: {', '.join(missing)}", file=sys.stderr)
        return 2

    rows: list[dict[str, object]] = []
    obfuscated_count = 0
    failures = 0

    for owner, repo, tag, asset, digest, why in ASSETS:
        print(f"\n{owner}/{repo} {tag} -- {asset}\n  {why}")
        home = root / f"{repo}-{tag}-{pathlib.Path(asset).stem}"
        try:
            archive = download(owner, repo, tag, asset, digest, home / "download")
            targets = binaries_from(archive, home / "extracted")
        except SystemExit:
            raise
        except Exception as exc:
            print(f"  could not fetch or unpack: {exc}")
            failures += 1
            continue
        if not targets:
            print("  the asset holds no PE and no ELF")
            failures += 1
            continue

        for target in targets:
            fmt = kind_of(target)
            machine = (elf_machine(target) if fmt == "elf"
                       else macho_machine(target) if fmt == "macho" else "x86-64")
            size = target.stat().st_size / 1e6
            print(f"  {target.relative_to(home / 'extracted')}  {fmt} {machine}  {size:.1f} MB")
            if size > args.max_mb:
                print(f"      skipped: {size:.0f} MB is over --max-mb {args.max_mb:.0f}")
                rows.append({"asset": asset, "binary": target.name, "format": fmt,
                             "machine": machine, "engine": "-", "verdict": "skipped",
                             "reason": f"over --max-mb {args.max_mb:.0f}",
                             "size_in_mb": round(size, 3)})
                continue
            if fmt == "macho":
                # Not a refusal by an engine and not a failure: there is no Mach-O engine to refuse. Counting it either way would put a number on the wrong claim.
                said = survey_macho(args.verifier_python, here / "survey_macho.py",
                                    target, args.timeout)
                print(f"      -     no engine   {said[:100]}")
                rows.append({"asset": asset, "binary": target.name, "format": "macho",
                             "machine": machine, "engine": "-", "verdict": "no engine",
                             "reason": said, "size_in_mb": round(size, 3)})
                continue

            for option, kind, suffix in ENGINES:
                out = target.with_name(target.name + suffix) if not target.suffix else \
                    target.with_name(target.stem + suffix + target.suffix)
                # The PE engines splice the suffix with a dot, the ELF ones with an underscore, and build_output_path in main.cpp is where that rule lives. Asking the file which one it is, rather than the name, keeps this working on jq-linux-amd64, which has no extension at all, and on jq-windows-amd64.exe, which has one.
                if fmt == "pe":
                    out = target.with_name(target.stem + "." + kind + target.suffix)
                if out.exists():
                    out.unlink()
                rc, output = run_engine(args.tool, option, target, args.timeout, fmt)
                reason = last_meaningful_line(output or "")
                if rc is None:
                    print(f"      {kind:<5} timed out")
                    failures += 1
                    rows.append({"asset": asset, "binary": target.name, "format": fmt,
                                 "machine": machine, "engine": kind, "verdict": "timeout",
                                 "reason": reason})
                    continue
                if not out.is_file():
                    print(f"      {kind:<5} refused   {reason[:90]}")
                    rows.append({"asset": asset, "binary": target.name, "format": fmt,
                                 "machine": machine, "engine": kind, "verdict": "refused",
                                 "reason": reason})
                    continue

                obfuscated_count += 1
                which = verifier_for(fmt, machine, kind)
                # The verifier reads every body and every branch in the output, so what it costs grows with the file and not with the run that made it. A flat timeout reported the largest images as failures when they pass given the time.
                budget = max(args.timeout, int(out.stat().st_size / (1024 * 1024)) * 60)
                ok, tail = verify(args.verifier_python, verifiers[which], target, out, budget)
                verdict = "obfuscated" if ok is not False else "verify failed"
                if ok is False:
                    failures += 1
                grew = out.stat().st_size / 1e6
                state = "verify=pass" if ok else ("verify=skip" if ok is None else "verify=FAIL")

                behaviour = ""
                if args.run:
                    behaviour, why = compare_behaviour(
                        target, out, fmt, machine, args.bench_root, args.timeout,
                        not args.allow_network)
                    if behaviour == "differs":
                        failures += 1
                    if why:
                        behaviour = f"{behaviour}: {why}"

                print(f"      {kind:<5} obfuscated  {grew:.1f} MB  {state}"
                      f"{'  run=' + behaviour if behaviour else ''}"
                      f"{'  ' + tail[:70] if ok is False else ''}")
                rows.append({"asset": asset, "binary": target.name, "format": fmt,
                             "machine": machine, "engine": kind, "verdict": verdict,
                             "reason": tail, "size_in_mb": round(size, 3),
                             "size_out_mb": round(grew, 3),
                             "behaviour": behaviour.split(":")[0] if behaviour else ""})
                if not args.keep:
                    out.unlink()

    print(f"\n{len(rows)} run(s), {obfuscated_count} produced an image, {failures} failure(s)")
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            names = ["asset", "binary", "format", "machine", "engine", "verdict",
                     "reason", "size_in_mb", "size_out_mb", "behaviour"]
            w = csv.DictWriter(fh, fieldnames=names)
            w.writeheader()
            w.writerows({k: r.get(k, "") for k in names} for r in rows)
        print(f"written to {args.csv}")

    if failures:
        print(f"{failures} failure(s): an output that does not verify, or an engine that "
              f"neither produced one nor said why.")
        return 1
    if obfuscated_count < MIN_OBFUSCATED:
        print(f"Only {obfuscated_count} image(s) were produced, under the floor of "
              f"{MIN_OBFUSCATED}. A tool that refuses everything passes every other check "
              f"here, so this is what stops it.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

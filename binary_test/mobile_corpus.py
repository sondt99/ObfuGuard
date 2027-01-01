#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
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
import collections
import csv
import hashlib
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

MAVEN = "https://repo1.maven.org/maven2"

# Pinned by digest. A version alone is not a pin: Maven Central is immutable in policy, and the digest is what makes that a fact rather than a promise.
ARTIFACTS = (
    # group, artifact, version, packaging[:classifier], sha256, why this one
    ("com.facebook.react", "hermes-android", "0.82.1", "aar:release",
     "408bbe7be526d0b1a80e10a09893fdcf5f4a456864464ae3456c3bb871374ab7",
     "a JavaScript engine, and the only thing here linked for a 16 KB page: its arm64 and x86_64 LOAD segments are aligned to 0x4000, which is what Android 15 requires and what nothing else in this list has. It also ships each library twice, stripped and with its debug sections, so both go through"),
    ("org.matrix.rustcomponents", "crypto-android", "0.11.0", "aar",
     "6cfb3068eb7c37253940c8d89e8c0e6b0b8a0a12e00c89b4ad741fb2e713226a",
     "the first Rust in the corpus: four ABIs out of a toolchain whose idea of a function, a landing pad and a jump table is its own, not the C++ compiler's that wrote everything else here"),
    ("com.datadoghq", "dd-sdk-android-ndk", "2.23.0", "aar",
     "cb8ba6efb817a5ddf7a862a44a3928ae85145ada99f78a7edadcb1448db5fe6c",
     "a crash reporter's native half: small, and built to run inside a signal handler, which is a shape nothing else here has"),
    ("com.google.android.filament", "filament-android", "1.71.5", "aar",
     "52d256cd7842891b31164e6af942361f31411849e4eff25fe5a5fac848719801",
     "a physically based renderer, so C++ with heavy template expansion and vector code in every ABI"),
    ("io.antmedia", "webrtc-android-framework", "2.11.1", "aar",
     "26f66e2e84550914f871c56181df9018142036b1c7606ca2bd252f2c2ce2f455",
     "a second WebRTC build from a different vendor: the same upstream C++ compiled by someone else's toolchain"),
    ("org.jitsi", "libjitsi", "1.1-34-gb93ce2ee", "jar",
     "5df3a89fab71c54a770e313e7c1aa42289c2e493e7080781ed64de2376feb7a8",
     "thirty-one desktop objects across five platforms in one jar, which is where the engines meet shapes no Android ABI produces"),
    ("com.couchbase.lite", "couchbase-lite-android", "4.1.3", "aar",
     "57398e5f4d184cd39d2f55e6baac7555f1eb5ed817ff22c3e595b67a6925893d",
     "a mobile database with a C++ core, four ABIs in one AAR"),
    ("com.microsoft.onnxruntime", "onnxruntime-android", "1.32.0", "aar",
     "8e8dbb412ed4939675a157702f0c1e3621b436a645af7f7244536ac20bfad628",
     "a second machine learning runtime, built by a different vendor than pytorch"),
    ("com.tencent", "mmkv-static", "2.5.0", "aar",
     "96b4111a53d8bdd2491461e781af3c12c5ceb50cd50552dd6b742e7144058670",
     "a small key-value store, and small is its own test: few bodies, each one load-bearing"),
    ("io.github.webrtc-sdk", "android", "150.7871.10", "aar",
     "a7fce0bd117e52e7dcf5f89a8a706ff4b7c03fb54f496fb404a03f87b215e343",
     "real-time media, among the largest C++ codebases anyone ships to a phone"),
    ("com.github.gotson", "webp-imageio", "0.2.2", "jar",
     "65b33d440f818e075c5a45aef74bc4d0298e49914371b434944487dddcde486a",
     "an image codec built for desktop machines, so the same C lands on a different ABI mix"),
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
    ("com.facebook.fresco", "imagepipeline-native", "3.10.0", "aar",
     "f01af76f6ff6d843ced94ff156895493ac7ecdfb917b506d43a6d2d0f4d922e4",
     "small libraries whose every function is near the size floor"),
    ("com.facebook.fresco", "nativeimagefilters", "3.10.0", "aar",
     "53054654a1855179613a5e31a6dd3e1eaa478bb136d88aa045b2da224d3e9e09",
     "pixel loops the compiler unrolls hard"),
    ("com.facebook.fresco", "nativeimagetranscoder", "3.10.0", "aar",
     "09f1ce08cc572ac2718348ca2019e6b1d384bbff2ba3593baf30d69288417228",
     "a JPEG path built on third-party C"),
    ("com.github.luben", "zstd-jni", "1.6.0-3", "aar",
     "2b3ee731151cac9a5d5d606851ece3228838a8344635c7d479a277f88b1660a0",
     "compression again, a different compiler's idea of the same job"),
    ("io.realm", "realm-android-library", "10.19.0", "aar",
     "2a54afec5cdf79240037707accbf1b964ee06290b83fc1ed1748352d3faebc58",
     "an embedded database shipped as a fat AAR"),
    ("net.java.dev.jna", "jna", "5.19.1", "aar",
     "b57125cb7d16253f0d65a80f7d3a4c3664effa711b8bdbb7f87fb572ce1624ed",
     "a foreign function bridge built for a dozen machines at once"),
    ("net.zetetic", "android-database-sqlcipher", "4.5.4", "aar",
     "b7e2c945b9a34c366826330c2af51800ef399c13dbf7ea02229c6aedb176978b",
     "a native library somebody else built and shipped"),
    ("org.libtorrent4j", "libtorrent4j-android-arm", "2.1.0-39", "jar",
     "914157778f514661aabe4d3e72451c1d3004401ce6659407ab7ce94a3f273fbc",
     "a large C++ network stack"),
    ("org.libtorrent4j", "libtorrent4j-android-arm64", "2.1.0-39", "jar",
     "59aa4c32c0dc62c95e24c2e3fdf805624625a1f8214e2442fae492e381ecbbdc",
     "a large C++ network stack"),
    ("org.libtorrent4j", "libtorrent4j-android-x86_64", "2.1.0-39", "jar",
     "07ed97a0cbffbd8573a838e42549aa139b04d00ae2769eeef1a6a5402aba0cf3",
     "a large C++ network stack"),
    ("org.opencv", "opencv", "5.1.0", "aar",
     "a4e60c59a08b693d18deeba20574e9f003182c42fc0d433fdeab8446300f037e",
     "computer vision, with hand-written ARM NEON throughout"),
    ("org.openpnp", "opencv", "4.9.0-0", "jar",
     "17823d249cb8ba18bc3cdb878db84936694d1cfaeac0f95517e320c8a8c458d9",
     "a native library somebody else built and shipped"),
    ("org.pytorch", "pytorch_android", "2.1.0", "aar",
     "c1a5efebb598aaff1a80b3c40735615b9a5b83bc92f4729e2c53110b72b5f0c4",
     "a machine learning runtime, by a long way the largest thing here"),
    ("org.pytorch", "pytorch_android_lite", "2.1.0", "aar",
     "6631f0010249852d0979b40690559361a7c4092d5ee4e2aebb2db87b0b1d0973",
     "a native library somebody else built and shipped"),
    ("org.rocksdb", "rocksdbjni", "11.14.0", "jar",
     "9ad6cdaf5961d81686bbb6f0094454fd17d103aa0c338f208bf21abbe32198d8",
     "a storage engine with heavy C++ exception use"),
    ("org.tensorflow", "tensorflow-lite-select-tf-ops", "2.16.1", "aar",
     "25f8a1861f52203a55c9b7a1003e9ee5114a5a6745d77505d8e253302a6ad175",
     "a native library somebody else built and shipped"),
    ("org.xerial.snappy", "snappy-java", "1.1.10.12", "jar",
     "1c03ce77b3f2e926c25a952612e372404d80bc88c6c8052bede964804fabd732",
     "compression, tight inner loops"),
)

# A tool that refuses every input would satisfy every invariant above, so the run also has to clear a floor. Eighteen is a measured number, not a guess: it is what the first four pinned artifacts produced, six aarch64 libraries and three x86_64 ones through two engines each. Those four are still in the list, so the floor still holds now that the list is thirty-two and the engines take armeabi-v7a and i386 as well -- both of which only add to what clears it. It is deliberately a floor and not an expectation: which libraries succeed is not pinned, because a stated refusal is a correct answer and pinning it would turn every honest one into a failure.
MIN_OBFUSCATED = 18

# Every machine the pinned artifacts actually contain, not only the ones an engine reads. A sweep that summarises a refusal under "0x102" reports something nobody can act on, and loongarch64, 32-bit PowerPC and SPARC were all being named that way.
#
# Two of these were worse than unnamed, they were wrong. 0x16 is EM_S390, and the table called it ppc64le; the three s390x libraries in the corpus were reported as PowerPC. ppc64 and ppc64le share one e_machine, 0x15, and are told apart by EI_DATA, so four real ppc64le libraries were reported as ppc64 at the same time. Endianness is part of the name here for that reason and for no other.
EM = {0x02: "sparc", 0x03: "x86", 0x08: "mips", 0x12: "sparc32plus",
      0x14: "ppc", 0x15: "ppc64", 0x16: "s390x", 0x28: "arm", 0x2A: "superh",
      0x3E: "x86_64", 0xB7: "aarch64", 0xF3: "riscv64", 0x102: "loongarch64"}


def machine_name(machine: int, little_endian: bool) -> str:
    """The machine's name, with the endianness folded in where it is part of the ABI."""
    name = EM.get(machine, hex(machine))
    if machine == 0x15 and little_endian:
        return "ppc64le"
    return name
ET = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
ENGINES = (("--cff", "cff", "_cff"), ("--junk", "junk", "_junk"))


def elf_header(path: pathlib.Path) -> dict | None:
    with open(path, "rb") as fh:
        head = fh.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return None
    end = "<" if head[5] == 1 else ">"
    etype, machine = struct.unpack(end + "HH", head[16:20])
    return {"bits": 64 if head[4] == 2 else 32,
            "type": ET.get(etype, str(etype)),
            "machine": machine_name(machine, head[5] == 1)}


def executable_bytes(path: pathlib.Path) -> int | None:
    """How many bytes of the image are in a section marked executable.

    This exists so the summary can tell two things apart that print identically: an engine that will not touch a library, and a library with nothing in it to touch. Reading the section headers is enough, and it avoids a pyelftools dependency in a script that otherwise only needs struct.
    """
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    wide = data[4] == 2
    end = "<" if data[5] == 1 else ">"
    try:
        if wide:
            shoff, = struct.unpack_from(end + "Q", data, 0x28)
            entsize, num = struct.unpack_from(end + "HH", data, 0x3A)
        else:
            shoff, = struct.unpack_from(end + "I", data, 0x20)
            entsize, num = struct.unpack_from(end + "HH", data, 0x2E)
        total = 0
        for i in range(num):
            at = shoff + i * entsize
            if wide:
                flags, = struct.unpack_from(end + "Q", data, at + 8)
                size, = struct.unpack_from(end + "Q", data, at + 32)
            else:
                flags, = struct.unpack_from(end + "I", data, at + 8)
                size, = struct.unpack_from(end + "I", data, at + 20)
            if flags & 0x4:                     # SHF_EXECINSTR
                total += size
        return total
    except struct.error:
        return None


def filename_of(artifact: str, version: str, packaging: str) -> str:
    """The file one Maven coordinate names.

    Nearly every coordinate here is `artifact-version.packaging`. Some are not: a project that publishes several builds of one version tells them apart with a classifier, and React Native ships `-debug`, `-debugOptimized` and `-release` of the same `hermes-android` version. Only the last of those is the one that reaches a phone, so it is the only one worth measuring, and without this it cannot be named at all.

    A classifier is written in the packaging field as `packaging:classifier`, which leaves every entry that does not need one exactly as it was.
    """
    packaging, _, classifier = packaging.partition(":")
    return f"{artifact}-{version}{'-' + classifier if classifier else ''}.{packaging}"


def download(group: str, artifact: str, version: str, packaging: str,
             digest: str, into: pathlib.Path) -> pathlib.Path:
    """Fetch one artifact into its own empty directory and check its digest."""
    into.mkdir(parents=True, exist_ok=True)
    archive = into / filename_of(artifact, version, packaging)
    if not archive.exists():
        url = (f"{MAVEN}/{group.replace('.', '/')}/{artifact}/{version}/"
               f"{archive.name}")
        # A coordinate that redirects lands on a CDN which answers 403 to the header urllib sends by default, and every coordinate here that redirects is one of the newer ones -- thirty of them were fetched for months without this. The name says what the client is and nothing about whose machine it runs on.
        request = urllib.request.Request(url, headers={"User-Agent": "corpus-fetch/1"})
        with urllib.request.urlopen(request, timeout=180) as r, open(archive, "wb") as fh:
            shutil.copyfileobj(r, fh)
    got = hashlib.sha256(archive.read_bytes()).hexdigest()
    if got != digest:
        raise SystemExit(
            f"{archive.name}: sha256 {got}\n"
            f"  expected {digest}\n"
            "  The pinned artifact is not what arrived. Nothing is extracted.")
    return archive


def origin_of(so: pathlib.Path, root: pathlib.Path) -> str:
    """What to call one library, uniquely, in the report and the CSV.

    It used to be the file's own name with "__" read back as "/", which works only because extract_shared_objects flattens an archive member's path into the name. Point --offline at a directory that holds the archive's real tree instead and every build of a library collapses to one string: seven libwebp-imageio.so, one per machine, reported as one library whose verdict is whichever row was written last. A per-ABI gap can hide inside that.

    The path relative to the corpus root is unique by construction, and it names the artifact the library came from, which the old string did not.
    """
    rel = so.relative_to(root)
    return "/".join(part.replace("__", "/") for part in rel.parts)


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


def run_engine(tool: str, option: str, target: pathlib.Path, timeout: int):
    try:
        p = subprocess.run([tool, option, str(target)], input="",
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, ""
    return p.returncode, p.stdout + p.stderr


def verify(python: str, verifier: pathlib.Path, original: pathlib.Path,
           obfuscated: pathlib.Path, timeout: int):
    try:
        p = subprocess.run([python, "-I", str(verifier), str(original), str(obfuscated)],
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        # A failure, not a crash. run_engine has always caught this and the verify beside it had not, so one slow verification ended the whole sweep with a traceback two hours in -- and the libraries after it were never looked at. A verification that does not finish has not said the output is correct, so it counts against the run; it just does not take the run with it.
        return False, f"the verifier did not finish within {timeout}s"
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


# Every ABI Android has ever shipped, including the three it has dropped. A library built for one of these is what the project is for, so the sweep states its coverage of them separately rather than leaving it to be counted by hand.
ANDROID_ABI = ("arm64-v8a", "armeabi-v7a", "armeabi", "x86", "x86_64", "mips", "mips64")
ANDROID_PATH = re.compile(r"(?:^|[/_])jni[/_]+(" + "|".join(ANDROID_ABI) + r")[/_]+")


def report_android_coverage(rows: list[dict[str, object]],
                            paths: dict[str, pathlib.Path] | None = None) -> None:
    """How many Android-ABI libraries came out obfuscated, and which did not.

    The path has to be an actual jni/<abi>/ directory. Matching the bare ABI name anywhere counts native/Linux/x86/libwebp-imageio.so as an Android library, which it is not, and "x86" matches inside "x86_64" as well.

    A library listed here as taken by no engine is not automatically a gap: two in the pinned corpus have a .text of zero bytes, and refusing a file with no code in it is the right answer. The point of printing them is that "the engine cannot" and "there is nothing there" are different claims, and only one of them is work to do.
    """
    paths = paths or {}
    engines = collections.defaultdict(set)
    seen = set()
    for r in rows:
        if not ANDROID_PATH.search(r["library"]):
            continue
        seen.add(r["library"])
        if r["verdict"] == "obfuscated" and r.get("verify") != "FAIL":
            engines[r["library"]].add(r["engine"])
    if not seen:
        return
    both = sum(1 for lib in engines if len(engines[lib]) > 1)
    untouched = sorted(seen - set(engines))
    # Separated rather than described, so the line says which of the two it is without anyone having to go and look.
    empty = {lib: paths[lib] for lib in untouched
             if lib in paths and executable_bytes(paths[lib]) == 0}
    print(f"Android ABIs: {len(seen)} librar(ies), {len(engines)} obfuscated by at least "
          f"one engine, {both} by both, {len(untouched)} by none, of which "
          f"{len(empty)} hold no executable byte")
    for lib in untouched:
        if lib in empty:
            print(f"  holds no code at all, so there was nothing to take: {lib}")
        else:
            print(f"  no engine took {lib}")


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
    here = pathlib.Path(__file__).resolve().parent
    verifiers = {"elf": here / "verify_elf.py", "arm32": here / "verify_arm32.py",
                 "arm32_cff": here / "verify_arm32_cff.py",
                 "mips": here / "verify_mips.py",
                 "mips_cff": here / "verify_mips_cff.py"}
    for name, path in verifiers.items():
        if not path.is_file():
            print(f"{path.name} is missing beside {__file__}.", file=sys.stderr)
            return 2


    temporary = not (args.corpus or args.offline)
    root = pathlib.Path(args.offline or args.corpus
                        or tempfile.mkdtemp(prefix="obfuguard-mobile-"))

    libraries: list[tuple[str, pathlib.Path]] = []
    if args.offline:
        for so in sorted(root.rglob("*.so")):
            if not so.name.endswith(("_cff.so", "_junk.so")):
                libraries.append((origin_of(so, root), so))
        if not libraries:
            print(f"No .so under {root}.", file=sys.stderr)
            return 2
    else:
        for group, artifact, version, packaging, digest, why in ARTIFACTS:
            classifier = packaging.partition(":")[2]
            print(f"{group}:{artifact}:{version}{':' + classifier if classifier else ''} -- {why}")
            # The file stem carries the classifier, which is the only thing telling two builds of one version apart. Without it the second would be unpacked over the first and the run would measure one of them twice.
            home = root / pathlib.Path(filename_of(artifact, version, packaging)).stem
            archive = download(group, artifact, version, packaging, digest, home)
            for so in extract_shared_objects(archive, home / "extracted"):
                libraries.append((origin_of(so, root), so))
        print()

    rows = []
    where: dict[str, pathlib.Path] = {}
    failures: list[str] = []
    verified = 0
    for origin, lib in libraries:
        header = elf_header(lib)
        if header is None:
            failures.append(f"{origin}: not an ELF image")
            continue
        print(f"{origin}\n    {header['bits']}-bit {header['machine']} "
              f"{header['type']}  {lib.stat().st_size / 1e6:.2f} MB")
        for option, kind, suffix in ENGINES:
            produced = lib.with_name(lib.stem + suffix + lib.suffix)
            produced.unlink(missing_ok=True)
            rc, output = run_engine(str(tool), option, lib, args.timeout)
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
                    # 32-bit ARM is verified against .ARM.exidx and everything else against .eh_frame, because those are the indexes the two have. Handing an armeabi-v7a library to verify_elf.py would find no unwind information and report success.
                    #
                    # MIPS does use .eh_frame, but every instruction verify_elf.py decodes is an x86 one, so it would read a MIPS body as undecodable rather than as wrong.
                    #
                    # The two ARM32 engines need different verifiers and used not to get them. verify_arm32.py holds a body's branches to being the same branches afterwards, which is right for a body that moved whole and wrong for one the flattener took apart: it reported libzstd-jni's flattened armeabi-v7a as broken, and because the junk engine was judged by the same run the library came out as one no engine could take. It was a verifier reading the wrong kind of output.
                    # MIPS splits the same way and did not get the same treatment: verify_mips.py holds a moved body to being a byte-for-byte copy of the one it came from, which the junk engine produces and the flattener does not. It read the three bodies CFF moved and flattened in jna's mips and mips64 libjnidispatch.so, found their new FDEs covering more than the originals -- 700 bytes against 420, because a flattened body is bigger -- and called the pair broken. verify_mips_cff.py checks the same two files and passes every one of its checks. Both engines were right and the corpus was asking the wrong one.
                    arm32 = header["bits"] == 32 and header["machine"] == "arm"
                    flattened = kind in ("cff", "obf")
                    which = ("arm32_cff" if arm32 and flattened
                             else "arm32" if arm32
                             else "mips_cff" if header["machine"] == "mips" and flattened
                             else "mips" if header["machine"] == "mips"
                             else "elf")
                    # The verifier reads every body and every branch in the output, so what it costs grows with the file and not with the run that made it. A 68 MB library takes it a little over twenty minutes, on the build before this one as well, and a flat 900 seconds reported five of the corpus's largest libraries as failures when all five pass given the time. One minute per megabyte of output, never less than --timeout.
                    budget = max(args.timeout, int(produced.stat().st_size / (1024 * 1024)) * 60)
                    ok, tail = verify(args.verifier_python, verifiers[which], lib,
                                      produced, budget)
                    checked = "pass" if ok else "FAIL"
                    if ok:
                        verified += 1
                    else:
                        failures.append(f"{origin} [{kind}]: {verifiers[which].stem} said {tail}")
            else:
                verdict = "refused"
                if not reason:
                    failures.append(
                        f"{origin} [{kind}]: exited {rc} without saying why")

            note = f"  {size / 1e6:.2f} MB" if size else f"  {reason[:110]}"
            print(f"      {kind:5} {verdict:11} rc={rc}{note}"
                  + (f"  verify={checked}" if checked else ""))
            where.setdefault(origin, lib)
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
          f"{verified} obfuscated and structurally verified, "
          f"{sum(1 for r in rows if r['verify'] == 'FAIL')} obfuscated and failed verification, "
          f"{sum(1 for r in rows if r['verdict'] == 'refused')} refused with a reason")

    report_android_coverage(rows, where)

    if temporary and not args.keep:
        shutil.rmtree(root, ignore_errors=True)
    elif not args.offline:
        print(f"corpus kept at {root}")

    if verified < args.min_obfuscated:
        failures.append(f"only {verified} run(s) produced a verified output, "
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

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Two Windows shapes the rest of the suite never reaches: a program that loads many DLLs, and one with a window.

Everything else here verifies by running a console program and comparing what it
printed. Two real shapes defeat that:

  * **A program whose work is in its DLLs.** Obfuscating only the .exe proves
    nothing about the exports the loader has to resolve, about a DLL reached
    through LoadLibrary rather than the import table, or about a process that
    launches another program. The flattener writes its jumps over the original
    code instead of moving bodies, so an export's RVA should not change -- but
    "should" is not a measurement, and an export that has become a jump into a
    dispatcher is only correct if Windows' own loader agrees.

  * **A program with a window.** It prints nothing, so there is no output to
    compare. Worse, a GUI program whose plugin DLL failed to load usually keeps
    running and shows a window anyway, which reads as a pass. So this checks the
    list of modules the process actually mapped, against the same list from the
    unobfuscated run, and a module the original loaded that the obfuscated build
    did not is a failure.

Both need real Windows: Wine is not the loader being tested. The guest runs the
binaries, which is all that is wanted from it -- nothing is compiled there.

The guest's password is never stored here. Pass it in the environment:

    OG_VM_VMX=/path/to/guest.vmx OG_VM_USER=... OG_VM_PASS=... windows_cases.py

Exits 2 and prints "skipped:" when there is no guest to talk to, so run_gates.py
treats an absent VM as a skip rather than a failure.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent

# Pinned by the digest of the bytes actually downloaded and measured. A new
# release is a new line here, never a silent upgrade underneath a result.
ASSETS = {
    "python": {
        "url": "https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip",
        "sha256": "8d3f33be9eb810f23c102f08475af2854e50484b8e4e06275e937be61ce3d2fb",
        "why": "python.exe plus a core DLL and 21 extension DLLs that import loads through LoadLibrary, and it can launch another program",
    },
    "notepadpp": {
        "url": "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.7.7/npp.8.7.7.portable.x64.zip",
        "sha256": "785444e0ce60ab014dc1b20f97692fa2718d43de4db1288252b8ec73831b941c",
        "why": "a real GUI program: a window, plugin DLLs, and a separate updater executable it can start",
    },
}

# Exercises the extension DLLs by name, so a module that failed to load is a
# named failure in the output rather than a missing line someone has to notice.
PROBE = r'''
import sys, json, zlib, hashlib, subprocess
out = [("python", ".".join(map(str, sys.version_info[:3]))),
       ("json", json.dumps({"b": 2, "a": [1, 2, 3]}, sort_keys=True)),
       ("zlib", zlib.crc32(b"obfuguard")),
       ("sha256", hashlib.sha256(b"obfuguard").hexdigest()[:32])]
for mod, probe in (("sqlite3", lambda m: m.connect(":memory:").execute("select 6*7").fetchone()[0]),
                   ("lzma", lambda m: len(m.compress(b"x" * 1000))),
                   ("bz2", lambda m: len(m.compress(b"x" * 1000))),
                   ("ssl", lambda m: m.OPENSSL_VERSION.split()[0]),
                   ("ctypes", lambda m: m.sizeof(m.c_void_p)),
                   ("socket", lambda m: m.htons(4660)),
                   ("decimal", lambda m: str(m.Decimal(1) / m.Decimal(7))[:12]),
                   ("unicodedata", lambda m: m.name("A"))):
    try:
        out.append((mod, probe(__import__(mod))))
    except Exception as exc:
        out.append((mod, "FAILED %s: %s" % (type(exc).__name__, exc)))
try:
    r = subprocess.run(["cmd", "/c", "echo subprocess-ok"], capture_output=True, text=True, timeout=60)
    out.append(("subprocess", r.stdout.strip()))
except Exception as exc:
    out.append(("subprocess", "FAILED %s" % exc))
for k, v in out:
    print("%s=%s" % (k, v))
'''

BENCH = r'''
import time, hashlib, zlib, sqlite3, json
t0 = time.perf_counter()
h = b"x"
for _ in range(120000):
    h = hashlib.sha256(h).digest()
c = 0
blob = b"obfuguard" * 500
for _ in range(20000):
    c ^= zlib.crc32(blob)
db = sqlite3.connect(":memory:")
db.execute("create table t(a integer, b text)")
for i in range(40000):
    db.execute("insert into t values (?, ?)", (i, "row%d" % i))
n = db.execute("select count(*), sum(a) from t").fetchone()
s = 0
for _ in range(4000):
    s += len(json.dumps({"k": list(range(40))}))
print("%.4f %s %s %s" % (time.perf_counter() - t0, n[0], n[1], s))
'''


class Guest:
    """vmrun, with the password kept out of argv listings where it can be."""

    def __init__(self, vmrun: str, vmx: str, user: str, password: str, timeout: int):
        self.vmrun, self.vmx, self.user, self.password = vmrun, vmx, user, password
        self.timeout = timeout

    def _run(self, *args: str, interactive: bool = False) -> subprocess.CompletedProcess:
        cmd = [self.vmrun, "-T", "ws", "-gu", self.user, "-gp", self.password, args[0], self.vmx]
        if interactive and args[0] == "runProgramInGuest":
            cmd.append("-interactive")
        cmd.extend(args[1:])
        return subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)

    def up(self) -> bool:
        return self._run("listProcessesInGuest").returncode == 0

    def push(self, host: pathlib.Path, guest: str) -> None:
        r = self._run("CopyFileFromHostToGuest", str(host), guest)
        if r.returncode != 0:
            raise SystemExit(f"could not copy {host.name} into the guest: {r.stdout.strip()}")

    def pull(self, guest: str, host: pathlib.Path) -> bool:
        return self._run("CopyFileFromGuestToHost", guest, str(host)).returncode == 0

    def bat(self, lines: list[str], name: str, interactive: bool = False) -> None:
        """Run a batch file. Arguments through vmrun do not survive, so the script carries its own paths."""
        with tempfile.NamedTemporaryFile("w", suffix=".bat", delete=False, newline="") as fh:
            fh.write("@echo off\r\n" + "\r\n".join(lines) + "\r\n")
            local = pathlib.Path(fh.name)
        try:
            remote = f"C:\\Users\\{self.user}\\{name}"
            self.push(local, remote)
            self._run("runProgramInGuest", "C:\\Windows\\System32\\cmd.exe", f"/c {remote}",
                      interactive=interactive)
        finally:
            local.unlink(missing_ok=True)


def fetch(name: str, root: pathlib.Path) -> pathlib.Path:
    """Download into its own directory and check the digest before anything reads it."""
    spec = ASSETS[name]
    root.mkdir(parents=True, exist_ok=True)
    blob = root / f"{name}.zip"
    if not blob.exists():
        req = urllib.request.Request(spec["url"], headers={"User-Agent": "corpus-fetch/1"})
        with urllib.request.urlopen(req, timeout=300) as resp, open(blob, "wb") as fh:
            shutil.copyfileobj(resp, fh)
    got = hashlib.sha256(blob.read_bytes()).hexdigest()
    if got != spec["sha256"]:
        raise SystemExit(f"{name}: expected sha256 {spec['sha256']}, downloaded {got}")
    out = root / name
    if not out.exists():
        with zipfile.ZipFile(blob) as z:
            for entry in z.namelist():
                p = pathlib.PurePosixPath(entry)
                if p.is_absolute() or ".." in p.parts:
                    raise SystemExit(f"{name}: archive wants to write outside its directory: {entry}")
            z.extractall(out)
    return out


def obfuscate_tree(tool: str, src: pathlib.Path, dst: pathlib.Path, cap: str) -> tuple[int, list[str]]:
    """Obfuscate every PE in a copy of the tree, in place, keeping each file's name."""
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    env = dict(os.environ, OBFUGUARD_CFF_SECTION_MAX=cap)
    done, refused = 0, []
    for path in sorted(dst.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in (".exe", ".dll", ".pyd"):
            continue
        subprocess.run([tool, "--obfuscate", str(path)], capture_output=True, text=True,
                       env=env, timeout=1800)
        made = path.with_name(f"{path.stem}.obf{path.suffix}")
        if made.exists():
            made.replace(path)
            for leftover in (f"{path.stem}.cff{path.suffix}", f"{path.stem}.junk{path.suffix}"):
                path.with_name(leftover).unlink(missing_ok=True)
            done += 1
        else:
            refused.append(path.name)
    return done, refused


def tree_bytes(root: pathlib.Path) -> int:
    return sum(p.stat().st_size for p in root.rglob("*")
               if p.is_file() and p.suffix.lower() in (".exe", ".dll", ".pyd"))


def zip_tree(root: pathlib.Path, out: pathlib.Path) -> pathlib.Path:
    out.unlink(missing_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(root.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(root).as_posix())
    return out


def unpack_in_guest(user: str, zip_name: str, dest: str) -> list[str]:
    return [f'powershell -NoProfile -Command "Remove-Item -Recurse -Force C:\\Users\\{user}\\{dest} '
            f'-ErrorAction SilentlyContinue; Expand-Archive -LiteralPath C:\\Users\\{user}\\{zip_name} '
            f'-DestinationPath C:\\Users\\{user}\\{dest} -Force"']


def dll_case(g: Guest, tool: str, root: pathlib.Path, work: pathlib.Path, cap: str,
             repeats: int) -> bool:
    print("\n  a program whose work is in its DLLs")
    src = fetch("python", root)
    dst = work / "python_obf"
    done, refused = obfuscate_tree(tool, src, dst, cap)
    before, after = tree_bytes(src), tree_bytes(dst)
    print(f"    obfuscated {done} PE file(s), {len(refused)} refused"
          + (f" ({', '.join(refused)})" if refused else ""))
    print(f"    size {before / 1048576:.2f} MB -> {after / 1048576:.2f} MB  "
          f"{(after - before) / before * 100:+.1f}%")

    (src / "ogprobe.py").write_text(PROBE)
    (src / "ogbench.py").write_text(BENCH)
    (dst / "ogprobe.py").write_text(PROBE)
    (dst / "ogbench.py").write_text(BENCH)

    results = {}
    for tag, tree in (("orig", src), ("obf", dst)):
        g.push(zip_tree(tree, work / f"py_{tag}.zip"), f"C:\\Users\\{g.user}\\py_{tag}.zip")
        out = f"C:\\Users\\{g.user}\\py_{tag}_out.txt"
        runs = [f"python.exe ogbench.py >> {out} 2>&1" for _ in range(repeats)]
        g.bat(unpack_in_guest(g.user, f"py_{tag}.zip", f"py{tag}")
              + [f"cd /d C:\\Users\\{g.user}\\py{tag}",
                 f"python.exe ogprobe.py > {out} 2>&1"] + runs, f"py_{tag}.bat")
        local = work / f"py_{tag}_out.txt"
        if not g.pull(out, local):
            print(f"    FAILED: the guest produced no output for the {tag} build")
            return False
        results[tag] = local.read_text(errors="replace")

    probe_a = [l for l in results["orig"].splitlines() if "=" in l and not l[:1].isdigit()]
    probe_b = [l for l in results["obf"].splitlines() if "=" in l and not l[:1].isdigit()]
    failed = [l for l in probe_b if "FAILED" in l]
    if failed:
        print("    FAILED: a module did not work after obfuscation:")
        for line in failed:
            print(f"      {line}")
        return False
    if probe_a != probe_b:
        print("    FAILED: the obfuscated build printed something different")
        for a, b in zip(probe_a, probe_b):
            if a != b:
                print(f"      before {a}\n      after  {b}")
        return False
    print(f"    every one of the {len(probe_a)} probes, the subprocess included, answered identically")

    times = {}
    for tag in ("orig", "obf"):
        vals = [float(l.split()[0]) for l in results[tag].splitlines()
                if l[:1].isdigit() and len(l.split()) == 4]
        if len(vals) < repeats:
            print(f"    FAILED: wanted {repeats} timed runs of the {tag} build, got {len(vals)}")
            return False
        times[tag] = vals
    # Identical answers across both builds are what make the times comparable:
    # a faster wrong answer is not a faster program.
    answers = {tuple(l.split()[1:]) for tag in ("orig", "obf")
               for l in results[tag].splitlines() if l[:1].isdigit() and len(l.split()) == 4}
    if len(answers) != 1:
        print(f"    FAILED: the timed runs did not all compute the same answer: {answers}")
        return False
    a, b = statistics.median(times["orig"]), statistics.median(times["obf"])
    print(f"    runtime median of {repeats}: {a:.4f}s -> {b:.4f}s   {b / a:.2f}x")
    return True


def gui_case(g: Guest, tool: str, root: pathlib.Path, work: pathlib.Path, cap: str) -> bool:
    print("\n  a program with a window")
    src = fetch("notepadpp", root)
    dst = work / "npp_obf"
    done, refused = obfuscate_tree(tool, src, dst, cap)
    before, after = tree_bytes(src), tree_bytes(dst)
    print(f"    obfuscated {done} PE file(s), {len(refused)} refused"
          + (f" ({', '.join(refused)})" if refused else ""))
    print(f"    size {before / 1048576:.2f} MB -> {after / 1048576:.2f} MB  "
          f"{(after - before) / before * 100:+.1f}%")

    seen = {}
    for tag, tree in (("orig", src), ("obf", dst)):
        g.push(zip_tree(tree, work / f"npp_{tag}.zip"), f"C:\\Users\\{g.user}\\npp_{tag}.zip")
        home = f"C:\\Users\\{g.user}\\npp{tag}"
        out = f"C:\\Users\\{g.user}\\npp_{tag}_out.txt"
        # A GUI program that failed to load a plugin still shows a window, so the
        # window alone is not the test: the module list is.
        ps = ("$p = Get-Process 'notepad++' -ErrorAction SilentlyContinue; "
              "if ($p) { 'alive=yes'; 'responding=' + $p.Responding; "
              "'title=[' + $p.MainWindowTitle + ']'; 'handle=' + $p.MainWindowHandle; "
              "$p.Modules | ForEach-Object { 'module=' + $_.ModuleName.ToLower() }; "
              "$null = $p.CloseMainWindow(); Start-Sleep -Seconds 5; "
              "if (Get-Process 'notepad++' -ErrorAction SilentlyContinue) { 'closed=no' } "
              "else { 'closed=yes' } } else { 'alive=no' }")
        g.bat(unpack_in_guest(g.user, f"npp_{tag}.zip", f"npp{tag}")
              + [f"echo hello-obfuguard > {home}\\sample.txt",
                 f'start "" "{home}\\notepad++.exe" -nosession -multiInst "{home}\\sample.txt"',
                 "ping -n 14 127.0.0.1 >nul",
                 f'powershell -NoProfile -Command "{ps}" > {out} 2>&1',
                 "taskkill /IM notepad++.exe /F >nul 2>&1"], f"npp_{tag}.bat", interactive=True)
        local = work / f"npp_{tag}_out.txt"
        if not g.pull(out, local):
            print(f"    FAILED: the guest produced no output for the {tag} build")
            return False
        seen[tag] = local.read_text(errors="replace")

    for tag in ("orig", "obf"):
        text = seen[tag]
        for needle in ("alive=yes", "responding=True", "closed=yes"):
            if needle not in text:
                print(f"    FAILED: the {tag} build did not report {needle}")
                print("      " + "\n      ".join(l for l in text.splitlines()
                                                 if not l.startswith("module=")))
                return False
        if "handle=0" in text or "title=[]" in text:
            print(f"    FAILED: the {tag} build never made a window")
            return False

    mods = {tag: {l.split("=", 1)[1] for l in seen[tag].splitlines() if l.startswith("module=")}
            for tag in ("orig", "obf")}
    # Only our own files matter. Windows loads its own DLLs on demand, and which
    # of those are mapped at the instant of the snapshot differs run to run.
    ours = {p.name.lower() for p in dst.rglob("*")
            if p.is_file() and p.suffix.lower() in (".exe", ".dll")}
    lost = sorted((mods["orig"] & ours) - mods["obf"])
    if lost:
        print(f"    FAILED: the original loaded these and the obfuscated build did not: {', '.join(lost)}")
        return False
    loaded = sorted(mods["obf"] & ours)
    print(f"    window opened, stayed responsive and closed cleanly in both builds")
    print(f"    every one of our {len(loaded)} loaded module(s) loaded in both: {', '.join(loaded)}")
    print(f"    ({len(mods['orig'] - ours)} and {len(mods['obf'] - ours)} of Windows' own modules were "
          f"mapped at the two snapshots; those are not ours and are not compared)")
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", required=True, help="the ObfuGuard binary")
    ap.add_argument("--root", default=str(pathlib.Path.home() / ".cache" / "og-bench" / "wincase"))
    ap.add_argument("--vmrun", default=os.environ.get("OG_VMRUN", "/usr/bin/vmrun"))
    ap.add_argument("--vmx", default=os.environ.get("OG_VM_VMX", ""))
    ap.add_argument("--user", default=os.environ.get("OG_VM_USER", ""))
    ap.add_argument("--case", choices=("dll", "gui", "both"), default="both")
    ap.add_argument("--repeats", type=int, default=5, help="timed runs per build")
    ap.add_argument("--cap", default="200000000",
                    help="OBFUGUARD_CFF_SECTION_MAX for these files; the default cap refuses the larger DLLs")
    ap.add_argument("--timeout", type=int, default=900)
    args = ap.parse_args()

    password = os.environ.get("OG_VM_PASS", "")
    if not (args.vmx and args.user and password):
        print("skipped: set OG_VM_VMX, OG_VM_USER and OG_VM_PASS to reach a Windows guest", file=sys.stderr)
        return 2
    if not os.path.exists(args.vmrun):
        print(f"skipped: no vmrun at {args.vmrun}", file=sys.stderr)
        return 2
    if not os.path.exists(args.vmx):
        print(f"skipped: no guest at {args.vmx}", file=sys.stderr)
        return 2
    if not os.path.exists(args.tool):
        print(f"skipped: no ObfuGuard at {args.tool}", file=sys.stderr)
        return 2

    g = Guest(args.vmrun, args.vmx, args.user, password, args.timeout)
    if not g.up():
        print("skipped: the guest is not running, or VMware Tools is not answering", file=sys.stderr)
        return 2

    root = pathlib.Path(args.root)
    work = root / "work"
    work.mkdir(parents=True, exist_ok=True)
    started = time.time()
    ok = True
    if args.case in ("dll", "both"):
        ok &= dll_case(g, args.tool, root, work, args.cap, args.repeats)
    if args.case in ("gui", "both"):
        ok &= gui_case(g, args.tool, root, work, args.cap)
    print(f"\n  {'all cases passed' if ok else 'FAILED'} in {time.time() - started:.0f}s")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

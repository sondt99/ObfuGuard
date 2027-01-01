#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
"""Measures how much harder an obfuscated binary is to read than the original it was built from, using Ghidra's headless analyser as the stand-in reverse engineer.

For every binary it imports the file into a throwaway Ghidra project, lets auto-analysis run, then runs the OgMeasure.java post-script, which decompiles every function and writes two files: a JSON record of the structural metrics and a dump of the decompiled C. This script drives those runs one at a time through limited.sh, aggregates the JSON, and applies the dispatcher-loop detector to the C dump.

The split matters: Ghidra's half is the expensive half, so its output is cached on disk and --reaggregate re-runs the cheap half (dispatcher detection, medians, the table) against it without touching Ghidra again.

Every number printed is measured. Nothing here estimates or extrapolates."""

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# Where Ghidra, the job limiter and the Java home are. None of the three is part of this repository and none is installed by it, so each is a setting: the environment variable first, then the command line, and the run stops with a readable message when the path does not exist.
GHIDRA = os.environ.get("OBFUGUARD_GHIDRA", "")
LIMITED = os.environ.get("OBFUGUARD_LIMITED", "")
# Ghidra's launcher refuses a Java home with no bin/javac, and a distribution's JRE package ships the jdk.compiler module without the javac launcher. When JDK names such a runtime this script builds a JDK-shaped directory of symlinks beside it rather than installing anything, and Ghidra's own install is never written to.
JDK = os.environ.get("OBFUGUARD_JDK", "")

def ensure_jdk():
    """Ghidra's launcher refuses a Java home with no bin/javac, and Ubuntu's java-25 package ships the jdk.compiler module without the javac launcher. This builds a JDK-shaped directory of symlinks to that very runtime plus a javac that calls the compiler module directly, so the harness works on a machine with only the JRE package and nothing has to be installed. It is built outside the Ghidra install, which stays untouched."""
    if os.path.exists(os.path.join(JDK, "bin", "javac")):
        return
    src = "/usr/lib/jvm/java-25-openjdk-amd64"
    if not os.path.isdir(src):
        raise SystemExit(f"no Java 25 at {src}; Ghidra 12.2 needs one")
    os.makedirs(os.path.join(JDK, "bin"), exist_ok=True)
    for entry in os.listdir(src):
        if entry == "bin":
            continue
        link = os.path.join(JDK, entry)
        if not os.path.lexists(link):
            os.symlink(os.path.join(src, entry), link)
    for entry in os.listdir(os.path.join(src, "bin")):
        link = os.path.join(JDK, "bin", entry)
        if not os.path.lexists(link):
            os.symlink(os.path.join(src, "bin", entry), link)
    shim = os.path.join(JDK, "bin", "javac")
    with open(shim, "w") as fh:
        fh.write("#!/bin/sh\nexec " + src + "/bin/java -m jdk.compiler/com.sun.tools.javac.Main \"$@\"\n")
    os.chmod(shim, 0o755)


def tag_for(path):
    """One analysis per distinct file: two pairs sharing an original must not pay for it twice."""
    d = os.path.basename(os.path.dirname(os.path.abspath(path)))
    return re.sub(r"[^A-Za-z0-9_.-]", "_", f"{d}__{os.path.basename(path)}")


def run_ghidra(binary, outdir, func_timeout, analysis_timeout, cpus, wait):
    tag = tag_for(binary)
    projdir = os.path.join(outdir, "proj", tag)
    shutil.rmtree(projdir, ignore_errors=True)
    os.makedirs(projdir)
    os.makedirs(os.path.join(outdir, "log"), exist_ok=True)
    env = dict(os.environ)
    env["JAVA_HOME"] = JDK
    env["PATH"] = JDK + "/bin:" + env.get("PATH", "")
    env["OG_WAIT"] = str(wait)
    env.setdefault("OG_MEM", "16G")
    env.setdefault("OG_TIME", "3600")
    cmd = [
        LIMITED, "env", f"JAVA_HOME={JDK}", f"PATH={env['PATH']}",
        GHIDRA, projdir, "og", "-import", os.path.abspath(binary),
        "-scriptPath", SCRIPT_DIR,
        "-postScript", "OgMeasure.java", os.path.abspath(outdir), tag, str(func_timeout),
        "-analysisTimeoutPerFile", str(analysis_timeout),
        "-max-cpu", str(cpus),
        "-deleteProject",
    ]
    logpath = os.path.join(outdir, "log", tag + ".log")
    t0 = time.monotonic()
    with open(logpath, "wb") as log:
        proc = subprocess.run(cmd, env=env, stdout=log, stderr=subprocess.STDOUT)
    wall = time.monotonic() - t0
    shutil.rmtree(projdir, ignore_errors=True)
    jpath = os.path.join(outdir, tag + ".json")
    if proc.returncode != 0 or not os.path.exists(jpath):
        raise SystemExit(f"analyzeHeadless failed for {binary} (exit {proc.returncode}); see {logpath}")
    with open(jpath, "r+") as fh:
        doc = json.load(fh)
        doc["headless_wall_seconds"] = round(wall, 3)
        fh.seek(0)
        json.dump(doc, fh, indent=1)
        fh.truncate()
    return tag, wall


def split_c_dump(path):
    """Splits the post-script's C dump back into one text per function, keyed by entry address."""
    out = {}
    if not os.path.exists(path):
        return out
    cur, buf = None, []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("// ==== OGFUNC "):
                cur = line.split()[3]
                buf = []
            elif line.startswith("// ==== OGEND "):
                if cur is not None:
                    out[cur] = "".join(buf)
                cur = None
            elif cur is not None:
                buf.append(line)
    return out


IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
NUM = r"(?:0x[0-9a-fA-F]+|-?\d+)"
LOOP_HEAD = re.compile(r"\bwhile\s*\(\s*true\s*\)|\bdo\s*\{|\bfor\s*\(\s*;\s*;\s*\)")
CMP = re.compile(r"\b(" + IDENT + r")\s*(?:==|!=)\s*(" + NUM + r")")
ASSIGN = re.compile(r"\b(" + IDENT + r")\s*=\s*(" + NUM + r")\s*;")
SWITCH = re.compile(r"\bswitch\s*\(([^)]*)\)")
CASE = re.compile(r"^\s*case\s+([^:]+):", re.M)
GOTO = re.compile(r"\bgoto\s+(" + IDENT + r")\s*;")
LABEL = re.compile(r"^\s*(" + IDENT + r")\s*:", re.M)


def _brace_span(text, start):
    """Returns the body of the block whose opening brace is at or after start, or None."""
    i = text.find("{", start)
    if i < 0:
        return None
    depth, j = 0, i
    while j < len(text):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[i + 1:j]
        j += 1
    return None


def has_loop(ctext):
    """A dispatcher needs a back edge. Ghidra renders one either as an unconditional loop header or, when the shape defeats its structuring, as a goto to a label that lies earlier in the text."""
    if LOOP_HEAD.search(ctext):
        return True
    labels = {m.group(1): m.start() for m in LABEL.finditer(ctext)}
    for m in GOTO.finditer(ctext):
        at = labels.get(m.group(1))
        if at is not None and at < m.start():
            return True
    return False


def is_dispatcher(ctext, min_tests=3, min_states=3):
    """Looks for what control-flow flattening leaves behind: a loop whose next step is chosen by reading one integer variable that the body keeps reassigning to constants.

    The test is on one variable at a time: it must be compared against at least three distinct constants (switch arms count as comparisons) and assigned at least three distinct constants somewhere in the function. The assignment half is what separates a dispatcher from ordinary code that switches on an input inside a loop, because only a dispatcher is handed its next state by every block that finishes. Genuine hand-written state machines satisfy it too, which is why the originals are measured with the same rule and reported beside the obfuscated builds rather than assumed to be zero.

    Returns the matching variable name, or None."""
    if not has_loop(ctext):
        return None
    tests, states = {}, {}
    for var, const in CMP.findall(ctext):
        tests.setdefault(var, set()).add(const)
    for var, const in ASSIGN.findall(ctext):
        states.setdefault(var, set()).add(const)
    for sw in SWITCH.finditer(ctext):
        arms = _brace_span(ctext, sw.end())
        if arms is None:
            continue
        labels = {c.strip() for c in CASE.findall(arms)}
        for var in re.findall(IDENT, sw.group(1)):
            tests.setdefault(var, set()).update(labels)
    best = None
    for var, consts in tests.items():
        if len(consts) >= min_tests and len(states.get(var, ())) >= min_states:
            if best is None or len(consts) > len(tests[best]):
                best = var
    return best


def summarise(outdir, tag):
    with open(os.path.join(outdir, tag + ".json")) as fh:
        doc = json.load(fh)
    ctexts = split_c_dump(os.path.join(outdir, tag + ".c"))
    funcs = doc["functions"]
    # Thunks are Ghidra's stubs for imported symbols and the EXTERNAL block placeholders. They are the same in both halves of a pair and carry no body, so the content metrics are taken over real functions only while the found count reports everything.
    real = [f for f in funcs if not f["thunk"] and not f["external"] and not f["jump_stub"]]
    stubs = [f for f in funcs if f["jump_stub"] and not f["thunk"] and not f["external"]]
    ok = [f for f in real if f["ok"]]
    lines = [f["c_lines"] for f in ok]
    ccs = [f["cyclomatic"] for f in ok if f["cyclomatic"] >= 0]
    disp = []
    for f in ok:
        var = is_dispatcher(ctexts.get(f["addr"], ""))
        if var:
            disp.append({"name": f["name"], "addr": f["addr"], "state_var": var})
    return {
        "tag": tag,
        "program": doc["program"],
        "language": doc["language"],
        "md5": doc["executable_md5"],
        "functions_found": len(funcs),
        "thunks": len([f for f in funcs if f["thunk"] or f["external"]]),
        "jump_stubs": len(stubs),
        "real_functions": len(real),
        "decompiled_ok": len(ok),
        "decompile_failed": len(real) - len(ok),
        "failures": [{"name": f["name"], "addr": f["addr"], "error": f["error"]} for f in real if not f["ok"]],
        "total_c_lines": sum(lines),
        "median_c_lines": statistics.median(lines) if lines else 0,
        "median_cyclomatic": statistics.median(ccs) if ccs else 0,
        "max_cyclomatic": max(ccs) if ccs else 0,
        "sum_cyclomatic": sum(ccs),
        "dispatcher_functions": len(disp),
        "dispatchers": disp,
        "c_lines_each": lines,
        "cyclomatic_each": ccs,
        "headless_wall_seconds": doc.get("headless_wall_seconds"),
        "decompile_seconds": float(doc["decompile_seconds"]),
    }


def ratio(a, b):
    return "n/a" if not a else f"{b / a:.2f}x"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(SCRIPT_DIR, "results"))
    ap.add_argument("--pair", nargs=3, action="append", metavar=("LABEL", "ORIG", "OBF"))
    ap.add_argument("--reaggregate", action="store_true", help="skip Ghidra, re-read the cached JSON and C dumps")
    ap.add_argument("--func-timeout", type=int, default=120, help="decompiler timeout per function, seconds")
    ap.add_argument("--analysis-timeout", type=int, default=1800, help="Ghidra auto-analysis timeout per file, seconds")
    ap.add_argument("--cpus", type=int, default=4)
    ap.add_argument("--ghidra", default="", help="path to Ghidra's support/analyzeHeadless")
    ap.add_argument("--limited", default="", help="path to the wrapper that caps one heavy job's memory and cpu")
    ap.add_argument("--jdk", default="", help="a Java home for Ghidra, or a directory this script may build one in")
    ap.add_argument("--wait", type=int, default=900, help="OG_WAIT: seconds to queue for the heavy-job lane")
    args = ap.parse_args()

    global GHIDRA, LIMITED, JDK
    GHIDRA = args.ghidra or GHIDRA
    LIMITED = args.limited or LIMITED
    JDK = args.jdk or JDK
    if not args.pair:
        print("give at least one --pair LABEL ORIGINAL OBFUSCATED", file=sys.stderr)
        return 2
    # Re-reading cached JSON and C dumps needs none of these: demanding them turned
    # a free re-aggregation into a run that could not happen on a machine without
    # Ghidra installed, which is exactly where the cached results get read.
    needed = () if args.reaggregate else (("Ghidra's analyzeHeadless", GHIDRA, True),
                                          ("the job limiter", LIMITED, True),
                                          ("a Java home", JDK, False))
    for name, path, must_exist in needed:
        if not path:
            print(f"{name} was not given: pass it on the command line or in the environment", file=sys.stderr)
            return 2
        if must_exist and not os.path.exists(path):
            print(f"{name} is not at {path}", file=sys.stderr)
            return 2
    pairs = [tuple(p) for p in args.pair]
    outdir = os.path.abspath(args.out)
    os.makedirs(outdir, exist_ok=True)

    todo = []
    for _, orig, obf in pairs:
        for b in (orig, obf):
            if not os.path.exists(b):
                raise SystemExit(f"missing binary: {b}")
            if b not in todo:
                todo.append(b)

    if not args.reaggregate:
        ensure_jdk()
        for i, b in enumerate(todo, 1):
            print(f"[{i}/{len(todo)}] analysing {b}", flush=True)
            tag, wall = run_ghidra(b, outdir, args.func_timeout, args.analysis_timeout, args.cpus, args.wait)
            print(f"      {tag}: {wall:.1f}s wall", flush=True)

    summaries = {b: summarise(outdir, tag_for(b)) for b in todo}
    report = {"pairs": [], "generated": time.strftime("%Y-%m-%dT%H:%M:%S")}
    for label, orig, obf in pairs:
        report["pairs"].append({"label": label, "original": summaries[orig], "obfuscated": summaries[obf],
                                "original_path": orig, "obfuscated_path": obf})
    with open(os.path.join(outdir, "summary.json"), "w") as fh:
        json.dump(report, fh, indent=1)

    rows = [
        ("functions found (incl. thunks)", "functions_found"),
        ("import/external thunks", "thunks"),
        ("jump stubs (relocated bodies)", "jump_stubs"),
        ("functions with real code", "real_functions"),
        ("decompiled without error", "decompiled_ok"),
        ("decompile failures", "decompile_failed"),
        ("total decompiled C lines", "total_c_lines"),
        ("median C lines per function", "median_c_lines"),
        ("median cyclomatic complexity", "median_cyclomatic"),
        ("max cyclomatic complexity", "max_cyclomatic"),
        ("summed cyclomatic complexity", "sum_cyclomatic"),
        ("dispatcher-loop functions", "dispatcher_functions"),
        ("headless wall-clock (s)", "headless_wall_seconds"),
    ]
    for p in report["pairs"]:
        o, x = p["original"], p["obfuscated"]
        print(f"\n=== {p['label']} ({o['language']}) ===")
        print(f"    original   {os.path.basename(p['original_path'])}  md5 {o['md5']}")
        print(f"    obfuscated {os.path.basename(p['obfuscated_path'])}  md5 {x['md5']}")
        print(f"    {'metric':34} {'original':>12} {'obfuscated':>12} {'change':>10}")
        for name, key in rows:
            a, b = o[key], x[key]
            chg = ratio(a, b) if key != "decompile_failed" else f"{b - a:+d}"
            print(f"    {name:34} {a:>12} {b:>12} {chg:>10}")
        if x["dispatchers"]:
            print("    dispatchers in obfuscated: " + ", ".join(f"{d['name']}({d['state_var']})" for d in x["dispatchers"]))
        if o["dispatchers"]:
            print("    dispatchers in original:   " + ", ".join(f"{d['name']}({d['state_var']})" for d in o["dispatchers"]))
        for f in x["failures"]:
            print(f"    decompile failure (obfuscated): {f['name']} @ {f['addr']}: {f['error']}")
        for f in o["failures"]:
            print(f"    decompile failure (original):   {f['name']} @ {f['addr']}: {f['error']}")

    print("\n=== aggregate over all pairs ===")
    print("    (the x86-64 original is shared by two pairs and so is counted twice here)")
    print(f"    {'metric':34} {'original':>12} {'obfuscated':>12} {'change':>10}")
    for name, key in rows:
        a = sum(p["original"][key] for p in report["pairs"])
        b = sum(p["obfuscated"][key] for p in report["pairs"])
        if key.startswith("median"):
            continue
        chg = ratio(a, b) if key != "decompile_failed" else f"{b - a:+d}"
        print(f"    {name:34} {a:>12.0f} {b:>12.0f} {chg:>10}")
    for side, label in (("original", "original"), ("obfuscated", "obfuscated")):
        pool_l = [n for p in report["pairs"] for n in p[side]["c_lines_each"]]
        pool_c = [n for p in report["pairs"] for n in p[side]["cyclomatic_each"]]
        print(f"    pooled {label:10} median C lines {statistics.median(pool_l):>6.1f}   median cyclomatic {statistics.median(pool_c):>5.1f}   over {len(pool_l)} functions")
    print(f"\n    wrote {os.path.join(outdir, 'summary.json')}")


if __name__ == "__main__":
    main()

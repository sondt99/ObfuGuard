#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""The Linux job of ci.yml, run on this machine before anything is pushed.

    python3 .github/ci_local.py

It reads the steps out of ci.yml and runs them one after another in a container of the Ubuntu the runner has, with the packages the job itself installs, on a clone of the last commit. There is no second list of steps to keep up with the first. What only GitHub can do, a cache or an artifact, is named and left out; the macOS and the Windows job are not run at all, and a branch is where those are tried.

A step that fails does not stop the others, unless they are built on it. Needs docker, and about half an hour: the libraries are built the first time and kept in a volume.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMAGE = "obfuguard-ci"


def outside(args: argparse.Namespace) -> int:
    """Build the container and start this script again in it."""
    repo = HERE.parent
    if subprocess.run(["git", "-C", repo, "status", "--porcelain"], capture_output=True, text=True).stdout:
        print("there are changes that are not committed, and they are not in what is run here")
    # A worktree has its history somewhere else, so what is handed over is a bundle and not a directory.
    with open(HERE / "ci_local.Dockerfile", "rb") as recipe:
        if subprocess.run(["docker", "build", "-q", "--network", args.network, "-t", IMAGE, "-"], stdin=recipe).returncode:
            return 1
    bundle = subprocess.run(["git", "-C", repo, "bundle", "create", "-q", "-", "HEAD"], capture_output=True, check=True).stdout
    inside = "cat > repo.bundle && git clone -q repo.bundle repo && cd repo && pip install -q pyyaml && exec python .github/ci_local.py --inside" + (f" --only '{args.only}'" if args.only else "")
    return subprocess.run(["docker", "run", "--rm", "-i", "--network", args.network, "--cpus", str(args.cpus), "--memory", args.memory, "--security-opt", "seccomp=unconfined",
                           "-v", f"{IMAGE}-vcpkg:/home/runner/.cache/vcpkg", IMAGE, "bash", "-c", inside], input=bundle).returncode


def inside(only: str) -> int:
    import yaml
    flow = yaml.safe_load((HERE / "workflows" / "ci.yml").read_text())
    scratch = Path.home() / "scratch"
    scratch.mkdir(exist_ok=True)
    told = scratch / "output"
    told.touch()
    env = {**os.environ, **flow["env"], "GITHUB_OUTPUT": str(told), "RUNNER_TEMP": str(scratch), "PYTHONUNBUFFERED": "1"}
    failed, done = [], 0
    for step in flow["jobs"]["linux"]["steps"]:
        name = step.get("name") or step.get("uses") or step["run"].splitlines()[0]
        if "run" not in step:
            print(f"--- left to GitHub: {name}", flush=True)
            continue
        # The ones with an id are what others are built on.
        if only and only not in name and "id" not in step and "nstall" not in name and "toolchain" not in name:
            continue
        assert "${{" not in step["run"], f"{name}: an expression only GitHub can work out"
        print(f"=== {name}", flush=True)
        began = time.monotonic()
        code = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]], env={**env, **{k: str(v) for k, v in step.get("env", {}).items()}}).returncode
        print(f"=== {'ok' if not code else 'FAILED'} in {time.monotonic() - began:.0f} s: {name}", flush=True)
        done += 1
        if code:
            failed.append(name)
            if "id" in step:
                print("the rest is built on that, so it ends here")
                break
    print(f"\n{done} step(s) run, {len(failed)} failed" + "".join(f"\n  {name}" for name in failed))
    return 1 if failed else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", default="", help="of the steps nothing else is built on, those with this in their name")
    ap.add_argument("--cpus", type=int, default=4, help="as many as a hosted runner has")
    ap.add_argument("--memory", default="16g")
    ap.add_argument("--network", default="default", help="host, on a machine that forwards nothing and so has no network in a container")
    ap.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()
    return inside(args.only) if args.inside else outside(args)


if __name__ == "__main__":
    sys.exit(main())

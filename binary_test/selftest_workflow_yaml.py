#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""Every workflow must parse the way GitHub parses it, not the way PyYAML does.

yaml.safe_load accepts a duplicate key and keeps the last one. GitHub rejects the file, the run fails in zero seconds with "This run likely failed because of a workflow file issue", no step ever executes, and the owner gets an email about it. That happened twice in a row from one stray `shell: bash` left behind when a step was inserted ahead of another, and the check that was supposed to catch it reported the file as valid.

A zero-second failure is the worst kind: nothing ran, so nothing can be read, and the log holds no hint of which line is wrong. This names the line.
"""
from __future__ import annotations

import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print("skipped: PyYAML is not installed")
    sys.exit(0)


class Strict(yaml.SafeLoader):
    """SafeLoader that refuses a duplicate key instead of keeping the last one."""


def no_duplicates(loader: Strict, node: yaml.MappingNode, deep: bool = False) -> dict:
    out: dict = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in out:
            raise yaml.YAMLError(
                f"line {key_node.start_mark.line + 1}: {key!r} is given twice in the "
                f"same mapping, and GitHub will refuse the file")
        out[key] = loader.construct_object(value_node, deep=deep)
    return out


Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, no_duplicates)


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    files = sorted((root / ".github" / "workflows").glob("*.y*ml"))
    if not files:
        print("no workflow files, which is itself wrong")
        return 1

    bad = []
    steps = 0
    for path in files:
        try:
            doc = yaml.load(path.read_text(), Strict)
        except yaml.YAMLError as err:
            bad.append(f"{path.name}: {err}")
            continue
        if not isinstance(doc, dict):
            bad.append(f"{path.name}: is not a mapping")
            continue
        # A workflow with no trigger never runs, and one with no jobs runs nothing. Both are green in the sense that nothing failed.
        if not (doc.get("on") or doc.get(True)):
            bad.append(f"{path.name}: names no trigger, so it would never run")
        jobs = doc.get("jobs")
        if not isinstance(jobs, dict) or not jobs:
            bad.append(f"{path.name}: names no jobs")
            continue
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                bad.append(f"{path.name}: job {job_name} is not a mapping")
                continue
            for step in job.get("steps") or []:
                if not isinstance(step, dict):
                    bad.append(f"{path.name}: a step of {job_name} is not a mapping")
                    continue
                steps += 1
                if "uses" not in step and "run" not in step:
                    bad.append(f"{path.name}: a step of {job_name} "
                               f"({step.get('name', 'unnamed')}) neither runs nor uses anything")

    if bad:
        for line in bad:
            print(f"  {line}")
        return 1
    print(f"{len(files)} workflow file(s), {steps} step(s), no duplicate key and "
          f"every step does something")
    return 0


if __name__ == "__main__":
    sys.exit(main())

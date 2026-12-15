#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Measure KeyGen, Encaps and Decaps for the white paper.

Runs the `kem/<set>/<op>` criterion benchmarks of benches/api.rs and
writes their medians, with the machine, compiler and commit, to
paper/data/bench.json, which scripts/paper_facts.py turns into the
paper's benchmark table. Timings depend on the machine, so this is run
by hand (`make paper-bench`) and the result committed; CI does not
rerun it. Pass extra arguments through to criterion, e.g.
`--measurement-time 10`.
"""

import json
import platform
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "paper/data/bench.json"
SETS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
OPS = ("keygen", "encaps", "decaps")


def run(*cmd: str) -> str:
    return subprocess.run(
        cmd, cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.strip()


def cpu_model() -> str:
    for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("model name"):
            return line.split(":", 1)[1].strip()
    return platform.processor() or platform.machine()


def median_ns(set_name: str, op: str) -> float:
    path = ROOT / f"target/criterion/kem_{set_name}/{op}/new/estimates.json"
    return json.loads(path.read_text(encoding="utf-8"))["median"]["point_estimate"]


def main(extra: list[str]) -> int:
    subprocess.run(
        ["cargo", "bench", "-p", "kyberlib", "--bench", "api", "--", "kem/", *extra],
        cwd=ROOT,
        check=True,
    )
    result = {
        "date": date.today().isoformat(),
        "commit": run("git", "rev-parse", "--short=12", "HEAD"),
        "dirty": bool(run("git", "status", "--porcelain", "--untracked-files=no")),
        "cpu": cpu_model(),
        "arch": platform.machine(),
        "os": f"{platform.system()} {platform.release()}",
        "rustc": run("rustc", "--version"),
        "profile": "bench (release, criterion median)",
        "median_us": {
            s: {op: round(median_ns(s, op) / 1000, 1) for op in OPS} for s in SETS
        },
    }
    OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"paper-bench: wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Fail when a criterion benchmark regressed past a threshold (WP-K16).

Run after a comparison, e.g. on the release candidate:

    cargo bench -p kyberlib --features benchmarking --bench api \\
        -- --baseline-lenient <previous-release> --noplot
    python3 scripts/bench_regression.py

It reads criterion's own `change/estimates.json` for every benchmark and
fails when the mean slowed down by more than the threshold (default 5%)
and the whole 95% confidence interval is a slowdown, so noise alone does
not trip it. On the reference host, run-to-run noise is under 0.5%
(docs/BENCHMARKS.md).

A benchmark added since the baseline has nothing to compare with:
`make bench-compare` passes `--baseline-lenient` so criterion measures
it anyway, and this script lists it as new, so a renamed benchmark
shows up instead of silently leaving the gate. The list covers every
benchmark under the criterion directory without a comparison, so on a
reused target directory it also shows other bench targets' results
(for example `compare/*` from `make paper-bench`): it can over-report,
never hide one.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def criterion_dir() -> Path:
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    return target / "criterion"


def changes(root: Path) -> list[tuple[str, float, float]]:
    """(benchmark id, mean change, CI lower bound) for each comparison."""
    out = []
    for est in sorted(root.glob("**/change/estimates.json")):
        bench = est.parent.parent
        meta = bench / "new" / "benchmark.json"
        name = json.loads(meta.read_text())["full_id"] if meta.is_file() else bench.name
        mean = json.loads(est.read_text())["mean"]
        out.append((name, mean["point_estimate"], mean["confidence_interval"]["lower_bound"]))
    return out


def uncompared(root: Path) -> list[str]:
    """Ids of benchmarks measured in this run with no baseline to compare."""
    out = []
    for meta in sorted(root.glob("**/new/benchmark.json")):
        if not (meta.parent.parent / "change" / "estimates.json").is_file():
            out.append(json.loads(meta.read_text())["full_id"])
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--threshold", type=float, default=5.0, help="allowed slowdown, percent")
    parser.add_argument("--criterion-dir", type=Path, default=None)
    args = parser.parse_args()

    root = args.criterion_dir or criterion_dir()
    rows = changes(root)
    if not rows:
        print(f"ERROR: no criterion comparisons under {root}; run cargo bench with --baseline first",
              file=sys.stderr)
        return 1

    limit = args.threshold / 100
    failed = []
    for name, mean, lower in rows:
        bad = mean > limit and lower > 0
        print(f"{'FAIL' if bad else 'ok  '} {mean:+7.2%}  {name}")
        if bad:
            failed.append(name)
    if failed:
        print(f"ERROR: {len(failed)} benchmark(s) slower by more than {args.threshold}%: {failed}",
              file=sys.stderr)
        return 1
    new = uncompared(root)
    for name in new:
        print(f"new  {name}")
    print(f"bench-regression: OK ({len(rows)} benchmarks within {args.threshold}%, "
          f"{len(new)} new without a baseline)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Enforce per-function cyclomatic, cognitive and Halstead-difficulty ceilings (WP-K15).

Limits (AGENTS.md §0.4): cyclomatic <= 10, cognitive <= 15, Halstead
difficulty <= 30, measured by rust-code-analysis-cli over crates/.
Existing offenders are listed in complexity-metrics-baseline.json and
may only shrink; any new offender, or a listed one that grows, fails.
Function length and file length stay in scripts/check_complexity.py.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "complexity-metrics-baseline.json"
TOOL = "rust-code-analysis-cli"
LIMITS = {"cyclomatic": 10.0, "cognitive": 15.0, "halstead": 30.0}
# Halstead difficulty is a ratio; ignore float noise below this.
EPSILON = 0.05


def metrics_of(space: dict) -> dict[str, float]:
    m = space["metrics"]
    return {
        "cyclomatic": float(m["cyclomatic"]["sum"]),
        "cognitive": float(m["cognitive"]["sum"]),
        "halstead": round(float(m["halstead"]["difficulty"]), 1),
    }


def functions(space: dict):
    """Yield every function space in a rust-code-analysis tree."""
    for child in space.get("spaces", []):
        if child["kind"] == "function":
            yield child
        yield from functions(child)


def file_offenders(report: dict) -> dict[str, float]:
    """`name [metric]` -> value for each limit a function exceeds."""
    out: dict[str, float] = {}
    seen: dict[str, int] = {}
    for fn in functions(report):
        name = fn.get("name") or "<anonymous>"
        # Repeated names in one file (per-cfg variants, macro output)
        # get a #n suffix, as in check_complexity.py.
        seen[name] = seen.get(name, 0) + 1
        key = name if seen[name] == 1 else f"{name}#{seen[name]}"
        for metric, value in metrics_of(fn).items():
            if value > LIMITS[metric]:
                out[f"{key} [{metric}]"] = value
    return out


def measure() -> dict[str, dict[str, float]]:
    if shutil.which(TOOL) is None:
        print(f"ERROR: {TOOL} not found; cargo install {TOOL} --version 0.0.25 --locked",
              file=sys.stderr)
        raise SystemExit(1)
    findings: dict[str, dict[str, float]] = {}
    with tempfile.TemporaryDirectory() as out:
        subprocess.run(
            [TOOL, "-m", "-O", "json", "-o", out, "-p", "crates", "-I", "*.rs"],
            cwd=ROOT, check=True, stdout=subprocess.DEVNULL,
        )
        for path in sorted(Path(out).rglob("*.rs.json")):
            rel = str(path.relative_to(out))[: -len(".json")]
            offenders = file_offenders(json.loads(path.read_text(encoding="utf-8")))
            if offenders:
                findings[rel] = offenders
    return findings


def regressions(findings: dict, baseline: dict) -> list[str]:
    errors = []
    for rel, metrics in findings.items():
        base = baseline.get(rel, {})
        for key, val in metrics.items():
            if key not in base:
                errors.append(f"{rel}: new complexity offender {key} = {val:g}")
            elif val > base[key] + EPSILON:
                errors.append(f"{rel}: {key} grew from {base[key]:g} to {val:g}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update", action="store_true", help="Write current offenders to baseline")
    args = parser.parse_args()

    findings = measure()
    count = sum(len(v) for v in findings.values())
    if args.update:
        BASELINE.write_text(json.dumps(findings, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Updated {BASELINE.relative_to(ROOT)} ({count} offenders in {len(findings)} files)")
        return 0
    if not BASELINE.is_file():
        print(f"ERROR: missing {BASELINE.relative_to(ROOT)}; run with --update", file=sys.stderr)
        return 1

    errors = regressions(findings, json.loads(BASELINE.read_text(encoding="utf-8")))
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    if errors:
        return 1
    print(f"complexity-metrics: OK ({count} baselined offenders, 0 regressions)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

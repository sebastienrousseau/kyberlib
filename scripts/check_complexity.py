#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Enforce per-file (<= 500 LOC) and per-function (<= 60 LOC) complexity ceilings (AGENTS.md §0.4)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "complexity-baseline.json"
MAX_FILE_LOC = 500
MAX_FN_LOC = 60
FN_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")


def measure_rust_files() -> dict[str, dict[str, int]]:
    """Measure file LOC and functions exceeding MAX_FN_LOC across crates/."""
    findings: dict[str, dict[str, int]] = {}
    for path in sorted((ROOT / "crates").rglob("*.rs")):
        rel = str(path.relative_to(ROOT))
        lines = path.read_text(encoding="utf-8").splitlines()
        file_over = len(lines) if len(lines) > MAX_FILE_LOC else 0
        fn_over: dict[str, int] = {}

        i = 0
        while i < len(lines):
            m = FN_RE.match(lines[i])
            if not m:
                i += 1
                continue
            name = m.group(1)
            start = i
            depth = 0
            found_brace = False
            while i < len(lines):
                for ch in lines[i]:
                    if ch == "{":
                        depth += 1
                        found_brace = True
                    elif ch == "}":
                        depth -= 1
                if found_brace and depth <= 0:
                    break
                if not found_brace and ";" in lines[i]:
                    break
                i += 1
            length = i - start + 1
            if found_brace and length > MAX_FN_LOC:
                # Key by name, not line number, so edits above a function
                # do not turn it into a "new" offender. Repeated names in
                # one file (e.g. per-cfg variants) get a #n suffix.
                key = name
                n = 2
                while key in fn_over:
                    key = f"{name}#{n}"
                    n += 1
                fn_over[key] = length
            i += 1

        if file_over or fn_over:
            entry: dict[str, int] = {}
            if file_over:
                entry["__file__"] = file_over
            entry.update(fn_over)
            findings[rel] = entry
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update", action="store_true", help="Write current offenders to baseline")
    args = parser.parse_args()

    findings = measure_rust_files()
    if args.update:
        BASELINE.write_text(json.dumps(findings, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Updated {BASELINE.relative_to(ROOT)} ({len(findings)} files with baseline entries)")
        return 0

    if not BASELINE.is_file():
        print(f"ERROR: missing {BASELINE.relative_to(ROOT)}; run with --update", file=sys.stderr)
        return 1

    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    errors = []
    for rel, metrics in findings.items():
        base_metrics = baseline.get(rel, {})
        for key, val in metrics.items():
            if key not in base_metrics:
                errors.append(f"{rel}: new complexity offender {key}={val}")
            elif val > base_metrics[key]:
                errors.append(f"{rel}: {key} grew from {base_metrics[key]} to {val}")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"complexity-check: OK (0 regressions against {BASELINE.relative_to(ROOT)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

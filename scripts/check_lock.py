#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Enforce non-increasing third-party package count in Cargo.lock (AGENTS.md §11.4)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "supply-chain" / "dependency-baseline.json"
LOCKFILE = ROOT / "Cargo.lock"
PKG_RE = re.compile(r'(?ms)^\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"(?:\nsource = "([^"]+)")?')


def third_party_packages() -> list[str]:
    """Return sorted `name@version` entries for external packages in Cargo.lock."""
    text = LOCKFILE.read_text(encoding="utf-8")
    pkgs = []
    for name, version, source in PKG_RE.findall(text):
        if source:
            pkgs.append(f"{name}@{version}")
    return sorted(set(pkgs))


def bindgen_syn_errors(text: str) -> list[str]:
    """bindgen 0.73 accepts syn 2 or 3, but its prettyplease 0.2 only
    speaks syn 2 (wit-bindgen pins prettyplease to 0.2, so 0.3 is not an
    option). A `cargo update` that moves bindgen to syn 3 breaks the
    `fips` build with E0277; catch it here, before the long fips job.
    """
    errors = []
    for block in text.split("[[package]]"):
        if '\nname = "bindgen"\n' in block and '"syn 3.' in block:
            version = re.search(r'\nversion = "([^"]+)"', block)
            errors.append(
                f"bindgen {version.group(1) if version else '?'} resolves to syn 3; "
                "point its `syn` dependency at the syn 2 entry in Cargo.lock "
                "(see docs/IMPLEMENTATION-PLAN.md, F21)"
            )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update", action="store_true", help="Write current packages to baseline")
    args = parser.parse_args()

    pkgs = third_party_packages()
    if args.update:
        BASELINE.write_text(
            json.dumps({"third_party_count": len(pkgs), "packages": pkgs}, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"Updated {BASELINE.relative_to(ROOT)} ({len(pkgs)} third-party packages)")
        return 0

    if not BASELINE.is_file():
        print(f"ERROR: missing {BASELINE.relative_to(ROOT)}; run with --update", file=sys.stderr)
        return 1

    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    max_count = int(baseline["third_party_count"])
    allowed = set(baseline.get("packages", []))
    added = sorted(set(pkgs) - allowed)
    if len(pkgs) > max_count:
        print(
            f"ERROR: Cargo.lock has {len(pkgs)} third-party packages (baseline max {max_count}). "
            f"New packages: {added}",
            file=sys.stderr,
        )
        return 1

    syn_errors = bindgen_syn_errors(LOCKFILE.read_text(encoding="utf-8"))
    if syn_errors:
        for err in syn_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"lock-check: OK ({len(pkgs)}/{max_count} third-party packages, bindgen on syn 2)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

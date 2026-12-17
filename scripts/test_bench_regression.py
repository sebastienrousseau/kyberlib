#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Regression tests for scripts/bench_regression.py on fake criterion output."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bench_regression


def bench(root: Path, name: str, change: float | None) -> None:
    """One criterion benchmark; `change` None means no baseline to compare."""
    d = root / name.replace("/", "_")
    (d / "new").mkdir(parents=True)
    (d / "new" / "benchmark.json").write_text(json.dumps({"full_id": name}))
    if change is not None:
        (d / "change").mkdir()
        mean = {"point_estimate": change, "confidence_interval": {"lower_bound": change - 0.01}}
        (d / "change" / "estimates.json").write_text(json.dumps({"mean": mean}))


def age(root: Path, name: str, seconds: int) -> None:
    """Make one benchmark's files look `seconds` old: a result left by an
    earlier run."""
    for f in (root / name.replace("/", "_")).rglob("*.json"):
        st = f.stat()
        os.utime(f, (st.st_atime - seconds, st.st_mtime - seconds))


def run(root: Path, *extra: str) -> tuple[int, str]:
    out = io.StringIO()
    sys.argv = ["bench_regression.py", "--criterion-dir", str(root), *extra]
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        rc = bench_regression.main()
    return rc, out.getvalue()


def main() -> int:
    failures = []

    def check(label: str, ok: bool, detail: str) -> None:
        print(f"{'ok  ' if ok else 'FAIL'} {label}")
        if not ok:
            failures.append(f"{label}: {detail}")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        bench(root, "typed/DecapKey::decapsulate", 0.01)
        bench(root, "kem/ML-KEM-512/keygen", None)
        rc, out = run(root)
        check("a new benchmark passes", rc == 0, out)
        check("a new benchmark is listed", "new  kem/ML-KEM-512/keygen" in out, out)
        check("the summary counts it", "1 new without a baseline" in out, out)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        bench(root, "legacy/keypair", 0.08)
        rc, out = run(root)
        check("a slowdown over 5% fails", rc == 1 and "FAIL" in out, out)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        bench(root, "kem/ML-KEM-512/keygen", None)
        rc, out = run(root)
        check("no comparison at all fails", rc == 1, out)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        bench(root, "compare/ML-KEM-768/keygen", 0.09)
        bench(root, "compare/ML-KEM-768/decaps", None)
        age(root, "compare/ML-KEM-768/keygen", 3600)
        age(root, "compare/ML-KEM-768/decaps", 3600)
        stamp = root / "bench-compare.stamp"
        stamp.touch()
        bench(root, "legacy/keypair", 0.01)
        rc, out = run(root, "--since", str(stamp))
        check("an earlier run's slowdown is ignored", rc == 0, out)
        check("an earlier run's result is not counted", "(1 benchmarks within" in out, out)
        check("an earlier run's new benchmark is not listed", "compare/" not in out, out)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        stamp = root / "bench-compare.stamp"
        stamp.touch()
        bench(root, "legacy/keypair", 0.08)
        rc, out = run(root, "--since", str(stamp))
        check("this run's slowdown still fails with --since", rc == 1 and "FAIL" in out, out)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        bench(root, "legacy/keypair", 0.01)
        age(root, "legacy/keypair", 3600)
        stamp = root / "bench-compare.stamp"
        stamp.touch()
        rc, out = run(root, "--since", str(stamp))
        check("only earlier results fails", rc == 1, out)

    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("test_bench_regression: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())

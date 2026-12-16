#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Measure KeyGen, Encaps and Decaps for the white paper.

Runs benches/compare.rs, which times kyberlib and RustCrypto's `ml-kem`
in one run on the same machine, and writes each median with its 95%
interval, the machine, its SIMD flags, the compilers and the commit, to
paper/data/bench.json, which scripts/paper_facts.py turns into the
paper's benchmark table. Timings depend on the machine, so this is run
by hand (`make paper-bench`) and the result committed; CI does not
rerun it. Pass extra arguments through to criterion, e.g.
`--measurement-time 10`.

On a hybrid CPU (here, Zen 5 cores at 5.2 GHz beside Zen 5c cores at
3.3 GHz) the scheduler moves the benchmark between core types and
blocks of rows come out about 1.5 times slower. So the benchmark is
built on all cores, then measured pinned to one of the fastest cores
(Linux only), and bench.json records which.
"""

import json
import os
import platform
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "paper/data/bench.json"
SETS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
OPS = ("keygen", "encaps", "decaps")
IMPLS = ("kyberlib", "ml-kem")


def run(*cmd: str) -> str:
    return subprocess.run(
        cmd, cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.strip()


def cpu_model() -> str:
    for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("model name"):
            return line.split(":", 1)[1].strip()
    return platform.processor() or platform.machine()


def cpu_flags() -> list[str]:
    """The x86 SIMD extensions `ml-kem` can select at run time."""
    text = Path("/proc/cpuinfo").read_text(encoding="utf-8")
    flags = next(
        (
            ln.split(":", 1)[1].split()
            for ln in text.splitlines()
            if ln.startswith("flags")
        ),
        [],
    )
    return [f for f in ("avx2", "avx512f") if f in flags]


def lock_version(name: str) -> str:
    """The version Cargo.lock resolves for `name`."""
    blocks = (ROOT / "Cargo.lock").read_text(encoding="utf-8").split("[[package]]")
    for block in blocks:
        if f'\nname = "{name}"\n' in block:
            return block.split('version = "', 1)[1].split('"', 1)[0]
    raise SystemExit(f"paper-bench: {name} not in Cargo.lock")


def fastest_cpu() -> int | None:
    """One of the allowed CPUs with the highest maximum frequency."""
    if not hasattr(os, "sched_getaffinity"):
        return None
    sysfs = Path("/sys/devices/system/cpu")
    freqs = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        f = sysfs / f"cpu{cpu}/cpufreq/cpuinfo_max_freq"
        if f.exists():
            freqs[cpu] = int(f.read_text(encoding="utf-8"))
    if not freqs:
        return None
    top = max(freqs.values())
    return max(c for c, v in freqs.items() if v == top)  # avoid cpu0 (IRQs)


def pinned_label(cpu: int | None) -> str:
    if cpu is None:
        return "not pinned"
    f = Path(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq/cpuinfo_max_freq")
    return f"cpu{cpu} ({int(f.read_text(encoding='utf-8')) / 1e6:.2f} GHz max)"


def is_dirty() -> bool:
    """Tracked changes other than this script's own output."""
    out = run(
        "git",
        "status",
        "--porcelain",
        "--untracked-files=no",
        "--",
        ".",
        ":(exclude)paper/data/bench.json",
    )
    return bool(out)


# Everything the timings depend on in this repository: both crates'
# sources, the manifests, the lock file and the harness. Each is
# recorded by its git object id, and the paper says whether all still
# match the commit the PDF is built from (scripts/paper_facts.py).
SOURCES = (
    "crates/kyberlib/src",
    "crates/kyberlib-simd/src",
    "crates/kyberlib/Cargo.toml",
    "crates/kyberlib-simd/Cargo.toml",
    "crates/kyberlib/benches/compare.rs",
    "Cargo.toml",
    "Cargo.lock",
)


def median_us(set_name: str, impl: str, op: str) -> dict:
    path = ROOT / f"target/criterion/compare_{set_name}_{impl}/{op}/new/estimates.json"
    med = json.loads(path.read_text(encoding="utf-8"))["median"]
    ci = med["confidence_interval"]
    return {
        "median": round(med["point_estimate"] / 1000, 2),
        "ci95": [
            round(ci["lower_bound"] / 1000, 2),
            round(ci["upper_bound"] / 1000, 2),
        ],
    }


def main(extra: list[str]) -> int:
    dirty = is_dirty()
    bench = ["cargo", "bench", "--locked", "-p", "kyberlib", "--bench", "compare"]
    subprocess.run([*bench, "--no-run"], cwd=ROOT, check=True)
    cpu = fastest_cpu()
    if cpu is not None:
        os.sched_setaffinity(0, {cpu})
    subprocess.run([*bench, "--", "compare/", *extra], cwd=ROOT, check=True)
    result = {
        "date": date.today().isoformat(),
        "commit": run("git", "rev-parse", "--short=12", "HEAD"),
        "sources": {p: run("git", "rev-parse", f"HEAD:{p}") for p in SOURCES},
        "dirty": dirty,
        "cpu": cpu_model(),
        "cpu_simd": cpu_flags(),
        "pinned_cpu": pinned_label(cpu),
        "arch": platform.machine(),
        "os": f"{platform.system()} {platform.release()}",
        "rustc": run("rustc", "--version"),
        "profile": "bench (release, criterion median, 95% interval)",
        "kyberlib": lock_version("kyberlib"),
        "ml_kem": lock_version("ml-kem"),
        "ml_kem_features": "default (alloc: the key caches the matrix)",
        "us": {
            s: {i: {op: median_us(s, i, op) for op in OPS} for i in IMPLS} for s in SETS
        },
    }
    OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"paper-bench: wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

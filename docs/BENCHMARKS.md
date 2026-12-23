# Benchmarks

> Last Updated: 2026-12-16

Headline criterion numbers for `kyberlib`'s ML-KEM-768 surface, the
release regression check, and how to reproduce them.

## Reference host

Release numbers come from one laptop, pinned to one core, so that each
release compares like with like. They are not a peak-performance claim:
cores 4 (to 0.0.25) and 6 (from 0.0.26, the core the dudect runs use)
are compact Zen 5c cores (3.29 GHz maximum), and a Zen 5 core of the
same chip runs at up to 5.16 GHz. Each regression check measures the
baseline and the candidate on the same core in one session.

| Property | Value |
|---|---|
| CPU | AMD Ryzen AI 9 HX 370 w/ Radeon 890M, core 6 (Zen 5c) via `taskset -c 6`; core 4 to 0.0.25 |
| Memory | 16 GiB |
| OS | Linux 7.3.8-1-cachyos, `performance` governor, boost on |
| Toolchain | `rustc 1.100.1 (20ddd0171 2026-11-25)` |
| Backend | default features plus `benchmarking`: from 0.0.26 the `kyberlib-simd` kernels (AVX2, AVX-512 on this CPU) |
| Window | full criterion windows (100 samples), `--noplot` |

## ML-KEM-768, `0.0.26` (2026-12-16)

Criterion mean in microseconds per operation (centre of the 95%
confidence interval), measured on core 6 (also a Zen 5c core, 3.29 GHz
maximum) at `11fdf9d`, with the default features: the `kyberlib-simd`
AVX2 and AVX-512 kernels and the typed keys' cache. Lower is better.

| Operation | Legacy free functions | Typed `KemCore` |
|---|---:|---:|
| Key generation | 24.90 µs | 10.59 µs |
| Encapsulation | 16.86 µs | 3.10 µs |
| Decapsulation, valid ciphertext | 18.19 µs | 7.29 µs |
| Decapsulation, tampered ciphertext | 18.11 µs | — |
| Full handshake (generate, encapsulate, decapsulate) | — | 21.07 µs (102.84 MiB/s, about 47,460 per second) |

The typed keys keep the expanded matrix and `H(ek)` (`key-cache`), so
encapsulation and decapsulation skip the work the legacy functions
redo on every call. Legacy key generation has a wide interval (23.68
to 26.68 µs); every other interval is within 0.3% of its mean.

Valid and tampered decapsulation differ by 0.09 µs (0.5%) here, with
intervals that do not overlap. Criterion times the two in separate
runs, so this is not a timing-leak test: dudect, which interleaves the
two classes, finds no difference (see
[Constant-time analysis](#constant-time-analysis)).

The same run times each parameter set through the typed API
(`kem/<set>/<operation>`):

| Set | Key generation | Encapsulation | Decapsulation |
|---|---:|---:|---:|
| ML-KEM-512 | 6.64 µs | 3.05 µs | 5.96 µs |
| ML-KEM-768 | 10.46 µs | 3.08 µs | 7.47 µs |
| ML-KEM-1024 | 14.24 µs | 3.94 µs | 9.72 µs |

ML-KEM-768 decapsulation has a wide interval here (7.29 to 7.74 µs);
the `typed/DecapKey::decapsulate` row above measures the same call.

## Release regression check, `v0.0.25` to `0.0.26`

`v0.0.25` (tag) was benchmarked and saved as a baseline, then
`feat/v0.0.26-lean-proofs` at `11fdf9d` was compared with it on the
same core, with the 1-minute load below 1:
`taskset -c 6 cargo bench --locked -p kyberlib --features benchmarking
--bench api -- --baseline-lenient v0.0.25 --noplot`, then
`scripts/bench_regression.py`: **OK, 8 benchmarks within 5.0%** (all
faster), and 9 new benchmarks (`kem/*`) with no `v0.0.25` baseline.

| Operation | `0.0.26` | Change vs `v0.0.25` |
|---|---:|---:|
| `legacy/keypair` | 24.90 µs | -28.67% |
| `legacy/encapsulate` | 16.86 µs | -49.99% |
| `legacy/decapsulate/valid` | 18.19 µs | -53.79% |
| `legacy/decapsulate/invalid` | 18.11 µs | -54.03% |
| `typed/MlKem768::generate` | 10.59 µs | -70.16% |
| `typed/EncapKey::encapsulate` | 3.10 µs | -91.35% |
| `typed/DecapKey::decapsulate` | 7.29 µs | -81.38% |
| `handshake/MlKem768/full` | 21.07 µs | -82.00% |

The change is criterion's estimate of the change in mean. On the
same core, `v0.0.25` took 39.15 µs for `typed/DecapKey::decapsulate`
and 117.31 µs for the handshake. The first attempt, `make bench-compare` with `--baseline`, stopped at the first
`kem/*` benchmark, which has no baseline; `bench-compare` now passes
`--baseline-lenient`, and the gate lists benchmarks it could not
compare.

## Baseline `v0.0.26` (2026-12-17)

The `v0.0.26` tag (`a1d289d`) was benchmarked on the reference host and
saved as criterion baseline `v0.0.26`, pinned to core 6 with the
1-minute load at 0.34:
`taskset -c 6 cargo bench --locked -p kyberlib --features benchmarking
--bench api -- --save-baseline v0.0.26 --noplot` (rustc 1.100.1). All
17 `api` benchmarks have a baseline, including the 9 `kem/*` ones that
had none in `v0.0.25`, so `make bench-compare` for 0.0.27 compares every
benchmark. Medians: handshake 21.12 µs, typed ML-KEM-768 generate
10.48 µs, encapsulate 3.10 µs, decapsulate 7.30 µs.

## Release regression check, `v0.0.26` to `0.0.27` (2026-12-17)

Run on the reference host at `3edf84b` (the 0.0.27 version bump), pinned
to core 6, `performance` governor, 1-minute load 2.05 at the start
(14:56Z):
`taskset -c 6 cargo bench --locked -p kyberlib --features benchmarking
--bench api -- --baseline-lenient v0.0.26 --noplot`. All 17 `api`
benchmarks are within the 5% gate. The library code did not change, so
every delta is noise: criterion flagged `kem/ML-KEM-1024/encaps` (+1.36%)
and `legacy/decapsulate/valid` (-1.36%) as changes, both far inside the
gate. The 0.0.27 medians are from the `--save-baseline v0.0.27` run that
followed on the same commit and core (15:00Z to 15:02Z).

| Benchmark | Mean change [95% CI] | `v0.0.26` median | `v0.0.27` median |
| --- | ---: | ---: | ---: |
| `kem/ML-KEM-512/keygen` | +1.98% [-0.13, +4.63] | 6.632 µs | 6.645 µs |
| `kem/ML-KEM-512/encaps` | -0.88% [-1.06, -0.67] | 3.041 µs | 2.986 µs |
| `kem/ML-KEM-512/decaps` | -0.77% [-0.92, -0.62] | 6.037 µs | 5.917 µs |
| `kem/ML-KEM-768/keygen` | -0.05% [-0.19, +0.09] | 10.394 µs | 10.403 µs |
| `kem/ML-KEM-768/encaps` | -0.32% [-0.48, -0.15] | 3.083 µs | 3.074 µs |
| `kem/ML-KEM-768/decaps` | -0.02% [-0.16, +0.12] | 7.309 µs | 7.198 µs |
| `kem/ML-KEM-1024/keygen` | -0.20% [-0.29, -0.11] | 14.192 µs | 14.188 µs |
| `kem/ML-KEM-1024/encaps` | +1.36% [+1.31, +1.41] | 3.943 µs | 3.992 µs |
| `kem/ML-KEM-1024/decaps` | -0.91% [-1.07, -0.75] | 9.607 µs | 9.397 µs |
| `legacy/keypair` | -0.15% [-0.32, +0.01] | 23.147 µs | 23.204 µs |
| `legacy/encapsulate` | +0.61% [+0.46, +0.76] | 16.772 µs | 17.313 µs |
| `legacy/decapsulate/valid` | -1.36% [-1.55, -1.16] | 18.555 µs | 18.212 µs |
| `legacy/decapsulate/invalid` | -0.92% [-1.31, -0.44] | 18.562 µs | 18.247 µs |
| `typed/MlKem768::generate` | -0.05% [-0.19, +0.16] | 10.478 µs | 10.484 µs |
| `typed/EncapKey::encapsulate` | +0.10% [-0.00, +0.19] | 3.102 µs | 3.093 µs |
| `typed/DecapKey::decapsulate` | +0.15% [-0.03, +0.34] | 7.297 µs | 7.200 µs |
| `handshake/MlKem768/full` | +0.01% [-0.13, +0.20] | 21.115 µs | 21.014 µs |

`scripts/bench_regression.py` reported 35 comparisons for this run: it
also read 18 `compare/*` results a paper benchmark had left in
`target/criterion`, which were not part of this check. From 0.0.28,
`make bench-compare` passes `--since`, so only the run's own results
count. The criterion baseline `v0.0.27` is saved on the reference host,
and `make bench-compare` compares against it.

## Against `ml-kem` 0.3.8 on Apple M1 Pro (aarch64 kernels)

`cargo bench -p kyberlib --bench compare -- --noplot` on an Apple M1
Pro (macOS 27.2.1, `rustc 1.100.0 (0ef1bc386 2026-11-09)`), not pinned
(macOS has no core pinning), on 2026-12-16, with the NEON and FEAT_SHA3
kernels of `kyberlib-simd`. Both crates use their default features, so
both keep the expanded matrix in the key. Criterion mean in
microseconds; a ratio under 1 means kyberlib is faster. The machine
had other load, so the absolute times are noisier than the reference
host's; the two crates ran in the same session.

| Set | Operation | kyberlib | ml-kem | Ratio |
|---|---|---:|---:|---:|
| ML-KEM-512 | Key generation | 6.03 | 6.03 | 1.00 |
| ML-KEM-512 | Encapsulation | 2.78 | 3.02 | 0.92 |
| ML-KEM-512 | Decapsulation | 4.61 | 4.87 | 0.95 |
| ML-KEM-768 | Key generation | 9.72 | 10.11 | 0.96 |
| ML-KEM-768 | Encapsulation | 3.21 | 3.98 | 0.81 |
| ML-KEM-768 | Decapsulation | 5.70 | 6.65 | 0.86 |
| ML-KEM-1024 | Key generation | 13.92 | 15.18 | 0.92 |
| ML-KEM-1024 | Encapsulation | 3.98 | 4.93 | 0.81 |
| ML-KEM-1024 | Decapsulation | 7.39 | 8.59 | 0.86 |

Before the aarch64 kernels the same benchmark gave ratios of 1.44 to
1.70. Key generation includes dropping the keys: kyberlib always wipes
the decapsulation key, which ml-kem does only with its `zeroize`
feature. The wipe of the 1,632-byte ML-KEM-512 key, one volatile store
per byte, was about 10% of kyberlib's key generation in a `sample`
profile on the same machine.

## Historical: `v0.0.7` on Apple M1 Pro

Before the reference host, the README quoted a `--quick` run of
`v0.0.7` on an Apple M1 Pro (macOS 26.5, rustc 1.95.0): key generation
22.91 µs, encapsulation 20.91 µs, decapsulation 19.93 µs, handshake
66.99 µs (typed API). Different CPU and method; do not compare these
with the tables above.

## Hot-loop primitives

Lower-level reference-backend numbers, gated behind the `hazmat`
feature. These exercise the FIPS 203 inner primitives directly
(without the FO transform). Useful for sanity-checking the const-
generic refactor (#130b) and the upstream Barrett-reduction
inheritance.

| Primitive | Mean | Notes |
|---|---|---|
| `ntt::ntt` | (see `make bench`) | NTT (256-coeff polynomial, Z_q[X]/(X^256+1)) |
| `cbd::cbd_eta2` | (see `make bench`) | Centred-binomial sampler at η = 2 |
| `reduce::barrett_reduce` | (see `make bench`) | The KyberSlash-clean modular reduction |
| `verify::verify` | (see `make bench`) | Constant-time byte comparison |

These primitives are exercised at every level of the KEM stack,
so the headline numbers above (above) implicitly cover them. The
inner-primitive board lives in
`crates/kyberlib/benches/api.rs::primitives_group` and refreshes on
every release.

## Constant-time analysis

dudect-bencher runs Welch's t-test on two timing distributions
(Reparaz, Balasch and Verbauwhede, eprint 2016/1123). The release gate
fails when `max |t|` reaches 4.5. Each release's full run (200k samples
per class) is committed under [`docs/audits/dudect/`](audits/dudect/);
the latest, [`0.0.27.md`](audits/dudect/0.0.27.md), passed with
`max |t|` 2.11 on a pinned laptop core with boost on. A rerun on an
isolated core with boost off is still owed before `v1.0.0`.

Quick check (5k samples per class):

```sh
cargo xtask dudect quick
```

Release-gate (200k samples per class, ~15–20 min per bench on
quiescent baremetal):

```sh
cargo xtask dudect full
```

The CI runners are too noisy for dudect — full runs happen on a
quiescent baremetal host before each release per the release
process (see [`docs/kyberlib/release-process.md`](kyberlib/release-process.md)).

## Reproducing locally

```sh
# Quick smoke run — one criterion window, no plots.
make bench-quick           # ≈ 2 minutes

# Release-gate — full criterion windows + HTML report.
make bench                 # ≈ 10 minutes
open target/criterion/report/index.html

# dudect constant-time check.
cargo xtask dudect quick
```

CI runners are too noisy for a per-PR timing gate, so CI only
compiles the benchmarks; the regression check runs on the reference
host at each release (release step 4).

## Comparison vs other Rust ML-KEM crates

The white paper times kyberlib against RustCrypto `ml-kem` 0.3.8 in
one run on a Zen 5 core of the reference host (`make paper-bench`,
`paper/data/bench.json`), and the Apple M1 Pro section above does the
same on aarch64. No other crate has been timed. A table
in earlier versions of this page gave approximate figures for other
crates from the `v0.0.7` era on an Apple M1 Pro; they were never
reproduced, so they are not repeated here.

`aws-lc-rs` (C with assembly) and `libcrux-ml-kem` (AVX2 and NEON)
have SIMD paths, and from 0.0.26 so does kyberlib, in `kyberlib-simd`
([ADR 0011](adr/0011-kyberlib-simd.md)); how they compare has not been
measured. [`docs/COMPARISON.md`](./COMPARISON.md) compares the crates
on everything else.

## Baseline `0.0.19` (2026-12-04)

Measured on `AMD Ryzen AI 9 HX 370 w/ Radeon 890M`, `Linux 7.3.6-3-cachyos`, `rustc 1.99.1 (58cf8f9c3 2026-10-13)` via `cargo bench --offline --locked -p kyberlib --features benchmarking --bench api -- --quick`:

| Operation | Mean |
| --- | ---: |
| `legacy/keypair` | `34.712 µs` |
| `legacy/encapsulate` | `33.525 µs` |
| `legacy/decapsulate/valid` | `39.628 µs` |
| `legacy/decapsulate/invalid` | `39.660 µs` |
| `typed/MlKem768::generate` | `35.704 µs` |
| `typed/EncapKey::encapsulate` | `36.156 µs` |
| `typed/DecapKey::decapsulate` | `39.380 µs` |
| `handshake/MlKem768/full` | `118.10 µs` (`18.346 MiB/s`) |

## Baseline `0.0.20` and the WP-K4 delta (2026-12-05)

Full criterion windows (not `--quick`), pinned to one core, on the
reference host for the regression gate:

- **Host:** `AMD Ryzen AI 9 HX 370 w/ Radeon 890M`, `Linux 7.3.6-3-cachyos`,
  `performance` governor, boost on, core 6 via `taskset -c 6`
- **Toolchain:** `rustc 1.99.1 (58cf8f9c3 2026-10-13)`
- **Command:** `taskset -c 6 cargo bench --locked -p kyberlib --features
  benchmarking --bench api -- --noplot`, run three times in a row:
  `v0.0.18` (tag `920a1a2`), then `feat/v0.0.20` at `ad5fe22`, then
  `v0.0.18` again to measure run-to-run noise

| Operation | `v0.0.18` mean (µs) | `0.0.20` mean (µs) | Change | `v0.0.18` rerun (noise) |
| --- | ---: | ---: | ---: | ---: |
| `legacy/keypair` | `34.065` | `33.983` | -0.24% | -0.14% |
| `legacy/encapsulate` | `33.365` | `33.182` | -0.55% | -0.09% |
| `legacy/decapsulate/valid` | `39.070` | `39.103` | +0.08% | +0.10% |
| `legacy/decapsulate/invalid` | `39.115` | `39.045` | -0.18% | +0.01% |
| `typed/MlKem768::generate` | `35.935` | `36.107` | +0.48% | -0.19% |
| `typed/EncapKey::encapsulate` | `35.574` | `35.597` | +0.06% | +0.45% |
| `typed/DecapKey::decapsulate` | `39.098` | `39.084` | -0.04% | +0.28% |
| `handshake/MlKem768/full` | `116.977` | `116.950` | -0.02% | +0.10% |

**WP-K4 result:** the `core::hint::black_box` value barriers (and the
WP-K14 constant-time equality, which no benchmark here exercises) cost
nothing measurable. Every change is within ±0.55%, the same size as
the ±0.45% run-to-run noise.

The regression gate (`make bench-compare`, `scripts/bench_regression.py`)
fails a release when an operation is more than 5% slower and the whole
95% confidence interval is a slowdown. That is roughly ten times this
host's noise. Release step 4 in
[`kyberlib/release-process.md`](kyberlib/release-process.md) runs it.

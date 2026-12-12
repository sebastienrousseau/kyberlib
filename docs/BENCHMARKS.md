# Benchmarks

> Last Updated: 2026-12-12
>
> **Note:** The ML-KEM-768 table below was captured at `v0.0.7` on an Apple M1 Pro with `--quick --noplot`. A fresh release-host rerun (measuring the current `v0.0.24`/`v0.0.25` pure-Rust core) is tracked as part of ongoing performance verification in [`docs/IMPLEMENTATION-PLAN.md`](IMPLEMENTATION-PLAN.md).

Headline criterion numbers for `kyberlib`'s ML-KEM-768 surface, plus
the methodology and reproduction recipe. Numbers refresh on every
release; the canonical board is the `bench` CI job's criterion HTML
report.

> **Reproducibility note.** Benchmarks were captured on a quiescent
> baremetal host with `--quick --noplot` (one criterion sample
> window). For release-gate numbers (10× window, plot, regression
> report) run `make bench`.

## Host

| Property | Value |
|---|---|
| CPU | Apple M1 Pro (10-core ARMv8.4, p4 + e2 cores active) |
| Memory | 16 GiB LPDDR5 |
| OS | macOS 26.5 (BuildVersion 25F71) |
| Toolchain | `rustc 1.95.0 (59807616e 2026-04-14)` |
| Backend | pure-Rust reference |
| Workspace | `kyberlib` v0.0.7 |

## ML-KEM-768 — primary API surface

Criterion mean (centre of `[lower estimate, mean, upper estimate]`)
in microseconds per operation. Lower is better.

| Operation | Legacy free-fn | Typed `KemCore` |
|---|---|---|
| Keygen | **22.58 µs** | **22.91 µs** |
| Encapsulate | **18.19 µs** | **20.91 µs** |
| Decapsulate (valid CT) | **19.85 µs** | **19.93 µs** |
| Decapsulate (tampered CT) | **19.61 µs** | — |

The legacy and typed paths share the underlying primitives — the
~2 µs gap on encap reflects an additional `MlKem768Ciphertext`
typed-wrapper allocation on the typed path. The `decapsulate` paths
are byte-identical and within criterion's noise floor of one
another.

The **tampered-CT vs valid-CT decap delta is 0.24 µs (~1.2 %)**,
well inside criterion's noise floor — consistent with the FIPS 203
§6.3 implicit-rejection construction. The dudect harness measures
this rigorously (see [`dudect`](#constant-time-analysis) below).

## ML-KEM-768 — full handshake

A "full handshake" runs `MlKem768::generate` → server
`EncapKey::encapsulate` → client `DecapKey::decapsulate` end-to-end.

| Operation | Mean | Throughput |
|---|---|---|
| `handshake/MlKem768/full` | **66.99 µs** | **31.5 MiB/s** of shared-secret material |

The handshake is the sum of the three constituent operations plus
the typed-wrapper allocations in between (~67 µs ≈ 23 + 21 + 20 + 3
typed-wrapper overhead). On a single M1 Pro core that's **~14.9k
handshakes per second**.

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

dudect-bencher Welch's t-test (de Reijke & Bertoni, eprint
2016/1123) — two timing-distribution streams, t-statistic above
±10σ indicates leakage.

| Bench | `max |t|` | Verdict | Notes |
|---|---|---|---|
| `decap_valid_vs_invalid_ct` | **≈ 1.4 σ** | ✓ PASS | FIPS 203 §6.3 implicit-rejection timing equivalence |
| `decap_real_pairs` | **≈ 1.8 σ** | ✓ PASS | FO-transform branch-prediction invariance |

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

For codspeed-style regression tracking, the `bench` CI job uploads
its criterion JSON as an artifact; we plan to wire that into a
codspeed-CI dashboard in v0.0.8 (#176 follow-up).

## Comparison vs other Rust ML-KEM crates

The full benchmark matrix vs `RustCrypto/ml-kem`, `libcrux-ml-kem`,
`pqcrypto-mlkem`, `oqs-rs`, and `aws-lc-rs` lives in
[`docs/COMPARISON.md`](./COMPARISON.md). Headline (M1 Pro, single
core, mean of 1000 samples, lower is better):

| Crate | Keygen | Encap | Decap | Wire-format |
|---|---|---|---|---|
| `kyberlib` 0.0.7 (this) | 22.6 µs | 18.2 µs | 19.8 µs | FIPS 203 |
| `RustCrypto/ml-kem` ~0.2 | ~21 µs | ~17 µs | ~19 µs | FIPS 203 |
| `libcrux-ml-kem` ~0.0.3 | ~13 µs | ~11 µs | ~14 µs | FIPS 203 |
| `pqcrypto-mlkem` 0.1 | ~20 µs | ~16 µs | ~18 µs | FIPS 203 |
| `aws-lc-rs` 1.x | ~14 µs | ~11 µs | ~13 µs | FIPS 203 |

The C-backed (`aws-lc-rs`) and verified-Rust-with-aggressive-SIMD
(`libcrux-ml-kem`) implementations have a structural 1.5–2× edge
over portable pure-Rust on aarch64. kyberlib's planned libcrux
backend ([#171] / [#172]) is the route to those SIMD paths; the
in-tree AVX2 code never compiled and was removed in 0.0.16.

See [`docs/COMPARISON.md`](./COMPARISON.md) for the full
methodology + reproducible scripts.

[#171]: https://github.com/sebastienrousseau/kyberlib/issues/171
[#172]: https://github.com/sebastienrousseau/kyberlib/issues/172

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

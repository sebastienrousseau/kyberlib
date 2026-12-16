# Benchmarks

> Last Updated: 2026-12-16

Headline criterion numbers for `kyberlib`'s ML-KEM-768 surface, the
release regression check, and how to reproduce them.

## Reference host

Release numbers come from one laptop, pinned to one core, so that each
release compares like with like. They are not a peak-performance claim:
core 4 is one of the HX 370's compact Zen 5c cores (3.29 GHz maximum),
and a Zen 5 core of the same chip runs at up to 5.16 GHz.

| Property | Value |
|---|---|
| CPU | AMD Ryzen AI 9 HX 370 w/ Radeon 890M, core 4 (Zen 5c) via `taskset -c 4` |
| Memory | 16 GiB |
| OS | Linux 7.3.8-1-cachyos, `performance` governor, boost on |
| Toolchain | `rustc 1.100.1 (20ddd0171 2026-11-25)` |
| Backend | pure Rust (default features plus `benchmarking`) |
| Window | full criterion windows (100 samples), `--noplot` |

## ML-KEM-768, `0.0.25` (2026-12-12)

Criterion mean in microseconds per operation (centre of the 95%
confidence interval). Lower is better.

| Operation | Legacy free functions | Typed `KemCore` |
|---|---:|---:|
| Key generation | 34.32 µs | 35.69 µs |
| Encapsulation | 33.39 µs | 35.77 µs |
| Decapsulation, valid ciphertext | 39.21 µs | 39.41 µs |
| Decapsulation, tampered ciphertext | 39.19 µs | — |
| Full handshake (generate, encapsulate, decapsulate) | — | 116.92 µs (18.53 MiB/s, about 8,550 per second) |

Valid and tampered decapsulation differ by 0.02 µs (0.05%), as FIPS 203
§6.3 implicit rejection requires; dudect measures this properly (see
[Constant-time analysis](#constant-time-analysis)).

## Release regression check, `v0.0.24` to `0.0.25`

`v0.0.24` (tag) was benchmarked and saved as a baseline, then
`feat/v0.0.25` was compared with it on the same core:
`taskset -c 4 make bench-compare BENCH_BASELINE=v0.0.24`.
`scripts/bench_regression.py`: **OK, 8 benchmarks within 5.0%.**

| Operation | Change vs `v0.0.24` |
|---|---:|
| `legacy/keypair` | -0.61% |
| `legacy/encapsulate` | +0.70% |
| `legacy/decapsulate/valid` | -0.18% |
| `legacy/decapsulate/invalid` | -0.07% |
| `typed/MlKem768::generate` | -0.57% |
| `typed/EncapKey::encapsulate` | -1.48% |
| `typed/DecapKey::decapsulate` | +0.14% |
| `handshake/MlKem768/full` | -1.16% |

0.0.25 adds the strict `try_decapsulate` path, which these benchmarks
do not call; the ordinary paths are unchanged within noise.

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
the latest, [`0.0.25.md`](audits/dudect/0.0.25.md), passed with
`max |t|` 2.70 on a pinned laptop core with boost on. A rerun on an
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

No cross-crate benchmark has been run on the reference host. A table
in earlier versions of this page gave approximate figures for other
crates from the `v0.0.7` era on an Apple M1 Pro; they were never
reproduced, so they are not repeated here.

What is known: `aws-lc-rs` (C with assembly) and `libcrux-ml-kem`
(AVX2 and NEON) have SIMD paths and portable pure Rust does not, so
both should be faster than kyberlib on hosts with those instruction
sets. kyberlib's route to SIMD is the libcrux backend ([#171] /
[#172], deferred until 2027-03-01); the in-tree AVX2 code never
compiled and was removed in 0.0.16. [`docs/COMPARISON.md`](./COMPARISON.md)
compares the crates on everything except speed.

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

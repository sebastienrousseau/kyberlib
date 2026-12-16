<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Roadmap

> Last Updated: 2026-12-16 · Covers 2027 · Detail and evidence:
> [`IMPLEMENTATION-PLAN.md`](IMPLEMENTATION-PLAN.md)

kyberlib is a pure-Rust FIPS 203 ML-KEM library. Over the next year
the work goes into trust in what exists, not into more algorithms.
This page says what we intend to do and what we will not do; the
implementation plan holds the evidence, the dates and the state of
each item.

## What we intend to do

| When | What | Done when |
| --- | --- | --- |
| Next release (`0.0.26`) | SIMD kernels for x86_64 (AVX2, AVX-512) and aarch64 (NEON, FEAT_SHA3) in `kyberlib-simd`, the only crate with `unsafe` code ([ADR 0011](adr/0011-kyberlib-simd.md)); the Lean 4 extraction of the scalar code | Tagged and published, with the usual signed evidence ([`VERIFYING.md`](VERIFYING.md)) |
| January 2027 | Four weeks of nightly fuzzing with no failure | Item 4 of the [v1.0 checklist](RELEASE-1.0-CHECKLIST.md) is met (from 2027-01-02) |
| 2027 | A third-party security audit ([#280](https://github.com/sebastienrousseau/kyberlib/issues/280), [RFP](audits/RFP-v1.0.md)) | The report is published under `docs/audits/` and every finding is fixed and re-verified |
| After the audit | Publish `kyberlib-hybrid` (X25519MLKEM768 and the other TLS groups, X-Wing) and `kyberlib-pkcs8` to crates.io | Both crates are on crates.io |
| After the audit | A rustls `CryptoProvider` exposing X25519MLKEM768 from kyberlib | It works in a rustls client and server test |
| 2027-03-01 | Recheck the `libcrux-ml-kem` verified backend once the eprint 2026/192 fixes land ([#171](https://github.com/sebastienrousseau/kyberlib/issues/171)) | A decision recorded in the plan |
| Through 2027 | Machine-checked proofs in Lean 4 of the scalar code against a FIPS 203 specification (plan items P3.2 to P3.9) | Each theorem builds with no `sorry`, as the plan states per item |
| When every item is met | `v1.0.0`, the first release with a frozen public API | Every item of the [v1.0 checklist](RELEASE-1.0-CHECKLIST.md) is met and stays met for a month |

Releases keep the `0.0.x` cadence until then; each one is signed and
carries the evidence in [`VERIFYING.md`](VERIFYING.md).

## What we will not do

- **A second algorithm (ML-DSA, others) before the audit.** It would
  double the audit and evidence burden before the first is audited.
- **An assembly backend in the core crate.** The old AVX2 backend was
  removed ([ADR 0009](adr/0009-remove-avx2-backend.md)); `crates/kyberlib`
  stays `#![forbid(unsafe_code)]`, and SIMD code lives in
  `kyberlib-simd` behind a safe API.
- **`kyberlib-cose`** (decision D5, [#169](https://github.com/sebastienrousseau/kyberlib/issues/169)).
- **A CMVP submission for the pure-Rust code**
  ([ADR 0007](adr/0007-no-cmvp-submission.md)): certified use goes
  through the `fips` feature and the AWS-LC FIPS module.
- **Our own random number generator.** Callers bring a CSPRNG.

## How to influence it

Open an issue to propose a change to this roadmap, or comment on
[#280](https://github.com/sebastienrousseau/kyberlib/issues/280) about
the audit. Security reports go through
[`SECURITY.md`](../SECURITY.md), never an issue.

<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Capability, Evidence, and Audit Readiness

> Last Updated: 2026-12-12 · Implementation plan: [`docs/IMPLEMENTATION-PLAN.md`](../IMPLEMENTATION-PLAN.md) · Baseline: `v0.0.24` (`83fa86c`) + `feat/v0.0.25`

This table is the **single authoritative summary** of `kyberlib`'s capabilities, current verification evidence, and known limitations. Status uses ✅ (verified in CI / release), 🟡 (partial / caveat / gated), or ❌ (not yet done).

## Authoritative Capability & Evidence Matrix

| Area | Status | Evidence & Exact Scope | Limitations / Notes |
|------|:------:|------------------------|---------------------|
| **Standard ML-KEM support** | ✅ | Pure-Rust FIPS 203 **ML-KEM-512, -768, and -1024** (`crates/kyberlib`, `#![forbid(unsafe_code)]`) for `std` and `no_std` + `alloc`. The WebAssembly wrapper (`kyberlib-wasm`) exposes **ML-KEM-768**. | Parameter sets are types (`MlKem512`, `MlKem768`, `MlKem1024`) in the Rust core. |
| **Conformance testing** | ✅ | **180/180** NIST ACVP vectors (`make acvp`, required CI check `NIST ACVP vectors`); Wycheproof ML-KEM vectors; C2SP CCTV (`strcmp` + 2,595 `modulus` keys); Go `crypto/mlkem` 10,000 accumulated vectors (`test_extra_vectors`, `test_cctv`). | Under `cfg(miri)`, bulk vector suites run a fixed sample so weekly Miri fits its 240-min limit. |
| **Side-channel testing** | 🟡 | Full `dudect` reports committed per release from `0.0.20` on (`0.0.24`: `max \|t\|` 2.98, [`docs/audits/dudect/0.0.24.md`](dudect/0.0.24.md)); required `CT assembly check` (x86_64/aarch64), `CT Valgrind check`, and `kyberslash-guard.sh` (ADR 0003). | Laptop core with boost on; isolated-core rerun with boost off still required before `v1.0.0`. |
| **Independent audit** | ❌ | **Not yet commissioned.** RFP ready in [`RFP-v1.0.md`](RFP-v1.0.md); tracked in [`#280`](https://github.com/sebastienrousseau/kyberlib/issues/280). | Gates `v1.0.0` and publication of `kyberlib-hybrid` and `kyberlib-pkcs8` (D2). |
| **FIPS backend (`fips`)** | 🟡 | Optional `aws-lc-rs` backend routes typed `generate`, `encapsulate`, and `decapsulate` into AWS-LC. Strict non-falling-back `try_decapsulate` on every typed decapsulation key and `kyberlib::fips::try_decapsulate::<P>` on raw bytes, added on `feat/v0.0.25` (see [`docs/FIPS.md`](../FIPS.md)). | Legacy `api`, `generate_from_seed`, `kex`, and `hazmat` stay pure Rust. Ordinary typed `decapsulate()` falls back to pure Rust on any `aws-lc-rs` error (key import rejection, operational decapsulation failure, or unexpected output length). |
| **Companion crates** | 🟡 | `kyberlib` and `kyberlib-wasm` are published on crates.io (`0.0.24`). `kyberlib-hybrid` (X25519/P256/P384/X-Wing) and `kyberlib-pkcs8` (RFC 9935 DER) are implemented in the workspace. | `kyberlib-hybrid` and `kyberlib-pkcs8` remain `publish = false` until the audit closes (D2). |
| **Experimental / non-FIPS features** | 🟡 | `90s` and `90s-fixslice` are retained legacy AES/SHA-2 variants. `verified` feature exists as a reserved no-op placeholder (deferred by D3 until 2027-03-01). | `90s`/`90s-fixslice` are **outside FIPS 203** (no Round-3 cross-version wire-interop claim). Enabling `verified` changes no behavior today. |
| **Hybrid TLS groups** | 🟡 | `kyberlib-hybrid` implements `X25519MlKem768` (`0x11EC`), `SecP256r1MlKem768` (`0x11EB`), `SecP384r1MlKem1024` (`0x11ED`), and X-Wing (`draft-connolly-cfrg-xwing-kem-11`). The TLS clients decapsulate through the strict `try_decapsulate`, so an AWS-LC failure under `fips` is returned, not hidden by the fallback. | Previously cited `draft-ietf-tls-ecdhe-mlkem-04`; full clause-by-clause reconciliation against published **RFC 10024** is tracked in [`docs/kyberlib-hybrid/spec.md`](../kyberlib-hybrid/spec.md). `SecP384r1MlKem1024` interop tests combine separate ECDH and ML-KEM components because `rustls` has no combined group. |
| **Release & supply chain** | ✅ | Tag-driven signed releases (`release.yml`), cosign `.sigstore.json`, SLSA `.intoto.jsonl`, CycloneDX 1.6 CBOM validated by `scripts/check_cbom.py` (ML-KEM-512/768/1024, valid enums, source-package scope), published-only SBOMs (`v0.0.24`), `cargo-deny`, `cargo-machete`, `cargo-vet --locked` (1 dev-only exemption: `criterion` 0.8.2), REUSE 3.3 (`352/352`), OpenSSF Best Practices badge (`17546`), Scorecard `7.9` (2026-12-08). | `GHSA-h7mh-pvcw-w44r` (fixed in `0.0.19`) awaits CVE assignment for publication + RUSTSEC entry. |
| **Fuzzing & Miri** | 🟡 | Required `Fuzz smoke (60s)` with committed seed corpus; nightly 6-target soak (`fuzz-nightly.yml`) green since 2026-12-05; ClusterFuzzLite; weekly full Miri (including big-endian `mips64`) green in 28 min ([run 48165753560](https://github.com/sebastienrousseau/kyberlib/actions/runs/48165753560)). | 28-day fuzz soak completes `2027-01-02` if no night fails. |
| **CI gates & governance** | ✅ | 30 required contexts on `main`; `0` open Dependabot / code-scanning / secret-scanning alerts (2026-12-12); `AGENTS.md`, `DEVELOPMENT.md`, `GOVERNANCE.md`, `SECURITY.md`, `SUPPORT.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff`. | One-maintainer ceilings: Scorecard `Code-Review` 0 and `Contributors` 0. |

## Remaining Pre-RFP Tasks

1. Confirm the four `[ADJUST]` fields in [`RFP-v1.0.md`](RFP-v1.0.md) (budget cap, target start date, contact, payment terms).
2. Send the RFP to 2–3 candidate vendors listed in RFP §7 and track progress in [`#280`](https://github.com/sebastienrousseau/kyberlib/issues/280).

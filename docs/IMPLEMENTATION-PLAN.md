<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# kyberlib Implementation Plan

- **STATUS:** Active (`feat/v0.0.19`)
- **SCOPE:** The kyberlib workspace (`kyberlib`, `kyberlib-wasm`, `kyberlib-hybrid`, `kyberlib-pkcs8`, `xtask`, `atty-compat`) and the `kyberlib.com` site repository (`kyberlib.github.io`)
- **OWNER:** Sebastien Rousseau
- **NEXT REVIEW:** 2026-12-29, or at `v0.0.19` release if sooner

## 1. Status

### Status on 2026-12-04

`feat/v0.0.19` builds on `v0.0.18` (`920a1a2`) and brings the repository into alignment with `sebastienrousseau/standards` L3: governance/community files (`AGENTS.md`, `DEVELOPMENT.md`, `GOVERNANCE.md`, `SUPPORT.md`, `CITATION.cff`, `KEYS.asc`, `.compliance.yml`, `.pre-commit-config.yaml`, `.devcontainer/`), OpenSSF Scorecard workflow, ClusterFuzzLite, `docs-lint` / `examples` / `dependency-review` CI jobs, `CHANGELOG.md` and `docs/FIPS.md` version fixes, and `WP-K4` constant-time value barriers, `SharedSecret::eq`, and `CT assembly check` CI gate.

| MILESTONE | STATE | WORK PACKAGES | WHAT IS LEFT |
| --- | --- | --- | --- |
| M1: gates and release truth (`v0.0.19`) | IN PROGRESS | WP-K1, WP-K2 | WP-K1: required contexts must match the job names exactly |
| M2: constant-time evidence (`v0.0.20`) | IN PROGRESS | WP-K4, WP-K3 | WP-K3 (record full `dudect` run on quiet host; update `SECURITY.md` evidence table) |
| M3: conformance depth, fuzzing, supply chain (`v0.0.21`) | IN PROGRESS | WP-K5, WP-K8, WP-K9 | 4-week nightly soak; C2SP CCTV vectors; clear `cargo-vet` exemptions; benchmark baseline on the dudect host |
| M4: site and governance (`v0.0.22`) | IN PROGRESS | WP-K6, WP-K7 | Refresh `docs/RELEASE-1.0-CHECKLIST.md`; update `kyberlib.github.io` (`kyberlib.com`) |
| M5: audit, satellites, backends | BLOCKED | WP-K10 to WP-K13 | Owner decisions D1 to D5 |

### Earlier status

- **2026-11-29**: Initial v1 plan drafted at `920a1a2` (`v0.0.18`); category average 5.9/10 across 13 categories; ACVP 180/180 passing.
- **2026-11-07**: `docs/RELEASE-1.0-CHECKLIST.md` recorded ACVP 180/180 and a clean Miri full sweep (`run 42360566277`).

## 2. Decisions

### Open

| ID | QUESTION | OPTIONS | RECOMMENDATION | BLOCKS |
| --- | --- | --- | --- | --- |
| D1 | Fund and schedule the third-party audit now, or after M2? | A: issue RFP now; B: after M2 closes CT evidence gaps; C: stay labelled unaudited | B | WP-K10 |
| D2 | Publish `kyberlib-hybrid` and `kyberlib-pkcs8` before the audit? | A: publish now; B: keep `publish = false` until audit | B unless a named user asks | WP-K11 |
| D3 | When to adopt `libcrux-ml-kem` (`#171`) and NEON (`#172`)? | A: now; B: after eprint 2026/192 fixes; C: drop | B with dated recheck | WP-K12 |
| D4 | Commercial lens (reputation vs. paid assurance)? | A: reputation/consulting funnel; B: paid assurance; C: maintenance mode | A until D1 is decided | WP-K10 |
| D5 | Keep `kyberlib-cose` (`#169`) and RustCrypto `kem` traits (`#155`)? | A: keep both; B: keep `#155`, drop `#169`; C: drop both | B | WP-K13 |

### Made

| ID | DECISION | DATE | EFFECT |
| --- | --- | --- | --- |
| D6 | No CMVP submission; certified use goes through `aws-lc-rs` `fips` backend (ADR 0007) | 2026-11-07 | Certification stays a ceiling for pure Rust |
| D7 | Remove AVX2 backend and `kyberlib-asm` (ADR 0009) | 2026-11-25 | Pure Rust `#![forbid(unsafe_code)]` core |
| D8 | Move `Uake` / `Ake` to `hazmat` (ADR 0008, `#156`) | 2026-11-07 | Complete |
| D9 | Drop `kyber512` / `kyber768` / `kyber1024` features (`#158`) | 2026-11-27 | Parameter set is a type |
| D10 | Approve `kem`, `coset`, and `libcrux-ml-kem` as future dependencies (`docs/DEPENDENCIES.md`) | 2026-11-27 | Pre-approved for WP-K12 / WP-K13 |

## 3. Work packages

### Milestone M1 (`v0.0.19`): gates and release truth

- **WP-K1**: Require the 10 unrequired CI jobs in `main` branch protection, by their exact check names (`NIST ACVP vectors`, `FIPS backend (aws-lc-rs)`, `cargo-vet`, `MSRV (Rust 1.89)`, `REUSE lint`, `kyberlib (hazmat)`, `kyberlib-pkcs8 (all features)`, `kyberlib-hybrid (all features)`, `#[non_exhaustive] guard (#157)`, `90s-fixslice build + test`), plus the new `Fuzz smoke (60s)`, `CT assembly check`, `Extra vectors (Wycheproof)` and `Docs & compliance lint`. A context that no job reports blocks every PR. Miri weekly is green on `920a1a2` ([run 47419226342](https://github.com/sebastienrousseau/kyberlib/actions/runs/47419226342)); checklist row 3 is updated.
- **WP-K2**: Add `.github/workflows/scorecard.yml`, date `0.0.18` in `CHANGELOG.md`, update `docs/FIPS.md` version pin, and enforce doc version checks in `scripts/check_docs.py`. *(Done in `feat/v0.0.19`)*

### Milestone M2 (`v0.0.20`): constant-time evidence

- **WP-K4**: Add `value_barrier_u8/u16/u64` (`core::hint::black_box`) to `poly_frommsg`, `cmov`, and `verify`; implement `SharedSecret::eq` via `verify`; add `scripts/ct-asm-check.sh` and `CT assembly check` CI job. *(Done in `feat/v0.0.19`)*
- **WP-K3**: Run `cargo xtask dudect full` on a quiet pinned host, commit report under `docs/audits/dudect/<version>.md`, and update `SECURITY.md` CT claims with evidence links and labels (`measured`, `reviewed`, `inferred`). *(Evidence table and `docs-lint` check done; only a quick run is recorded, so `decapsulate` stays `inferred` until the full run lands.)*

### Milestone M3 (`v0.0.21`): conformance depth, fuzzing, supply chain

- **WP-K5**: Commit seed corpus in `fuzz/corpus/`, remove `continue-on-error: true` from `fuzz-smoke`, and add `.github/workflows/fuzz-nightly.yml`. *(Done in `feat/v0.0.19`; the nightly job does not yet file an issue on a crash, and the 4-week soak is pending.)*
- **WP-K8**: Vendor Wycheproof ML-KEM and C2SP CCTV vectors (`tests/test_extra_vectors.rs`, `Extra vectors` CI job) and run or remove `test_kat.rs`. *(Wycheproof vectors and the job done, `test_kat.rs` removed in `feat/v0.0.19`; CCTV vectors remaining.)*
- **WP-K9**: Clear remaining `criterion` and `serde` exemptions in `supply-chain/config.toml` and record a fresh benchmark baseline in `docs/BENCHMARKS.md`.

### Milestone M4 (`v0.0.22`): site and governance

- **WP-K6**: Refresh `docs/IMPLEMENTATION-PLAN.md` and `docs/RELEASE-1.0-CHECKLIST.md`; add missing root governance/community files. *(Governance files and plan refresh done in `feat/v0.0.19`; `RELEASE-1.0-CHECKLIST.md` refresh remaining)*
- **WP-K7**: Update `kyberlib.github.io` (`kyberlib.com`): merge/close PR #7, remove removed-AVX2 references, update changelog to `0.0.18+`, and add scheduled site-vs-release version check.

### Milestone M5 (later): audit, satellites, backends

- **WP-K10**: Third-party audit (blocked on D1).
- **WP-K11**: Publish `kyberlib-hybrid` and `kyberlib-pkcs8` (blocked on D2).
- **WP-K12**: `verified` backend + NEON via `libcrux-ml-kem` (`#171`, `#172`, blocked on D3).
- **WP-K13**: RustCrypto `kem` traits (`#155`) and `kyberlib-cose` (`#169`, blocked on D5).

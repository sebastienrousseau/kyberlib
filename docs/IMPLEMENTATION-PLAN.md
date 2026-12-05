<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# kyberlib Implementation Plan

- **STATUS:** Active, plan v2 (2026-12-05), `feat/v0.0.19` (PR #268)
- **SCOPE:** The kyberlib workspace (`kyberlib`, `kyberlib-wasm`, `kyberlib-hybrid`, `kyberlib-pkcs8`, `xtask`, `atty-compat`) and the `kyberlib.com` site repository (`kyberlib.github.io`)
- **OWNER:** Sebastien Rousseau
- **NEXT REVIEW:** 2026-12-29, or at `v0.0.19` release if sooner

This file is the in-repository copy of the implementation plan. Plan v1 (2026-11-29) was scored at `920a1a2` (`v0.0.18`); its findings F1 to F18 are summarised in each work package below.

## 1. Status

### Status on 2026-12-05

`feat/v0.0.19` (PR #268) carries M1 and most of M2 to M4. A review on 2026-12-05 found that the PR could never merge: six of the new required-check names matched no job, the `fips` build only passed because CI dropped `--locked`, and the new docs-lint job had failed since it was added. These are fixed, along with the other findings F19 to F28 (section 4). All 30 required checks passed on `b6843ca`; a CodeQL alert on the fuzz harness is fixed in `c85c4d5`. The category average rises from 5.9 to an estimated 7.4 once #268 merges (section 5). The largest gaps are now the site (P5, 3), performance (P4, 5) and packaging (C5, 5, waiting on D2).

| MEASURE | VALUE | HOW IT WAS MEASURED |
| --- | --- | --- |
| Required checks on `main` | 30, each equal to a `ci.yml` job `name:` (was 27: six misnamed, plus the renamed `Fuzz smoke`) | `gh api …/branches/main/protection/required_status_checks`, 2026-12-05 |
| CI on `b6843ca` | 69 success, 1 skipped, 1 failure (CodeQL, not required; fixed in `c85c4d5`) | check-runs API, 2026-12-05 |
| ACVP and extra vectors | 180/180 ACVP; Wycheproof ML-KEM vectors pass | `make acvp`; `test_extra_vectors` with the cfg flag, local, 2026-12-04 |
| CT assembly check | passes for `poly_frommsg`, `cmov`, `verify` on x86_64 and aarch64 | `scripts/ct-asm-check.sh`, local and CI |
| dudect | quick run only (n ≤ 7k, max t = 3.01), labelled not release evidence | [`docs/audits/dudect/0.0.19.md`](audits/dudect/0.0.19.md) |
| Miri weekly | green ([run 47419226342](https://github.com/sebastienrousseau/kyberlib/actions/runs/47419226342), 2026-12-04) | `gh run list -w miri-weekly.yml` |
| Link check | 0 errors over 446 links (was 49) | `lychee --config lychee.toml '**/*.md'`, local, 2026-12-05 |
| Fuzzing | seed corpus, required 60 s smoke, nightly job and ClusterFuzzLite; `fuzz_pkcs8_parse` 7.5M runs in 46 s, no timeout | `cargo fuzz run`, local, 2026-12-05 |
| Open alerts and PRs | 0 Dependabot alerts; 1 CodeQL alert on the PR ref (fixed in `c85c4d5`); Dependabot PRs #266 and #267 superseded by #268 | `gh api`, 2026-12-05 |
| Category average | 5.9 → 7.4 (estimate) once #268 merges | section 5 |

| MILESTONE | STATE | DONE ON THE BRANCH | WHAT IS LEFT |
| --- | --- | --- | --- |
| M1: gates and release truth (`v0.0.19`) | PARTIAL | WP-K1 (30 exact contexts, Miri green); WP-K2 (`scorecard.yml`, CHANGELOG, version carriers in `scripts/check_docs.py`) | Merge #268, close #266 and #267, tag `v0.0.19`, first Scorecard result |
| M2: constant-time evidence (`v0.0.20`) | PARTIAL | WP-K4 for the named functions and `SharedSecret`; `SECURITY.md` labelled by evidence | Full dudect run (WP-K3); constant-time equality for every secret type (WP-K14) |
| M3: conformance, fuzzing, supply chain (`v0.0.21`) | PARTIAL | Wycheproof vectors required; `test_kat.rs` removed; fuzz corpus and nightly job | CCTV vectors; crash issue filing; 28-day soak; `cargo-vet` exemptions; benchmark baseline; WP-K15; WP-K16 |
| M4: site and governance (`v0.0.22`) | PARTIAL | Seven governance files; this plan; docs-lint required | Refresh `docs/RELEASE-1.0-CHECKLIST.md`; replace audit issue #177; all of WP-K7 |
| M5: audit, satellites, backends | BLOCKED | none | Owner decisions D1 to D5 and D11 |

**Next:** merge #268 when CI is green; then WP-K14 (small, closes the last P2 code gap) and WP-K7 (the largest score gap).

### Earlier status

- **2026-12-04**: Governance files, Scorecard, ClusterFuzzLite, docs-lint, WP-K4 barriers and `CT assembly check` landed on `feat/v0.0.19`.
- **2026-11-29**: Plan v1 drafted at `920a1a2` (`v0.0.18`); category average 5.9/10 across 13 categories; ACVP 180/180 passing.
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
| D11 | How does `kyberlib-hybrid` compare secrets in constant time? | A: a `#[doc(hidden)]` constant-time compare exported from `kyberlib`; B: add `subtle` (new dependency, approval by name) | A: no new dependency, reuses the barrier-checked `verify` | WP-K14 |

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

- **WP-K1** (DONE 2026-12-05): `main` requires 30 contexts, each equal to a `ci.yml` job `name:`, including `NIST ACVP vectors`, `FIPS backend (aws-lc-rs)`, `cargo-vet`, `MSRV (Rust 1.89)`, `REUSE lint`, `kyberlib (hazmat)`, `kyberlib-pkcs8 (all features)`, `kyberlib-hybrid (all features)`, `#[non_exhaustive] guard (#157)`, `90s-fixslice build + test`, `Fuzz smoke (60s)`, `CT assembly check`, `Extra vectors (Wycheproof)` and `Docs & compliance lint`. Miri weekly is green ([run 47419226342](https://github.com/sebastienrousseau/kyberlib/actions/runs/47419226342)). Rule from F20: a PR that renames a job updates branch protection in the same change.
- **WP-K2** (PARTIAL): `scorecard.yml` added; `CHANGELOG.md` fixed; version carriers checked by `scripts/check_docs.py` in `Docs & compliance lint`. Left: the first published Scorecard result after merge, then drop the lychee exclusion for `api.securityscorecards.dev`.

### Milestone M2 (`v0.0.20`): constant-time evidence

- **WP-K4** (DONE for the named functions): `value_barrier_u8/u16/u64` (`core::hint::black_box`); `#[inline(never)]` `verify` and `cmov`; `SharedSecret::eq` via `verify`; required `CT assembly check` on x86_64 and aarch64. Left: record the benchmark delta. Other secret types move to WP-K14.
- **WP-K3** (PARTIAL): the `SECURITY.md` table is claim / evidence / label, enforced by the docs check; the quick run is recorded and labelled not release evidence. Left: a full 200k-sample run on a quiet pinned host for the release commit, with max t under 4.5; a release-process step that blocks a tag without the report.
- **WP-K14** (NEXT, new in v2, F19): hand-written `PartialEq` through `verify` for `MlKem{512,768,1024}DecapKey` and `api::Keypair`; for `kyberlib-hybrid` (`SharedSecret`, `XWingSharedSecret`, secp secrets) follow D11. Add the new `eq` functions to `scripts/ct-asm-check.sh`. Test first: the extended check must fail on today's derived impls. Done when no type holding secret bytes derives `PartialEq`. Effort S.

### Milestone M3 (`v0.0.21`): conformance depth, fuzzing, supply chain

- **WP-K5** (PARTIAL): seed corpus committed; `Fuzz smoke (60s)` required and can fail; nightly workflow and ClusterFuzzLite; KDF cost bounded in `fuzz_pkcs8_parse` (F24). Left: the nightly job files an issue on a crash; record a planted-crash run; 28-day soak (checklist item 4).
- **WP-K8** (PARTIAL): Wycheproof ML-KEM vectors vendored; `tests/test_extra_vectors.rs`; required `Extra vectors (Wycheproof)`; `test_kat.rs` removed. Left: C2SP CCTV vectors (F23); record the test failing against a copy without the §7.2 modulus check.
- **WP-K9** (OPEN): clear the `criterion` 0.5.1 and `serde` 1.0.229 exemptions in `supply-chain/config.toml`; record a benchmark baseline on the dudect host in `docs/BENCHMARKS.md` (today's is a `--quick` laptop run).
- **WP-K15** (OPEN, new in v2, F26): add cyclomatic (≤ 10), cognitive (≤ 15) and Halstead difficulty (≤ 30) per function to `scripts/check_complexity.py` and `complexity-baseline.json` (clippy `cognitive-complexity-threshold`, `rust-code-analysis-cli` as a CI tool), so offenders can only shrink. Test first: a scratch function with 11 branches fails the gate.
- **WP-K16** (OPEN, new in v2, F18): after WP-K9, a release-process step reruns the benches on the dudect host and blocks the tag when a keygen, encaps or decaps median regresses by more than 5%. A per-PR gate would need instruction-count benches (new dependency, approval by name).

### Milestone M4 (`v0.0.22`): site and governance

- **WP-K6** (PARTIAL): governance files added; this plan replaces `PLAN.md`; `Docs & compliance lint` required and green after F27. Left: refresh `docs/RELEASE-1.0-CHECKLIST.md` (new tracking issue, items 5 and 7); replace closed audit issue #177; build `.devcontainer/` in CI when it changes.
- **WP-K7** (OPEN, not started): rechecked 2026-12-05, the site `VERSION` is 0.0.15, site PR #7 is still open and the homepage still mentions AVX2. Merge or close PR #7, generate site facts from the latest release, remove AVX2 statements, add a scheduled site-vs-release version check.

### Milestone M5 (later): audit, satellites, backends

- **WP-K10**: Third-party audit (blocked on D1).
- **WP-K11**: Publish `kyberlib-hybrid` and `kyberlib-pkcs8` (blocked on D2).
- **WP-K12**: `verified` backend + NEON via `libcrux-ml-kem` (`#171`, `#172`, blocked on D3).
- **WP-K13**: RustCrypto `kem` traits (`#155`) and `kyberlib-cose` (`#169`, blocked on D5).

## 4. Findings added in v2

| ID | SEVERITY | CATEGORY | FINDING | FIXED BY |
| --- | --- | --- | --- | --- |
| F19 | MEDIUM | P2 | Only `kyberlib::SharedSecret::eq` is constant-time; decapsulation keys, `api::Keypair` and the hybrid shared secrets use derived or plain `==` | WP-K14 |
| F20 | HIGH | C6 | Six of the ten contexts added for WP-K1 matched no job name, and `Fuzz smoke (10s)` was renamed, so every PR was blocked | Fixed 2026-12-05 (30 exact contexts) |
| F21 | HIGH | C6 | `Cargo.lock` paired bindgen 0.73 with syn 3 while its prettyplease needs syn 2; the `fips` build failed (E0277), hidden by dropping `--locked` | `eefbaa2` |
| F22 | MEDIUM | P2 | `SECURITY.md` labelled `decapsulate` "measured" from a 1k to 7k-sample laptop run | `0a29697` |
| F23 | MEDIUM | P1 | "Wycheproof + CCTV" claimed; no CCTV vectors vendored | `eefbaa2`, `0a29697` (claim); vectors in WP-K8 |
| F24 | MEDIUM | C6 | `fuzz_pkcs8_parse` used default KDF limits, so one input could cost seconds (false timeouts) | `37fb9b2` |
| F25 | MEDIUM | C4 | `release_notes.py` cut wrapped bullets and published generic notes for a missing CHANGELOG section | `c5d65d2` |
| F26 | LOW | C6 | Complexity baseline keyed by line number; gate measures lines only | `c5d65d2` (keying); WP-K15 (metrics) |
| F27 | MEDIUM | C1 | Required docs-lint failed on every run: 49 broken links, 23 of them docs.rs paths that never existed | `b6843ca` |
| F28 | LOW | C7 | CodeQL `rust/hard-coded-cryptographic-value` (critical) on the fuzz harness password | `c85c4d5` |

## 5. Scorecard and the path to 10/10

Scores are estimates for `main` once PR #268 merges; the definition of done counts only the default branch. "Ceiling" is the highest score reachable without an owner decision or an outside party.

| # | CATEGORY | V1 | NOW | CEILING | WHAT IS LEFT TO REACH 10 | WORK |
| --- | --- | --- | --- | --- | --- | --- |
| P5 | Site accuracy | 3 | 3 | 10 | All of WP-K7 | WP-K7 |
| P4 | Performance | 5 | 5 | 10 | Dudect-host baseline; regression gate per release | WP-K9, WP-K16 |
| C5 | Packaging | 5 | 5 | 6 until D2 | Publish the two satellites; written decision on a C FFI | WP-K11 |
| P2 | Constant time | 4 | 7 | 10 (quiet host) | Constant-time equality for every secret; full dudect run per release; tag gate | WP-K14, WP-K3 |
| P3 | Security | 7 | 7 | 8 until D1 | 28-day fuzz soak; Miri weekly stays green; WP-K14; third-party audit | WP-K5, WP-K14, WP-K10 |
| C2 | Documentation | 6 | 8 | 10 | Refresh the v1.0 checklist; replace audit issue #177; keep this plan current | WP-K6 |
| C6 | CI quality gates | 6 | 8 | 10 | #268 merged green; crash issue filing; planted-crash proof; soak; complexity metrics | WP-K5, WP-K15 |
| C7 | Supply chain | 7 | 8 | 9 (one maintainer) | Zero `cargo-vet` exemptions; first Scorecard score; zero code-scanning alerts | WP-K9, WP-K2 |
| C1 | Identity and README | 7 | 9 | 10 | Scorecard badge live; drop its lychee exclusion | WP-K2 |
| C3 | Build and install | 8 | 9 | 10 | Build `.devcontainer/` in CI | WP-K6 |
| C4 | Releases | 8 | 9 | 10 | Cut `v0.0.19` through the fixed `release_notes.py`; two releases with no manual edits | WP-K2 |
| C8 | Community | 4 | 9 | 10 | Merge #268 so the files and the docs-lint gate are on `main` | WP-K6 |
| P1 | Conformance | 7 | 9 | 10 | C2SP CCTV vectors; record the modulus-check mutation test | WP-K8 |

**Average:** 96 / 13 = 7.4 (estimate). With D1 and D2 open, the ceilings (P3 8, C5 6, C7 9) cap the average at about 9.5. Ten in every category needs the audit (D1), the published satellites (D2) and a second maintainer.

### The 10/10 bar per category

- **C1 Identity and README:** README follows the template; every version carrier matches `Cargo.toml`; every badge and link resolves, with no exclusion for the repository's own badges. Gate: `Docs & compliance lint`.
- **C2 Documentation:** one current plan; the release checklist cites only open issues and true states; every ADR and guide reachable from `README.md` or `docs/`; links checked. Gate: `Docs & compliance lint`.
- **C3 Build and install:** clean checkout, offline vendor, MSRV, `no_std` and wasm builds are required (met); the devcontainer builds in CI.
- **C4 Releases:** tag-driven signed release with SLSA, cosign and CBOM (met); the release fails without a CHANGELOG section (met); the last two releases needed no manual edits.
- **C5 Packaging:** every crate meant for users is on crates.io with `cargo-semver-checks`; install steps per target; a written decision on a C FFI. Ceiling 6 until D2.
- **C6, C7, C8:** follow `REPO-STANDARD.md` sections 6 to 8; every gate is a required check; zero exemptions and open alerts.
- **P1 Conformance:** `NIST ACVP vectors`, `Extra vectors` (Wycheproof and CCTV, all three parameter sets) and `FIPS backend (aws-lc-rs)` are required; no test file compiles to 0 tests in every job.
- **P2 Constant time:** a full dudect run (200k samples per class, quiet recorded host) per release; every secret-dependent mask behind a value barrier, checked in release assembly; every secret type compares in constant time; `SECURITY.md` labels each claim by evidence.
- **P3 Security:** `forbid(unsafe_code)` and zeroize tests (met); weekly full Miri green; 28-day fuzz soak without a crash; third-party audit with findings closed. Ceiling 8 until D1.
- **P4 Performance:** a baseline per release on a recorded host; each release compared with the last against a stated threshold, blocking the tag on a regression.
- **P5 Site accuracy:** every version and feature statement on kyberlib.com comes from a facts file generated from the release; a scheduled job fails when the site lags the latest release.

### Score history

| DATE | AVERAGE | CHANGE |
| --- | --- | --- |
| 2026-11-29 | 5.9 | First scoring, 13 categories |
| 2026-12-05 | 7.4 (estimate) | PR #268: M1 gates, CT barriers and labels, Wycheproof, fuzzing, governance files and docs-lint; counts once merged |

## 6. Release map

| RELEASE | MILESTONE | WORK PACKAGES | BREAKING |
| --- | --- | --- | --- |
| `0.0.19` | M1 | WP-K1, WP-K2; also WP-K4 and most of WP-K3, K5, K6, K8 (PR #268) | No |
| `0.0.20` | M2 | WP-K14, WP-K3 (full dudect run) | No |
| `0.0.21` | M3 | WP-K5 (soak), WP-K8 (CCTV), WP-K9, WP-K15, WP-K16 | No |
| `0.0.22` | M4 | WP-K6, WP-K7 | No |
| later | M5 | WP-K10 to WP-K13 | No (additive) |

## 7. Risks added in v2

| RISK | LIKELIHOOD | IMPACT | MITIGATION | TRIGGER |
| --- | --- | --- | --- | --- |
| A required-check name drifts from its job name (happened: F20) | Medium | High: every PR blocked | A job rename updates branch protection in the same PR; list contexts from `ci.yml` when setting them | A required check shows "Expected" with no matching job |
| A full `cargo update` moves bindgen back to syn 3 (F21) | Medium | Medium: `fips` build breaks | The `fips` job runs with `--locked`, so CI fails on the lock change | `FIPS backend (aws-lc-rs)` fails after a lock update |

## 8. Plan history

| VERSION | DATE | CHANGE |
| --- | --- | --- |
| 1 | 2026-11-29 | First plan, from the audit at `920a1a2`; folds `PLAN.md` and the v1.0 checklist |
| 2 | 2026-12-05 | Review of PR #268: status and work-package states; findings F19 to F28; D11; WP-K14 to WP-K16; rescore (estimate 7.4) and a 10/10 bar for every category |

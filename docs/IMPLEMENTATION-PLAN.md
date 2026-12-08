<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# kyberlib Implementation Plan

- **STATUS:** Active, plan v2.7 (2026-12-08); `v0.0.24` released; `main` at `83fa86c` (PR #287)
- **SCOPE:** The kyberlib workspace (`kyberlib`, `kyberlib-wasm`, `kyberlib-hybrid`, `kyberlib-pkcs8`, `xtask`, `atty-compat`) and the `kyberlib.com` site repository (`kyberlib.github.io`)
- **OWNER:** Sebastien Rousseau
- **NEXT REVIEW:** 2026-12-29, or when the fuzz soak ends if sooner

This file is the in-repository copy of the implementation plan. Plan v1 (2026-11-29) was scored at `920a1a2` (`v0.0.18`); its findings F1 to F18 are summarised in each work package below.

## 1. Status

### Status on 2026-12-08 (v2.7)

`v0.0.24` is released (PR #287, `83fa86c`): `kyberlib` and `kyberlib-wasm` 0.0.24 are on crates.io, and the release carries exactly two SBOMs (`kyberlib`, `kyberlib-wasm`) beside the CBOM, the cosign bundle, the provenance and the sums, all of which verify. WP-K20 is done and F34 is closed. The full dudect run passed (`max |t|` 2.98, [report](audits/dudect/0.0.24.md)). The Miri sweep of the release commit passed in 28 minutes ([run 48165753560](https://github.com/sebastienrousseau/kyberlib/actions/runs/48165753560)). Open owner items are unchanged: the audit RFP (#280) and D4. GHSA-h7mh-pvcw-w44r still waits for its CVE (WP-K19, `v0.0.25`).

### Status on 2026-12-08 (v2.6)

`v0.0.23` is released (PR #285, `986ef80`): `kyberlib` and `kyberlib-wasm` 0.0.23 are on crates.io, and the release carries `<crate>.sigstore.json`, `<crate>.intoto.jsonl`, the SBOMs, the CBOM and `SHA256SUMS`/`SHA512SUMS`; the cosign bundle, the provenance and the sums all verify. The full Miri sweep of the release commit passed in 30 minutes, big-endian included ([run 47948771365](https://github.com/sebastienrousseau/kyberlib/actions/runs/47948771365)), so v1.0 checklist item 3 is met and WP-K17 is done. One new finding, F34: the release also attached the SBOMs of the four unpublished crates (WP-K20, on `feat/v0.0.24`). Open owner items: send the audit RFP (#280) and decide D4. GHSA-h7mh-pvcw-w44r still waits for its CVE (WP-K19).

| MILESTONE | STATE | DONE | WHAT IS LEFT |
| --- | --- | --- | --- |
| M1 to M4 | DONE | `v0.0.19` to `v0.0.22` released | Re-run dudect on an isolated core before `v1.0.0` |
| M3 fuzz soak | PARTIAL | Nightly green since 2026-12-05 | Met on 2027-01-02 if no night fails |
| M5: audit, satellites, backends | PARTIAL | D1, D2, D3, D5 made; RFP ready (#280) | Send the RFP; WP-K11 after the audit; D4; libcrux recheck 2027-03-01 |
| M6: evidence that stays current | PARTIAL | WP-K17, WP-K18 released in `v0.0.23`; WP-K20 in `v0.0.24` | WP-K19 when the CVE exists |

### Status on 2026-12-07 (v2.5)

M1 to M4 are done and `v0.0.19` to `v0.0.22` are released. `main` carries the 0.0.23 work (#282, #283): the `CT Valgrind check` job, a `curve25519-dalek` floor of 5.1.0 (RUSTSEC-2026-0620) and the API docs on docs.kyberlib.com. Two gaps found on 2026-12-07 are closed in `v0.0.23` as milestone M6: the weekly full Miri sweep no longer fitted its 240-minute limit (F32, WP-K17), and Scorecard scored signed releases 0 because of asset names, while the SBOM step had attached nothing since it was added (F33, WP-K18). Scorecard is 7.7; the fuzz soak is on day 3 of 28. Open owner items: send the audit RFP (#280) and decide D4. GHSA-h7mh-pvcw-w44r waits for its CVE (WP-K19).

| MILESTONE | STATE | DONE | WHAT IS LEFT |
| --- | --- | --- | --- |
| M1 to M4 | DONE | `v0.0.19` to `v0.0.22` released | Re-run dudect on an isolated core before `v1.0.0` |
| M3 fuzz soak | PARTIAL | Nightly green 2026-12-05 to 2026-12-07 | Met on 2027-01-02 if no night fails |
| M5: audit, satellites, backends | PARTIAL | D1, D2, D3, D5 made; RFP ready (#280) | Send the RFP; WP-K11 after the audit; D4; libcrux recheck 2027-03-01 |
| M6: evidence that stays current (`v0.0.23`) | IN RELEASE PR | WP-K17, WP-K18 on `feat/v0.0.23` | Green Miri sweep on the release commit; first release with the new assets; WP-K19 when the CVE exists |

### Status on 2026-12-06 (v2.4)

`v0.0.21` is released and the site and `tunnelward` run it. kyberlib holds the OpenSSF Best Practices passing badge (project 17546, PR #279), which cleared Scorecard alert #27; code scanning, Dependabot and issues are at zero except the audit tracker #280. D1 and D2 are made: the audit proceeds against `v0.0.22` (RFP ready for the maintainer to send) and the satellites stay unpublished until it closes. M4 is done: the v1.0 checklist is refreshed, #280 replaces #177, a CI job builds the dev container, and the site audit (WP-K7) passes. `v0.0.22`'s full dudect run passed (`max |t|` 1.95). What remains: the fuzz soak (day 1 passed on 2026-12-05; met on 2027-01-02 if no night fails), sending the RFP, and decision D4.

### Status on 2026-12-05 (v2.3)

`v0.0.20` is released, and PR #273 merged as `cf10dc5` with every check green. It brings the RustCrypto `kem` traits (`#155`, the `kem-traits` feature), the release-notes generator and its 0.0.1 increment gate, and pinned devcontainer and wasm-pack inputs. Every version from 0.0.1 to 0.0.20 now has a signed tag and a release that follows the standards; 0.0.8, 0.0.9 and 0.0.12 to 0.0.16 say they never reached crates.io. Decisions D3 and D5 are made (section 2), and issues #169, #171 and #172 are closed. Scorecard alerts #23 and #26 are dismissed with the reason in `GOVERNANCE.md`. #24 and #25 clear on the next scan of `main`, and #27 is answered: kyberlib holds the OpenSSF Best Practices passing badge (project 17546). The `v0.0.21` dudect run passed (`max |t|` 2.40). The site (PR #8) and `tunnelward` (PR #34) are on 0.0.21. What remains: the 28-day fuzz soak, which started on 2026-12-05, and decisions D1, D2 and D4.

### Status on 2026-12-05 (v2.1)

PR #268 merged as `129473f` with all required checks green; Dependabot #266 and #267 are closed, their bumps on `main` or in `feat/v0.0.20`. `feat/v0.0.19` now carries only the `0.0.19` version bump, which `main` needs before the tag, because `release.yml` refuses a tag that does not match `[workspace.package].version`. `feat/v0.0.20` completes the code side of M2 and M3: constant-time equality on every secret type (WP-K14), a full dudect run with a release gate (WP-K3), CCTV vectors (WP-K8), fuzz crash filing (WP-K5), a pinned benchmark baseline, delta and regression gate (WP-K4, WP-K9, WP-K16) and complexity metrics (WP-K15). What remains needs time or an owner: the 28-day fuzz soak, a `cargo vet` decision on `criterion` and `serde`, and publishing the releases. The estimated average is 7.9 once `feat/v0.0.20` merges (section 5).

| MEASURE | VALUE | HOW IT WAS MEASURED |
| --- | --- | --- |
| `main` | `dc9d3e2` (PR #270, after #268 and the bump #269), required checks green | `gh pr view 270`, 2026-12-05 |
| Release | `v0.0.21` on crates.io; 21 releases, 0.0.1 to 0.0.21, no gaps, all passing the release audit | crates.io API; `gh api repos/sebastienrousseau/kyberlib/releases` |
| OpenSSF Scorecard | 7.5 at `dc9d3e2` (first result); lychee exclusion removed | `api.securityscorecards.dev`, 2026-12-05 |
| dudect (full) | PASS for 0.0.23: `max \|t\|` 1.59 (n 0.275M) and 1.82 (n 0.400M) against ±4.5, 200k samples per class, pinned core, boost on | [`docs/audits/dudect/0.0.23.md`](audits/dudect/0.0.23.md) |
| Conformance | 180/180 ACVP; Wycheproof; CCTV `strcmp` and all 2,595 `modulus` keys; Go `crypto/mlkem` accumulated 10,000 vectors | `make acvp`; `test_extra_vectors` and `test_cctv` with the cfg flag |
| Modulus mutation | widening the q bound in `input_check::coefficients_reduced` to 4096 fails `modulus_512` at `t[0][0] = 3329` | local, 2026-12-05 |
| Benchmarks | within ±0.55% of `v0.0.18` on every operation; run-to-run noise ±0.45% | [`docs/BENCHMARKS.md`](BENCHMARKS.md) |
| Planted fuzz crash | found in 60 s; the input lands where the upload step reads it | local `cargo fuzz run`, 2026-12-05 |
| Complexity | 31 cyclomatic, cognitive or Halstead offenders baselined, almost all in the pq-crystals port | `scripts/check_complexity_metrics.py` |
| `cargo vet` | 1 exemption left (`criterion` 0.5.1, dev-only); `serde` trusted (D12) | `cargo vet --locked` |

| MILESTONE | STATE | DONE | WHAT IS LEFT |
| --- | --- | --- | --- |
| M1: gates and release truth (`v0.0.19`) | DONE | WP-K1, WP-K2; #268 and #269 merged; #266 and #267 closed; `v0.0.19` released; first Scorecard result (7.5) | none |
| M2: constant-time evidence (`v0.0.20`) | DONE | WP-K3, WP-K4, WP-K14, merged in #270; `v0.0.20` released | Re-run dudect on an isolated core before `v1.0.0` |
| M3: conformance, fuzzing, supply chain (`v0.0.21`) | PARTIAL | WP-K8, WP-K15, WP-K16; WP-K5 except the soak; WP-K9 except `criterion`; WP-K13 (`kem-traits`, #273) | 28-day soak (WP-K5); `criterion` exemption kept (D12) |
| M4: site and governance (`v0.0.22`) | DONE | Governance files, including the one-maintainer review rationale; theme PRs #63 and #68 and site PRs #7 and #8 merged (site at 0.0.21); OpenSSF Best Practices passing badge, project 17546 (#27); WP-K6 and WP-K7 | Tag `v0.0.22` |
| M5: audit, satellites, backends | PARTIAL | D1, D2, D3 and D5 decided; audit RFP ready, tracked in #280 | Send the RFP and run the audit (WP-K10); satellites after it (WP-K11, D2); decision D4; libcrux recheck 2027-03-01 |

**Next:** merge the `v0.0.21` bump and tag it; move the site and `tunnelward` to 0.0.21; let the fuzz soak run.

Ecosystem (2026-12-05): the four satellites (`kyberlib-c`, `kyberlib-cli`, `kyberlib-sdk-python`, `kyberlib-sdk-typescript`) had red CI on `main` and an unparseable `release.yml` (`${{ github.ref_name#v }}`); both are fixed and merged. `tunnelward` uses `kyberlib` 0.0.18 in tests and can move to 0.0.19.

### Earlier status

- **2026-12-05 (v2)**: review of PR #268; findings F19 to F28 fixed; estimate 7.4.
- **2026-12-04**: Governance files, Scorecard, ClusterFuzzLite, docs-lint, WP-K4 barriers and `CT assembly check` landed on `feat/v0.0.19`.
- **2026-11-29**: Plan v1 drafted at `920a1a2` (`v0.0.18`); category average 5.9/10 across 13 categories; ACVP 180/180 passing.
- **2026-11-07**: `docs/RELEASE-1.0-CHECKLIST.md` recorded ACVP 180/180 and a clean Miri full sweep (`run 42360566277`).

## 2. Decisions

### Open

| ID | QUESTION | OPTIONS | RECOMMENDATION | BLOCKS |
| --- | --- | --- | --- | --- |
| D4 | Commercial lens (reputation vs. paid assurance)? | A: reputation/consulting funnel; B: paid assurance; C: maintenance mode | A until D1 is decided | WP-K10 |

### Made

| ID | DECISION | DATE | EFFECT |
| --- | --- | --- | --- |
| D6 | No CMVP submission; certified use goes through `aws-lc-rs` `fips` backend (ADR 0007) | 2026-11-07 | Certification stays a ceiling for pure Rust |
| D7 | Remove AVX2 backend and `kyberlib-asm` (ADR 0009) | 2026-11-25 | Pure Rust `#![forbid(unsafe_code)]` core |
| D8 | Move `Uake` / `Ake` to `hazmat` (ADR 0008, `#156`) | 2026-11-07 | Complete |
| D9 | Drop `kyber512` / `kyber768` / `kyber1024` features (`#158`) | 2026-11-27 | Parameter set is a type |
| D10 | Approve `kem`, `coset`, and `libcrux-ml-kem` as future dependencies (`docs/DEPENDENCIES.md`) | 2026-11-27 | Pre-approved for WP-K12 / WP-K13 |
| D12 | `cargo vet`: trust `serde` by dtolnay (already trusted for `serde_derive` and `serde_json`); keep the dev-only `criterion` 0.5.1 exemption rather than audit 15k lines | 2026-12-05 | `7e1e464`; one exemption left |
| D11 | Constant-time compare for `kyberlib-hybrid`: a `#[doc(hidden)]` `kyberlib::ct` module, no `subtle` | 2026-12-05 | WP-K14 done with no new dependency |
| D3 | B: adopt `libcrux-ml-kem` only after the eprint 2026/192 fixes; `#171` closed, `#172` closed as obsolete (`kyberlib-asm` gone, ADR 0009) | 2026-12-05 | WP-K12 deferred; recheck 2027-03-01 |
| D5 | B: keep the RustCrypto `kem` traits (`#155`), drop `kyberlib-cose` (`#169`, closed); `kem` 0.3.0 and `hybrid-array` approved by name | 2026-12-05 | WP-K13: `kem-traits` feature on `feat/v0.0.21` |
| D1 | B: the audit follows M2. M2 is done, so it proceeds now against `v0.0.22`: the RFP (`docs/audits/RFP-v1.0.md`) is ready for the maintainer to send, tracked in #280 (replaces #177) | 2026-12-06 | WP-K10 unblocked |
| D2 | B: `kyberlib-hybrid` and `kyberlib-pkcs8` stay `publish = false` until the audit closes, unless a named user asks first | 2026-12-06 | WP-K11 waits on WP-K10 |

## 3. Work packages

### Milestone M1 (`v0.0.19`): gates and release truth

- **WP-K1** (DONE 2026-12-05): `main` requires 30 contexts, each equal to a `ci.yml` job `name:`, including `NIST ACVP vectors`, `FIPS backend (aws-lc-rs)`, `cargo-vet`, `MSRV (Rust 1.89)`, `REUSE lint`, `kyberlib (hazmat)`, `kyberlib-pkcs8 (all features)`, `kyberlib-hybrid (all features)`, `#[non_exhaustive] guard (#157)`, `90s-fixslice build + test`, `Fuzz smoke (60s)`, `CT assembly check`, `Extra vectors (Wycheproof)` and `Docs & compliance lint`. Miri weekly is green ([run 47419226342](https://github.com/sebastienrousseau/kyberlib/actions/runs/47419226342)). Rule from F20: a PR that renames a job updates branch protection in the same change.
- **WP-K2** (DONE 2026-12-05: `v0.0.19` released through `release_notes.py`; Scorecard 7.5; lychee exclusion removed): `scorecard.yml` added; `CHANGELOG.md` fixed; version carriers checked by `scripts/check_docs.py` in `Docs & compliance lint`. Left: the first published Scorecard result after merge, then drop the lychee exclusion for `api.securityscorecards.dev`.

### Milestone M2 (`v0.0.20`): constant-time evidence

- **WP-K4** (DONE): value barriers, `#[inline(never)]` `verify` and `cmov`, required `CT assembly check`. Benchmark delta recorded: every operation within ±0.55% of `v0.0.18` against ±0.45% noise (`docs/BENCHMARKS.md`).
- **WP-K3** (DONE, `ad5fe22`): full run at `5fe58b9`, 200k samples per class, `max |t|` 1.78 (`docs/audits/dudect/0.0.20.md`); `SECURITY.md` labels `decapsulate` `measured`; `release.yml` runs `scripts/check-dudect-report.sh` and refuses a tag without a full, passing report. Left for `v1.0.0`: the same run on an isolated core with boost off.
- **WP-K14** (DONE, `083607f`): `kyberlib::ct::ct_eq` over `verify`, and `ct_partial_eq!` on every secret type in `kyberlib` and `kyberlib-hybrid`; `ct-asm-check.sh` fails on a derived or hand-written `PartialEq` on a secret type (red on 9 types before, green after) and counts `ct_eq` branches.

### Milestone M3 (`v0.0.21`): conformance depth, fuzzing, supply chain

- **WP-K5** (PARTIAL, `ebef898`): crash inputs uploaded as artifacts; a scheduled run opens or updates `Fuzz soak failure: <target>`; cargo-fuzz pinned to 0.13.2; planted-crash run recorded. Left: the 28-day soak (checklist item 4); the issue step is proven only by a real scheduled failure.
- **WP-K8** (DONE, `15e3af3`): `tests/test_cctv.rs` runs CCTV `strcmp` and all `modulus` keys (regenerated, SHA3-checked) and Go's final-FIPS-203 accumulated test; the modulus mutation test is recorded. CCTV's `unluckysample` and accumulated hashes target the FIPS 203 draft and are not used (F29).
- **WP-K9** (DONE except `criterion`): benchmark baseline on the dudect host (`c0df8e2`); `serde` exemption cleared by trust (D12, `7e1e464`); `criterion` 0.5.1 stays exempt by decision.
- **WP-K15** (DONE, `2ab22f6`): `scripts/check_complexity_metrics.py` (rust-code-analysis-cli 0.0.25) with `complexity-metrics-baseline.json`, in `make check-complexity` and docs-lint.
- **WP-K16** (DONE, `c0df8e2`): `make bench-compare` and `scripts/bench_regression.py`, release-process step 4: a mean more than 5% slower, with the whole 95% CI above zero, blocks the release.

### Milestone M4 (`v0.0.22`): site and governance

- **WP-K6** (DONE): governance files added; this plan replaces `PLAN.md`; `Docs & compliance lint` required and green after F27. The v1.0 checklist is refreshed (2026-12-06: items 4 to 7, with evidence); #280 replaces the closed audit issue #177; `.github/workflows/devcontainer.yml` builds the dev container and runs its `postCreateCommand` whenever `.devcontainer/` changes. Done.
- **WP-K7** (DONE, rechecked 2026-12-06): the site describes 0.0.21 and counts its stats from it (three parameter sets, 180 ACVP vectors, MSRV 1.89, two crates on crates.io; `kyberlib-asm` gone); AVX2 appears only as history; `version-check.yml` runs the scheduled site-vs-release check; the site's layouts match the pinned theme commit in the quality gate.

### Milestone M6 (`v0.0.23`): evidence that stays current

- **WP-K17** (DONE, released in `v0.0.23`, F32): under `cfg(miri)` only, `test_cctv` checks every modulus edge case and every 64th walk edit (no whole-file digest, which needs every key) and `test_extra_vectors` every 16th Wycheproof case; native runs and the required `Extra vectors (Wycheproof)` job still check every vector. Done: `miri-weekly.yml` passed on the release commit `986ef80` in 30 minutes ([run 47948771365](https://github.com/sebastienrousseau/kyberlib/actions/runs/47948771365)) and checklist item 3 cites it.
- **WP-K18** (DONE, released in `v0.0.23`, F33): `release.yml` writes the cosign bundle as `<crate>.sigstore.json`, attaches the SLSA provenance bundle as `<crate>.intoto.jsonl`, attaches each crate's CycloneDX `<package>.cdx.json` SBOM, and computes `SHA256SUMS` and `SHA512SUMS` last so they cover every asset; `docs/VERIFYING.md` shows the offline `gh attestation verify --bundle` check. Done: `v0.0.23` carries the assets, and `cosign verify-blob` with the bundle, `gh attestation verify` and the sums pass on them. Scorecard confirms the names count: Signed-Releases rose from 0 to 2 ("1 out of the last 5 releases have a total of 2 signed artifacts") and the overall score from 7.7 to 7.9 at `028b0c4` on 2026-12-08; it climbs as later releases replace the unsigned ones in its window.
- **WP-K19** (WAITING for the CVE): publish GHSA-h7mh-pvcw-w44r, then the RUSTSEC entry from the owner's fork.
- **WP-K20** (DONE, released in `v0.0.24`, F34): the SBOM step reads `cargo metadata` and attaches only the SBOMs of crates published to crates.io (`kyberlib`, `kyberlib-wasm`), and fails if one of them is missing. Done when `v0.0.24` carries exactly those two SBOMs.

### Milestone M5 (later): audit, satellites, backends

- **WP-K10** (READY): third-party audit. D1 made; `docs/audits/RFP-v1.0.md` targets `v0.0.22`; the maintainer confirms its `[ADJUST]` fields and sends it (#280).
- **WP-K11** (WAITING): publish `kyberlib-hybrid` and `kyberlib-pkcs8` after the audit (D2), or sooner if a named user asks.
- **WP-K12**: `verified` backend + NEON via `libcrux-ml-kem` (deferred by D3; `#171` and `#172` closed; recheck 2027-03-01).
- **WP-K13**: RustCrypto `kem` traits (`#155`): the `kem-traits` feature, on `feat/v0.0.21`. `kyberlib-cose` (`#169`) dropped by D5.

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
| F29 | MEDIUM | P1 | CCTV `unluckysample` and accumulated hashes target the FIPS 203 draft (`G(d)` without `k`); an independent keygen matches them only under the draft rule | Not used; Go's final-standard accumulated test instead (`15e3af3`) |
| F30 | MEDIUM | C6 | `cargo update -p clap` moved bindgen back to syn 3 (F21 again) | `9c7136a`: `check_lock.py` now fails on it |
| F31 | LOW | P2 | `dudect-bencher` 0.7.0 writes class 0 for both classes in its raw log | Documented in the dudect report |
| F32 | HIGH | C6, P3 | The weekly full Miri sweep was cancelled at its 240-minute limit on `15adbcc` (2026-12-07): `test_cctv` ran 3 h 15 min under Miri. The last green sweep ran on `920a1a2`, before the vector suites, so checklist item 3 did not cover released code | WP-K17 |
| F33 | MEDIUM | C4, C7 | Scorecard Signed-Releases 0: the signature ships as `.cosign-bundle.json` and the provenance is not a release asset. The SBOM step's copy pattern never matched, so no release carried an SBOM | WP-K18 |
| F34 | LOW | C4 | `v0.0.23` also attached `atty.cdx.json`, `xtask.cdx.json`, `kyberlib-hybrid.cdx.json` and `kyberlib-pkcs8.cdx.json`: SBOMs of crates with `publish = false`, which no user installs | WP-K20 |

## 5. Scorecard and the path to 10/10

Scores are estimates for `main` once PR #268 merges; the definition of done counts only the default branch. "Ceiling" is the highest score reachable without an owner decision or an outside party.

| # | CATEGORY | V1 | NOW | CEILING | WHAT IS LEFT TO REACH 10 | WORK |
| --- | --- | --- | --- | --- | --- | --- |
| P5 | Site accuracy | 3 | 3 | 10 | All of WP-K7 | WP-K7 |
| P4 | Performance | 5 | 8 | 10 | Dudect-host baseline; regression gate per release | WP-K9, WP-K16 |
| C5 | Packaging | 5 | 5 | 6 after the audit (D2) | Publish the two satellites; written decision on a C FFI | WP-K11 |
| P2 | Constant time | 4 | 9 | 10 (quiet host) | Constant-time equality for every secret; full dudect run per release; tag gate | WP-K14, WP-K3 |
| P3 | Security | 7 | 7 | 8 after the audit (D1) | 28-day fuzz soak; Miri weekly stays green; WP-K14; third-party audit | WP-K5, WP-K14, WP-K10 |
| C2 | Documentation | 6 | 8 | 10 | Keep this plan and the v1.0 checklist current (both refreshed 2026-12-06) | WP-K6 |
| C6 | CI quality gates | 6 | 9 | 10 | #268 merged green; crash issue filing; planted-crash proof; soak; complexity metrics | WP-K5, WP-K15 |
| C7 | Supply chain | 7 | 8 | 9 (one maintainer) | Raise Scorecard from 7.5; `criterion` exemption (kept by D12); zero code-scanning alerts | WP-K2 |
| C1 | Identity and README | 7 | 9 | 10 | Scorecard badge live; drop its lychee exclusion | WP-K2 |
| C3 | Build and install | 8 | 9 | 10 | Done: `devcontainer.yml` builds it on every change | WP-K6 |
| C4 | Releases | 8 | 9 | 10 | One more release (`v0.0.20`) with no manual edits; `v0.0.19` needed none | WP-K2 |
| C8 | Community | 4 | 9 | 10 | Merge #268 so the files and the docs-lint gate are on `main` | WP-K6 |
| P1 | Conformance | 7 | 10 | 10 | C2SP CCTV vectors; record the modulus-check mutation test | WP-K8 |

**Average:** 103 / 13 = 7.9 (estimate; `feat/v0.0.20` merged in #270). With D1 and D2 open, the ceilings (P3 8, C5 6, C7 9) cap the average at about 9.5. Ten in every category needs the audit (D1), the published satellites (D2) and a second maintainer.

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
| 2026-12-05 | 7.9 (estimate) | `feat/v0.0.20`: P2 7→9, P4 5→8, P1 9→10, C6 8→9; counts once merged |

## 6. Release map

| RELEASE | MILESTONE | WORK PACKAGES | BREAKING |
| --- | --- | --- | --- |
| `0.0.19` | M1 | WP-K1, WP-K2; also WP-K4 and most of WP-K3, K5, K6, K8 (PR #268) | No |
| `0.0.20` | M2 | WP-K14, WP-K3 (full dudect run) | No |
| `0.0.21` | M3 | WP-K5 (soak), WP-K8 (CCTV), WP-K9, WP-K15, WP-K16 | No |
| `0.0.22` | M4 | WP-K6, WP-K7 | No |
| `0.0.23` | M6 | WP-K17, WP-K18; #282 and #283; Dependabot #284 | No |
| `0.0.24` | M6 | WP-K20; checklist item 3 recorded; no library change | No |
| `0.0.25` | M5, M6 | WP-K19 once the CVE exists; dependency sweep | No |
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
| 2.1 | 2026-12-05 | #268 merged; M2 and M3 code done on `feat/v0.0.20`; F29 to F31; D11 made, D12 opened; rescore 7.9 |
| 2.2 | 2026-12-05 | `v0.0.19` released; #270 merged; D12 made; Scorecard 7.5; satellite CI and release workflows fixed |
| 2.5 | 2026-12-07 | `v0.0.22` released; `v0.0.23` prepared; F32 and F33; M6 with WP-K17 to WP-K19; Scorecard 7.7 |
| 2.6 | 2026-12-08 | `v0.0.23` released; Miri sweep green on the release commit, checklist item 3 met; F34 and WP-K20; Scorecard 7.9 (Signed-Releases 0 to 2), WP-K18 confirmed; `v0.0.24` prepared |
| 2.7 | 2026-12-08 | `v0.0.24` released with exactly two SBOMs; WP-K20 done, F34 closed |

<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# kyberlib - Plan

**Pure-Rust FIPS 203 ML-KEM with 180/180 ACVP conformance and full constant-time evidence; third-party audit, fuzz soak completion, and satellite publication stand between kyberlib and 10.**

This plan audits the `kyberlib` workspace at `83fa86c` (`v0.0.24`, 2026-12-08) against the global repository standards (`standards` `origin/main` at `7646437`, v0.0.20) on 2026-12-12. The Engineering Scorecard average is 8.4/10 and the Repository Standard average is 8.3/10, both carried over from the v2.7 evidence baseline with fresh GitHub hygiene, alert, and Scorecard checks. Three owner or time-gated items remain before `v1.0.0`: the third-party security audit (RFP ready, tracked in `docs/audits/README.md`), the 28-day fuzz soak (started 2026-12-05), and `GHSA-h7mh-pvcw-w44r` waiting on its CVE.

| Field | Value |
| --- | --- |
| Status | Accepted |
| As of | 2026-12-17 |
| Baseline | `sebastienrousseau/kyberlib` at `8790b37` (`main`, `v0.0.27`, released 2026-12-17); 0.0.28 work on `feat/v0.0.28` |
| Family | `kyberlib`, `kyberlib-c`, `kyberlib-cli`, `kyberlib-sdk-python`, `kyberlib-sdk-typescript`, `kyberlib.github.io` |
| Owner | Sebastien Rousseau |
| Next review | 2027-01-08 |
| Plan version | 3.16 (history in section 14) |
| View | https://claude.ai/artifact/DzENKsroJyEzJuDADu2NaD |

**Key Figures:**

| Figure | Value | Source |
| --- | --- | --- |
| Engineering average | 9.0 / 10 | Section 5, re-scored on 2026-12-15 against each category's 10/10 bar |
| Repository Standard average | 8.5 / 10 | Section 5, re-scored on 2026-12-15 |
| OpenSSF Scorecard | 8.1 / 10 (Code-Review 0, Contributors 0, Branch-Protection 3, CII-Best-Practices 5, Signed-Releases 6) | `api.securityscorecards.dev`, 2026-12-15 |
| Security alerts | 0 Dependabot, 0 code scanning, 0 secret scanning | `gh api .../alerts`, 2026-12-15 |
| Conformance | 180/180 NIST ACVP; Wycheproof; CCTV `strcmp` & `modulus`; Go 10k | `make acvp`, `test_extra_vectors`, `test_cctv` |

**Engineering Scorecard:**

| Category | Score | Gap to 10 |
| --- | --- | --- |
| Architecture and Features | 9 | 1 |
| Performance and Resources | 9 | 1 |
| Security and Supply Chain | 8 | 2 |
| Verification and Reliability | 10 | 0 |
| Product, DX and Observability | 9 | 1 |
| **Average** | **9.0** | |

Re-scored on 2026-12-15 for 0.0.26 against each category's 10/10 bar in section 5, with the evidence named there. Security stays at 8 until the third-party audit (P1.2, `#280`); that ceiling is not one code can lift.

## 1. Status

### Status on 2026-12-17, night (plan 3.16)

The family's 0.0.27 is complete. kyberlib.com is live on 0.0.27 (`kyberlib.github.io` #13, `5196bfe`), after its nineteen Open Graph cards and README screenshot were served byte-identical from cloudcdn.pro (#292, `6ce9da4`); kyberlib-cli's Dependabot #17 landed as #18 (`fc78e9c`), leaving 0 open PRs and 0 Dependabot alerts there. The owner made D16 (option A): the two GitHub-registered ECDSA signing keys are in `KEYS.asc` in kyberlib (`607be90`) and the four satellites (draft 0.0.28 PRs kyberlib-c #12, kyberlib-cli #19, kyberlib-sdk-python #13, kyberlib-sdk-typescript #16), and `git verify-tag` passes for `v0.0.26` and `v0.0.27` in each, which fixes F64 on `feat/v0.0.28`.

### Status on 2026-12-17, evening (plan 3.15)

The family's 0.0.27 is released. `#298` merged as `8790b37` (signed, tree identical to its head `d10fcec`; CI green after a rerun of the link check on csrc.nist.gov 503s). The owner's signed tag `v0.0.27` ran the release: `kyberlib-simd`, `kyberlib` and `kyberlib-wasm` 0.0.27 are on crates.io, published by the workflow in that order with no hand step, and the GitHub release `kyberlib 0.0.27` has 11 assets whose `SHA256SUMS` verify; the crates.io checksums of `kyberlib` and `kyberlib-simd` equal the released `.crate` files. The four satellites moved to `kyberlib` 0.0.27 (`kyberlib-c` #11 `fc4af1c`, `kyberlib-cli` #16 `4940111`, `kyberlib-sdk-python` #12 `e265617`, `kyberlib-sdk-typescript` #15 `d397f52`) and were tagged `v0.0.27`; their releases are the first from the fixed notes generator, with every PR listed and the `SHA256SUMS` hash in the checksums (F62 verified on live releases). 0 open issues and 0 Dependabot alerts in all five repositories; `kyberlib-cli` Dependabot #17 is folded into its `feat/v0.0.28`.

Found after the release. F63: `make bench-compare` counted 35 benchmarks for 0.0.27 where it measured 17, because `scripts/bench_regression.py` read every comparison under `target/criterion`, including 18 `compare/*` results a paper benchmark had left; a stale slowdown could also have failed the gate. Fixed on `feat/v0.0.28` with `--since` and five tests that failed first; `docs/BENCHMARKS.md` records the real 17-benchmark check, and the 0.0.27 changelog entry is corrected. F64: `v0.0.26` and `v0.0.27` are signed with an ECDSA key registered on GitHub but missing from `KEYS.asc` (last changed 2026-12-04), so the documented `git verify-tag` step fails for both (`No principal matched`; `v0.0.24` and `v0.0.25` verify). kyberlib.com's banks page shows only the checksum, provenance and cosign steps, which pass for both. `KEYS.asc` is the owner's to change (D16). kyberlib.com 0.0.27 is prepared on its `feat/v0.0.27`.

### Status on 2026-12-17, afternoon (plan 3.14)

`#298` carries the 0.0.27 release and the owner chose to release `kyberlib` 0.0.27 before the satellites, so they build on it. `3edf84b` bumps the version (workspace, path dependencies, `CITATION.cff`, install snippets, supported versions), adds the release highlights and fixes the last F61 place, the `unsafe` comment in `lib.rs`. `cargo vet` failed on the bump because `kyberlib-simd` 0.0.26 is now on crates.io and the workspace builds 0.0.27 from its path; `supply-chain/config.toml` declares it first-party (`audit-as-crates-io = false`) rather than adding a trusted entry to `audits.toml`, which the repository leaves alone. The reference host ran the release evidence at `3edf84b` (`31f0c86`, the CachyOS session, core 6): dudect full PASS on three benches, `max |t|` 2.11 (`docs/audits/dudect/0.0.27.md`); `make bench-compare` against `v0.0.26` found no regression (all 17 `api` benchmarks within 5%; first reported as 35, corrected in plan 3.15, F63); the paper benchmark was rerun, so the paper says its sources are identical again. One CI run on `3edf84b` failed the link check on csrc.nist.gov 503s and passed on a rerun. The four satellites' 0.0.27 PRs are merged (`kyberlib-c` `d4fd906`, `kyberlib-cli` `faf1a8d`, `kyberlib-sdk-python` `50dd067`, `kyberlib-sdk-typescript` `e417d2e`; each signed, tree identical to its head); they are tagged after `kyberlib` 0.0.27 is published and their dependency moves to it.

### Status on 2026-12-17 (plan 3.13)

`v0.0.26` is released. `#297` merged as `a1d289d` (signed, tree identical to its last head `ded202b`, CI 97 passed and 11 skipped) and `#280` closed with it. A release dry run on `main` built `kyberlib` and `kyberlib-simd` `.crate` files byte-identical to a local `cargo package` from the same commit; `kyberlib-simd` 0.0.26 was then published by hand (index checksum `080a27d9...`, the dry run's) and its crates.io trusted publisher added (GitHub, `release.yml`). The owner's signed tag `v0.0.26` ran the release: `kyberlib`, `kyberlib-wasm` and `kyberlib-simd` 0.0.26 are on crates.io, and the GitHub release `kyberlib 0.0.26` carries 11 assets whose checksums match its notes. The post-release audit passes; 0 open issues, 0 Dependabot alerts.

P4.1: the 55 silver answers are entered on bestpractices.dev (45 Met, 7 N/A, 3 Unmet); silver is at 96%. Two MUSTs remain: `documentation_current` (one stale `CONTRIBUTING.md` line, F60, fixed on `#298`) and `access_continuity` (owner, P4.6). The reference host saved criterion baseline `v0.0.26` for all 17 `api` benchmarks, and `#298` points `make bench-compare` at it. The four satellites are released at 0.0.26 (signed tags on their squash merges, releases titled `<repo> 0.0.26`). Their notes generator wrote one "Lockstep release" line under What's Changed and left `SHA256SUMS` out of the checksums (F62); their 0.0.25 and 0.0.26 releases were corrected by hand, and each satellite's `feat/v0.0.27` fixes the generator. The site (`kyberlib.github.io`) is on 0.0.26: release facts, the 0.0.26 benchmarks and dudect results and the crate comparison refreshed from crates.io, merged as `ef4d5b3` (#12) after its nineteen Open Graph cards and README screenshot were merged to cloudcdn.pro (`6f8fc80`, #291) and served byte-identical; the production deploy passed and kyberlib.com serves the 0.0.26 pages. Preparing it found F61: six site pages and seven places in this repository (all but the `lib.rs` comment fixed now; that one waits for the next paper benchmark run, which pins the source tree) still said kyberlib has no SIMD path or no `unsafe` code anywhere, fixed on both.

### Status on 2026-12-16, late evening (plan 3.12)

`#297` is green at `af12914`: 108 jobs, 11 skipped, merge state clean. One job, `wasm-pack test (kyberlib-wasm)`, failed once before any test ran (Firefox's driver was killed and could not bind its port) and passed on a rerun of the same commit; it passed on every earlier head, so it is recorded as a runner flake, not a finding, and is reopened if it recurs. The white paper still said kyberlib runs scalar code on AArch64 and gave the 0.0.24 timing figures (F59); the fix describes the aarch64 kernels and cites both 0.0.26 dudect reports, and waits for the owner's signed commit. The paper's benchmark was rerun at `af12914` on the reference host (2026-12-17, load 0.41, pinned to cpu15, on the owner's instruction while the host still swapped a little): kyberlib takes 0.7 to 0.9 times `ml-kem`'s time on every row, every 95% interval is within 2% of its median, and the paper now says its benchmarked sources are identical to the commit it is built from.

### Status on 2026-12-16, late (plan 3.11)

The four 3.10 commits are on `#297` (head `8f11a99`, all signed). Its CI failed one job, `Docs & compliance lint`: the 3.10 history row had an unescaped `|t|` that split the table (F57, fixed here). Added for 0.0.26 since 3.10: a full dudect run of the aarch64 kernels on the M1 (`docs/audits/dudect/0.0.26-aarch64.md`, `max |t|` 2.52, not pinned), so the release report's "only x86_64 is measured" caveat now points at it; `scripts/dudect.sh` printed empty CPU lines on macOS (F58, fixed with `sysctl`); P3.10 is Done: `docs/ASSURANCE-CASE.md` section 6 names the source of each security claim (Module-LWE, the Fujisaki-Okamoto transform with implicit rejection, the EasyCrypt IND-CCA proof, FIPS 203 for categories and failure rates). The OpenSSF silver answers (P4.1) go in after `#297` merges, when the new documents are on `main`.

### Status on 2026-12-16, night (plan 3.10)

`#297` carries the 0.0.26 release. Release evidence came from the reference host (the CachyOS session, `11fdf9d`, core 6): dudect full PASS on three benches, `max |t|` 2.59 (`docs/audits/dudect/0.0.26.md`), the first run that measures the typed, cached, SIMD path; the regression check against `v0.0.25` passes with all 8 shared benchmarks faster (handshake 117.31 to 21.07 µs, -82%). The first comparison attempt failed: `make bench-compare` stopped on the 9 `kem/*` benchmarks new in 0.0.26, which have no baseline (F53, fixed with `--baseline-lenient` and a gate that lists what it could not compare, tested in CI). The version bump to 0.0.26 is on the branch. The white paper's benchmark is re-run after the bump, so the paper records the shipped manifests.

The audit tracker moved from issue `#280` into `docs/audits/README.md` (F54): it gates `v1.0.0`, not each `0.0.x` release, and as an open issue it blocked every tag under the zero-open-issues rule. `#280` closes when `#297` merges. Also fixed: `kyberlib-wasm`'s README linked a README heading removed in `4dd9f10` (F55), and the 0.0.25 dudect report mislabelled `n` (F56). P1.5 is Done: the four `SIMD level aarch64 Linux` legs pass and the runner reports `sha3: yes`. D15 is made (A, owner, by running the prep script with the TypeScript change); kyberlib-sdk-typescript `#13` is green after a fix to its prepack logging.

Release order (owner): merge `#297`; publish `kyberlib-simd` 0.0.26 by hand from the merge commit after checking its `.crate` matches a release dry run byte for byte, and add its crates.io trusted publisher (`release.yml`); then push the signed `v0.0.26` tag, which publishes `kyberlib` and `kyberlib-wasm`.

### Status on 2026-12-16, evening (plan 3.9)

The M1 work is on `#297` as seven signed commits (head `e96f796`): CI passes there, 89 jobs and 11 skipped, including `Lean extraction` and the macOS tests. The first push failed two jobs, both from the new commits (a `Vec` in a no_std test, a link to a file not yet on `main`), fixed in `11b33cc` and `e96f796`. `#297` stays a draft until the owner merges it; merging it turns `main`'s red `Lean extraction` job green.

Found and fixed on the branch since 3.8: CI had no Linux aarch64 job, so the run-time FEAT_SHA3 detection that Linux uses was never run (F50, P1.5, a new `SIMD level aarch64 Linux` job); the audit RFP still targeted `v0.0.22` and told vendors there was no `unsafe` code, and `docs/COMPARISON.md` and `docs/kyberlib/safety.md` said the same (F51, P1.2: the RFP now proposes `v0.0.26` as the target, marked `[ADJUST]` for the owner, with `kyberlib-simd` in scope); this plan still showed P0.5 as Partial and `0.0.25` as the next release (F52). The PQCTools row (merged in `#40`, repeated in the open `#41`) says "no unsafe code", which stops being true for default builds when 0.0.26 ships (F51; the replacement text is prepared for the owner).

Prepared for the owner, not sent: the RustSec entry for GHSA-h7mh-pvcw-w44r (waits on the CVE, which is still not assigned), the RFP send, the PQCTools row update, the default CodeQL setup for three satellites, the OpenSSF silver answers for kyberlib (P4.1), and the four satellites' silver changes on `feat/v0.0.26` (P4.2). Added for silver on `#297`: `docs/ROADMAP.md`, `docs/ASSURANCE-CASE.md`, a DCO section, and fixes to `SECURITY.md` (SLSA, cosign and CBOM listed as planned) and `CONTRIBUTING.md` (old layout, email reporting channel). Open decision D15 (how the TypeScript SDK ships JavaScript).

### Status on 2026-12-16 (plan 3.8)

PR `#297` (`feat/v0.0.26-lean-proofs`, draft, not merged) was verified on an Apple M1 Pro, and P1.4 was added to it. On the M1 at `903fb4f`, `make ci` failed only on `scripts/ct-asm-check.sh` (F49, fixed on the branch); `make acvp` passed all 240 vectors; the tests passed with and without the `simd` feature; dudect (full, 200k per class) passed with max |t| 1.91. kyberlib-simd had no aarch64 kernels, so on the M1 kyberlib took 1.44 to 1.70 times ml-kem 0.3.8's time (F48).

P1.4 adds NEON and FEAT_SHA3 kernels to kyberlib-simd, each tested against the scalar code. Criterion on the M1 (`cargo bench -p kyberlib --bench compare`, 2026-12-16): kyberlib now takes 0.81 to 0.95 of ml-kem's time for encapsulation and decapsulation and 0.92 to 1.00 for key generation (ML-KEM-512 key generation is level; kyberlib always wipes the key, ml-kem only with `zeroize`). After the kernels: `make ci` passes (976 tests); `make acvp` passes; dudect passes (max |t| 2.24, ML-KEM-768 only, the machine under other load); KyberSlash assembly scan of the darwin build: no division at opt-level 3 or s, the 4 allow-listed ones at z. Not run: the Lean extraction (no Charon or Aeneas on this machine; CI runs it on the PR), Valgrind (x86_64 only), Miri.

Hygiene (2026-12-16): 0 Dependabot, code-scanning and secret-scanning alerts; 1 open issue (`#280`). `main` CI is red on the `Lean extraction` job at `d919e63` (Aeneas fails on the `Debug` impls); `#297` marks them opaque and passes, so merging it clears `main`. GHSA-h7mh-pvcw-w44r is still a draft with no CVE. kyberlib-sdk-typescript `#3` merged 2026-12-12. PQCTools `#41` is open with no comments.

### Status on 2026-12-15, evening (plan 3.7)

Merged since 3.6: kyberlib `#294` (this plan at 3.6, and `cargo vet` trusting bheisler for `criterion`, which leaves no exemptions and meets v1.0 checklist item 5); kyberlib.github.io `#11` (the `/compare/` page, the release facts check, SEO fixes); cloudcdn.pro `#289` (the comparison page's card). kyberlib is listed in the PQCTools index (Santandersecurityresearch/PQCTools `#40`, merged); `#41`, a maintainer update that puts the evidence in the row itself, is open.

The Lean track started (D13 made, option A). P3.10 is done: `scripts/failure_probability.py` recomputes the decryption failure rate from the parameters in `paramsets.rs` and runs in `make ci` and the docs-lint job. Exact-decoder results are 2^-138.94, 2^-165.01 and 2^-174.96 against FIPS 203's 2^-138.8, 2^-164.8 and 2^-174.8; the published values are the slightly more conservative ones. P3.1 is in progress: the toolchain is pinned in `proofs/lean/toolchain.env` (Aeneas `nightly-2026.12.15-b89ab1e` with its SHA-256, Charon `bea3fcc`, Lean v4.36.0), `scripts/lean-extract.sh` runs Charon and Aeneas, and the manual `Lean extraction` workflow runs both and builds the Lake project. The first extraction has not run yet.

Ecosystem (2026-12-15): OpenSSF Scorecard 8.1 for kyberlib and 6.8 for each satellite (no signed releases yet, `Maintained` 0 while the repositories are under 90 days old, one maintainer). OpenSSF Best Practices: all five passing; silver at 15% for kyberlib against 91% to 96% for the satellites, so kyberlib's silver answers are the cheapest gain left (P4.1).

### Status on 2026-12-15

The 0.0.26 work is merged (`#290`, `d8e5f2d`) but not tagged: the README demo GIF is served from cloudcdn.pro (`kyberlib/v1/images/demo-0.0.25.gif`, F35 closed, P0.5 Done) and the release benchmark gate compares against the `v0.0.25` baseline. Dependabot `#291` and `#292` were folded in `#293`. CI on `main` is green (CI, Docs, Scorecard, Push on main). 0 Dependabot, code-scanning and secret-scanning alerts; 1 open issue (`#280`); 0 open PRs. OpenSSF Scorecard 8.1 (was 7.9). docs.rs serves 0.0.25. The family repositories are on 0.0.25 with OpenSSF Best Practices passing badges, and a PQCTools listing is proposed (Santandersecurityresearch/PQCTools PR `#40`, open).

kyberlib.com is on 0.0.25 (site PR `#10`, `5aabff3`) and passes its build audit; its weekly version check, red on 2026-12-07 and 2026-12-14 while the site lagged the release, passes again. Site PR `#11` adds `scripts/check-facts.py`, which fails when `VERSION`, the changelog or any version or MSRV sentence lags the latest release. An SEO content audit of the 18 indexable pages scored 85 / 100 on average; its top finding is a missing comparison page for "which ML-KEM crate" searches.

Re-scored against each category's 10/10 bar: engineering 9.0, repository 8.5 (section 5). Two categories stay at 8 or below on owner decisions, not code: Security (audit, `#280`) and C5 (D2 keeps `kyberlib-hybrid` and `kyberlib-pkcs8` unpublished until the audit). C7 rose to 9 when the owner chose to trust `criterion`'s publisher (D12, 2026-12-15), which leaves `cargo vet` with no exemptions.

Plan 3.3 to 3.5 (2026-12-15, on the plan page) added P3, a Lean 4 track (Charon and Aeneas over the pure-Rust path; section 7), open decision D13 on its scope, and the evidence chain from code to security claim. Nothing in P3 has been run.

### Status on 2026-12-12

`v0.0.24` is released (PR `#287`, `83fa86c`): `kyberlib` and `kyberlib-wasm` 0.0.24 are on crates.io, carrying exactly two SBOMs (`kyberlib`, `kyberlib-wasm`) beside the CBOM, cosign bundle, provenance, and sums, all verifying. WP-K20 is Done and F34 is closed. Hygiene on 2026-12-12 is clean: 0 open PRs, 0 open Dependabot alerts, 0 open code scanning alerts, 0 open secret scanning alerts, and green scheduled fuzz/Miri runs on `main`. On `feat/v0.0.25`, this plan is migrated to the canonical `IMPLEMENTATION-PLAN-TEMPLATE.md` format (`standards` `origin/main` `7646437`).

| Measure | Value | How It Was Measured |
| --- | --- | --- |
| Release | `v0.0.24` (2026-12-08) | `gh release view --json tagName,publishedAt` |
| Default branch CI | Green at `83fa86c` | `gh run list --branch main --limit 5`, 2026-12-12 |
| Open alerts | 0 Dependabot, 0 code scanning, 0 secret scanning | `gh api .../alerts`, 2026-12-12 |
| Open issues and PRs | 1 issue (`#280`, audit tracker), 0 PRs | `gh issue list`, `gh pr list`, 2026-12-12 |
| OpenSSF Scorecard | 7.9 (2026-12-08) | `api.securityscorecards.dev`, 2026-12-12 |
| dudect (full) | PASS for 0.0.25 (`max \|t\|` 2.70) | [`docs/audits/dudect/0.0.25.md`](audits/dudect/0.0.25.md) |
| Miri weekly | PASS (28 min, release commit) | [run 48165753560](https://github.com/sebastienrousseau/kyberlib/actions/runs/48165753560) |
| REUSE lint | 352 / 352 clean | `reuse lint`, 2026-12-12 |
| Complexity | 0 regressions (31 baselined offenders) | `make check-complexity`, 2026-12-12 |
| `Cargo.lock` baseline | 241 / 241 third-party packages (after the P0.11 sweep and `criterion` 0.8.2) | `make check-lock`, 2026-12-12 |

| Item | State | Evidence | What Is Left |
| --- | --- | --- | --- |
| P0.1 Gates & release truth (WP-K1, WP-K2) | Done | PRs `#268`, `#269`, `v0.0.19` | Nothing |
| P0.2 Constant-time evidence (WP-K3, WP-K4, WP-K14) | Done | PR `#270`, `v0.0.20`, `dudect/0.0.25.md` | Re-run dudect on isolated core before `v1.0.0` |
| P0.3 Evidence & SBOM scoping (WP-K17, WP-K18, WP-K20) | Done | `v0.0.23`, `v0.0.24`, PR `#287` | Nothing |
| P0.4 Publish GHSA advisory (WP-K19) | Blocked | Waiting for CVE assignment | Publish GHSA-h7mh-pvcw-w44r and RUSTSEC entry |
| P0.5 Move README demo GIF to cloudcdn.pro | Done | `README.md` loads `cloudcdn.pro/kyberlib/v1/images/demo-0.0.25.gif`, byte-identical to `.github/demo.gif` (`1fe9113`, `#290`) | Nothing |
| P1.1 28-day fuzz soak (WP-K5) | Partial | Nightly green since 2026-12-05 | Met on 2027-01-02 if no night fails |
| P1.2 Third-party security audit (WP-K10) | Open | RFP ready in [`docs/audits/RFP-v1.0.md`](audits/RFP-v1.0.md); status in [`docs/audits/README.md`](audits/README.md#status) | Maintainer confirms `[ADJUST]` fields and sends RFP |
| P1.3 Publish satellites (WP-K11) | Blocked | D2 waits on WP-K10 | Publish `kyberlib-hybrid` and `kyberlib-pkcs8` after audit |
| P2.1 `libcrux-ml-kem` verified backend (WP-K12) | Blocked | Deferred by D3 (`#171`, `#172` closed) | Recheck 2027-03-01 after eprint 2026/192 fixes |

**Next:** tag `v0.0.26` when the owner calls it; merge site PR `#11`; resolve WP-K19 once the CVE exists; owner: send the audit RFP (checklist in `docs/audits/README.md`), decide D4.

### Earlier Status

- 2026-12-08 (v2.7): `v0.0.24` released (PR `#287`, `83fa86c`) with exactly two SBOMs; WP-K20 done, F34 closed; full dudect passed (`max |t|` 2.98); Miri sweep passed in 28 min.
- 2026-12-08 (v2.6): `v0.0.23` released (PR `#285`, `986ef80`) with cosign bundle, SLSA provenance, SBOMs, CBOM, and sums; Miri sweep passed in 30 min; WP-K17 and WP-K18 done; F34 filed.
- 2026-12-07 (v2.5): `CT Valgrind check` job, `curve25519-dalek` floor 5.1.0, docs.kyberlib.com live; M6 created for F32 and F33; Scorecard 7.7.
- 2026-12-06 (v2.4): `v0.0.21` released; OpenSSF Best Practices passing badge (project 17546, PR `#279`); D1 and D2 made; M4 done; `v0.0.22` dudect passed (`max |t|` 1.95).
- 2026-12-05 (v2.3): `v0.0.20` released (PR `#273`, `cf10dc5`) with `kem-traits`; D3 and D5 made; `v0.0.21` dudect passed (`max |t|` 2.40).
- 2026-12-05 (v2.1): PR `#268` merged (`129473f`); `feat/v0.0.20` completed M2 and M3 code; D11 made, D12 opened; estimate 7.9.
- 2026-12-05 (v2): Review of PR `#268`; findings F19 to F28 fixed; estimate 7.4.
- 2026-12-04: Governance files, Scorecard, ClusterFuzzLite, docs-lint, WP-K4 barriers, and `CT assembly check` landed on `feat/v0.0.19`.
- 2026-11-29 (v1): Plan v1 drafted at `920a1a2` (`v0.0.18`); category average 5.9/10 across 13 categories; ACVP 180/180 passing.
- 2026-11-07: `docs/RELEASE-1.0-CHECKLIST.md` recorded ACVP 180/180 and a clean Miri full sweep (`run 42360566277`).

## 2. Decisions

### Open

| ID | Question | Options | Recommendation | Blocks |
| --- | --- | --- | --- | --- |
| D4 | Commercial lens (reputation vs. paid assurance)? | A: reputation/consulting funnel; B: paid assurance; C: maintenance mode | A until D1 completes | P1.2 (WP-K10) |

### Made

| ID | Decision | Date | Effect on the Plan |
| --- | --- | --- | --- |
| D6 | No CMVP submission; certified use goes through `aws-lc-rs` `fips` backend (ADR 0007) | 2026-11-07 | Certification stays a ceiling for pure Rust |
| D7 | Remove AVX2 backend and `kyberlib-asm` (ADR 0009) | 2026-11-25 | Pure Rust `#![forbid(unsafe_code)]` core |
| D8 | Move `Uake` / `Ake` to `hazmat` (ADR 0008, `#156`) | 2026-11-07 | Complete |
| D9 | Drop `kyber512` / `kyber768` / `kyber1024` features (`#158`) | 2026-11-27 | Parameter set is a type |
| D10 | Approve `kem`, `coset`, and `libcrux-ml-kem` as future dependencies (`docs/DEPENDENCIES.md`) | 2026-11-27 | Pre-approved for WP-K12 / WP-K13 |
| D12 | `cargo vet`: trust `serde` by dtolnay; keep dev-only `criterion` exemption rather than audit 15k lines | 2026-12-05 (revised 2026-12-12) | `7e1e464`; on 2026-12-12 the owner chose to move `criterion` to 0.8.2 (nine fewer packages); the exemption moves to 0.8.2 because clearing it needs a certify or a publisher trust, the owner's call; on 2026-12-15 the owner chose to trust bheisler, so `criterion` needs no exemption |
| D11 | Constant-time compare for `kyberlib-hybrid`: `#[doc(hidden)]` `kyberlib::ct` module, no `subtle` | 2026-12-05 | WP-K14 done with no new dependency |
| D3 | B: adopt `libcrux-ml-kem` only after eprint 2026/192 fixes; `#171` and `#172` closed | 2026-12-05 | WP-K12 deferred; recheck 2027-03-01 |
| D5 | B: keep RustCrypto `kem` traits (`#155`), drop `kyberlib-cose` (`#169`, closed); `kem` 0.3.0 and `hybrid-array` approved | 2026-12-05 | WP-K13: `kem-traits` feature shipped in `v0.0.20` |
| D1 | B: third-party audit proceeds after M2 against `v0.0.22`; RFP ready (`#280`, replaces `#177`) | 2026-12-06 | WP-K10 unblocked |
| D2 | B: `kyberlib-hybrid` and `kyberlib-pkcs8` stay `publish = false` until the audit closes, unless a named user asks | 2026-12-06 | WP-K11 waits on WP-K10 |
| D15 | A: `@kyberlib/sdk` ships `dist/index.js` from a dependency-free build step (`scripts/build.mjs`, Node's `stripTypeScriptTypes`), with an `exports` map | 2026-12-16 | P4.2's TypeScript change goes ahead (kyberlib-sdk-typescript `#13`) |
| D13 | A: the Lean track uses Charon + Aeneas on the pure-Rust path, proofs under `proofs/lean/`, not a v1.0 gate; revisit a gate once P3.4 is done | 2026-12-15 | P3.1 to P3.10 proceed; owner asked to push the Lean track |
| D16 | A: `KEYS.asc` lists every signing key registered on GitHub, the two ECDSA keys included, in kyberlib and the four satellites | 2026-12-17 | F64 fixed on `feat/v0.0.28` |

## 3. Snapshot

**What it does.** `kyberlib` is a pure-Rust FIPS 203 ML-KEM (ML-KEM-512, -768, and -1024) post-quantum key-encapsulation library workspace, verified against all 180 NIST ACVP vectors, Wycheproof, C2SP CCTV, and Go's accumulated vectors. The safe core (`crates/kyberlib`) enforces `#![forbid(unsafe_code)]`, supports `std`, `no_std` + `alloc`, and WebAssembly (`kyberlib-wasm`), and enforces constant-time operations via value barriers, `CT assembly check`, `CT Valgrind check`, and release-gated `dudect` reports.

**Stack.** Rust MSRV 1.89 (`Cargo.toml`), stable channel in `rust-toolchain.toml`, workspace crates: `kyberlib`, `kyberlib-hybrid`, `kyberlib-pkcs8`, `kyberlib-wasm`, `atty-compat`, `xtask`. 251/253 third-party packages in `Cargo.lock`, 1 `cargo-vet` exemption (`criterion` 0.5.1, dev-only), 30 required CI contexts on `main`.

**Family.**

- `kyberlib`: lead repository, latest release `v0.0.24` (2026-12-08).
- `kyberlib-c`: C FFI bindings, no GitHub release yet.
- `kyberlib-cli`: CLI wrapper, no GitHub release yet.
- `kyberlib-sdk-python`: Python SDK, no GitHub release yet.
- `kyberlib-sdk-typescript`: TypeScript SDK, no GitHub release yet.
- `kyberlib.github.io`: documentation site (`kyberlib.com`), no GitHub release yet.

**The plan.** Plan v2.7 (2026-12-08) closed M1, M2, M4, and most of M3 and M6. Plan v3 (2026-12-12) migrates the document to the canonical `standards` `origin/main` (`7646437`) template and records the new `cloudcdn.pro` demo GIF requirement (F35, P0.5).

### Drift Between the Plan and the Code

| Plan Says | Code or Repository Says | Action |
| --- | --- | --- |
| Plan v2.7 used the legacy heading `# kyberlib Implementation Plan` and stacked v2.x status blocks | `standards` `origin/main` (`7646437`) §13 requires `# kyberlib - Plan` and the 14-section template | Resolved in plan v3 (this file) |
| `README.md` uses `raw.githubusercontent.com/.../demo.gif` | `standards` `origin/main` §7.1.1 requires `https://cloudcdn.pro/kyberlib/v1/images/demo-<version>.gif`; both `0.0.24` and `0.0.25` return 404 | Tracked as F35 / P0.5 |

## 4. Commercial Lens

| Pillar | Answer |
| --- | --- |
| What | Pure-Rust, `#![forbid(unsafe_code)]`, audited-ready FIPS 203 ML-KEM for `std`, `no_std`, and WASM. Open core stays Apache-2.0 OR MIT. |
| Why us | 180/180 ACVP + Wycheproof + CCTV + Go vectors, Miri weekly, Valgrind CT, dudect release gate, and OpenSSF Best Practices passing badge. |
| Why now | Post-quantum migration mandates ahead of 2027-2030 CNSA 2.0 / NIST timelines; FIPS 203 is final. |
| Why this investment | Closing the audit and fuzz soak unlocks production adoption and satellite publication (`kyberlib-hybrid`, `kyberlib-pkcs8`). |
| Expected returns | Reputation and adoption funnel (open D4 pending maintainer confirmation). |

**Not in scope commercially:** Proprietary backdoors, CMVP submission for the pure-Rust core (D6: certified use goes through `aws-lc-rs` `fips` backend).

### The 2027 Horizon

- **FIPS 203 / CNSA 2.0 adoption.** Production TLS and PKI stacks increasingly require hybrid X25519+ML-KEM-768 with audited implementations.
- **Verified backends.** `libcrux-ml-kem` recheck scheduled for 2027-03-01 once eprint 2026/192 fixes land (D3).

### Competitors

This section does not apply for re-scoring in v3: competitor star/download counts were not freshly queried on 2026-12-12.

### Research Baseline

| Work | Idea | Use in kyberlib | Mark |
| --- | --- | --- | --- |
| FIPS 203 (NIST, 2024) | Final ML-KEM standard | Core specification, 180 ACVP vectors | Kept |
| KyberSlash (eprint 2024/1049) | Secret-dependent division timing leaks | `scripts/kyberslash-guard.sh`, ADR 0003 | Kept |
| eprint 2026/192 | `libcrux-ml-kem` review findings | Defers WP-K12 until 2027-03-01 (D3) | Kept |

## 5. Scored Audit

### Engineering Scorecard

| Category | Score | Primary Bottleneck | Key Unlock to 10 |
| --- | --- | --- | --- |
| Architecture and Features | 9/10 | `libcrux-ml-kem` deferred (D3) | Recheck WP-K12 on 2027-03-01 |
| Performance and Resources | 9/10 | Reference host is a laptop core with boost on, not an isolated host | Isolated-core baseline and dudect run before `v1.0.0` |
| Security and Supply Chain | 8/10 | Third-party audit open (D1); GHSA waits for CVE | Complete WP-K10, WP-K19 |
| Verification and Reliability | 10/10 | None: every conformance suite is a required check; the fuzz soak is scored under Security | Keep `NIST ACVP vectors` and `Extra vectors` required and green |
| Product, DX and Observability | 9/10 | Site facts are checked against the release, not generated from it; satellites unpublished (D2) | Facts file generated from the release; WP-K11 |

#### Architecture and Features: 9 to 10

**Strong.** Pure-Rust `#![forbid(unsafe_code)]` core, typed parameter sets (D9), `kem-traits` feature (D5), `no_std` + `alloc`, WASM, and `aws-lc-rs` `fips` backend.

**Blockers.** `libcrux-ml-kem` verified backend deferred by D3 pending eprint 2026/192 fixes.

**Plan blind spots.** None recorded in v3.

**The 10/10 bar.** (1) All planned backends either shipped or formally declined with ADR. (2) Public API stable with `cargo-semver-checks`. **Gate:** `clippy`, `kyberlib (hazmat)`, `FIPS backend (aws-lc-rs)`.

#### Performance and Resources: 9 to 10

**Strong.** Baseline per release on one recorded host (`docs/BENCHMARKS.md`: Ryzen AI 9 HX 370, one pinned core); `v0.0.25` within 1.5% of `v0.0.24` on all 8 operations (P0.12, `eb56564`); the 5% release regression gate (`make bench-compare`) now compares against `v0.0.25` (`8e27cda`); the site's 117 µs handshake is the 116.92 µs published run. Was 8: the per-release comparison had not yet been recorded twice.

**Blockers.** Full dudect runs pass on the current host, but an isolated-core run with boost off is still required before `v1.0.0`. On aarch64, kyberlib was 1.44 to 1.70 times slower than ml-kem until P1.4 (F48); with P1.4 it is faster at 8 of 9 operations on an M1 Pro and level at the ninth.

**Plan blind spots.** None recorded in v3.

**The 10/10 bar.** (1) Baseline per release on a recorded host. (2) Regression gate blocks release tags. (3) Isolated-core dudect run recorded. **Gate:** `release.yml` (`check-dudect-report.sh`).

#### Security and Supply Chain: 8 to 10

**Strong.** 0 Dependabot, 0 code scanning, 0 secret scanning alerts; REUSE 352/352; `cargo-deny`, `cargo-machete`, `cargo-vet --locked`; `CT assembly check` and `CT Valgrind check`; cosign + SLSA provenance + scoped SBOMs; OpenSSF Scorecard 7.9.

**Blockers.** Third-party audit not commissioned (`docs/audits/README.md`, D1); `GHSA-h7mh-pvcw-w44r` waits for CVE (WP-K19); Scorecard `Code-Review` 0 and `Contributors` 0 (one-maintainer ceiling).

**Plan blind spots.** None recorded in v3.

**The 10/10 bar.** (1) Zero exemptions and open alerts. (2) Third-party audit closed. (3) Second maintainer for code review. **Gate:** `cargo-vet`, `CT assembly check`, `Docs & compliance lint`.

#### Verification and Reliability: 10

**Strong.** 180/180 ACVP, Wycheproof, C2SP CCTV, Go 10k vectors, weekly Miri passing in 28 min including big-endian, 60s fuzz smoke, crash issue filing.

**Blockers.** None against the bar below. The 28-day fuzz soak (WP-K5, 2027-01-02) is a Security and C6 item.

**Plan blind spots.** None recorded in v3.

**The 10/10 bar.** (1) Weekly full Miri green. (2) All conformance suites (ACVP, Wycheproof, CCTV, Go accumulated) required on `main`. (3) Every test file runs in at least one CI job. **Gate:** `NIST ACVP vectors`, `Extra vectors (Wycheproof)`, `Fuzz smoke (60s)`, `miri-weekly.yml`.

#### Product, DX and Observability: 9 to 10

**Strong.** Canonical README structure, `make check-docs`, devcontainer CI build, docs.kyberlib.com live, OpenSSF Best Practices passing badge (project 17546).

**Blockers.** Site facts are checked against the release (site PR `#11`) but not generated from it; no comparison page for "which ML-KEM crate" searches (SEO audit, 2026-12-15); `kyberlib-hybrid` and `kyberlib-pkcs8` stay unpublished until after the audit (D2). F35 closed in 0.0.26.

**Plan blind spots.** Plan v2.7 predated `standards` `origin/main` §7.1.1 immutable `cloudcdn.pro` demo GIF rule.

**The 10/10 bar.** (1) Every README image served from `cloudcdn.pro` with immutable versioned name. (2) User-facing satellites published on crates.io. **Gate:** `Docs & compliance lint`.

### Repository Standard

| # | Category | Score | Evidence | Gate That Holds It |
| --- | --- | --- | --- | --- |
| C1 | Identity and README | 9 | Canonical headings and badges; demo GIF on cloudcdn.pro (F35 closed in 0.0.26) | `Docs & compliance lint` |
| C2 | Documentation | 9 | This plan in step with the plan page (3.6); v1.0 checklist cites only open issues (`#280`); 0 broken links | `Docs & compliance lint` |
| C3 | Build and Install UX | 9 | Clean checkout, vendor, MSRV 1.89, `no_std`, wasm, and devcontainer CI | `devcontainer.yml`, `MSRV (Rust 1.89)` |
| C4 | Releases and Pre-built Binaries | 9 | Tag-driven signed releases, SLSA, cosign, CBOM, scoped SBOMs (`v0.0.24`) | `release.yml` |
| C5 | Packaging and Distribution | 5 | Ceiling 6 until D2: `kyberlib-hybrid` and `kyberlib-pkcs8` unpublished | `cargo-semver-checks` (planned) |
| C6 | Quality Gates in CI | 9 | 30 required contexts, complexity metrics, lock baseline, CT assembly/Valgrind | Branch protection on `main` |
| C7 | Supply Chain and Security | 9 | Scorecard 8.1, 0 alerts, `cargo vet` with no exemptions (`criterion` trusted through bheisler and ISRG's delta audits, D12, 2026-12-15). Ceiling 9 with one maintainer | `cargo-vet`, `scorecard.yml` |
| C8 | Community and Governance | 9 | Governance, CoC, SECURITY, SUPPORT, REUSE 352/352, Best Practices badge | `REUSE lint`, `Docs & compliance lint` |
| | **Average** | **8.5** | 68 / 8 = 8.5 | |

### Score History

| Date | Engineering | Repository | Change and Reason |
| --- | --- | --- | --- |
| 2026-11-29 | n/a | 5.9 (13-cat) | Plan v1 first scoring at `920a1a2` |
| 2026-12-05 | n/a | 7.4 (13-cat) | Plan v2 after PR `#268` review |
| 2026-12-05 | n/a | 7.9 (13-cat) | Plan v2.1 after `feat/v0.0.20` |
| 2026-12-12 | 8.4 | 8.3 | Plan v3: mapped to canonical two-scorecard format; F35 logged |
| 2026-12-15 | 9.0 | 8.5 | Plan 3.6, 0.0.26: re-scored against each bar. Performance 8 to 9 (two releases compared on the recorded host); Verification 9 to 10 (soak scored under Security); Product 8 to 9 (F35 closed, site on 0.0.25 with a facts check); C1 8 to 9 (F35); C7 8 to 9 (`criterion` trusted, no `cargo vet` exemptions) |

### Ceilings Code Cannot Lift

| Item | Today | Ceiling Now | What Lifts It |
| --- | --- | --- | --- |
| Scorecard `Code-Review` | 0 | 0 with one maintainer | A second maintainer |
| Scorecard `Contributors` | 0 | 0 with one maintainer | External contributors |
| Pure-Rust FIPS certification | None | Ceiling by D6 | Use `aws-lc-rs` `fips` backend |
| Satellite crates (`C5`) | 5 | 6 until D2 | Close audit (WP-K10) |

## 6. Findings

| ID | Severity | Category | Finding | Evidence | Provenance | Fixed By |
| --- | --- | --- | --- | --- | --- | --- |
| F19 | Medium | Security and Supply Chain | Only `kyberlib::SharedSecret::eq` was constant-time; other secrets used derived/plain `==` | Plan v2 audit | Read | P0.2 (WP-K14) |
| F20 | High | Verification and Reliability | Six required contexts matched no job name, blocking every PR | Fixed 2026-12-05 | Verified | P0.1 (WP-K1) |
| F21 | High | Verification and Reliability | `Cargo.lock` paired bindgen 0.73 with syn 3, breaking `fips` build | `eefbaa2` | Verified | P0.1 |
| F22 | Medium | Security and Supply Chain | `SECURITY.md` labelled `decapsulate` measured from a laptop run | `0a29697` | Read | P0.2 (WP-K3) |
| F23 | Medium | Verification and Reliability | CCTV claimed before vectors were vendored | `eefbaa2`, `15e3af3` | Verified | P0.1 (WP-K8) |
| F24 | Medium | Verification and Reliability | `fuzz_pkcs8_parse` used default KDF limits causing false timeouts | `37fb9b2` | Verified | P1.1 (WP-K5) |
| F25 | Medium | Product, DX and Observability | `release_notes.py` cut wrapped bullets and published generic notes | `c5d65d2` | Verified | P0.1 (WP-K2) |
| F26 | Low | Verification and Reliability | Complexity baseline keyed by line number, measuring lines only | `c5d65d2`, `2ab22f6` | Verified | P0.1 (WP-K15) |
| F27 | Medium | Product, DX and Observability | Required docs-lint failed with 49 broken links | `b6843ca` | Verified | P0.1 (WP-K6) |
| F28 | Low | Security and Supply Chain | CodeQL `rust/hard-coded-cryptographic-value` on fuzz harness password | `c85c4d5` | Verified | P0.1 |
| F29 | Medium | Verification and Reliability | CCTV `unluckysample`/accumulated hashes target FIPS 203 draft | `15e3af3` | Verified | P0.1 (WP-K8) |
| F30 | Medium | Verification and Reliability | `cargo update -p clap` moved bindgen back to syn 3 | `9c7136a` (`check_lock.py`) | Verified | P0.1 |
| F31 | Low | Security and Supply Chain | `dudect-bencher` 0.7.0 writes class 0 for both classes in raw log | Documented in dudect report | Verified | P0.2 (WP-K3) |
| F32 | High | Verification and Reliability | Weekly full Miri sweep exceeded 240-min timeout on `15adbcc` | [run 47948771365](https://github.com/sebastienrousseau/kyberlib/actions/runs/47948771365) | Verified | P0.3 (WP-K17) |
| F33 | Medium | Security and Supply Chain | Scorecard Signed-Releases 0 due to asset names; SBOM step attached nothing | `v0.0.23`, Scorecard 7.9 | Verified | P0.3 (WP-K18) |
| F34 | Low | Product, DX and Observability | `v0.0.23` attached SBOMs for 4 unpublished crates | `v0.0.24`, PR `#287` | Verified | P0.3 (WP-K20) |
| F35 | Low | Product, DX and Observability | `README.md` loads demo GIF from `raw.githubusercontent.com` instead of `cloudcdn.pro` | `README.md:28`; `curl -I` 404 on `demo-0.0.24.gif` and `demo-0.0.25.gif` | Verified | P0.5 |
| F36 | High | Product, DX and Observability | Published `0.0.24` CBOM contained invalid CycloneDX 1.6 enums (`mode: cca`, `padding: implicit-rejection`, `browser-wasm`, `wasm32`), historical `v0.0.7` / 60-vector metadata, and only ML-KEM-768 | `scripts/cbom.sh` vs `bom-1.6.schema.json`; `scripts/check_cbom.py` mutation test | Verified | Fixed on `feat/v0.0.25` |
| F37 | Medium | Product, DX and Observability | `docs/audits/READINESS.md` still reflected `v0.0.7` (`60/60`, `dudect` future work, `dry-run` unrun, `draft-04`) | `docs/audits/READINESS.md` vs `RELEASE-1.0-CHECKLIST.md` | Verified | Fixed on `feat/v0.0.25` |
| F38 | High | Security and Supply Chain | `fips::decapsulate` collapsed import/decap/length failures into `None`, triggering silent pure-Rust fallback in `backend.rs`, with no strict non-falling-back API or error tests | `crates/kyberlib/src/fips.rs`, `backend.rs`, `test_fips.rs` | Verified | Fixed on `feat/v0.0.25` (`fips::try_decapsulate`) |
| F39 | Medium | Quality Gates in CI | `strict_fips_decapsulate_all_sets_and_implicit_rejection` was 63 lines, over the 60-line cap, so `make ci` and PR `#288`'s `Docs & compliance lint` failed | `make check-complexity` on `faa0427` | Verified | Fixed in `82f283e` (split into two tests per parameter set) |
| F40 | Medium | Security and Supply Chain | The `kyberlib-hybrid` TLS clients called the infallible `decapsulate`, so under `fips` an AWS-LC failure was hidden by the pure-Rust fallback instead of reaching TLS as `internal_error` | `crates/kyberlib-hybrid/src/lib.rs`, `secp.rs`; `docs/kyberlib-hybrid/spec.md` | Verified | P0.9, `3dcc3e2` |
| F41 | Low | Product, DX and Observability | `docs/COMPARISON.md` described kyberlib at v0.0.16 with May 2026 figures, and listed shipped `kem` traits and cut COSE as planned | `docs/COMPARISON.md` header and matrix | Verified | P0.10, `6a964ca` |
| F42 | Low | Security and Supply Chain | `Cargo.lock` carried yanked `serde`, `serde_core` and `serde_derive` 1.0.229 (`cargo deny` warning) | `cargo deny check` | Verified | P0.11, `c039019` |
| F43 | Low | Performance and Resources | README and `docs/BENCHMARKS.md` headline numbers came from a `v0.0.7` `--quick` run on an Apple M1 Pro, and the cross-crate speed table was never reproduced | `docs/BENCHMARKS.md` note and host table | Verified | P0.12, `eb56564` |
| F44 | High | Security and Supply Chain | `kyberlib-c`, `kyberlib-cli`, `kyberlib-sdk-python` and `kyberlib-sdk-typescript` are at 0.0.18 and pin `kyberlib` 0.0.18, which GHSA-h7mh-pvcw-w44r affects (fixed in 0.0.19); none has a GitHub release or a registry package, and the site `VERSION` is 0.0.18 | `Cargo.toml`, `pyproject.toml`, `package.json` on each `main`; `gh release view` (none); crates.io, PyPI, npm 404; site `VERSION` | Verified | P0.13 (owner decision 2026-12-12: bump to 0.0.25 and make each README true; no registry publishing yet) |
| F45 | Medium | Product, DX and Observability | `kyberlib_mlkem768_validate_ek` in `kyberlib-c` checks only the length (it calls `MlKem768EncapKey::try_from_slice`), so it accepts an all-0xFF key whose coefficients exceed q; the ecosystem table and ADR 0010 said it validated the key | `kyberlib-c` unit test; `crates/kyberlib/src/ml_kem.rs` `try_from_slice` | Verified | Docs corrected (`713fefb`); ADR 0010 makes a real check or a rename a publishing condition |
| F46 | Low | Security and Supply Chain | `kyberlib-hybrid` clients returned `InvalidKey` both for a bad peer ECDH share (`illegal_parameter`) and, in principle, for a `fips` key import failure (`internal_error`); AWS-LC currently reports full-length key failures as `Decapsulation`, so the overlap was latent | `src/lib.rs`, `src/secp.rs`; FIPS test run | Verified | P0.17 (`1106063`) |
| F48 | Medium | Performance and Resources | On aarch64 kyberlib-simd had no kernels (every entry point declined), so kyberlib ran scalar code and took 1.44 to 1.70 times ml-kem 0.3.8's time on an Apple M1 Pro | `cargo bench -p kyberlib --bench compare` on the M1 at `903fb4f`, 2026-12-16 | Verified | P1.4 |
| F49 | Low | Quality Gates in CI | `scripts/ct-asm-check.sh` ended a function body at `.cfi_endproc`, which Mach-O mostly omits, so on macOS `make ci` counted 78, 74 and 29 branches in `cmov`, `verify` and `ct_eq` (limits 4, 4 and 1); introduced in `8aa9dba` | `make ci` on the M1 at `903fb4f` | Verified | Fixed on `#297` (a body also ends at the next global label) |
| F50 | Low | Quality Gates in CI | No CI job ran on Linux aarch64, so the run-time FEAT_SHA3 detection (`is_aarch64_feature_detected!`) that selects the SHA-3 Keccak there was never executed; macOS builds with the feature on | `.github/workflows/ci.yml` at `e96f796` (runners: ubuntu, macos, windows) | Verified | P1.5 |
| F51 | Medium | Product, DX and Observability | The audit RFP targeted `v0.0.22` and told vendors kyberlib had no `unsafe` code; `docs/COMPARISON.md`, `docs/kyberlib/safety.md` and the PQCTools row said the same, which is false for default builds from 0.0.26 (`kyberlib-simd`) | `docs/audits/RFP-v1.0.md` §1, §3.1, §3.3; PQCTools `#40`, `#41` | Verified | P1.2 (docs fixed on `#297`; PQCTools text prepared) |
| F52 | Low | Product, DX and Observability | This plan showed P0.5 as Partial (Done since 3.6), `0.0.25` as the next release, and named the audit and hybrid publishing P2.1 and P2.2 in P4 (they are P1.2 and P1.3) | Sections 7 and P4 of plan 3.8 | Verified | Plan 3.9 |
| F53 | Medium | Quality Gates in CI | `make bench-compare` failed on any benchmark added since the baseline release, so the release regression check could not run for 0.0.26 | Reference host run, 2026-12-16: criterion `Baseline 'v0.0.25' must exist` on `kem/ML-KEM-512/keygen` | Verified | Plan 3.10 (`--baseline-lenient`, `scripts/test_bench_regression.py`) |
| F54 | Medium | Governance | The audit tracker `#280` could stay open for months and blocked every `0.0.x` tag under the zero-open-issues rule | `AGENTS.md` §0 and §3; issue `#280` | Verified | Plan 3.10 (tracker in `docs/audits/README.md`) |
| F55 | Low | Documentation | `kyberlib-wasm`'s README linked `README.md#release-artefacts`, a heading removed in `4dd9f10` | lychee `--include-fragments`, 2026-12-16 | Verified | Plan 3.10 |
| F56 | Low | Documentation | The 0.0.25 dudect report called `n` the largest cropped test; dudect-bencher prints the size of the test with `max t` | `dudect-bencher` 0.7.0 `stats.rs` | Verified | Plan 3.10 |
| F57 | Low | Quality Gates in CI | The plan 3.10 history row had an unescaped `\|t\|`, which split the table and failed `markdownlint` on `#297` at `8f11a99` | CI run `49870519837`, `Docs & compliance lint` | Verified | Plan 3.11 |
| F58 | Low | Verification and Reliability | `scripts/dudect.sh` read `/proc/cpuinfo` for the CPU lines, so on macOS it printed none and an aarch64 report could not record its features | M1 run, 2026-12-16 | Verified | Plan 3.11 (`sysctl` on macOS) |
| F59 | Low | Documentation | The white paper said kyberlib runs scalar code on AArch64 and that no other architecture was measured, after the aarch64 kernels and the M1 comparison shipped | `paper/src/papers/kyberlib-whitepaper.tex` at `af12914` | Verified | Plan 3.12 (paper describes the aarch64 kernels and both dudect reports) |
| F60 | Low | Documentation | `CONTRIBUTING.md` described moving the test vectors to NIST ACVP as future work for v0.0.7, long after the move; it kept the silver criterion `documentation_current` Unmet | bestpractices.dev review, 2026-12-17 | Verified | Plan 3.13 (`#298`) |
| F61 | Low | Documentation | After 0.0.26 shipped the SIMD kernels, the README's "When not to use" still said kyberlib is pure Rust with SIMD to come from libcrux, and `docs/BENCHMARKS.md`, `docs/kyberlib/architecture.md`, the crate README and `scripts/miri.sh` said the same, and so does the `unsafe` comment in `lib.rs`; kyberlib.com repeated it on six pages | Site update for 0.0.26, 2026-12-17 | Verified | Plan 3.13 (`#298`; site `feat/v0.0.26`); the `lib.rs` comment in plan 3.14 (`3edf84b`), with the paper benchmark rerun at that commit |
| F62 | Low | Release | The satellites' `scripts/release_notes.py` wrote `Lockstep release <version> for <repo>` as the only What's Changed line and listed the archive's hash without `SHA256SUMS`, against the release standard (PR list, every asset); 0.0.25 and 0.0.26 shipped that way | Post-release audit of the satellites' 0.0.26 releases, 2026-12-17 | Verified | Plan 3.13: 0.0.25 and 0.0.26 notes corrected with `gh release edit`; generator fixed on each satellite's `feat/v0.0.27` (it also took a later tag as the previous one), tested offline and against the `v0.0.25` and `v0.0.26` tags |
| F63 | Medium | Verification | `scripts/bench_regression.py` read every `change/estimates.json` under `target/criterion`, so results left by an earlier run (18 `compare/*` from `make paper-bench`) were counted (35 for 0.0.27's 17-benchmark check) and a stale slowdown could fail the gate | 0.0.27 release evidence, 2026-12-17 (reported by the reference-host session) | Verified | Plan 3.15 (`feat/v0.0.28`: `--since`, tests in `make check-bench-gate`) |
| F64 | Medium | Security | `KEYS.asc` lacks the ECDSA key that signs `v0.0.26` and `v0.0.27` (registered on GitHub as a signing key), so `git -c gpg.ssh.allowedSignersFile=KEYS.asc verify-tag`, step 5 of `docs/VERIFYING.md`, fails for both | Site verification rerun for 0.0.27, 2026-12-17 | Verified | D16 (made: A); fixed in `607be90` |
| F47 | Low | Testing and Quality | `crates/kyberlib/tests/test_fips.rs` failed `clippy::unnested_or_patterns` under the CI job "FIPS backend (aws-lc-rs)" with `-D warnings`; local `make clippy` does not build `fips` | `cargo clippy -p kyberlib --all-targets --features fips -- -D warnings` | Verified | Fixed in `bcb1070` |

## 7. The Plan

Every item is marked Kept, Modified, Added, or Cut against plan v2.7.

### P0: Critical Fixes and Live Obligations (`v0.0.19` to `v0.0.25`)

| Item | Mark | State | Change | Done When |
| --- | --- | --- | --- | --- |
| P0.1 Gates, release truth, conformance, governance (WP-K1, WP-K2, WP-K6, WP-K7, WP-K8, WP-K13, WP-K15, WP-K16) | Kept | Done | 30 required contexts, Scorecard, CCTV, Go vectors, complexity metrics, `kem-traits`, bench regression gate, governance | Merged on `main` (`v0.0.19` to `v0.0.22`) |
| P0.2 Constant-time evidence (WP-K3, WP-K4, WP-K14) | Kept | Done | Value barriers, `ct_partial_eq!`, `CT assembly check`, release-gated full dudect reports | `dudect/0.0.25.md` passes (`max \|t\|` 2.70) |
| P0.3 Evidence that stays current (WP-K17, WP-K18, WP-K20) | Kept | Done | Miri subsetting, cosign/SLSA asset naming, published-only SBOMs | `v0.0.23` and `v0.0.24` released and verified |
| P0.4 Publish GHSA advisory (WP-K19) | Kept | Blocked | Publish GHSA-h7mh-pvcw-w44r and RUSTSEC entry (draft prepared for the owner, 2026-12-16) | Blocked until CVE is assigned |
| P0.5 Move README demo GIF to `cloudcdn.pro` | Added | Done | Publish `.github/demo.gif` to `cloudcdn.pro` as `demo-<version>.gif` and update `README.md:28` | `curl -sI` returns 200 and `README.md` has no `raw.githubusercontent.com` image |
| P0.6 Fix CBOM CycloneDX 1.6 validity and release validation | Added | Done | Removed invalid `mode`/`padding`/`browser-wasm`/`wasm32` enums; added ML-KEM-512/768/1024 assets, `dependencies` links, `source-package-capabilities` scope, and `scripts/check_cbom.py` in `release.yml` | `bash scripts/cbom.sh` and mutation test pass on `feat/v0.0.25` |
| P0.7 Reconcile capability, evidence, and hybrid RFC 10024 docs | Added | Done | Rewrote `docs/audits/READINESS.md` as authoritative matrix; updated `docs/audits/README.md`, `docs/BENCHMARKS.md`, `docs/kyberlib-hybrid/spec.md` (RFC 10024 status), and `README.md` link | Zero conflicting claims across `READINESS.md`, `RELEASE-1.0-CHECKLIST.md`, and `docs/FIPS.md` |
| P0.8 Strict FIPS decapsulation path without silent fallback | Added | Done | Added `kyberlib::fips::try_decapsulate::<P>` returning explicit `KyberLibError` with zero fallback and preserving implicit rejection; updated `docs/FIPS.md` and `test_fips.rs` | `fips::try_decapsulate` unit and integration tests pass on `feat/v0.0.25` |
| P0.9 Hybrid TLS clients propagate backend failures | Added | Done | Strict `try_decapsulate` on the typed decapsulation keys; the X25519, P-256 and P-384 hybrid clients use it; X-Wing keeps its infallible interface | Strict and plain paths agree for all sets in both builds; under `fips` a corrupted `H(ek)` is an error; mutation-checked (`3dcc3e2`) |
| P0.10 Refresh `docs/COMPARISON.md` | Added | Done | crates.io facts dated 2026-12-12; adoption table; unverified competitor cells marked | Every kyberlib claim traced to the repository (`6a964ca`) |
| P0.11 Dependency sweep | Added | Done | 45 updates covered by imported cargo-vet audits (aws-lc-rs 1.20.0, serde 1.0.230); 37 unaudited updates held; no audit certified | `cargo vet` 251 audited, 1 exempted; lock 250/250; MSRV, `fips` and wasm builds pass (`c039019`) |
| P0.12 Re-measure benchmarks on the reference host | Added | Done | Full criterion windows, core 4 (Zen 5c); `v0.0.24` baseline from its tag; `make bench-compare` | All 8 operations within 1.5% of `v0.0.24` (gate 5%) (`eb56564`) |
| P0.13 Family repositories on 0.0.25 | Added | Done | Owner decision 2026-12-12: worked from this session; bump each to 0.0.25 on `kyberlib` 0.0.25, make every README say what the code does today, mark the CLI, C library and SDKs experimental previews, signed GitHub releases only, no registry packages until they are built out (same reasoning as D2). One canonical ecosystem table in every README. PRs: kyberlib-c #3, kyberlib-cli #3, SDKs and site in review | CI on each PR goes green only once `kyberlib` 0.0.25 is on crates.io; then refresh lockfiles<br>**Done 2026-12-15.** All four on 0.0.25 with green CI on `main` and OpenSSF Best Practices passing badges (projects 18057 to 18060); the site on 0.0.25 (site PR `#10`). |
| P0.14 Full dudect run for 0.0.25 | Added | Done | `docs/audits/dudect/0.0.25.md`, pinned core, 200,000 samples per class | Both decapsulation tests under the 4.5 gate (t = 2.06, -2.70); `scripts/check-dudect-report.sh 0.0.25` OK (`0138c72`) |
| P0.15 `criterion` 0.8.2 (revises D12) | Added | Done | Benchmark-only `criterion` 0.5.1 to 0.8.2 without default features; `std::hint::black_box` | Lockfile 250 to 241; `cargo vet` passes with the one exemption moved to 0.8.2; MSRV 1.89 builds; benches compile (`bcb1070`) |
| P0.16 ADR 0010, C FFI boundary | Added | Done | C ABI stays in `kyberlib-c`, outside the `forbid(unsafe_code)` core; publishing conditions written down | `docs/adr/0010-c-ffi-boundary.md` (`6a9df8b`, `713fefb`) |
| P0.17 RFC 10024 clause-by-clause reconciliation | Added | Done | Six normative statements mapped to checks, errors, alerts and tests in `docs/kyberlib-hybrid/spec.md`; client ML-KEM errors pinned to `Decapsulation` | `p384_backend_failure_is_decapsulation` passes on both backends (`1106063`) |

### P1: Core Architecture and Performance (`v0.0.25` and later)

| Item | Mark | State | Change | Done When |
| --- | --- | --- | --- | --- |
| P1.1 28-day fuzz soak (WP-K5) | Kept | Partial | Keep nightly fuzzing green for 28 consecutive days | 2027-01-02 with zero failed nights |
| P1.2 Third-party security audit (WP-K10) | Kept | Open | Maintainer sends RFP (`docs/audits/RFP-v1.0.md`, checklist in `docs/audits/README.md`) and closes findings; the RFP now proposes `v0.0.26`, the first release with `unsafe` code, as the target (F51) | Audit report published, findings closed |
| P1.3 Publish satellite crates (WP-K11) | Kept | Blocked | Publish `kyberlib-hybrid` and `kyberlib-pkcs8` after audit (D2) | Both crates live on crates.io |
| P1.4 aarch64 kernels in kyberlib-simd | Added | Partial (on `#297`, not merged) | NEON NTT, inverse NTT, basemul, rejection sampling, eta = 2 and 3 samplers, `Compress_10` and `Compress_11`; FEAT_SHA3 Keccak on two states; each tested against the scalar code | `cargo bench -p kyberlib --bench compare` on an M1 shows every ratio at or under 1.00 (0.81 to 1.00 on 2026-12-16), and `#297` is merged (CI green at `e96f796`) |
| P1.5 Linux aarch64 CI | Added | Done (on `#297`) | Job `SIMD level aarch64 Linux` on `ubuntu-24.04-arm`: kyberlib-simd and kyberlib tests and ACVP at `KYBERLIB_SIMD` off, avx2 and max, and no_std with `+sha3` (F50) | The four legs pass on `#297` and the runner reports `sha3: yes`; owner decides whether to make them required |

### P2: Differentiators Backed by Research (later)

| Item | Mark | State | Change | Done When |
| --- | --- | --- | --- | --- |
| P2.1 `libcrux-ml-kem` verified backend (WP-K12) | Kept | Blocked | Re-evaluate after eprint 2026/192 fixes (D3) | Recheck on 2027-03-01 |

### P3: Machine-Checked Correctness in Lean 4 (parallel track, after 0.0.25)

Added in plan 3.3 to 3.5 (2026-12-15). kyberlib suits Aeneas: safe Rust only, no SIMD since ADR 0009, one reference path. (Since ADR 0011 the SIMD kernels live in `kyberlib-simd`, and the extraction builds kyberlib without its `simd` feature.) Charon lowers the crate's MIR to LLBC; Aeneas turns that into pure Lean 4 functions; the proofs compare them with a Lean specification of FIPS 203. The proofs cover values and panic-freedom for every input within stated bounds, not timing (dudect, the assembly check and Valgrind stay), not code generation below MIR, and not the `fips` backend, `kyberlib-hybrid`, `kyberlib-pkcs8`, the wasm bindings or the randomness source. Scope and gate status follow D13. Nothing here has been run.

| Item | Mark | State | Done When |
| --- | --- | --- | --- |
| P3.1 Extraction spike: Charon + Aeneas over the pure-Rust path | Added | Done 2026-12-15: every function extracts (0 errors) and `lake build Kyberlib` passes with no `sorry`; 32 axioms form the trusted boundary (`proofs/lean/README.md`); weekly and on PRs touching the crate | The arithmetic layer extracts and `lake build` passes; one fix named per blocker |
| P3.2 FIPS 203 specification in Lean, checked by vectors | Added | Open | The specification passes 180/180 ACVP; a second reader signs it off |
| P3.3 Panic-freedom and correctness of the arithmetic layer | Added | Open | No `sorry`; `#print axioms` shows only Lean core and the Aeneas library |
| P3.4 K-PKE and ML-KEM end to end | Added | Open | Top-level theorems for all three parameter sets; every assumption listed in `docs/VERIFICATION.md` |
| P3.5 Proof gate and evidence labels | Added | Open | `Lean proofs` fails on drift or a `sorry`; required once D13 says so |
| P3.6 Trusted challenge statements, checked by Comparator | Added | Open | Comparator accepts every listed theorem and rejects a weakened statement |
| P3.7 Claims catalogue | Added | Open | Every public claim has an entry in `docs/claims.yaml`; docs check green |
| P3.8 The algebra under the specification, proved with Mathlib | Added | Open | NTT ring isomorphism and reduction identities accepted by Comparator |
| P3.9 Correctness when the noise is small | Added | Open | Theorem accepted for all three parameter sets |
| P3.10 Failure probability and security, sourced and recomputed | Added | Done: the failure rate is recomputed in CI (`make check-failure-rate`) and `docs/ASSURANCE-CASE.md` section 6 cites the source of each security claim | Every number in the docs traces to a theorem, a paper or the script |

### P4: Ecosystem to 10/10 and Competitive Position

The PQCTools index scores tools on eight Yes/No capability columns, so a single-algorithm library shows six Nos next to commercial suites; what sets kyberlib apart (conformance evidence, constant-time reports, the FIPS 140-3 route, signed releases) fits only in its comment. The levers that move kyberlib's position are, in order: the audit (P1.2), publishing the hybrid TLS crate (P1.3, X25519MLKEM768 is what commercial entries lead with), adoption signals (a rustls `CryptoProvider` on kyberlib), and the Lean proofs, which no other pure-Rust ML-KEM crate outside libcrux offers. ML-DSA is held: a second algorithm doubles the audit and evidence burden before the first is audited.

| Item | Repository | Change | Done When | State |
| --- | --- | --- | --- | --- |
| P4.1 OpenSSF Best Practices silver | kyberlib | Answer the silver criteria from existing evidence, as for the satellites. 2026-12-17: all 55 answers entered on bestpractices.dev (45 Met, 7 N/A, 3 Unmet), silver 96%; `documentation_current` turns Met when `#298` merges (F60) | Silver at 100%, Scorecard `CII-Best-Practices` 7; the last MUST, `access_continuity`, needs a second admin or a written succession arrangement (P4.6) | Partial |
| P4.2 Satellite silver gaps | kyberlib-c, -cli, -sdk-python, -sdk-typescript | `docs/VERIFYING.md` in all four; CodeQL in c, cli and python; `Cargo.lock` and install targets in c; `exports` in the TypeScript `package.json`. 2026-12-16: all four prepared on `feat/v0.0.26` with each repository's gate passing; CodeQL default setup is an owner setting; the TypeScript `exports` needs a build step (D15) | Silver at 100% on all four | Partial |
| P4.3 Signed satellite releases | the four satellites | A signed GitHub release with provenance per satellite, as D2-style previews (no registry packages) | Scorecard `Signed-Releases` above 0 | Open |
| P4.4 rustls provider | new crate or kyberlib-hybrid | A rustls `CryptoProvider` exposing X25519MLKEM768 from kyberlib | Works in a rustls client and server test; published once D2 allows | Open, after P1.3 |
| P4.5 PQCTools row | external | Maintainer update with the evidence (PQCTools `#41`) | Merged | Open (`#41`) |
| P4.6 Second maintainer | all | Invite a co-maintainer with review rights | Scorecard `Code-Review` and `Contributors` above 0; C7 ceiling lifts | Open (owner) |

### Item Detail

#### P0.4. Publish GHSA Advisory (WP-K19)

- **Problem:** GHSA-h7mh-pvcw-w44r has no assigned CVE yet.
- **Change:** Publish GHSA-h7mh-pvcw-w44r and submit the corresponding RUSTSEC entry.
- **Files:** External (GitHub Security Advisories, RustSec advisory-db).
- **Interface:** None.
- **Test first:** `cargo deny check advisories` once published.
- **Done when:** Advisory and RUSTSEC IDs are both published and linked.
- **Gate:** `cargo-deny`.
- **Breaking:** None.
- **Rollback:** Irreversible once published.
- **Effort:** S · **Depends on:** External CVE assignment · **Owner:** Sebastien Rousseau

#### P0.5. Move README Demo GIF to `cloudcdn.pro`

- **Problem:** F35 (`README.md:28`). `standards` `origin/main` (`7646437`) §7.1.1 requires every README image to come from `cloudcdn.pro` under an immutable versioned name.
- **Change:** Upload `.github/demo.gif` to `sebastienrousseau/cloudcdn.pro` at `clients/kyberlib/v1/images/demo-0.0.25.gif` and update `README.md:28` to point to that URL.
- **Files:** `README.md`, `sebastienrousseau/cloudcdn.pro` (external repo).
- **Interface:** README image URL changes from `raw.githubusercontent.com` to `https://cloudcdn.pro/kyberlib/v1/images/demo-0.0.25.gif`.
- **Test first:** `curl -sI https://cloudcdn.pro/kyberlib/v1/images/demo-0.0.25.gif` currently returns HTTP 404.
- **Done when:** URL returns HTTP 200 and `grep raw.githubusercontent.com README.md` returns no matches.
- **Gate:** `Docs & compliance lint`.
- **Breaking:** None.
- **Rollback:** Revert `README.md:28` (do not delete published immutable asset on `cloudcdn.pro`).
- **Effort:** S · **Depends on:** Push to `sebastienrousseau/cloudcdn.pro` · **Owner:** Sebastien Rousseau

#### P1.1. 28-Day Fuzz Soak (WP-K5)

- **Problem:** `docs/RELEASE-1.0-CHECKLIST.md` item 4 requires a 28-day green fuzz soak.
- **Change:** Keep `fuzz-nightly.yml` running green through 2027-01-02.
- **Files:** `.github/workflows/fuzz-nightly.yml`.
- **Interface:** None.
- **Test first:** N/A (already green nightly since 2026-12-05).
- **Done when:** 28 consecutive nightly runs succeed on 2027-01-02.
- **Gate:** `fuzz-nightly.yml`.
- **Breaking:** None.
- **Rollback:** N/A.
- **Effort:** S · **Depends on:** None (calendar time) · **Owner:** Sebastien Rousseau

#### P1.2. Third-Party Security Audit (WP-K10)

- **Problem:** No independent cryptographic audit yet (tracked in `docs/audits/README.md` since 0.0.26; was `#280`).
- **Change:** Maintainer confirms `[ADJUST]` fields in `docs/audits/RFP-v1.0.md`, sends RFP, and remediates findings.
- **Files:** `docs/audits/RFP-v1.0.md`.
- **Interface:** None.
- **Test first:** The Status checklist in `docs/audits/README.md` has unticked steps.
- **Done when:** Audit report is committed under `docs/audits/` and all findings are closed.
- **Gate:** `Docs & compliance lint`.
- **Breaking:** None unless audit finds an API issue.
- **Rollback:** N/A.
- **Effort:** L · **Depends on:** D4 (optional), external auditor · **Owner:** Sebastien Rousseau

#### P1.3. Publish Satellite Crates (WP-K11)

- **Problem:** `kyberlib-hybrid` and `kyberlib-pkcs8` are `publish = false` (D2).
- **Change:** Set `publish = true` and release after WP-K10 closes.
- **Files:** `crates/kyberlib-hybrid/Cargo.toml`, `crates/kyberlib-pkcs8/Cargo.toml`.
- **Interface:** Crates published to crates.io.
- **Test first:** Crates return 404 on crates.io.
- **Done when:** Both crates resolve via `cargo add`.
- **Gate:** `release.yml`.
- **Breaking:** None.
- **Rollback:** Yank versions if needed (irreversible on crates.io).
- **Effort:** S · **Depends on:** P1.2 (WP-K10) · **Owner:** Sebastien Rousseau

#### P2.1. `libcrux-ml-kem` Verified Backend (WP-K12)

- **Problem:** Deferred pending eprint 2026/192 fixes (D3).
- **Change:** Re-evaluate `libcrux-ml-kem` on 2027-03-01.
- **Files:** `docs/DEPENDENCIES.md`.
- **Interface:** Optional backend feature.
- **Test first:** N/A until recheck.
- **Done when:** Decision recorded in ADR or feature implemented.
- **Gate:** `clippy`, `NIST ACVP vectors`.
- **Breaking:** None (additive).
- **Rollback:** Remove optional feature.
- **Effort:** M · **Depends on:** Upstream `libcrux-ml-kem` fixes · **Owner:** Sebastien Rousseau

### Release Map

| Release | Phase | Items | Breaking | Categories Lifted | Target |
| --- | --- | --- | --- | --- | --- |
| `0.0.19` | P0 | WP-K1, WP-K2, WP-K4, WP-K6, WP-K8 | No | Verification, Security, Governance | Released |
| `0.0.20` | P0 | WP-K3, WP-K13, WP-K14 | No | Security, Architecture | Released |
| `0.0.21` | P0 | WP-K5 (partial), WP-K8, WP-K9, WP-K15, WP-K16 | No | Verification, Performance | Released |
| `0.0.22` | P0 | WP-K6, WP-K7 | No | Product/DX, Documentation | Released |
| `0.0.23` | P0 | WP-K17, WP-K18 | No | Verification, Supply Chain | Released |
| `0.0.24` | P0 | WP-K20 | No | Supply Chain, Releases | Released |
| `0.0.25` | P0 | P0.5, P0.6 to P0.17 | No | Security, Product/DX, Supply Chain | Released 2026-12-12 |
| `0.0.26` | P1/P3 | `kyberlib-simd` (ADR 0011), `key-cache`, P1.4, P1.5, P3.1, P3.10, F51 docs, F53 to F59 | No | Performance, Verification | Released 2026-12-17 |
| `0.0.27` | P4 | F60, F61, F62, benchmark baseline `v0.0.26`, satellites and site on 0.0.26, satellites 0.0.27 merged | No | Documentation, Product/DX | Released 2026-12-17 |
| `0.0.28` | P4 | F63, F64, benchmark baseline `v0.0.27` | No | Verification, Security | Next (`feat/v0.0.28`) |
| Later | P1/P2 | P1.1 to P2.1 | No | Security, Packaging, Architecture | 2027 |

**This week:** owner sends the RFP (`docs/audits/README.md`) with the `v0.0.26` target; keep nightly fuzzing green to 2027-01-02.

## 8. Risks and Trade-offs

| Risk or Trade-off | Likelihood | Impact | Mitigation | Trigger to Act |
| --- | --- | --- | --- | --- |
| Required-check name drifts from job name (F20) | Medium | High: every PR blocked | Update branch protection in the same PR as any job rename | Check shows "Expected" with no matching job |
| Full `cargo update` moves bindgen back to syn 3 (F21/F30) | Medium | Medium: `fips` build breaks | `check_lock.py` and `--locked` on `fips` job | `FIPS backend (aws-lc-rs)` or `check-lock` fails |
| `cloudcdn.pro` GIF published before URL confirmed | Low | Low: stale cache | Never overwrite published assets; always version filename | HTTP 404 or wrong image served |

## 9. Not to Build

- **Cut** AVX2 assembly backend and `kyberlib-asm` (D7, ADR 0009): replaced by `#![forbid(unsafe_code)]` pure Rust.
- **Cut** `kyberlib-cose` (D5, `#169` closed): not needed for core ML-KEM adoption.
- **Cut** CMVP submission for the pure-Rust core (D6, ADR 0007): certified use uses `aws-lc-rs` `fips` backend.

**Unchanged and still out of scope:** Custom PRNGs, unreviewed `unsafe` code in `crates/kyberlib`.

## 10. Definition of Done

The plan is complete when:

- every Engineering Scorecard category and every Repository Standard category meets its 10/10 bar on the default branch;
- every bar's gate is a required status check;
- the last two releases kept every category (no waivers);
- every claim in the README and docs points to the test or benchmark that proves it;
- the ceilings in section 5 are lifted or still recorded with their reason.

## 11. Method and Evidence

- **Read:** `AGENTS.md`, `DEVELOPMENT.md`, `README.md`, `docs/IMPLEMENTATION-PLAN.md` (v2.7), `standards` `origin/main` (`7646437`) `AGENTS.md`, `README-TEMPLATE.md`, `IMPLEMENTATION-PLAN-TEMPLATE.md`, `PR-TEMPLATE.md`, `docs/PLANS.md`, on 2026-12-12.
- **Not done:** Competitor star/download counts were not re-queried on 2026-12-12; `cloudcdn.pro` upload requires access to `sebastienrousseau/cloudcdn.pro`.

| Command | Result | Date |
| --- | --- | --- |
| `make check-docs check-lock check-complexity kyberslash-guard non-exhaustive-guard` | Pass | 2026-12-12 |
| `reuse lint` | Pass (352 / 352 files) | 2026-12-12 |
| `gh api .../dependabot/alerts` | 0 open | 2026-12-12 |
| `gh api .../code-scanning/alerts` | 0 open | 2026-12-12 |
| `gh api .../secret-scanning/alerts` | 0 open | 2026-12-12 |
| `curl -sI https://cloudcdn.pro/kyberlib/v1/images/demo-0.0.24.gif` | HTTP 404 | 2026-12-12 |

## 12. Family Members

| Repository | Role | Latest Release | Plan Coverage |
| --- | --- | --- | --- |
| `sebastienrousseau/kyberlib` | Lead | `v0.0.26` (2026-12-17) | This plan |
| `sebastienrousseau/kyberlib-c` | C FFI | `v0.0.27` (2026-12-17) | This plan |
| `sebastienrousseau/kyberlib-cli` | CLI | `v0.0.27` (2026-12-17) | This plan |
| `sebastienrousseau/kyberlib-sdk-python` | Python SDK | `v0.0.27` (2026-12-17) | This plan |
| `sebastienrousseau/kyberlib-sdk-typescript` | TypeScript SDK | `v0.0.27` (2026-12-17) | This plan |
| `sebastienrousseau/kyberlib.github.io` | Docs site | No release; 0.0.26 deployed 2026-12-17 (`ef4d5b3`) | This plan |

## 13. Sources

Repository facts read on 2026-12-12 at `83fa86c` (`main`) and `26e725b` (`feat/v0.0.25`) using `git`, `gh`, `curl`, `make`, and `reuse`.

- Verified `sebastienrousseau/standards` `origin/main` at `7646437` (`AGENTS.md`, `README-TEMPLATE.md`, `IMPLEMENTATION-PLAN-TEMPLATE.md`, `PR-TEMPLATE.md`, `docs/PLANS.md`)
- Verified OpenSSF Scorecard API `https://api.securityscorecards.dev/projects/github.com/sebastienrousseau/kyberlib` (7.9 on 2026-12-08)
- Verified `https://cloudcdn.pro/kyberlib/v1/logos/kyberlib.svg` (HTTP 200)
- Unverified `https://cloudcdn.pro/kyberlib/v1/images/demo-0.0.24.gif` and `demo-0.0.25.gif` (HTTP 404 on 2026-12-12)

## 14. Plan History

| Plan Version | Date | Change |
| --- | --- | --- |
| 1 | 2026-11-29 | First plan, from the audit at `920a1a2`; folds `PLAN.md` and the v1.0 checklist |
| 2 | 2026-12-05 | Review of PR `#268`: status and work-package states; findings F19 to F28; D11; WP-K14 to WP-K16; rescore (estimate 7.4) |
| 2.1 | 2026-12-05 | `#268` merged; M2 and M3 code done on `feat/v0.0.20`; F29 to F31; D11 made, D12 opened; rescore 7.9 |
| 2.2 | 2026-12-05 | `v0.0.19` released; `#270` merged; D12 made; Scorecard 7.5; satellite CI and release workflows fixed |
| 2.5 | 2026-12-07 | `v0.0.22` released; `v0.0.23` prepared; F32 and F33; M6 with WP-K17 to WP-K19; Scorecard 7.7 |
| 2.6 | 2026-12-08 | `v0.0.23` released; Miri sweep green on release commit; F34 and WP-K20; Scorecard 7.9 (Signed-Releases 0 to 2); `v0.0.24` prepared |
| 2.7 | 2026-12-08 | `v0.0.24` released with exactly two SBOMs; WP-K20 done, F34 closed |
| 3 | 2026-12-12 | Migrated to canonical `IMPLEMENTATION-PLAN-TEMPLATE.md` (`standards` `7646437`); added two-scorecard format; recorded fresh hygiene and F35/P0.5 (`cloudcdn.pro` demo GIF) |
| 3.1 | 2026-12-12 | Deep-dive review of `feat/v0.0.25`: F39 to F42; P0.9 to P0.12 done; F43, F44 and P0.13 (family repositories at 0.0.18); dependency baseline 253 to 250 |
| 3.2 | 2026-12-12 | Owner chose all extras for 0.0.25: P0.14 dudect, P0.15 `criterion` 0.8.2 (D12 revised), P0.16 ADR 0010, P0.17 RFC 10024 reconciliation; P0.13 in progress from this session (correct, don't publish); F45 to F47; dependency baseline 250 to 241 |
| 3.3 to 3.5 | 2026-12-15 | On the plan page: P3 Lean 4 track (P3.1 to P3.10), D13, the evidence chain from code to security claim |
| 3.6 | 2026-12-15 | 0.0.26 merged (`#290`): P0.5 and P0.13 Done, F35 closed; re-scored against each bar (engineering 9.0, repository 8.5); C7 to 9 by trusting bheisler for `criterion`; P3 and D13 copied in from the plan page |
| 3.7 | 2026-12-15 | `#294`, site `#11`, cloudcdn.pro `#289` merged; PQCTools `#40` merged, `#41` open; D13 made (A); P3.10 done (failure rate recomputed in CI); P3.1 toolchain pinned with extraction script and manual workflow; P4 ecosystem and competitive-position items |
| 3.8 | 2026-12-16 | `#297` verified on an Apple M1 Pro; F48 (aarch64 ran scalar code) and F49 (`ct-asm-check` on Mach-O); P1.4 aarch64 kernels added on `#297`: 0.81 to 1.00 of ml-kem's time on the M1 |
| 3.9 | 2026-12-16 | `#297` green at `e96f796`; P4.1 and P4.2 prepared (silver answers, roadmap, assurance case, satellite branches); D15 opened; F50 and P1.5 (Linux aarch64 CI job); F51 (RFP and docs said no `unsafe`; RFP target proposed as `v0.0.26`); F52 (plan drift: P0.5 Done, release map, P4 item names); RustSec draft, RFP send and PQCTools text prepared for the owner |
| 3.10 | 2026-12-16 | Release evidence from the reference host (dudect `max \|t\|` 2.59 on three benches; all 8 shared benchmarks faster than `v0.0.25`); version 0.0.26 on `#297`; F53 to F56; audit tracker moved from `#280` to `docs/audits/README.md`; P1.5 Done; D15 made (A); release order for `kyberlib-simd` |
| 3.11 | 2026-12-16 | 3.10 commits on `#297` (`8f11a99`); F57 (markdownlint on the 3.10 row) and F58 (`dudect.sh` on macOS) fixed; aarch64 dudect report on the M1 (`max \|t\|` 2.52); P3.10 Done (security sources in the assurance case) |
| 3.12 | 2026-12-16 | `#297` green at `af12914` after a rerun of a flaky `wasm-pack` job; F59 (white paper on aarch64) fixed; paper benchmark rerun at `af12914` (sources identical to the release) |
| 3.13 | 2026-12-17 | `v0.0.26` released (`kyberlib`, `kyberlib-wasm`, `kyberlib-simd` on crates.io; `kyberlib-simd` published by hand after a byte-identical dry run, trusted publisher added); silver answers entered (96%); F60 to F62; benchmark baseline `v0.0.26`; satellites moved to 0.0.26; `#298` opens 0.0.27 |
| 3.14 | 2026-12-17 | Version 0.0.27 on `#298` (`3edf84b`) with the `lib.rs` F61 fix and `kyberlib-simd` declared first-party to `cargo vet`; release evidence from the reference host (`31f0c86`: dudect `max \|t\|` 2.11, no regression against `v0.0.26`, paper benchmark rerun); satellites' 0.0.27 PRs merged |
| 3.15 | 2026-12-17 | `v0.0.27` released (`kyberlib`, `kyberlib-wasm`, `kyberlib-simd` by the workflow); the four satellites on `kyberlib` 0.0.27 and tagged `v0.0.27`; F63 (stale benchmark comparisons, fixed on `feat/v0.0.28`; the 3.14 count of 35 corrected to 17) and F64 (`KEYS.asc` lacks the tag-signing key); D16 opened |
| 3.16 | 2026-12-17 | kyberlib.com live on 0.0.27 (#13), its images on cloudcdn.pro (#292); kyberlib-cli #18 merged; D16 made (A) and F64 fixed in kyberlib and the four satellites |

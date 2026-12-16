# v1.0.0 readiness checklist

> Last Updated: 2026-12-08 · Implementation plan:
> [`docs/IMPLEMENTATION-PLAN.md`](IMPLEMENTATION-PLAN.md)

`v1.0.0` is the first release that freezes the public API. Every item
below must be met, and stay met for at least one month, before it is
tagged. Under the repository's versioning rule (`AGENTS.md` §3: `0.0.999`
before `0.1.0`), `v1.0.0` is far off; this list exists so the bar is
written down and checked as the work moves.

Update the **Status** column with evidence (a run, a commit, a report)
whenever an item changes.

| # | Criterion | How it is checked | Status |
|---|-----------|-------------------|---------------------|
| 1 | NIST ACVP vectors pass for ML-KEM-512, -768 and -1024 | `make acvp` (`crates/kyberlib/tests/test_acvp.rs`), in CI | Met: 180/180 |
| 2 | dudect shows no leakage in decapsulation | `cargo xtask dudect full` on a quiet, pinned machine (`docs/BENCHMARKS.md`) | Met with a caveat: full run PASS at every release from 0.0.20, latest `max \|t\|` 2.70 ([`docs/audits/dudect/0.0.25.md`](audits/dudect/0.0.25.md)); pinned laptop core with boost on, so re-run on an isolated core before `v1.0.0` |
| 3 | Full Miri sweep clean, including the big-endian target | `.github/workflows/miri-weekly.yml` (`scripts/miri.sh full`) | Met: the full sweep of the `v0.0.23` release commit `986ef80`, big-endian `mips64-unknown-linux-gnuabi64` included, passed in 30 minutes on 2026-12-08 ([run 47948771365](https://github.com/sebastienrousseau/kyberlib/actions/runs/47948771365)). Stays met while `miri-weekly.yml` is green; WP-K17 (vector suites sampled under Miri, F32) keeps it inside the 240-minute limit |
| 4 | Fuzzing soak without crashes for 4 consecutive weeks | `.github/workflows/fuzz-nightly.yml` + `fuzz-smoke` | In progress: the nightly soak runs six targets for 30 minutes each; day 1 passed on 2026-12-05 ([run 47545012045](https://github.com/sebastienrousseau/kyberlib/actions/runs/47545012045)). Met on 2027-01-02 if no night fails |
| 5 | cargo-vet clean with no exemptions for kyberlib's own dependencies | `cargo vet`; `supply-chain/config.toml` | Met on 2026-12-15: no exemptions. `serde` is cleared by trusting dtolnay (D12); `criterion` 0.8.2 by trusting bheisler, who published 0.4.0, plus ISRG's imported delta audits from 0.4.0 to 0.8.2 (`safe-to-run`). Removing the trust makes `cargo vet --locked` fail on `criterion` 0.8.2 |
| 6 | Third-party audit findings resolved and re-verified | Published report under `docs/audits/` | Not met: D1 is made; the RFP now proposes `v0.0.26`, the first release with `unsafe` code, as the target, for the maintainer to confirm; the RFP is ready to send ([`docs/audits/RFP-v1.0.md`](audits/RFP-v1.0.md)), tracked in [#280](https://github.com/sebastienrousseau/kyberlib/issues/280) |
| 7 | Public API frozen for 4 weeks (no SemVer-breaking change merged) | `cargo-semver-checks` in CI, merge history | In progress: no breaking change since `v0.0.19` (2026-12-05); `cargo semver-checks --baseline-rev v0.0.19 --release-type minor` passes all 202 applicable checks on 2026-12-06. Met on 2027-01-02 if none lands |

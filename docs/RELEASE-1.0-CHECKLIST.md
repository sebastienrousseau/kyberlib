# v1.0.0 readiness checklist

> Last Updated: 2026-12-07 · Implementation plan:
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
| 2 | dudect shows no leakage in decapsulation | `cargo xtask dudect full` on a quiet, pinned machine (`docs/BENCHMARKS.md`) | Met with a caveat: full run PASS at every release from 0.0.20, latest `max \|t\|` 1.82 ([`docs/audits/dudect/0.0.23.md`](audits/dudect/0.0.23.md)); pinned laptop core with boost on, so re-run on an isolated core before `v1.0.0` |
| 3 | Full Miri sweep clean, including the big-endian target | `.github/workflows/miri-weekly.yml` (`scripts/miri.sh full`) | Not met until the release commit is swept: the 2026-12-04 clean sweep ([run 47419226342](https://github.com/sebastienrousseau/kyberlib/actions/runs/47419226342)) ran on `920a1a2`, before the vector suites, and the 2026-12-07 sweep on `15adbcc` hit its 240-minute limit (F32). With WP-K17 (vector suites sampled under Miri) a local full sweep of `feat/v0.0.23`, big-endian included, is clean in 20 minutes on 2026-12-07; `miri-weekly.yml` is dispatched on the `v0.0.23` commit |
| 4 | Fuzzing soak without crashes for 4 consecutive weeks | `.github/workflows/fuzz-nightly.yml` + `fuzz-smoke` | In progress: the nightly soak runs six targets for 30 minutes each; day 1 passed on 2026-12-05 ([run 47545012045](https://github.com/sebastienrousseau/kyberlib/actions/runs/47545012045)). Met on 2027-01-02 if no night fails |
| 5 | cargo-vet clean with no exemptions for kyberlib's own dependencies | `cargo vet`; `supply-chain/config.toml` | Not met: `serde` is cleared by trust (D12); one exemption remains, `criterion` 0.5.1 (`safe-to-run`, benchmarks only, kept exempt by D12) |
| 6 | Third-party audit findings resolved and re-verified | Published report under `docs/audits/` | Not met: D1 is made and the audit proceeds against `v0.0.22`; the RFP is ready to send ([`docs/audits/RFP-v1.0.md`](audits/RFP-v1.0.md)), tracked in [#280](https://github.com/sebastienrousseau/kyberlib/issues/280) |
| 7 | Public API frozen for 4 weeks (no SemVer-breaking change merged) | `cargo-semver-checks` in CI, merge history | In progress: no breaking change since `v0.0.19` (2026-12-05); `cargo semver-checks --baseline-rev v0.0.19 --release-type minor` passes all 202 applicable checks on 2026-12-06. Met on 2027-01-02 if none lands |

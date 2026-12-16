# kyberlib — Audit materials package

> The complete set of links, commit SHAs, and pointers the maintainer
> hands to a vendor on contract signing. Pair with `RFP-v1.0.md`.

## 1. The repository

* Clone: `git clone https://github.com/sebastienrousseau/kyberlib.git`
* Audit target tag: `v0.0.26`, the first release with `unsafe` code (`kyberlib-simd`); D1 in `docs/IMPLEMENTATION-PLAN.md` named `v0.0.22`, and the RFP (§1) asks the maintainer to confirm the tag before sending.
* HEAD at audit kickoff: (filled in at handover — see the maintainer's
  pin-commit reference in the contract exhibit)

## 2. Documents to read first (in order)

| # | File | Purpose |
|---|------|---------|
| 1 | `README.md` | What kyberlib does and how to install it |
| 2 | `SECURITY.md` | Threat model, CT guarantees, FIPS path, disclosure SLA |
| 3 | `CHANGELOG.md` | Release history (audit target `v0.0.26`) |
| 4 | `docs/COMPARISON.md` | How kyberlib stacks against `ml-kem`, `libcrux-ml-kem`, `oqs`, `aws-lc-rs` |
| 5 | `docs/adr/0001-fips203-migration.md` | Why and how kyberlib migrated from Kyber R3 to FIPS 203 |
| 6 | `docs/adr/0009-remove-avx2-backend.md` | Why the AVX2 C and assembly backend was removed (supersedes ADR 0002) |
| 6a | `docs/adr/0011-kyberlib-simd.md` | Why the SIMD kernels, and all of kyberlib's `unsafe` code, live in `kyberlib-simd` |
| 7 | `docs/adr/0003-kyberslash-audit.md` | The KyberSlash audit + regression-guard scheme |
| 8 | `docs/patches/phase-2b-evidence.md` | Per-patch ACVP evidence for the FIPS 203 migration |

## 3. Code to read (suggested route)

### Primary surface

1. `crates/kyberlib/src/lib.rs` — crate root + re-exports.
2. `crates/kyberlib/src/ml_kem.rs` — the typed FIPS 203 API
   (`KemCore` trait, `MlKem768` marker, `EncapsulationKey`,
   `DecapsulationKey`, `Ciphertext`, `SharedSecret`).
3. `crates/kyberlib/src/kem.rs` — the IND-CCA wrapper (encrypt /
   decrypt with implicit rejection).
4. `crates/kyberlib/src/reference/indcpa.rs` — IND-CPA layer.
5. `crates/kyberlib/src/reference/poly.rs` — polynomial arithmetic
   and the KyberSlash-patched compression.
6. `crates/kyberlib/src/reference/verify.rs` — constant-time
   `verify` and `cmov`.
7. `crates/kyberlib/src/symmetric.rs` — `G` / `H` / `J` / `KDF`
   plumbing on top of SHA3 / SHAKE.
8. `crates/kyberlib/src/reference/reduce.rs` — Barrett + Montgomery
   reduction.

### Hybrid surface

9. `crates/kyberlib-hybrid/src/lib.rs` — X25519MlKem768
   implementation per `draft-ietf-tls-ecdhe-mlkem-04`.

### Tests

11. `crates/kyberlib/tests/test_acvp.rs` — NIST ACVP harness.
12. `crates/kyberlib/tests/test_*.rs` — round-trip and unit tests.
13. `fuzz/fuzz_targets/*.rs` — libFuzzer corpus.

## 4. Specific commits to review

The Phase 2(b) FIPS 203 migration was deliberately landed as three
atomic commits so each is bisectable. Audit each independently for
crypto correctness and observable behaviour:

| Commit | Subject | What it changes |
|--------|---------|------------------|
| `417595a` | FIPS 203 §5.1 — append k_byte to G(d) for keygen | `crates/kyberlib/src/reference/indcpa.rs::indcpa_keypair` |
| `27e4b6b` | FIPS 203 §6.2 — drop m'=H(m) pre-hash in encaps | `crates/kyberlib/src/kem.rs::encrypt_message` |
| `b0f3bfb` | FIPS 203 §6.2/§6.3 — drop final KDF; J(z‖c) on rejection | `crates/kyberlib/src/kem.rs::{encrypt_message, decrypt_message}` |
| `18ba0d9` | KyberSlash audit (ADR 0003) — clean; add regression gate | source annotations + `scripts/kyberslash-guard.sh` |
| `a6065cc` | Phase 3 — sealed KemCore trait + typed ML-KEM-768 surface | new public API |
| `5eb7bd5` | X25519MlKem768 — Phase 5.1 implementation | `crates/kyberlib-hybrid/src/lib.rs` |

## 5. Test corpus

### NIST ACVP ML-KEM vectors

Location: `crates/kyberlib/tests/acvp/`

* `keyGen-prompt.json` / `keyGen-expected.json` — 75 cases across
  ML-KEM-{512, 768, 1024}.
* `encapDecap-prompt.json` / `encapDecap-expected.json` — 165 cases
  including the keyCheck variants.
* `SHA256SUMS` — checksums to verify against the canonical
  `usnistgov/ACVP-Server` master.

Run with:

```sh
make acvp                # or
RUSTFLAGS='--cfg KYBER_SECURITY_PARAMETERat' \
  cargo test -p kyberlib --test test_acvp -- --nocapture
```

Expected: **180 / 180 cases pass** across ML-KEM-512, ML-KEM-768, and
ML-KEM-1024 (`keyGen` 25/25, `encap` 25/25, `decap` 10/10 per set).
Wycheproof ML-KEM, C2SP CCTV (`strcmp` + 2,595 `modulus` keys), and Go
`crypto/mlkem` 10,000 accumulated vectors run in `test_extra_vectors` and
`test_cctv`.

### Legacy Kyber Round 3 KAT (archival)

Location: `crates/kyberlib/tests/KAT/`. Intentionally invalid after
the FIPS 203 migration; included for historical regression only.
Does not run by default.

## 6. CI artefacts

* `.github/workflows/ci.yml` — the per-PR gates: clippy, fmt, test,
  cargo-deny, cargo-machete, semver-checks, miri, fuzz-smoke,
  msrv (1.89), no_std, vendor-build, kyberslash-guard, rustdoc strict.
* `.github/workflows/release.yml` — tag-triggered with SLSA L3
  attestation + cosign keyless signing + CycloneDX SBOM/CBOM.

## 7. Threat model + invariants (cheatsheet)

| Invariant | Where enforced |
|-----------|----------------|
| `decapsulate` never panics, never branches on validity | `crates/kyberlib/src/kem.rs::decrypt_message`; FIPS 203 §6.3 implicit rejection |
| Zero `unsafe` in kyberlib | `#![forbid(unsafe_code)]` at the `crates/kyberlib/src/lib.rs` root, in every build |
| SIMD kernels give the scalar code's exact output | `crates/kyberlib-simd` (safe API, declines without the CPU features); differential tests in `crates/kyberlib/src/reference/{ntt_tests,cbd,sample,permute,compress_tests}.rs`; CI runs the tests at each level on x86_64 (`KYBERLIB_SIMD`, job `simd-levels`) and on Linux aarch64 (job `simd-aarch64`), and macOS runs the aarch64 kernels on Apple silicon; CT Valgrind runs the x86_64 kernels only, and its `--canary` build shows a planted leak is still reported |
| Secret keys are `!Copy + ZeroizeOnDrop` | `MlKem768DecapKey` in `crates/kyberlib/src/ml_kem.rs`; legacy `Keypair` likewise |
| No secret-dependent `/` or `%` against `KYBER_Q` | `scripts/kyberslash-guard.sh` CI gate + 5 audited `// kyberslash-guard: safe` annotations |
| Length validation surfaces `Err(InvalidInput / InvalidLength)`, never panics | `try_from_slice` constructors on the typed wrappers; `fuzz/fuzz_targets/fuzz_decap.rs` exercises this |
| Constant-time `verify` and `cmov` | `crates/kyberlib/src/reference/verify.rs` |

## 8. Build matrix to exercise

```sh
# Default features
cargo build --workspace

# Strict no_std (safe core only; parameter sets are types since #158)
cargo build -p kyberlib --lib --no-default-features

# All features
cargo build --workspace --all-features

# MSRV 1.89
cargo +1.89.0 check --workspace --all-features

# Vendor / air-gap simulation
cargo vendor --versioned-dirs vendor
cargo build --offline --locked --all-features
```

## 9. Known not-yet-fixed items the audit should expect

The audit is going to find these because we already know about them.
Flag if they're materially different from how we've documented them:

* **`Uake` and `Ake`** live in `crates/kyberlib/src/hazmat/kex.rs`
  behind the `hazmat` feature since v0.0.15 (#156, ADR 0008). They are
  key-exchange helpers outside FIPS 203 with implicit authentication
  only; the module documents the threat model.
* **The legacy `keypair()` / `Keypair`** is soft-deprecated. Audits
  attention should be on the typed `MlKem768::generate()` path.
* **`dudect` isolated-core rerun before `v1.0.0`.** Full `dudect` runs
  are recorded per release from `v0.0.20` on (latest: `v0.0.25`,
  `max |t|` 2.70, `docs/audits/dudect/0.0.25.md`), captured on a pinned
  laptop core with boost on. An isolated-core rerun with boost off is
  still required before `v1.0.0` (`docs/RELEASE-1.0-CHECKLIST.md`,
  item 2).

## 10. Re-verification

After remediation we propose:

1. Maintainer lands the fixes.
2. Re-runs the auditor's recommended commands.
3. Vendor's named lead re-reviews the diff (4–8 hours billable).
4. Vendor issues a re-verification letter.

## 11. Contacts

Final on the contract exhibit. For reference:

* **Maintainer:** see `RFP-v1.0.md` §1.
* **Security-disclosure email:** see `SECURITY.md`.
* **Tracking issue:** [#280](https://github.com/sebastienrousseau/kyberlib/issues/280).

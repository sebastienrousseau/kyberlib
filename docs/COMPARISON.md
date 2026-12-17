# kyberlib vs. the 2026 Rust ML-KEM landscape

> Last Updated: 2026-12-12, for v0.0.25. The kyberlib column and every
> version, MSRV, licence and download figure were checked on that date
> (crates.io API). The other crates' capability cells come from the May
> 2026 survey and were not re-verified; they are marked †.

This table is meant to help a team pick the right crate, not to sell
ours. Where another crate is the better choice, it says so.

## Scope

Rust crates that implement or wrap FIPS 203 ML-KEM and are realistic to
deploy in 2026. `pqcrypto-kyber` is kept for readers migrating from
CRYSTALS-Kyber Round 3.

| Crate | Latest (2026-12-12) | MSRV | Licence | Owner | Approach |
|---|---|---|---|---|---|
| **kyberlib** | 0.0.24 (0.0.26 released 2026-12-17) | 1.89 | MIT OR Apache-2.0 | sebastienrousseau | Pure Rust; `unsafe` only in the opt-out `kyberlib-simd` kernels (from 0.0.26); optional AWS-LC FIPS backend |
| `ml-kem` | 0.3.7 | 1.87 | Apache-2.0 OR MIT | RustCrypto | Pure Rust |
| `libcrux-ml-kem` | 0.0.13 | 1.88.0 | Apache-2.0 | Cryspen | Pure Rust, verified with F\* and hax |
| `aws-lc-rs` | 1.20.0 | 1.71.0 | ISC AND (Apache-2.0 OR ISC) | AWS | Rust bindings to the AWS-LC C library |
| `oqs` | 0.11.0 | not declared | MIT OR Apache-2.0 | Open Quantum Safe | Rust bindings to liboqs (C) |
| `pqcrypto-mlkem` | 0.1.1 | not declared | MIT OR Apache-2.0 | rustpq | Rust bindings to PQClean (C) |
| `pqcrypto-kyber` | 0.8.1 | not declared | MIT OR Apache-2.0 | rustpq | Rust bindings to PQClean Kyber Round 3 (C) |

## Adoption (crates.io, 2026-12-12)

| Crate | Downloads, last 90 days | Downloads, all time | Last published |
|---|---:|---:|---|
| `aws-lc-rs` (whole crate, not only ML-KEM) | 149,318,890 | 370,645,360 | 2026-12-12 |
| `ml-kem` | 15,461,111 | 22,299,082 | 2026-12-09 |
| `libcrux-ml-kem` | 2,884,236 | 5,780,249 | 2026-12-09 |
| `oqs` | 191,815 | 353,709 | 2025-05-01 |
| `pqcrypto-kyber` | 156,441 | 1,895,462 | 2024-01-25 |
| `pqcrypto-mlkem` | 137,433 | 464,160 | 2025-08-05 |
| **kyberlib** | 780 | 10,654 | 2026-12-08 |

kyberlib is the least-used crate here by four orders of magnitude.
Nothing below changes that; it describes what each crate offers.

## Headline matrix

| Capability | kyberlib (v0.0.25) | `ml-kem` † | `libcrux-ml-kem` † | `aws-lc-rs` † | `oqs` † | `pqcrypto-kyber` † |
|---|---|---|---|---|---|---|
| **Standard** | FIPS 203 | FIPS 203 | FIPS 203 | FIPS 203 | FIPS 203 and Round 3 | Kyber Round 3 only |
| **NIST ACVP vectors** | 180/180, a required CI check | passing | passing | passing (CMVP-listed module) | passing | n/a (Round 3) |
| **Other vector sets** | Wycheproof, C2SP CCTV (2,595 modulus keys), Go `crypto/mlkem` 10,000 accumulated | — | — | — | — | — |
| **Pure Rust** | ✅ | ✅ | ✅ | ❌ C through FFI | ❌ C through FFI | ❌ C through FFI |
| **No `unsafe` in the core** | ✅ `#![forbid(unsafe_code)]` in every build; SIMD kernels in `kyberlib-simd` (ADR 0011) | ✅ | verified backends | n/a | n/a | n/a |
| **Formal verification** | ❌ (libcrux backend deferred, recheck 2027-03-01) | ❌ | ✅ F\* and hax | partial (SAW for some primitives) | ❌ | ❌ |
| **Third-party audit** | ❌ (gates v1.0; RFP ready) | ❌ | ❌ (eprint 2026/192 found bugs in the verified surface) | FIPS 140-3 CMVP validation | ❌ ("not for production") | ❌ (unmaintained) |
| **`no_std` (+ `alloc`)** | ✅ | ✅ | ✅ | ❌ | ❌ | partial |
| **WebAssembly** | ✅ (`kyberlib-wasm`, ML-KEM-768) | ✅ | ✅ | ❌ | partial | ❌ |
| **SIMD (AVX2 / NEON)** | AVX2 and AVX-512 on x86_64, NEON and FEAT_SHA3 on aarch64 (`kyberlib-simd`) | ✅ | ✅ | ✅ | C assembly | C assembly |
| **Constant-time evidence** | full dudect report per release, assembly check (x86_64, aarch64), Valgrind check at every opt level, KyberSlash guard | post-CVE-2026-22705 review | hax `secret_independence` | NIST-validated module | ❌ | n/a |
| **Zeroize and `!Copy` secrets** | ✅ unconditional | ✅ feature-gated | ✅ | ✅ | partial | ❌ |
| **RustCrypto `kem` traits** | ✅ (`kem-traits` feature) | ✅ | partial | partial | ❌ | ❌ |
| **TLS hybrids (RFC 10024)** | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, plus X-Wing (`kyberlib-hybrid`, unpublished) | separate crate | ✅ | partial | ✅ | ❌ |
| **PKCS#8 / SPKI / PEM** | RFC 9935, encrypted PKCS#8, byte-for-byte with OpenSSL 3.5 (`kyberlib-pkcs8`, unpublished) | ✅ | ✅ | ✅ | ❌ | ❌ |
| **FIPS 140-3 route** | `fips` feature runs the typed API in the AWS-LC module; strict `try_decapsulate` never leaves it | ❌ | ❌ | ✅ | ❌ | ❌ |
| **Fuzzing** | 6 targets; 60 s required smoke, nightly soak, ClusterFuzzLite | ✅ | ✅ | upstream | upstream | upstream |
| **Miri** | per-PR subset and a weekly full sweep (big-endian included) | ✅ | ✅ | ❌ | ❌ | ❌ |
| **Release evidence** | cosign signature, SLSA provenance, CycloneDX 1.5 SBOMs, CycloneDX 1.6 CBOM, SHA-256/512 sums | ❌ | partial | ❌ | ❌ | ❌ |
| **Supply chain gates** | cargo-deny, cargo-vet (imports from 7 organisations), pinned actions, signed commits | ✅ | ✅ | ✅ | ❌ | partial |

## Picking the right crate

### "I need FIPS 140-3"

Use **`aws-lc-rs`** directly, or kyberlib's `fips` feature, which runs
kyberlib's typed API inside the same AWS-LC module and adds a strict
`try_decapsulate` that never falls back to non-module code. kyberlib
itself holds no certificate ([ADR 0007](adr/0007-no-cmvp-submission.md));
check certificate coverage for your build ([`FIPS.md`](FIPS.md)).

### "I need pure Rust and formal verification"

Use **`libcrux-ml-kem`**, knowing that eprint 2026/192 reported bugs in
its verified surface. Verification is a strong signal, not a guarantee.

### "I need the most widely used pure-Rust crate"

Use **`ml-kem`**. It is the default in the RustCrypto ecosystem, so
HPKE, hybrid wrappers, TLS providers and HSM bridges already build on
it.

### "I need SIMD speed today"

On x86_64, kyberlib's default `simd` feature uses AVX2 and AVX-512
kernels; on one pinned Zen 5 core it was faster than `ml-kem` 0.3.8 at
every operation, with and without `ml-kem`'s matrix cache (`alloc`),
which kyberlib's `key-cache` matches (the white paper's performance
section has the figures). On aarch64 it uses NEON kernels and the
FEAT_SHA3 Keccak instructions; on an Apple M1 Pro it took 0.81 to 0.95
of `ml-kem`'s time for encapsulation and decapsulation and 0.92 to 1.00
for key generation (`docs/BENCHMARKS.md`). For C assembly speed, use
**`aws-lc-rs`**.

### "I need an audited library today"

None of the pure-Rust crates has a published third-party audit. The
nearest thing is `aws-lc-rs`'s FIPS 140-3 validation of the C module.

### "I need evidence I can hand to a reviewer"

This is where kyberlib is strongest: each claim links to a check that
runs in CI or is recorded per release (ACVP and three further vector
sets, dudect reports, assembly and Valgrind constant-time checks, Miri,
fuzzing, signed releases with provenance and a CBOM), and the
[readiness matrix](audits/READINESS.md) lists what is still missing.

### "I'm migrating from Kyber Round 3"

`pqcrypto-kyber` still decodes Round 3 material but is unmaintained;
[`MIGRATION.md`](MIGRATION.md) covers moving to any of the FIPS 203
crates above.

## Methodology

* ACVP results come from each crate's test suite run against the NIST
  ACVP-Server `ML-KEM-*-FIPS203` corpus (SHAs in
  `crates/kyberlib/tests/acvp/SHA256SUMS`).
* "Audit" counts only third-party security audits with published
  reports. Self-reviews do not count.
* "FIPS 140-3" counts only modules with a CMVP certificate (validated,
  or "in process" with a published submission).
* Versions, MSRV (`rust_version`), licences and download counts come
  from the crates.io API on 2026-12-12.
* Cells marked † are from the May 2026 survey and were not re-verified.

## Updates

This document is refreshed with each kyberlib release that changes a
row, and when a compared crate publishes a substantive change. Open an
issue if you find a stale or wrong claim.

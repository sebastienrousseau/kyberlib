<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Assurance case

> Last Updated: 2026-12-16

This document argues why kyberlib meets its security requirements,
and points to the evidence for each claim. It does not repeat the
evidence: the threat model and the per-function constant-time claims
are in [`SECURITY.md`](../SECURITY.md), the release evidence in
[`VERIFYING.md`](VERIFYING.md), and the design decisions in
[`docs/adr/`](adr/). No independent audit has reviewed kyberlib yet
([status](audits/README.md#status));
until one has, this case is the maintainer's argument, not a third
party's.

## 1. The claim

kyberlib computes FIPS 203 ML-KEM-512, -768 and -1024 key generation,
encapsulation and decapsulation correctly, without leaking secret data
through timing or memory, without panicking or corrupting memory on any
input a caller or a peer can supply, and is delivered to users as the
code in this repository.

## 2. Threat model and trust boundaries

The attacker can choose every byte that crosses a boundary below,
observe the time each operation takes, and send many ciphertexts to a
decapsulation oracle. Physical attacks (power, EM, fault injection), a
compromised operating system and a broken RNG are out of scope
([`SECURITY.md`](../SECURITY.md#threat-model)).

| Boundary | What crosses it | Trusted? | Where it is checked |
| --- | --- | --- | --- |
| Caller to library | Encapsulation keys, decapsulation keys, ciphertexts, seeds | No | Slices are length-checked (`try_from_slice` returns `KyberLibError`; fixed-size `from_bytes` takes arrays of the right length); encapsulation runs the FIPS 203 §7.2 modulus check and fails with `InvalidKey`; `try_from_slice` on a decapsulation key runs the §7.3 hash check; fuzz targets `fuzz_pk_parse`, `fuzz_ct_parse`, `fuzz_decap`, `fuzz_roundtrip` |
| Peer to library | Ciphertexts (decapsulation), public keys (encapsulation) | No | Implicit rejection (FIPS 203 §6.3): an invalid ciphertext yields `J(z‖c)`, with no branch on validity |
| Files to `kyberlib-pkcs8` | PKCS#8, SPKI and PEM data, encrypted PKCS#8 | No | Parsing returns errors; `DecryptLimits` bound the KDF cost before any work; fuzz target `fuzz_pkcs8_parse` |
| TLS peer to `kyberlib-hybrid` | Key shares | No | Share lengths, point validation, the all-zero X25519 check; fuzz target `fuzz_hybrid_decap` |
| Caller's RNG | Randomness for key generation and encapsulation | Yes (the caller's duty) | Typed as `rand_core::CryptoRng`; kyberlib has no RNG of its own |
| `fips` feature to AWS-LC | Keys and ciphertexts | AWS-LC is trusted for its own validated module ([`FIPS.md`](FIPS.md)) | `fips::try_decapsulate` reports module failures instead of falling back |
| JavaScript to `kyberlib-wasm` | Byte arrays from JS | No | The same Rust checks as the caller boundary |
| Library to CPU (`kyberlib-simd`) | Vector intrinsics | Only after run-time detection | Each kernel runs only when the CPU reports its feature, and declines otherwise; tests compare each kernel with the scalar code |

## 3. Secure design principles

| Principle | How kyberlib applies it |
| --- | --- |
| Economy of mechanism | One algorithm, one scalar reference path; the SIMD kernels give the same bytes and can be turned off (`simd` feature) |
| Fail-safe defaults | Invalid input is an error, never a partial result; an invalid ciphertext gets implicit rejection, not an error an attacker can see; secrets are zeroized on drop in every build, not behind a feature |
| Complete mediation | Every encapsulation runs the FIPS 203 §7.2 check (cached per key with `key-cache`); decapsulation keys from untrusted bytes go through `try_from_slice` and the §7.3 check. The one documented exception is `from_bytes` on a decapsulation key, meant for keys from trusted storage, which skips §7.3; it is named in the audit scope ([RFP](audits/RFP-v1.0.md) §3.1) |
| Open design | All code, vectors, constant-time reports and release evidence are public; security rests on ML-KEM, not on secrecy of the code |
| Separation of privilege | All `unsafe` code is in one crate, `kyberlib-simd`, behind a safe API; `crates/kyberlib` is `#![forbid(unsafe_code)]` ([ADR 0011](adr/0011-kyberlib-simd.md)) |
| Least privilege | The library does no I/O, no allocation in the core (`no_std`, no `alloc`), no global state beyond a cached CPU-feature answer |
| Least common mechanism | Secret types share only the constant-time `verify`/`cmov` helpers, which have their own assembly and Valgrind checks |
| Psychological acceptability | The typed API (`MlKem768::generate`, `encapsulate`, `decapsulate`) cannot mix parameter sets; key-exchange helpers outside FIPS 203 sit under `hazmat` ([ADR 0008](adr/0008-kex-to-hazmat.md)) |

## 4. Common weaknesses

| Weakness | Why it does not apply, and the evidence |
| --- | --- |
| CWE-208 timing side channel (KyberSlash, Clangover) | No division on secret data in the compiled code ([ADR 0003](adr/0003-kyberslash-audit.md), `scripts/kyberslash-guard.sh` and the assembly scan in CI); secret masks pass a value barrier, and `scripts/ct-asm-check.sh` counts branches in the release assembly; Valgrind (`scripts/ct-valgrind.sh`) runs at opt-levels 0, 1, 2, 3, s and z on x86_64; a full dudect run passes at each release. GHSA-h7mh-pvcw-w44r was one such bug, fixed in 0.0.19 |
| CWE-119/787/125 memory safety | Safe Rust in every crate but `kyberlib-simd`; there, loads and stores go through fixed-size arrays sized by the types, and Miri runs weekly over the scalar code |
| CWE-20 improper input validation | Length and FIPS 203 §7.2/§7.3 checks at every boundary in section 2; six fuzz targets run nightly and in ClusterFuzzLite on pull requests |
| CWE-248/617 panic on input | Fallible parsing returns `KyberLibError`; fuzzing treats a panic as a failure |
| CWE-226/244 secret left in memory | `Zeroize`/`ZeroizeOnDrop` on every secret type, unconditionally; secret types are not `Copy` and have redacted `Debug` |
| CWE-208 via equality | Every secret type compares in constant time (`ct_eq`); `scripts/ct-asm-check.sh` fails if one derives `PartialEq` |
| CWE-338 weak randomness | kyberlib takes the caller's `CryptoRng` and has no generator of its own |
| CWE-400 resource exhaustion | `DecryptLimits` cap the PBES2 cost an encrypted key may request, checked before the KDF runs |
| CWE-1357/1104 untrusted components | `cargo deny` and `cargo vet` (no exemptions) gate every pull request; `Cargo.lock` is committed and CI builds `--locked`; the dependency count may only fall |
| CWE-494 download without integrity check | Releases are signed tags with cosign signatures, SLSA provenance, SBOMs, a CBOM and `SHA256SUMS` ([`VERIFYING.md`](VERIFYING.md)) |

## 5. Correctness

All 180 NIST ACVP vectors and 60 key checks pass for the three
parameter sets in CI (`make acvp`), with Wycheproof and C2SP CCTV
vectors beside them. The SIMD kernels are tested against the scalar
code at every `KYBERLIB_SIMD` level on x86_64 and aarch64. A Lean 4
extraction of the scalar code builds in CI, with theorems for every
compression the crate performs; the proofs that would make the whole
of correctness machine-checked are planned, not done
([`ROADMAP.md`](ROADMAP.md)).

## 6. What the scheme's security rests on

kyberlib claims to implement ML-KEM, not to make it secure: the
security of the scheme is the published analysis below, under its
stated idealisations. None of it is a security proof of this
implementation; sections 2 to 5 are what connect the code to the
scheme.

| Claim in the docs | Source |
| --- | --- |
| K-PKE, the inner encryption scheme, is IND-CPA secure if decisional Module-LWE is hard | The Kyber specification, version 3.02 (Avanzi et al., NIST PQC submission, 2021); Module-LWE hardness: Langlois and Stehlé, *Worst-case to average-case reductions for module lattices*, Designs, Codes and Cryptography 75(3), 2015, doi:10.1007/s10623-014-9938-4 |
| ML-KEM is IND-CCA secure, through the Fujisaki-Okamoto transform with implicit rejection | Hofheinz, Hövelmanns and Kiltz, *A modular analysis of the Fujisaki-Okamoto transformation*, TCC 2017, doi:10.1007/978-3-319-70500-2_12; the CRYPTREC ML-KEM evaluation report (CRYPTREC-EX-3502-2025, §4.1) maps ML-KEM onto it, with bounds in the classical and quantum random-oracle models |
| That IND-CCA proof is machine-checked | Almeida et al., *Formally verifying Kyber, Episode V: Machine-checked IND-CCA security and correctness of ML-KEM in EasyCrypt*, CRYPTO 2024, doi:10.1007/978-3-031-68379-4_12 (a proof about the scheme, not about kyberlib's code) |
| ML-KEM-512, -768 and -1024 target NIST security categories 1, 3 and 5 (as hard to break as key search on AES-128, AES-192 and AES-256) | FIPS 203, August 2024, doi:10.6028/NIST.FIPS.203 |
| Decryption failure rates of 2^-138.8, 2^-164.8 and 2^-174.8 | FIPS 203, Table 1; recomputed from `paramsets.rs` by `scripts/failure_probability.py` in every CI run (`make check-failure-rate`), which gets slightly smaller values with an exact decoder |

The IND-CCA bounds assume the failure rates above (the "δ-correct"
condition), which is why the script that recomputes them runs in CI.
The white paper (`paper/`) gives the same sources with full
references.

## 7. What would weaken this case

- A constant-time check that a compiler change makes blind: the
  assembly and Valgrind checks run in CI so that a change shows up as
  a failure, but they cover named functions and x86_64 for Valgrind.
- The value barrier is `core::hint::black_box`, which the language
  does not guarantee; the checks above are what show it holds.
- The audit has not happened. Until it does, every row above rests on
  the maintainer's own review and the automated checks named.

<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

<p align="center">
  <img src="https://cloudcdn.pro/kyberlib/v1/logos/kyberlib.svg" alt="kyberlib logo" width="128" />
</p>

<h1 align="center">kyberlib</h1>

<p align="center"><em>Last Updated: 2026-05-22</em></p>

<p align="center">
  A pure-Rust FIPS 203 ML-KEM (post-quantum key-encapsulation)
  library — ACVP-conformant for ML-KEM-512, -768 and -1024,
  hybrid-ready, audited
  against KyberSlash, with a SLSA L3 + cosign signed release
  pipeline.
</p>

<p align="center">
  <a href="https://github.com/sebastienrousseau/kyberlib/actions"><img src="https://img.shields.io/github/actions/workflow/status/sebastienrousseau/kyberlib/ci.yml?style=for-the-badge&logo=github" alt="Build" /></a>
  <a href="https://crates.io/crates/kyberlib"><img src="https://img.shields.io/crates/v/kyberlib.svg?style=for-the-badge&color=fc8d62&logo=rust" alt="Crates.io" /></a>
  <a href="https://docs.rs/kyberlib"><img src="https://img.shields.io/badge/docs.rs-kyberlib-66c2a5?style=for-the-badge&labelColor=555555&logo=docs.rs" alt="Docs.rs" /></a>
  <a href="https://lib.rs/crates/kyberlib"><img src="https://img.shields.io/badge/lib.rs-kyberlib-orange.svg?style=for-the-badge" alt="lib.rs" /></a>
  <a href="https://codecov.io/gh/sebastienrousseau/kyberlib"><img src="https://img.shields.io/codecov/c/github/sebastienrousseau/kyberlib?style=for-the-badge&logo=codecov" alt="Coverage" /></a>
  <a href="https://api.securityscorecards.dev/projects/github.com/sebastienrousseau/kyberlib"><img src="https://api.securityscorecards.dev/projects/github.com/sebastienrousseau/kyberlib/badge" alt="OpenSSF Scorecard" /></a>
</p>

<p align="center">
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue?style=for-the-badge" alt="License" /></a>
  <a href="https://github.com/sebastienrousseau/kyberlib/blob/main/docs/adr/0001-fips203-migration.md"><img src="https://img.shields.io/badge/FIPS_203-ML--KEM_ACVP_240%2F240-success?style=for-the-badge" alt="FIPS 203 conformance" /></a>
</p>

---

## Contents

**Getting started**

- [Install](#install) — Cargo, source, `no_std`
- [Quick Start](#quick-start) — typed `KemCore` API in ten lines

**Library reference**

- [Migrating to FIPS 203 ML-KEM](#migrating-to-fips-203-ml-kem) — `diff`-style snippets from `pqcrypto-kyber`, `RustCrypto/ml-kem`, `libcrux-ml-kem`, `oqs-rs`, and the legacy `kyberlib` 0.0.6 surface
- [Why this approach?](#why-this-approach) — design rationale
- [Capabilities in 0.0.25](#capabilities-in-0025) — release inventory
- [Two APIs, one KEM](#two-apis-one-kem) — legacy free functions vs. type-state `KemCore`
- [Features](#features) — Cargo-feature capability list
- [Library usage](#library-usage) — keygen, encapsulate, decapsulate
- [Examples](#examples) — runnable example index

**Operational**

- [When not to use kyberlib](#when-not-to-use-kyberlib) — limitations
- [Development](#development) — make targets, fuzzing, Miri, dudect, ACVP
- [Security](#security) — threat model, CT guarantees, audit posture
- [Release artefacts](#release-artefacts) — SLSA L3 + cosign + CBOM verification
- [Documentation](#documentation) — all reference docs
- [The kyberlib ecosystem](#the-kyberlib-ecosystem) — satellite crates
- [License](#license)

---

## Install

### As a Rust library (crates.io)

```toml
[dependencies]
kyberlib = "0.0.25"
```

You need [Rust](https://rustup.rs/) stable ≥ 1.89 (the declared MSRV).
Works on Linux, macOS, and Windows on x86_64 and aarch64.

### Build from source

```bash
git clone https://github.com/sebastienrousseau/kyberlib.git
cd kyberlib
make ci          # fmt + clippy + doc + test + deny + machete + kyberslash-guard
```

### `no_std` support

```toml
[dependencies]
kyberlib = { version = "0.0.25", default-features = false }
```

Requires `alloc` (because of `Vec` buffers in the rejection sampler).
The safe core compiles for `wasm32-unknown-unknown`, embedded ARM
targets, and any other `alloc`-capable, no-`std` host. Enabling
`std` adds `std::error::Error` impls and the `getrandom`-backed
default RNG.

**Bring your own RNG.** Every keygen / encapsulate entry point
takes an `&mut R` where `R: rand_core::CryptoRng +
rand_core::RngCore`. On embedded targets you'd typically pass a
hardware-RNG wrapper:

```rust,ignore
use kyberlib::{KemCore, MlKem768};
use rand_core::{CryptoRng, RngCore};

// `MyHwRng` is your platform's CSPRNG wrapper — e.g. `embedded-hal`'s
// `rand_core` impl over an STM32 / nRF / RP2040 TRNG peripheral.
fn handshake<R: CryptoRng + RngCore>(rng: &mut R)
    -> Result<(), kyberlib::KyberLibError>
{
    let (dk, ek) = MlKem768::generate(rng)?;
    let (ct, ss_a) = ek.encapsulate(rng)?;
    let ss_b = dk.decapsulate(&ct);
    debug_assert_eq!(ss_a, ss_b);
    Ok(())
}
```

A user-supplied `rand_core::OsRng` works on most hosted platforms;
on bare metal, plug a vetted TRNG. `kyberlib` never reaches for
`std::*` to find randomness — the caller is always in control.

### Using `rand` 0.9, 0.10 or any other RNG

The RNG-taking methods (`generate`, `encapsulate`) accept a `rand_core`
0.6 RNG, which is what `rand` 0.8 provides. Passing an RNG from `rand`
0.9 fails with "there are multiple different versions of crate
`rand_core` in the dependency graph". Two ways round it, neither needing
a second `rand`:

- **Any RNG, any version:** draw the bytes yourself and use the seeded
  methods, FIPS 203 `KeyGen_internal` and `Encaps_internal`:

  ```rust
  use kyberlib::{KemCore, MlKem768};
  use rand::{RngCore, SeedableRng}; // rand 0.9
  use rand_chacha::ChaCha20Rng;     // rand_chacha 0.9

  let mut rng = ChaCha20Rng::from_os_rng();
  let (mut d, mut z, mut m) = ([0u8; 32], [0u8; 32], [0u8; 32]);
  rng.fill_bytes(&mut d);
  rng.fill_bytes(&mut z);
  rng.fill_bytes(&mut m);
  let (dk, ek) = MlKem768::generate_from_seed(&d, &z)?;
  let (ct, ss) = ek.encapsulate_from_seed(&m)?;
  assert_eq!(ss, dk.decapsulate(&ct));
  ```

  The bytes must come from a cryptographically secure RNG, and `m` must
  be fresh for every encapsulation.
- **`rand` 0.10:** enable the `kem-traits` feature; its RustCrypto `kem`
  0.3 traits take `rand_core` 0.10 RNGs.

### MSRV

The declared MSRV is **Rust 1.89**. A dedicated `msrv` CI job gates
this on every PR.

---

## Quick Start

```rust
use kyberlib::{KemCore, MlKem768};

fn main() -> Result<(), kyberlib::KyberLibError> {
    let mut rng = rand::thread_rng();

    // (1) Generate a key pair. `dk` is `!Copy` + ZeroizeOnDrop.
    let (dk, ek) = MlKem768::generate(&mut rng)?;

    // (2) Sender encapsulates a fresh shared secret against the receiver's public key.
    let (ct, ss_a) = ek.encapsulate(&mut rng)?;

    // (3) Receiver decapsulates with their secret key — gets the same shared secret.
    let ss_b = dk.decapsulate(&ct);

    // Both sides now hold the same 32-byte shared secret.
    assert_eq!(ss_a, ss_b);
    Ok(())
}
```

That's a complete ML-KEM-768 round-trip in ten lines. The same
shape works for ML-KEM-512 (`MlKem512`) and ML-KEM-1024
(`MlKem1024`) — all three parameter sets coexist in any single
build of `kyberlib`.

---

## Migrating to FIPS 203 ML-KEM

`kyberlib` v0.0.25 implements **FIPS 203 ML-KEM** (NIST, August
2024) — the standardised form of CRYSTALS-Kyber Round 3. v0.0.6
and earlier shipped the Round-3 surface. The byte-level deltas
(K-byte domain separator, dropped `m' = H(m)` pre-hash, dropped
final KDF + `J(z‖c)` rejection branch) are documented in
[ADR 0001](../../docs/adr/0001-fips203-migration.md). Five concrete
migration paths follow.

### From `kyberlib` 0.0.6 → 0.0.7

> ⚠️ **Persisted v0.0.6 key material will NOT seamlessly drop in to v0.0.7.**
> Round 3 and FIPS 203 differ in the keygen domain separator, the
> encaps pre-hash, and the rejection KDF — so 0.0.6 secret keys,
> ciphertexts, and shared secrets are wire-incompatible with 0.0.7.
> You **must regenerate keys** on both peers in lockstep.

```diff
-[dependencies]
-kyberlib = "0.0.6"
+[dependencies]
+kyberlib = "0.0.25"
```

```diff
-let keys = kyberlib::keypair(&mut rng)?;
-let (ct, ss_a) = kyberlib::encapsulate(&keys.public, &mut rng)?;
-let ss_b = kyberlib::decapsulate(&ct, &keys.secret)?;
+let (dk, ek) = kyberlib::MlKem768::generate(&mut rng)?;     // typed
+let (ct, ss_a) = ek.encapsulate(&mut rng)?;
+let ss_b = dk.decapsulate(&ct);                              // no Result
```

The free-function surface (`keypair` / `encapsulate` / `decapsulate`)
still works — it is soft-deprecated and delegates to the typed
API. Shared-secret bytes change vs. 0.0.6 because of the FIPS 203
spec migration; this is **intentional** and required for interop
with every other FIPS 203 endpoint.

### From `pqcrypto-kyber`

```diff
-[dependencies]
-pqcrypto-kyber = "0.8"
+[dependencies]
+kyberlib = "0.0.25"
```

```diff
-use pqcrypto_kyber::kyber768::*;
-let (pk, sk) = keypair();
-let (ss_a, ct) = encapsulate(&pk);
-let ss_b = decapsulate(&ct, &sk);
+use kyberlib::{KemCore, MlKem768};
+let (dk, ek) = MlKem768::generate(&mut rng)?;
+let (ct, ss_a) = ek.encapsulate(&mut rng)?;
+let ss_b = dk.decapsulate(&ct);
```

`pqcrypto-kyber` wraps the C reference implementation; `kyberlib`
is pure Rust. Wire-format identical (both FIPS 203 final).

### From `RustCrypto/ml-kem`

```diff
-[dependencies]
-ml-kem = "0.2"
+[dependencies]
+kyberlib = "0.0.25"
```

```diff
-use ml_kem::{kem::{Decapsulate, Encapsulate}, MlKem768};
-let (dk, ek) = MlKem768::generate(&mut rng);
+use kyberlib::{KemCore, MlKem768};
+let (dk, ek) = MlKem768::generate(&mut rng)?;
```

The `RustCrypto/ml-kem` surface inspires the v0.0.7 `KemCore`
shape. The difference: `kyberlib` returns `Result` from
`generate` / `encapsulate` for length-validated typed wrappers,
ships ACVP-conformant byte streams out of the box, and includes
the KyberSlash regression gate.

### From `libcrux-ml-kem`

| `libcrux-ml-kem` (verified Rust) | `kyberlib` (pure Rust) |
|---|---|
| `libcrux_ml_kem::mlkem768::generate_key_pair_unpacked(seed)` | `MlKem768::generate(&mut rng)` |

`libcrux-ml-kem` is the F\* + hax verified backend. `kyberlib`
plans to delegate to it under the `verified` feature flag
([ADR 0006](../../docs/adr/0006-fips-facade.md), tracked in
[#171](https://github.com/sebastienrousseau/kyberlib/issues/171))
— which would also bring libcrux's AVX2 and NEON code paths, without
changing call sites. The feature is a no-op today.

### From `oqs-rs`

```diff
-use oqs::kem::{Algorithm, Kem};
-let kem = Kem::new(Algorithm::Kyber768)?;
+use kyberlib::{KemCore, MlKem768};
+let (dk, ek) = MlKem768::generate(&mut rng)?;
```

`oqs-rs` wraps `liboqs` — a useful aggregator of many PQC
algorithms but with a heavy native dependency. `kyberlib` is the
focused single-algorithm pure-Rust pick.

---

## Why this approach?

`kyberlib` targets the niche `RustCrypto/ml-kem` and
`libcrux-ml-kem` occupy — pure-Rust FIPS 203 ML-KEM — and adds
the enterprise delivery layer the competitors don't ship out of
the box.

**Spec conformance, not just "it parses".** `kyberlib` is
validated against the **NIST ACVP corpus** (`usnistgov/ACVP-Server`)
on every commit: **240 / 240 vectors (80 each for ML-KEM-512, -768 and
-1024, the FIPS 203 §7 key checks included) pass byte-for-byte**.
The harness is checked in at
[`tests/test_acvp.rs`](tests/test_acvp.rs) and
[`tests/test_acvp_key_checks.rs`](tests/test_acvp_key_checks.rs); the vectors live in
[`tests/acvp/`](tests/acvp/). Run with `make acvp` locally.

**`#![forbid(unsafe_code)]` in every build.** The compiler rejects
`unsafe` anywhere in the crate, whatever features are enabled
([`src/lib.rs`](src/lib.rs)). The default `simd` feature calls
`kyberlib-simd`, which holds the SIMD kernels' `unsafe` code behind a
safe API; disable default features (and enable `std`) to leave it
out.

**KyberSlash-clean.** The TCHES 2025 class of timing
side-channels (secret-dependent `/`/`%` against `KYBER_Q`) is
audited and enforced going forward by `scripts/kyberslash-guard.sh`
in CI ([ADR 0003](../../docs/adr/0003-kyberslash-audit.md)). The
implementation uses Barrett multiply-and-shift: no `udiv`/`sdiv` on
secret inputs anywhere in the source tree.

**Secrets that defend themselves.** `MlKem768DecapKey` is
`!Copy`, `ZeroizeOnDrop`, and its `Debug` impl is redacted by
construction. `SharedSecret` is `ZeroizeOnDrop`. In plain English:
**the compiler enforces that secret keys cannot be accidentally
duplicated by an `=` assignment** (no implicit memcpy), **the
memory holding them is overwritten the moment the key goes out
of scope** (no leftover plaintext on the stack or heap), and
**no `println!("{:?}", key)` or panic backtrace can ever leak
the bytes** (the formatter prints `[REDACTED N bytes]`). The
legacy `Keypair` blob is retained for backward compatibility but
soft-deprecated in favour of the typed split (see
[Two APIs, one KEM](#two-apis-one-kem)).

**Signed releases.** Every tagged release of `kyberlib` ships with:

- a **SLSA L3 build provenance** attestation
  (`actions/attest-build-provenance`, recorded in the public
  Rekor transparency log);
- a **keyless cosign signature** over the `.crate` file
  (Fulcio + Rekor, no private key);
- a **CycloneDX 1.6 CBOM** carrying machine-readable
  `cryptoProperties` (parameter set, OID, security level, ACVP
  conformance).

Verification recipes in [Release artefacts](#release-artefacts).

**Backend flexibility, not lock-in.** The same public API
(`KemCore` trait) routes to one of these backends:

| Backend | Status | Feature |
|---|---|---|
| Pure Rust (default) | shipped | — |
| `aws-lc-rs` (FIPS 140-3) | shipped (0.0.12) | `fips` ([#170](https://github.com/sebastienrousseau/kyberlib/issues/170)) |
| `libcrux-ml-kem` (formally verified) | deferred (D3, recheck 2027-03-01) | `verified` ([#171](https://github.com/sebastienrousseau/kyberlib/issues/171)) |

Downstream consumers flip a feature flag; the call sites don't change.

---

## Capabilities in 0.0.25

| Capability | Status |
|---|---|
| FIPS 203 ML-KEM-512 / -768 / -1024 keygen / encap / decap | ✓ ACVP 240/240 (80 per parameter set) |
| NIST security categories 1, 3 and 5 | ✓ ML-KEM-512, -768, -1024 |
| Differential tests vs AWS-LC and RustCrypto `ml-kem` | ✓ byte-identical keys, ciphertexts, secrets |
| All three parameter sets in one build | ✓ const-generic refactor [#130b](https://github.com/sebastienrousseau/kyberlib/issues/130) |
| Implicit rejection (`J(z‖c)` per §6.3) | ✓ |
| KyberSlash audit + CI regression guard | ✓ [ADR 0003](../../docs/adr/0003-kyberslash-audit.md) |
| Typed `EncapsulationKey` / `DecapsulationKey` split | ✓ |
| `KemCore` trait (sealed, generic) | ✓ |
| `Zeroize` / `ZeroizeOnDrop` on secrets | ✓ unconditional |
| `no_std`, no allocator needed | ✓ |
| SIMD acceleration | deferred with the libcrux backend until the eprint 2026/192 fixes land (decision D3, recheck 2027-03-01, [#171](https://github.com/sebastienrousseau/kyberlib/issues/171)); the AVX2 backend was removed in 0.0.16 ([ADR 0009](https://github.com/sebastienrousseau/kyberlib/blob/main/docs/adr/0009-remove-avx2-backend.md)) |
| NEON / AArch64 acceleration | deferred with the libcrux backend (D3, [#172](https://github.com/sebastienrousseau/kyberlib/issues/172)) |
| FIPS 140-3 delegation (`aws-lc-rs`) | ✓ `fips` feature since 0.0.12 ([`docs/FIPS.md`](https://github.com/sebastienrousseau/kyberlib/blob/main/docs/FIPS.md)) |
| Verified delegation (`libcrux-ml-kem`) | deferred (D3, recheck 2027-03-01, [#171](https://github.com/sebastienrousseau/kyberlib/issues/171)) |
| RustCrypto `kem` traits | ✓ `kem-traits` feature since 0.0.21 ([#155](https://github.com/sebastienrousseau/kyberlib/issues/155)) |
| SLSA L3 + cosign signed releases | ✓ every crates.io release since 0.0.7 (`docs/VERIFYING.md`) |
| CycloneDX 1.6 CBOM | ✓ generated per release |
| WebAssembly bindings | ✓ via [`kyberlib-wasm`](https://crates.io/crates/kyberlib-wasm) |
| TLS hybrids (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) and X-Wing | ✓ via [`kyberlib-hybrid`](https://github.com/sebastienrousseau/kyberlib/tree/main/crates/kyberlib-hybrid) (unpublished until the audit) |
| PKCS#8 / SPKI / PEM, incl. password-encrypted PKCS#8 (RFC 9935) | ✓ via [`kyberlib-pkcs8`](https://github.com/sebastienrousseau/kyberlib/tree/main/crates/kyberlib-pkcs8) (unpublished until the audit) |

---

## Two APIs, one KEM

`kyberlib` exposes two API surfaces over the same FIPS 203
primitives. New code should prefer the **typed `KemCore`** surface
(left column below). The **legacy free functions** (right column)
are retained for migration from v0.0.6 and from competitors with
similar surfaces (`pqcrypto-kyber`, older `ml-kem`).

| Action | Typed `KemCore` (preferred) | Legacy free functions |
|---|---|---|
| Generate keypair | `MlKem768::generate(&mut rng)?` | `kyberlib::keypair(&mut rng)?` |
| Encapsulate | `ek.encapsulate(&mut rng)?` | `kyberlib::encapsulate(&ek_bytes, &mut rng)?` |
| Decapsulate | `dk.decapsulate(&ct)` *(no `Result`)* | `kyberlib::decapsulate(&ct_bytes, &dk_bytes)?` |
| Secret type | `MlKem768DecapKey` (`!Copy`, redacted `Debug`) | `Keypair { public, secret }` (legacy blob) |

The typed surface enforces secret hygiene at the type level. The
legacy surface accepts and returns raw byte arrays — useful for
serialisation and migration from prior code, but the caller
becomes responsible for `!Copy` / `ZeroizeOnDrop` semantics on
the slice they handle.

---

## Features

All non-essential features are opt-in. Enable only what your
application needs.

| Feature | Default? | Pulls in | Adds | Documented in |
|---|---|---|---|---|
| `std`              | ✓ | — | `std::error::Error` impl; `getrandom`-backed default RNG | [Install](#install) |
| `hazmat`           |   | — | IND-CPA primitives (no FO transform) and `hazmat::kex::{Uake, Ake}` (since 0.0.15); use with care | [docs.rs `hazmat`](https://docs.rs/kyberlib) |
| `90s`              |   | `sha2` | AES-CTR + SHA-2 instead of SHAKE (Kyber-R3 era; removed from FIPS 203) | CHANGELOG |
| `90s-fixslice`     |   | `aes`, `ctr` | Bitsliced AES for side-channel hardening of 90s mode | CHANGELOG |
| `wasm`             |   | — | **Legacy / Compat (no-op):** retained for v0.0.6 compatibility — real WASM bindings live in [`kyberlib-wasm`](https://crates.io/crates/kyberlib-wasm). Do not enable. | CHANGELOG |
| `zeroize`          |   | — | **Legacy / Compat (no-op):** retained for v0.0.6 compatibility — `ZeroizeOnDrop` is unconditional since v0.0.7. Do not enable. | CHANGELOG |
| `benchmarking`     |   | — | Re-exports internal `kem` module for the `benches/api.rs` harness. Not for production. | [`benches/api.rs`](benches/api.rs) |
| `fips`             |   | `aws-lc-rs` | Typed ML-KEM API runs inside the AWS-LC FIPS module (since 0.0.12) | [`docs/FIPS.md`](https://github.com/sebastienrousseau/kyberlib/blob/main/docs/FIPS.md) |
| `kem-traits`       |   | `kem`, `hybrid-array` | RustCrypto `kem` 0.3 traits (`Kem`, `Encapsulate`, `Decapsulate`, `Generate`, `FromSeed`) on `MlKem512`, `MlKem768` and `MlKem1024` (since 0.0.22) | [docs.rs `kem_traits`](https://docs.rs/kyberlib) |
| `verified`         |   | — | No-op: reserved for a `libcrux-ml-kem` backend, deferred until the eprint 2026/192 fixes land ([#171](https://github.com/sebastienrousseau/kyberlib/issues/171)) | [SECURITY](../../SECURITY.md) |

```toml
# Example: run ML-KEM inside the AWS-LC FIPS module (needs CMake, Go, a C compiler)
[dependencies]
kyberlib = { version = "0.0.25", features = ["fips"] }
```

---

## Library usage

Full round-trip with the typed `KemCore` API:

```rust
use kyberlib::{KemCore, MlKem768};

fn main() -> Result<(), kyberlib::KyberLibError> {
    let mut rng = rand::thread_rng();
    let (dk, ek) = MlKem768::generate(&mut rng)?;    // sender holds ek; receiver holds dk

    // Wire: ek.as_bytes() over the network (1184 bytes for ML-KEM-768).

    let (ct, ss_a) = ek.encapsulate(&mut rng)?;       // sender derives ss_a + emits ct
    // Wire: ct.as_bytes() over the network (1088 bytes for ML-KEM-768).

    let ss_b = dk.decapsulate(&ct);                   // receiver recovers ss_b
    assert_eq!(ss_a, ss_b);                            // 32-byte shared secret
    Ok(())
}
```

The legacy free-function surface for migration from v0.0.6 or
competitor crates:

```rust
use kyberlib::{keypair, encapsulate, decapsulate};

fn main() -> Result<(), kyberlib::KyberLibError> {
    let mut rng = rand::thread_rng();
    let keys = keypair(&mut rng)?;
    let (ct, ss_a) = encapsulate(&keys.public, &mut rng)?;
    let ss_b = decapsulate(&ct, &keys.secret)?;
    assert_eq!(ss_a, ss_b);
    Ok(())
}
```

For the deeper architectural picture see
[`docs/kyberlib/architecture.md`](../../docs/kyberlib/architecture.md); for the FIPS 203
spec migration narrative see [ADR 0001](../../docs/adr/0001-fips203-migration.md).

---

## Examples

Runnable Rust examples live in [`examples/`](examples/):

| Example | What it shows |
|---|---|
| `examples/kem.rs` | Minimal keygen / encap / decap with the legacy free-function API |
| `examples/uake.rs` | `hazmat::kex::Uake` round-trip (`--features hazmat`) |
| `examples/ake.rs` | `hazmat::kex::Ake` round-trip (`--features hazmat`) |
| `examples/typed_kem.rs` | Same round-trip with the typed `KemCore` / `MlKem768` surface |
| `examples/deterministic_seed.rs` | Deterministic keygen from a 64-byte seed (KAT-friendly) |
| `examples/no_std_demo.rs` | `#![no_std]`-compatible round-trip with a caller-supplied RNG |

Each example is commented to explain *why* each step is needed,
not just *what* the code does. Run with:

```bash
cargo run --example kem
cargo run --example uake
cargo run --example ake
cargo run --example typed_kem
cargo run --example deterministic_seed
cargo run --example no_std_demo
```

Copy-pasteable recipe collection: [`docs/kyberlib/cookbook.md`](../../docs/kyberlib/cookbook.md)
(vanilla KEM, runtime parameter-set choice, deterministic keygen,
wire serialisation, no_std, mutually-authenticated KEX, AEAD
integration, TLS hybrid pointer).

---

## When not to use kyberlib

`kyberlib` is the right pick for pure-Rust FIPS 203 ML-KEM. It is
**not** the right pick for:

- **Browser / JavaScript consumers** — use
  [`kyberlib-wasm`](https://crates.io/crates/kyberlib-wasm)
  instead, which ships the same FIPS 203 primitives through a
  `wasm-bindgen` boundary at ~120 KiB compressed.
- **Hybrid (X25519MLKEM768) TLS key exchange** — use
  [`kyberlib-hybrid`](https://github.com/sebastienrousseau/kyberlib/tree/main/crates/kyberlib-hybrid)
  (unpublished until the audit), which implements the three
  [`draft-ietf-tls-ecdhe-mlkem`](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
  groups and the X-Wing KEM on top of `kyberlib`.
- **PKCS#8 / SPKI / PEM key encoding** — use
  [`kyberlib-pkcs8`](https://github.com/sebastienrousseau/kyberlib/tree/main/crates/kyberlib-pkcs8)
  (RFC 9935, including password-encrypted PKCS#8; unpublished until
  the audit).
- **CMVP-validated FIPS 140-3 cryptography** — the `fips` feature
  (since 0.0.12, [`docs/FIPS.md`](https://github.com/sebastienrousseau/kyberlib/blob/main/docs/FIPS.md))
  runs the typed ML-KEM API inside the AWS-LC FIPS module through
  `aws-lc-rs`; certificate coverage depends on the module version and
  your operating environment.
- **Streaming encryption** — ML-KEM is a key encapsulation
  mechanism, not a cipher. Use the 32-byte shared secret as a key
  to a symmetric AEAD (`chacha20poly1305`, `aes-gcm`, `WebCrypto`
  AES-GCM in the browser). See `docs/kyberlib/cookbook.md` for the recipe.
- **Power-analysis-resistant hardware** — `kyberlib` is
  software-only. Hardware countermeasures (masking, randomised
  execution) are out of scope.

---

## Development

```sh
# Run the full local CI superset.
make ci

# Targeted gates.
make fmt-check               # cargo fmt --all -- --check
make clippy                  # cargo clippy ... -- -D warnings
make test                    # cargo test --workspace
make doc                     # cargo doc --no-deps --workspace
make deny                    # cargo deny check (advisories + licenses + bans)
make kyberslash-guard        # scripts/kyberslash-guard.sh (ADR 0003)

# Security tooling — via the xtask runner.
cargo xtask kyberslash       # KyberSlash regression guard
cargo xtask miri             # focused Miri (60 min)
cargo xtask miri full        # full Miri sweep (~90 min, incl. big-endian)
cargo xtask dudect quick     # dudect CT analysis (5k samples)
cargo xtask dudect full      # dudect CT analysis (200k samples)
cargo xtask cbom             # generate CycloneDX 1.6 CBOM
cargo xtask acvp-refresh     # refresh NIST ACVP vectors
cargo xtask all-gates        # everything green

# Benches (criterion + dudect-bencher).
make bench                   # full criterion run + HTML report
make bench-quick             # quick smoke (~2 min)
```

See [`docs/kyberlib/release-process.md`](../../docs/kyberlib/release-process.md) for the
release-cut checklist.

---

## Security

`kyberlib` carries a strong default-feature security posture:
constant-time primitives, audited Barrett reduction, FIPS 203 §6.3
implicit rejection, unconditional `ZeroizeOnDrop` on secrets, and
`#![forbid(unsafe_code)]` on the safe core.

**Constant-time guarantees**: see [`docs/kyberlib/safety.md`](../../docs/kyberlib/safety.md)
for the three-layer story (Barrett structural, `verify` + `cmov`
algorithmic, dudect empirical) and the workspace
[`SECURITY.md`](../../SECURITY.md) for the threat model, the
per-function CT-guarantees table, and the audit posture.

**Reporting vulnerabilities**: see
[`SECURITY.md`](../../SECURITY.md) at the workspace root for the
disclosure process.

---

## Release artefacts

Every `v*.*.*` tag triggers the release pipeline at
[`.github/workflows/release.yml`](../../.github/workflows/release.yml).
The pipeline emits, for `kyberlib`:

- a **SLSA L3 build provenance** attestation
  (`actions/attest-build-provenance`, recorded in the public
  Rekor transparency log);
- a **keyless cosign signature** over the `.crate` file
  (Fulcio + Rekor, no private key);
- a **CycloneDX 1.6 CBOM** with machine-readable
  `cryptoProperties` (parameter set, OID, security level,
  ACVP conformance);
- SHA-256 + SHA-512 of every artefact.

Verification recipes for downstream consumers:

```sh
# Verify SLSA L3 provenance:
gh attestation verify --owner sebastienrousseau kyberlib-0.0.25.crate

# Verify cosign signature:
cosign verify-blob \
    --certificate-identity-regexp '^https://github\.com/sebastienrousseau/kyberlib/' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --bundle kyberlib-0.0.25.crate.sigstore.json \
    kyberlib-0.0.25.crate
```

---

## Documentation

| Document | What it covers |
|---|---|
| [`docs/kyberlib/architecture.md`](../../docs/kyberlib/architecture.md) | Module map, two APIs, const-generic pipeline, backends, safety boundaries |
| [`docs/kyberlib/safety.md`](../../docs/kyberlib/safety.md) | Unsafe-code policy, CT guarantees in 3 layers, panic-freedom, secret handling |
| [`docs/kyberlib/cookbook.md`](../../docs/kyberlib/cookbook.md) | Copy-pasteable recipes (round-trip, no_std, hybrid, AEAD integration) |
| [`docs/kyberlib/migration-from-0.0.6.md`](../../docs/kyberlib/migration-from-0.0.6.md) | Explicit before/after for the v0.0.6 → v0.0.7 breaking changes |
| [`docs/kyberlib/release-process.md`](../../docs/kyberlib/release-process.md) | Maintainer checklist for cutting a release |
| [`../../README.md`](../../README.md) | Workspace root README — ecosystem overview |
| [`../../doc/COMPARISON.md`](../../docs/COMPARISON.md) | kyberlib vs. competing Rust ML-KEM crates |
| [`../../doc/BENCHMARKS.md`](../../docs/BENCHMARKS.md) | criterion + dudect numbers + reproduction recipe |
| [`../../SECURITY.md`](../../SECURITY.md) | Threat model, CT guarantees, audit posture, FIPS path |
| [`../../doc/adr/`](../../docs/adr/) | Architecture decision records (FIPS 203, asm quarantine, KyberSlash, multi-param, BYOE deterministic API, FIPS facade) |

---

## The kyberlib ecosystem

kyberlib is one library and the tools built around it, all at version
0.0.25. `kyberlib` and `kyberlib-wasm` are on crates.io.
`kyberlib-hybrid` and `kyberlib-pkcs8` are complete but stay
unpublished until the third-party audit. The CLI, the C library and the
two SDKs are experimental previews: built from source, not published,
and smaller than the library, as each row says.

| Component | Purpose | Use case |
| :--- | :--- | :--- |
| [`kyberlib`](https://github.com/sebastienrousseau/kyberlib/tree/main/crates/kyberlib) | FIPS 203 ML-KEM-512, -768 and -1024; typed `KemCore` API; optional `fips` backend. On crates.io | Any Rust program that needs post-quantum key exchange |
| [`kyberlib-wasm`](https://github.com/sebastienrousseau/kyberlib/tree/main/crates/kyberlib-wasm) | `wasm-bindgen` bindings for ML-KEM-768. On crates.io; no npm package | Browsers, Node.js, Deno, Cloudflare Workers |
| [`kyberlib-hybrid`](https://github.com/sebastienrousseau/kyberlib/tree/main/crates/kyberlib-hybrid) | RFC 10024 TLS hybrid groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, and the X-Wing KEM. Unpublished until the audit | TLS stacks; HPKE-style protocols that need one hybrid secret |
| [`kyberlib-pkcs8`](https://github.com/sebastienrousseau/kyberlib/tree/main/crates/kyberlib-pkcs8) | RFC 9935 PKCS#8, SubjectPublicKeyInfo and PEM, including encrypted PKCS#8. Unpublished until the audit | Key files that OpenSSL 3.5 reads and writes |
| [`kyberlib-cli`](https://github.com/sebastienrousseau/kyberlib-cli) | Experimental preview: runs an ML-KEM-768 round trip, and all three parameter sets in an interactive terminal UI. Build from source | Trying kyberlib from a terminal |
| [`kyberlib-c`](https://github.com/sebastienrousseau/kyberlib-c) | Experimental preview: a C ABI with one function, which checks that an ML-KEM-768 encapsulation key is 1,184 bytes long (no FIPS 203 modulus check yet). Build from source | Early C integration testing |
| [`kyberlib-sdk-python`](https://github.com/sebastienrousseau/kyberlib-sdk-python) | Experimental preview: checks ML-KEM-768 key lengths in pure Python; it does not call kyberlib yet. Build from source | Following the Python API as it takes shape |
| [`kyberlib-sdk-typescript`](https://github.com/sebastienrousseau/kyberlib-sdk-typescript) | Experimental preview: checks ML-KEM-768 key lengths in TypeScript; it does not call `kyberlib-wasm` yet. Build from source | Following the TypeScript API as it takes shape |
| [kyberlib.com](https://kyberlib.com/) | Project website ([source](https://github.com/sebastienrousseau/kyberlib.github.io)) | Guides, security notes and the changelog |
| [docs.kyberlib.com](https://docs.kyberlib.com/kyberlib/index.html) | API reference for every crate in the workspace | Looking up types and functions |

---

## License

`kyberlib` is dual-licensed under either of:

- [Apache License, Version 2.0](../../LICENSE-APACHE)
  ([http://www.apache.org/licenses/LICENSE-2.0](http://www.apache.org/licenses/LICENSE-2.0))
- [MIT License](../../LICENSE-MIT)
  ([http://opensource.org/licenses/MIT](http://opensource.org/licenses/MIT))

at your option. Unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in the work,
as defined in the Apache-2.0 license, shall be dual-licensed as
above, without any additional terms or conditions.

REUSE-compliant SPDX headers are present on every source file in
the workspace; see the per-crate `LICENSES/` directory and the
workspace [`REUSE.toml`](../../REUSE.toml) for the machine-
readable licensing metadata.

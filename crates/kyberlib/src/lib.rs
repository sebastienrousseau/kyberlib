// Copyright © 2024 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! # `kyberlib` — FIPS 203 ML-KEM in Rust
//!
//! Audit-friendly, `no_std`-compatible implementation of **FIPS 203
//! ML-KEM** (the standardised CRYSTALS-Kyber post-quantum key
//! encapsulation mechanism, finalised August 2024). 240/240 ACVP
//! conformance against the NIST test corpus (80 vectors each for
//! ML-KEM-512, -768 and -1024, the FIPS 203 §7 key checks included).
//!
//! [![kyberlib logo](https://cloudcdn.pro/kyberlib/v1/logos/kyberlib.svg)](https://kyberlib.com)
//!
//! ## At a glance
//!
//! - **Three parameter sets**: [`MlKem512`], [`MlKem768`] (default),
//!   [`MlKem1024`] — covering NIST security categories 1, 3, 5.
//! - **Two APIs**: the v0.0.7 *typed-state* API ([`KemCore`] trait +
//!   typed wrappers) and the legacy free-function API
//!   ([`keypair`] / [`encapsulate`] / [`decapsulate`]).
//! - **Constant-time**: KyberSlash audit clean (ADR 0003); secrets
//!   carry [`zeroize::Zeroize`]; `dudect` regression gate in
//!   `scripts/dudect.sh`.
//! - **`no_std`**: optional `std` feature. Default features pull in
//!   `std` for ergonomic error types.
//! - **No `unsafe`**: the crate is `#![forbid(unsafe_code)]` in every
//!   build.
//!
//! ## Quick start (typed API — recommended)
//!
//! ```
//! # fn main() -> Result<(), kyberlib::KyberLibError> {
//! use kyberlib::{KemCore, MlKem768};
//!
//! let mut rng = rand::thread_rng();
//!
//! // Bob generates a (decap, encap) keypair.
//! let (bob_dk, bob_ek) = MlKem768::generate(&mut rng)?;
//!
//! // Alice encapsulates a shared secret against Bob's encap key.
//! let (ciphertext, ss_alice) = bob_ek.encapsulate(&mut rng)?;
//!
//! // Bob decapsulates with his decap key (implicit rejection per
//! // FIPS 203 §6.3 — never panics, never branches on validity).
//! let ss_bob = bob_dk.decapsulate(&ciphertext);
//!
//! assert_eq!(ss_alice, ss_bob);
//! # Ok(()) }
//! ```
//!
//! ## Quick start (legacy free-function API)
//!
//! ```
//! # fn main() -> Result<(), kyberlib::KyberLibError> {
//! use kyberlib::{keypair, encapsulate, decapsulate};
//!
//! let mut rng = rand::thread_rng();
//! let bob = keypair(&mut rng)?;
//! let (ct, ss_a) = encapsulate(&bob.public, &mut rng)?;
//! let ss_b = decapsulate(&ct, &bob.secret)?;
//! assert_eq!(ss_a, ss_b);
//! # Ok(()) }
//! ```
//!
//! ## Cargo features
//!
//! | Feature | Default | Description |
//! |---|---|---|
//! | `std` | ✅ | Enables the `std` library — required for `std::error::Error` on [`KyberLibError`]. Disable for `no_std` targets. |
//! | `kyber768` | ✅ | NIST security category 3 (≈ AES-192). Default. |
//! | `kyber512` |  | NIST security category 1 (≈ AES-128). Mutually exclusive with `kyber768`/`kyber1024`. |
//! | `kyber1024` |  | NIST security category 5 (≈ AES-256). Required by CNSA 2.0 for NSS by 2027-01-01. Mutually exclusive with `kyber768`/`kyber512`. |
//! | `90s` |  | "Kyber-90s" variant — SHA-2 / AES-CTR instead of SHAKE. Removed in FIPS 203 but retained for pre-spec compatibility. |
//! | `90s-fixslice` |  | `90s` with a bitsliced AES implementation (`aes` + `ctr` crates). |
//! | `hazmat` |  | Re-exports the IND-CPA primitives (no Fujisaki–Okamoto transform). Advanced use only; the resulting construction is NOT IND-CCA secure. |
//!
//! ## Architecture
//!
//! See [`api`] for the legacy free-function surface, [`ml_kem`] for
//! the v0.0.7 typed-state API, `hazmat::kex` (feature `hazmat`) for the
//! Uake/Ake key exchanges, and [`error`] for the [`KyberLibError`] enum.
//!
//! ## Errors
//!
//! All fallible public functions return [`KyberLibError`]. Variants:
//!
//! - [`KyberLibError::InvalidInput`] — input slice length mismatch.
//!   Typical cause: two peers using different security levels.
//! - [`KyberLibError::InvalidKey`] — imported keypair fails the
//!   encap/decap self-test (the public and secret halves don't
//!   belong together).
//! - [`KyberLibError::InvalidLength`] — buffer length below the
//!   required copy length.
//! - [`KyberLibError::Decapsulation`] — ciphertext failed to
//!   authenticate. *Not* normally returned: the FIPS 203 implicit-
//!   rejection construction returns a pseudorandom shared secret on
//!   invalid input instead.
//! - [`KyberLibError::RandomBytesGeneration`] — external RNG failed
//!   (e.g. hardware RNG fault).
//!
//! ## Macros (legacy compatibility surface)
//!
//! See [`macros`] for the `kyberlib_*` macro family that wraps the
//! free-function API for terser call sites. Prefer the typed API
//! ([`KemCore`]) in new code.
//!
#![doc(
    html_favicon_url = "https://cloudcdn.pro/kyberlib/v1/favicon.ico",
    html_logo_url = "https://cloudcdn.pro/kyberlib/v1/logos/kyberlib.svg",
    html_root_url = "https://docs.rs/kyberlib"
)]
#![crate_name = "kyberlib"]
#![crate_type = "lib"]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]
// Every public item must carry rustdoc. See issue #137.
#![deny(missing_docs)]
// `unsafe` policy: the crate forbids it in every build. The AVX2 backend,
// which needed it, never compiled and was removed in v0.0.16 (ADR 0009);
// SIMD speed is the libcrux backend's job (#171).
#![forbid(unsafe_code)]

// Prevent usage of mutually exclusive features

// Phase 5 backend selection. `fips` is implemented (module `fips`,
// issue #170). `verified` is still a reservation (#171): it declares
// the feature name so downstream consumers can pre-wire it, and is a
// no-op today. The mutual-exclusion guard between the two lands with
// the first `verified` implementation; until then `--all-features`
// enabling both simply uses the `fips` backend.

/// Marker for the `verified` backend (skeleton — see issue #171).
#[cfg(feature = "verified")]
#[doc(hidden)]
pub const __VERIFIED_BACKEND_STUB: &str =
    "kyberlib `verified` feature is a phase-5 placeholder — see issue #171";

/// `Zeroize` that clears each listed field, and `ZeroizeOnDrop` through
/// a `Drop` that calls it: what `#[derive(Zeroize, ZeroizeOnDrop)]`
/// generates, without the derive's proc-macro build dependencies (`syn`,
/// `zeroize_derive`). A field left out of the list is not cleared.
macro_rules! zeroize_fields {
    ($ty:ident { $($field:tt),+ $(,)? }) => {
        impl zeroize::Zeroize for $ty {
            fn zeroize(&mut self) {
                $(zeroize::Zeroize::zeroize(&mut self.$field);)+
            }
        }

        impl Drop for $ty {
            fn drop(&mut self) {
                zeroize::Zeroize::zeroize(self);
            }
        }

        impl zeroize::ZeroizeOnDrop for $ty {}
    };
}

#[cfg(test)]
mod zeroize_fields_tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// Counts how often a field was zeroized.
    static CLEARED: AtomicUsize = AtomicUsize::new(0);

    struct Probe;

    impl zeroize::Zeroize for Probe {
        fn zeroize(&mut self) {
            let _ = CLEARED.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct Holder(Probe, Probe);

    zeroize_fields!(Holder { 0, 1 });

    /// Dropping a value clears every listed field, once.
    #[test]
    fn drop_zeroizes_every_listed_field() {
        CLEARED.store(0, Ordering::SeqCst);
        drop(Holder(Probe, Probe));
        assert_eq!(CLEARED.load(Ordering::SeqCst), 2);
    }
}

#[doc(hidden)]
pub mod ct;
/// Reference implementation for the KyberLib library.
pub mod reference;
use reference::*;

#[cfg(feature = "hazmat")]
pub use reference::indcpa;

// WebAssembly bindings live in the dedicated `kyberlib-wasm` workspace
// crate from v0.0.7 onwards (#144). The `wasm` Cargo feature is retained
// as a no-op for one release for downstream compatibility.

/// API for the KyberLib library.
pub mod api;
/// Error types for the KyberLib library.
pub mod error;
/// Hazardous APIs, behind the `hazmat` feature: the `Uake` / `Ake`
/// key exchanges (#156, ADR 0008).
#[cfg(feature = "hazmat")]
pub mod hazmat;
/// Key encapsulation module for the KyberLib library.
pub mod kem;

/// Macro utilities for the KyberLib library.
pub mod macros;
/// Parameters for the KyberLib library.
pub mod params;

/// Random number generators for the KyberLib library.
pub mod rng;
/// Symmetric key encapsulation module for the KyberLib library.
pub mod symmetric;

/// SHA3-256 and SHAKE256 (FIPS 202) for constructions on ML-KEM.
pub mod hash;

/// FIPS 203 ML-KEM type-state API (v0.0.7 — see issue #130).
pub mod ml_kem;

/// RustCrypto `kem` 0.3 traits for the typed ML-KEM API (#155).
#[cfg(feature = "kem-traits")]
#[cfg_attr(docsrs, doc(cfg(feature = "kem-traits")))]
pub mod kem_traits;

/// Seeded key generation and backend dispatch for the typed API.
mod backend;

/// Strict, non-falling-back `try_decapsulate` on the typed keys.
mod strict_decap;

/// Seeded `encapsulate_from_seed` on the typed keys: any RNG, any version.
mod seeded_encaps;

/// FIPS 203 §7.2 / §7.3 input checks.
mod input_check;

/// Typed-key import with the FIPS 203 §7.2 / §7.3 checks.
mod key_import;

/// FIPS 140-3 backend: routes the typed ML-KEM API through the AWS-LC
/// FIPS module (feature `fips`, issue #170).
#[cfg(feature = "fips")]
pub mod fips;

/// Name of the backend serving the typed ML-KEM API in this build.
#[cfg(not(feature = "fips"))]
pub const BACKEND: &str = "kyberlib (pure Rust)";
/// Name of the backend serving the typed ML-KEM API in this build.
#[cfg(feature = "fips")]
pub const BACKEND: &str = fips::BACKEND;

/// Parameter-pack trait unifying ML-KEM-512 / 768 / 1024 — foundation
/// for the const-generic refactor tracked as #130b.
pub mod paramsets;

/// Internal test-surface wrappers. **Not part of the public API.**
///
/// Wraps the generic FIPS 203 pipeline functions for integration-test
/// harnesses that need deterministic-seed access across all three
/// parameter sets (e.g. NIST ACVP). Items here may change or
/// disappear without warning — downstream code MUST NOT depend on
/// them.
#[doc(hidden)]
pub mod __testing__ {
    use crate::error::KyberLibError;
    use crate::paramsets::MlKemParams;
    use rand_core::{CryptoRng, RngCore};

    /// Wrapper around the crate-internal `kem_keypair_generic`.
    pub fn kem_keypair_generic<P, R>(
        pk: &mut [u8],
        sk: &mut [u8],
        rng: &mut R,
        seed: Option<(&[u8], &[u8])>,
    ) -> Result<(), KyberLibError>
    where
        P: MlKemParams,
        R: RngCore + CryptoRng,
    {
        crate::kem::kem_keypair_generic::<P, R>(pk, sk, rng, seed)
    }

    /// Wrapper around the crate-internal `kem_enc_generic`.
    pub fn kem_enc_generic<P, R>(
        ct: &mut [u8],
        ss: &mut [u8],
        pk: &[u8],
        rng: &mut R,
        seed: Option<&[u8]>,
    ) -> Result<(), KyberLibError>
    where
        P: MlKemParams,
        R: RngCore + CryptoRng,
    {
        crate::kem::kem_enc_generic::<P, R>(ct, ss, pk, rng, seed)
    }

    /// Wrapper around the crate-internal `kem_dec_generic`.
    pub fn kem_dec_generic<P: MlKemParams>(
        ss: &mut [u8],
        ct: &[u8],
        sk: &[u8],
    ) {
        crate::kem::kem_dec_generic::<P>(ss, ct, sk);
    }

    /// The Keccak-f\[1600\] permutation, for test harnesses that need a
    /// streaming SHAKE-128 (the C2SP CCTV accumulated vectors).
    pub fn keccak_f1600(state: &mut [u64; 25]) {
        crate::reference::fips202::keccakf1600_statepermute(state);
    }
}

/// IETF LAMPS object identifiers for ML-KEM parameter sets (v0.0.7
/// — see issue #150).
pub mod oid;

pub use api::*;
pub use error::KyberLibError;
pub use ml_kem::{
    KemCore, MlKem1024, MlKem1024Ciphertext, MlKem1024DecapKey,
    MlKem1024EncapKey, MlKem512, MlKem512Ciphertext, MlKem512DecapKey,
    MlKem512EncapKey, MlKem768, MlKem768Ciphertext, MlKem768DecapKey,
    MlKem768EncapKey, SharedSecret,
};
pub use params::{
    // Legacy KYBER_* aliases — retained for downstream-consumer
    // migration; will tighten to `#[deprecated]` in a future release.
    KYBER_90S,
    KYBER_CIPHERTEXT_BYTES,
    KYBER_PUBLIC_KEY_BYTES,
    KYBER_SECRET_KEY_BYTES,
    KYBER_SECURITY_PARAMETER,
    KYBER_SHARED_SECRET_BYTES,
    KYBER_SYM_BYTES,
    // v0.0.7 — canonical ML_KEM_* names (preferred in new code).
    ML_KEM_90S,
    ML_KEM_CIPHERTEXT_BYTES,
    ML_KEM_PUBLIC_KEY_BYTES,
    ML_KEM_SECRET_KEY_BYTES,
    ML_KEM_SECURITY_PARAMETER,
    ML_KEM_SHARED_SECRET_BYTES,
    ML_KEM_SYM_BYTES,
};
pub use paramsets::MlKemParams;
pub use rand_core::{CryptoRng, RngCore};

// Feature hack to expose private functions for the Known Answer Tests
// and fuzzing. Will fail to compile if used outside `cargo test` or
// the fuzz binaries.
#[cfg(any(
    KYBER_SECURITY_PARAMETERat,
    fuzzing,
    feature = "benchmarking"
))]
pub use kem::*;

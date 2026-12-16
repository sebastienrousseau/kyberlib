// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Backend plumbing for the typed ML-KEM API (`ml_kem.rs`): the seeded
//! key-generation path and the dispatch that lets the `fips` feature
//! (issue #170) route calls into the AWS-LC FIPS module.

use crate::error::KyberLibError;
use crate::ml_kem::SharedSecret;
use crate::params::{KYBER_SHARED_SECRET_BYTES, KYBER_SYM_BYTES};
use crate::reference::poly::Poly;
use crate::reference::prepared::View;
use rand_core::{CryptoRng, RngCore};

/// RNG handed to the seeded key-generation path, which never draws
/// from it. `try_fill_bytes` fails, so if a future change made that
/// path draw randomness it would return an error, not weak keys.
#[derive(Clone, Copy, Debug)]
struct SeededOnly;

/// `rand_core` error code for [`SeededOnly`]: the first custom code.
const SEEDED_ONLY_CODE: core::num::NonZeroU32 =
    match core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START) {
        Some(code) => code,
        None => core::num::NonZeroU32::MIN,
    };

impl CryptoRng for SeededOnly {}

impl RngCore for SeededOnly {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, _dest: &mut [u8]) {}
    fn try_fill_bytes(
        &mut self,
        _dest: &mut [u8],
    ) -> Result<(), rand_core::Error> {
        Err(SEEDED_ONLY_CODE.into())
    }
}

/// Shared body of every [`KemCore::generate_from_seed`] impl.
pub(crate) fn keypair_from_seed<
    P: crate::paramsets::MlKemParams,
    const PK: usize,
    const SK: usize,
>(
    d: &[u8; 32],
    z: &[u8; 32],
    at_out: &mut [Poly],
) -> Result<([u8; SK], [u8; PK], [u8; KYBER_SYM_BYTES]), KyberLibError>
{
    let mut pk = [0u8; PK];
    let mut sk = [0u8; SK];
    crate::kem::kem_keypair_with::<P, SeededOnly>(
        &mut pk,
        &mut sk,
        &mut SeededOnly,
        Some((&d[..], &z[..])),
        at_out,
    )?;
    let h = dk_ek_hash(&sk);
    Ok((sk, pk, h))
}

/// Shared body of every `encapsulate_from_seed`: FIPS 203 Algorithm 17,
/// `ML-KEM.Encaps_internal(ek, m)`, modulus check included.
pub(crate) fn encapsulate_from_seed<
    P: crate::paramsets::MlKemParams,
    const CT: usize,
>(
    ek: &[u8],
    m: &[u8; 32],
) -> Result<([u8; CT], SharedSecret), KyberLibError> {
    let mut ct = [0u8; CT];
    let mut ss = [0u8; KYBER_SHARED_SECRET_BYTES];
    crate::kem::kem_enc_generic::<P, SeededOnly>(
        &mut ct,
        &mut ss,
        ek,
        &mut SeededOnly,
        Some(&m[..]),
    )?;
    Ok((ct, SharedSecret::from_backend(ss)))
}

// ------------------------------------------------------------ backend dispatch
//
// The typed API funnels through these three helpers so the `fips`
// feature (issue #170) can route it into the AWS-LC FIPS module. See
// `crate::fips` for what stays outside the module boundary.

/// Key generation for parameter set `P`: `(dk, ek, H(ek))`, and Âᵀ in
/// `at_out` when it has room (a key cache; never with `fips`).
pub(crate) fn backend_keygen<P, R, const SK: usize, const PK: usize>(
    rng: &mut R,
    at_out: &mut [Poly],
) -> Result<([u8; SK], [u8; PK], [u8; KYBER_SYM_BYTES]), KyberLibError>
where
    P: crate::paramsets::MlKemParams,
    R: RngCore + CryptoRng,
{
    #[cfg(feature = "fips")]
    {
        let _ = (rng, at_out);
        crate::fips::generate::<SK, PK>(crate::fips::algorithm(P::K))
            .map(|(sk, pk)| (sk, pk, dk_ek_hash(&sk)))
    }
    #[cfg(not(feature = "fips"))]
    {
        let mut pk = [0u8; PK];
        let mut sk = [0u8; SK];
        crate::kem::kem_keypair_with::<P, R>(
            &mut pk, &mut sk, rng, None, at_out,
        )?;
        let h = dk_ek_hash(&sk);
        Ok((sk, pk, h))
    }
}

/// Encapsulation for parameter set `P`: `(ct, ss)`, from the key's
/// cached Âᵀ and t̂ when it has them.
pub(crate) fn backend_encapsulate<P, R, const CT: usize>(
    ek: &[u8],
    h: &[u8; KYBER_SYM_BYTES],
    view: Option<View<'_>>,
    rng: &mut R,
) -> Result<([u8; CT], [u8; KYBER_SHARED_SECRET_BYTES]), KyberLibError>
where
    P: crate::paramsets::MlKemParams,
    R: RngCore + CryptoRng,
{
    #[cfg(feature = "fips")]
    {
        let _ = (rng, h, view);
        crate::fips::encapsulate::<CT>(crate::fips::algorithm(P::K), ek)
    }
    #[cfg(not(feature = "fips"))]
    {
        let mut ct = [0u8; CT];
        let mut ss = [0u8; KYBER_SHARED_SECRET_BYTES];
        crate::kem::kem_enc_with_hash::<P, R>(
            &mut ct, &mut ss, ek, h, view, rng, None,
        )?;
        Ok((ct, ss))
    }
}

/// `H(ek)`, which the typed encapsulation keys keep (FIPS 203 §7.2 hashes
/// it in every encapsulation; computing it once gives the same result).
pub(crate) fn ek_hash(ek: &[u8]) -> [u8; KYBER_SYM_BYTES] {
    let mut h = [0u8; KYBER_SYM_BYTES];
    crate::symmetric::hash_h(&mut h, ek, ek.len());
    h
}

/// `H(ek)` as stored in a decapsulation key, `dk_pke || ek || H(ek) || z`
/// (FIPS 203 Algorithm 16), so key generation need not hash again.
pub(crate) fn dk_ek_hash(dk: &[u8]) -> [u8; KYBER_SYM_BYTES] {
    let mut h = [0u8; KYBER_SYM_BYTES];
    let end = dk.len() - KYBER_SYM_BYTES;
    h.copy_from_slice(&dk[end - KYBER_SYM_BYTES..end]);
    h
}

/// Decapsulation for parameter set `P` (implicit rejection, infallible).
pub(crate) fn backend_decapsulate<P: crate::paramsets::MlKemParams>(
    dk: &[u8],
    ct: &[u8],
    view: Option<View<'_>>,
) -> SharedSecret {
    #[cfg(feature = "fips")]
    if let Some(ss) =
        crate::fips::decapsulate(crate::fips::algorithm(P::K), dk, ct)
    {
        return SharedSecret::from_backend(ss);
    }
    let mut ss = [0u8; KYBER_SHARED_SECRET_BYTES];
    crate::kem::kem_dec_with::<P>(&mut ss, ct, dk, view);
    SharedSecret::from_backend(ss)
}

/// Strict decapsulation for parameter set `P`: never falls back.
///
/// With the `fips` feature this is [`crate::fips::try_decapsulate`], so
/// a key the module rejects or an operational failure in the module is
/// an error instead of a silent switch to the pure-Rust code. Without
/// it, the pure-Rust code is the only backend and cannot fail.
pub(crate) fn backend_try_decapsulate<
    P: crate::paramsets::MlKemParams,
>(
    dk: &[u8],
    ct: &[u8],
    view: Option<View<'_>>,
) -> Result<SharedSecret, KyberLibError> {
    #[cfg(feature = "fips")]
    {
        let _ = view;
        crate::fips::try_decapsulate::<P>(dk, ct)
    }
    #[cfg(not(feature = "fips"))]
    {
        Ok(backend_decapsulate::<P>(dk, ct, view))
    }
}

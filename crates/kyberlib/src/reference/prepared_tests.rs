// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The key cache changes no output: the typed keys, which use it, give
//! the bytes the uncached generic functions give, and the cache key
//! generation fills equals the one built from the key's bytes.

use super::Prepared;
use crate::kem::{kem_dec_generic, kem_enc_generic};
use crate::ml_kem::KemCore;
use crate::{MlKem1024, MlKem512, MlKem768};
use rand::rngs::StdRng;
use rand::SeedableRng;

/// The coefficients of every cached polynomial, and the check result.
fn contents<const N: usize>(
    p: &Prepared<N>,
) -> (Vec<[i16; 256]>, bool) {
    (p.polys.iter().map(|x| x.coeffs).collect(), p.reduced)
}

macro_rules! cache_matches {
    ($name:ident, $p:ty, $ek:ty, $ct:ty, $ct_bytes:literal) => {
        #[test]
        fn $name() {
            for i in 0..if cfg!(miri) { 1 } else { 8 } {
                let (dk, ek) =
                    <$p>::generate_from_seed(&[i; 32], &[i ^ 0x5A; 32])
                        .unwrap();
                // Keygen's cache (matrix handed over) and the cache
                // built from the bytes (matrix sampled) agree, in both
                // keys.
                let fresh = <$ek>::from_bytes(*ek.as_bytes());
                assert_eq!(contents(&ek.2), contents(&fresh.2));
                assert_eq!(contents(&dk.1), contents(&fresh.2));
                assert!(ek.2.reduced);

                // Encapsulation with the cache = without it.
                let mut r1 = StdRng::seed_from_u64(u64::from(i));
                let mut r2 = StdRng::seed_from_u64(u64::from(i));
                let (ct, ss) = ek.encapsulate(&mut r1).unwrap();
                let (mut ct2, mut ss2) = ([0u8; $ct_bytes], [0u8; 32]);
                kem_enc_generic::<$p, _>(
                    &mut ct2,
                    &mut ss2,
                    ek.as_bytes(),
                    &mut r2,
                    None,
                )
                .unwrap();
                assert_eq!(ct.as_bytes(), &ct2);
                assert_eq!(ss.as_bytes(), &ss2);

                // Decapsulation with the cache = without it, for the
                // real ciphertext and a tampered one.
                let mut bad = ct2;
                bad[usize::from(i)] ^= 1;
                for c in [ct2, bad] {
                    let mut want = [0u8; 32];
                    kem_dec_generic::<$p>(&mut want, &c, dk.as_bytes());
                    let got = dk.decapsulate(&<$ct>::from_bytes(c));
                    assert_eq!(got.as_bytes(), &want);
                }
            }
        }
    };
}

cache_matches!(
    cache_matches_uncached_512,
    MlKem512,
    crate::MlKem512EncapKey,
    crate::MlKem512Ciphertext,
    768
);
cache_matches!(
    cache_matches_uncached_768,
    MlKem768,
    crate::MlKem768EncapKey,
    crate::MlKem768Ciphertext,
    1088
);
cache_matches!(
    cache_matches_uncached_1024,
    MlKem1024,
    crate::MlKem1024EncapKey,
    crate::MlKem1024Ciphertext,
    1568
);

/// A key with a coefficient of q or more fails the modulus check
/// through the cache, as without it.
#[test]
fn cached_key_keeps_the_modulus_check() {
    let (_, ek) =
        MlKem768::generate_from_seed(&[1; 32], &[2; 32]).unwrap();
    let mut bytes = *ek.as_bytes();
    bytes[0] = 0xFF;
    bytes[1] |= 0x0F; // first coefficient 0xFFF >= q
    let bad = crate::MlKem768EncapKey::from_bytes(bytes);
    assert!(!bad.2.reduced);
    let mut rng = StdRng::seed_from_u64(3);
    assert_eq!(
        bad.encapsulate(&mut rng).unwrap_err(),
        crate::KyberLibError::InvalidKey
    );
}

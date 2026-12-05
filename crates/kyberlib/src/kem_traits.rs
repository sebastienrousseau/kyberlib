// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The RustCrypto [`kem`](https://docs.rs/kem/0.3) traits for the three
//! ML-KEM parameter sets (issue #155), behind the `kem-traits` feature.
//!
//! [`MlKem512`], [`MlKem768`] and [`MlKem1024`] implement `kem::Kem`, so
//! kyberlib plugs into HPKE crates, hybrid wrappers and any other code
//! written against those traits:
//!
//! ```ignore
//! use kyberlib::kem_traits::{Decapsulate, Decapsulator, Encapsulate, Kem};
//! use kyberlib::MlKem768;
//!
//! let (dk, ek) = MlKem768::generate_keypair_from_rng(&mut rng);
//! let (ct, ss) = ek.encapsulate_with_rng(&mut rng);
//! assert_eq!(dk.decapsulate(&ct), ss);
//! ```
//!
//! The keys are thin wrappers over the typed keys ([`MlKem768EncapKey`],
//! [`MlKem768DecapKey`], ...) and run the same code, `fips` backend
//! included. [`EncapsulationKey`] can only be made through
//! `TryKeyInit`, which runs the FIPS 203 §7.2 modulus check, or from a
//! decapsulation key, so encapsulating with it cannot fail on the key.
//! A [`DecapsulationKey`] is made from its 64-byte seed `d ‖ z`
//! (`KeyInit`, so `FromSeed`) or from an RNG (`Generate`).

use core::fmt;

use hybrid_array::sizes::{U1088, U1184, U1568};
use rustcrypto_kem::common::array::Array;
use rustcrypto_kem::common::rand_core::{
    CryptoRng as CryptoRng010, TryCryptoRng,
};
use rustcrypto_kem::consts::{U32, U64, U768, U800};
pub use rustcrypto_kem::{
    Ciphertext, Decapsulate, Decapsulator, Encapsulate, FromSeed,
    Generate, InvalidKey, Kem, Key, KeyExport, KeyInit, KeySizeUser,
    SharedKey, TryDecapsulate, TryKeyInit,
};
use zeroize::Zeroize;

use crate::input_check::coefficients_reduced;
use crate::ml_kem::{
    KemCore, MlKem1024, MlKem1024Ciphertext, MlKem1024DecapKey,
    MlKem1024EncapKey, MlKem512, MlKem512Ciphertext, MlKem512DecapKey,
    MlKem512EncapKey, MlKem768, MlKem768Ciphertext, MlKem768DecapKey,
    MlKem768EncapKey,
};
use crate::params::KYBER_SYM_BYTES;

/// An encapsulation key for parameter set `P` that passed the FIPS 203
/// §7.2 checks: it implements `kem::Encapsulate`.
#[non_exhaustive]
pub struct EncapsulationKey<P: KemCore>(P::EncapsulationKey);

/// A decapsulation key for parameter set `P`, kept with its
/// encapsulation key: it implements `kem::Decapsulate`. Zeroized on
/// drop, through the typed key it wraps.
#[non_exhaustive]
pub struct DecapsulationKey<P: KemCore> {
    dk: P::DecapsulationKey,
    ek: EncapsulationKey<P>,
}

/// Passes a `rand_core` 0.10 RNG to the `rand_core` 0.6 API of the
/// typed keys.
struct Rng06<'a, R: ?Sized>(&'a mut R);

impl<R: CryptoRng010 + ?Sized> rand_core::RngCore for Rng06<'_, R> {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
    }

    fn try_fill_bytes(
        &mut self,
        dest: &mut [u8],
    ) -> Result<(), rand_core::Error> {
        self.0.fill_bytes(dest);
        Ok(())
    }
}

impl<R: CryptoRng010 + ?Sized> rand_core::CryptoRng for Rng06<'_, R> {}

/// FIPS 203 §7.2 modulus check on an encoded encapsulation key: every
/// coefficient of its polynomial vector (all but the 32-byte `rho`) is
/// below q.
fn ek_reduced(ek: &[u8]) -> bool {
    let (polyvec, _rho) = ek.split_at(ek.len() - KYBER_SYM_BYTES);
    coefficients_reduced(polyvec)
}

macro_rules! kem_traits {
    ($kem:ty, $ek:ident, $dk:ident, $ct:ident, $ek_size:ty, $ct_size:ty) => {
        impl Kem for $kem {
            type DecapsulationKey = DecapsulationKey<$kem>;
            type EncapsulationKey = EncapsulationKey<$kem>;
            type SharedKeySize = U32;
            type CiphertextSize = $ct_size;
        }

        impl EncapsulationKey<$kem> {
            /// The typed key this wraps.
            pub fn as_inner(&self) -> &$ek {
                &self.0
            }
        }

        impl Clone for EncapsulationKey<$kem> {
            fn clone(&self) -> Self {
                Self(self.0)
            }
        }

        // An encapsulation key is public: a plain comparison is fine.
        impl PartialEq for EncapsulationKey<$kem> {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }

        impl Eq for EncapsulationKey<$kem> {}

        impl fmt::Debug for EncapsulationKey<$kem> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple("EncapsulationKey").field(&self.0).finish()
            }
        }

        impl KeySizeUser for EncapsulationKey<$kem> {
            type KeySize = $ek_size;
        }

        impl TryKeyInit for EncapsulationKey<$kem> {
            fn new(key: &Key<Self>) -> Result<Self, InvalidKey> {
                if ek_reduced(key.as_slice()) {
                    Ok(Self($ek::from_bytes((*key).into())))
                } else {
                    Err(InvalidKey)
                }
            }
        }

        impl KeyExport for EncapsulationKey<$kem> {
            fn to_bytes(&self) -> Key<Self> {
                Array::from(*self.0.as_bytes())
            }
        }

        impl Encapsulate for EncapsulationKey<$kem> {
            type Kem = $kem;

            /// # Panics
            ///
            /// Only if the backend fails on a key that passed the §7.2
            /// check with an infallible RNG, which the pure-Rust backend
            /// never does.
            fn encapsulate_with_rng<R: CryptoRng010 + ?Sized>(
                &self,
                rng: &mut R,
            ) -> (Ciphertext<$kem>, SharedKey<$kem>) {
                let (ct, ss) = self
                    .0
                    .encapsulate(&mut Rng06(rng))
                    .expect("encapsulation with a checked key and an infallible RNG");
                (Array::from(*ct.as_bytes()), Array::from(*ss.as_bytes()))
            }
        }

        impl DecapsulationKey<$kem> {
            /// The typed decapsulation key this wraps.
            pub fn as_inner(&self) -> &$dk {
                &self.dk
            }
        }

        impl fmt::Debug for DecapsulationKey<$kem> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct("DecapsulationKey")
                    .field("dk", &self.dk)
                    .field("ek", &self.ek)
                    .finish()
            }
        }

        impl Decapsulator for DecapsulationKey<$kem> {
            type Kem = $kem;

            fn encapsulation_key(&self) -> &EncapsulationKey<$kem> {
                &self.ek
            }
        }

        impl Decapsulate for DecapsulationKey<$kem> {
            fn decapsulate(&self, ct: &Ciphertext<$kem>) -> SharedKey<$kem> {
                let ct = $ct::from_bytes((*ct).into());
                Array::from(*self.dk.decapsulate(&ct).as_bytes())
            }
        }

        impl KeySizeUser for DecapsulationKey<$kem> {
            type KeySize = U64;
        }

        impl KeyInit for DecapsulationKey<$kem> {
            /// Key pair from the 64-byte seed `d ‖ z` (FIPS 203
            /// Algorithm 16), as `KemCore::generate_from_seed`.
            ///
            /// # Panics
            ///
            /// Never for the pure-Rust backend; seeded generation has no
            /// failure path other than internal invariants.
            fn new(seed: &Key<Self>) -> Self {
                let (d, z) = seed.split_at(KYBER_SYM_BYTES);
                let (d, z) = (d.try_into().expect("32 bytes"), z.try_into().expect("32 bytes"));
                let (dk, ek) = <$kem as KemCore>::generate_from_seed(d, z)
                    .expect("seeded key generation");
                Self { dk, ek: EncapsulationKey(ek) }
            }
        }

        impl Generate for DecapsulationKey<$kem> {
            fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(
                rng: &mut R,
            ) -> Result<Self, R::Error> {
                let mut seed = Key::<Self>::default();
                let filled = rng.try_fill_bytes(seed.as_mut_slice());
                let key = filled.map(|()| <Self as KeyInit>::new(&seed));
                seed.as_mut_slice().zeroize();
                key
            }
        }
    };
}

kem_traits!(
    MlKem512,
    MlKem512EncapKey,
    MlKem512DecapKey,
    MlKem512Ciphertext,
    U800,
    U768
);
kem_traits!(
    MlKem768,
    MlKem768EncapKey,
    MlKem768DecapKey,
    MlKem768Ciphertext,
    U1184,
    U1088
);
kem_traits!(
    MlKem1024,
    MlKem1024EncapKey,
    MlKem1024DecapKey,
    MlKem1024Ciphertext,
    U1568,
    U1568
);

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::Infallible;
    use rustcrypto_kem::common::rand_core::{TryCryptoRng, TryRng};

    /// A deterministic SplitMix64 stream, for tests only.
    struct TestRng(u64);

    impl TryRng for TestRng {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(self.try_next_u64()? as u32)
        }
        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            Ok(z ^ (z >> 31))
        }
        fn try_fill_bytes(
            &mut self,
            dst: &mut [u8],
        ) -> Result<(), Infallible> {
            for chunk in dst.chunks_mut(8) {
                let v = self.try_next_u64()?.to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl TryCryptoRng for TestRng {}

    fn round_trip<K: Kem>(seed: u64) {
        let mut rng = TestRng(seed);
        let (dk, ek) = K::generate_keypair_from_rng(&mut rng);
        let (ct, ss) = ek.encapsulate_with_rng(&mut rng);
        assert_eq!(dk.try_decapsulate(&ct).ok(), Some(ss));
        assert_eq!(dk.encapsulation_key(), &ek);
    }

    #[test]
    fn round_trip_every_parameter_set() {
        round_trip::<MlKem512>(1);
        round_trip::<MlKem768>(2);
        round_trip::<MlKem1024>(3);
    }

    #[test]
    fn from_seed_matches_kemcore() {
        let seed = Array::from([7u8; 64]);
        let (dk, ek) = MlKem768::from_seed(&seed);
        let (dk2, ek2) = <MlKem768 as KemCore>::generate_from_seed(
            &[7; 32], &[7; 32],
        )
        .unwrap();
        assert_eq!(dk.as_inner().as_bytes(), dk2.as_bytes());
        assert_eq!(ek.as_inner(), &ek2);
    }

    #[test]
    fn interoperates_with_the_typed_api() {
        let mut rng = TestRng(4);
        let (dk, ek) = MlKem1024::generate_keypair_from_rng(&mut rng);
        let (ct, ss) = ek.encapsulate_with_rng(&mut rng);
        let typed_ct = MlKem1024Ciphertext::from_bytes(ct.into());
        let typed_ss = dk.as_inner().decapsulate(&typed_ct);
        assert_eq!(typed_ss.as_bytes(), ss.as_slice());
    }

    #[test]
    fn encapsulation_key_import_runs_the_modulus_check() {
        let mut rng = TestRng(5);
        let (_dk, ek) = MlKem512::generate_keypair_from_rng(&mut rng);
        let bytes = ek.to_bytes();
        let again = EncapsulationKey::<MlKem512>::new(&bytes)
            .expect("valid key");
        assert_eq!(again, ek);

        // First 12-bit coefficient set to 4095, which is not below q.
        let mut bad = bytes;
        bad[0] = 0xFF;
        bad[1] |= 0x0F;
        assert!(EncapsulationKey::<MlKem512>::new(&bad).is_err());
        assert!(EncapsulationKey::<MlKem512>::new_from_slice(
            &bytes[..10]
        )
        .is_err());
    }
}

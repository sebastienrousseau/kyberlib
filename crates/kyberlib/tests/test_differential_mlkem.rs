// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Differential test against RustCrypto `ml-kem`, an independent
//! implementation of FIPS 203. For 256 random seeds per parameter set,
//! both libraries run `KeyGen_internal(d, z)` and
//! `Encaps_internal(ek, m)` and must produce the same encapsulation key,
//! ciphertext and shared secret byte for byte; each decapsulates the
//! other's ciphertext; and both return the same implicit-rejection
//! secret for a tampered ciphertext.

// FIPS 203 vectors and implementations: Kyber-90s (SHA-2, AES) differs.
#![cfg(not(feature = "90s"))]

use kyberlib::{KemCore, MlKem1024, MlKem512, MlKem768};
use ml_kem::{Decapsulate, DecapsulationKey, KeyExport};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

const CASES: usize = 256;

macro_rules! differential {
    ($name:ident, $ours:ty, $theirs:ty, $ct:ty) => {
        #[test]
        fn $name() {
            let mut rng =
                ChaCha20Rng::seed_from_u64(0x6b79_6265_726c_6962);
            for case in 0..CASES {
                let (mut d, mut z, mut m) =
                    ([0u8; 32], [0u8; 32], [0u8; 32]);
                rng.fill_bytes(&mut d);
                rng.fill_bytes(&mut z);
                rng.fill_bytes(&mut m);

                let (dk, ek) =
                    <$ours>::generate_from_seed(&d, &z).unwrap();
                let mut seed = [0u8; 64];
                seed[..32].copy_from_slice(&d);
                seed[32..].copy_from_slice(&z);
                let their_dk =
                    DecapsulationKey::<$theirs>::from_seed(seed.into());
                let their_ek = their_dk.encapsulation_key();
                assert_eq!(
                    ek.as_bytes().as_slice(),
                    their_ek.to_bytes().as_slice(),
                    "case {case}: encapsulation key"
                );

                let (ct, ss) = ek.encapsulate_from_seed(&m).unwrap();
                let (their_ct, their_ss) =
                    their_ek.encapsulate_deterministic(&m.into());
                assert_eq!(
                    ct.as_bytes().as_slice(),
                    their_ct.as_slice(),
                    "case {case}: ciphertext"
                );
                assert_eq!(
                    ss.as_bytes().as_slice(),
                    their_ss.as_slice(),
                    "case {case}: shared secret"
                );

                // Each decapsulates the other's ciphertext.
                assert_eq!(
                    their_dk.decapsulate(&their_ct).as_slice(),
                    dk.decapsulate(&ct).as_bytes().as_slice(),
                    "case {case}: decapsulation"
                );

                // Implicit rejection: a flipped bit gives J(z || c) on both.
                let mut bad = *ct.as_bytes();
                bad[case % bad.len()] ^= 1 << (case % 8);
                let mut their_bad = their_ct.clone();
                their_bad[case % bad.len()] ^= 1 << (case % 8);
                let ours = dk.decapsulate(&<$ct>::from_bytes(bad));
                assert_ne!(
                    ours.as_bytes(),
                    ss.as_bytes(),
                    "case {case}"
                );
                assert_eq!(
                    ours.as_bytes().as_slice(),
                    their_dk.decapsulate(&their_bad).as_slice(),
                    "case {case}: implicit rejection"
                );
            }
        }
    };
}

differential!(
    agrees_with_ml_kem_512,
    MlKem512,
    ml_kem::MlKem512,
    kyberlib::MlKem512Ciphertext
);
differential!(
    agrees_with_ml_kem_768,
    MlKem768,
    ml_kem::MlKem768,
    kyberlib::MlKem768Ciphertext
);
differential!(
    agrees_with_ml_kem_1024,
    MlKem1024,
    ml_kem::MlKem1024,
    kyberlib::MlKem1024Ciphertext
);

// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Seeded encapsulation: `encapsulate_from_seed` on every encapsulation
//! key type, FIPS 203 Algorithm 17, `ML-KEM.Encaps_internal(ek, m)`.
//!
//! [`crate::KemCore::generate_from_seed`] and this method take bytes
//! instead of an RNG, so a caller whose RNG implements another
//! `rand_core` version than the 0.6 one kyberlib's RNG API takes (the
//! "multiple different versions of crate `rand_core`" error with `rand`
//! 0.9) can still use every operation: draw the bytes from their own
//! RNG and pass them in. `decapsulate` needs no randomness.

use crate::backend::encapsulate_from_seed;
use crate::error::KyberLibError;
use crate::ml_kem::{
    MlKem1024, MlKem1024Ciphertext, MlKem1024EncapKey, MlKem512,
    MlKem512Ciphertext, MlKem512EncapKey, MlKem768, MlKem768Ciphertext,
    MlKem768EncapKey, SharedSecret,
};

macro_rules! seeded_encapsulate {
    ($p:ty, $ek:ty, $ct:ty, $ct_bytes:literal) => {
        impl $ek {
            /// Encapsulate with the 32-byte message `m` in place of an
            /// RNG: FIPS 203 `ML-KEM.Encaps_internal(ek, m)`.
            ///
            /// `m` MUST be 32 fresh bytes from a cryptographically
            /// secure RNG, used once: anyone who knows or can repeat
            /// `m` recovers the shared secret. With the same `m` and
            /// key the output is the same, which is what known-answer
            /// tests use. With the `fips` feature this runs the
            /// pure-Rust code, outside the AWS-LC module.
            ///
            /// # Errors
            ///
            /// [`KyberLibError::InvalidKey`] if the key fails the
            /// FIPS 203 §7.2 modulus check.
            pub fn encapsulate_from_seed(
                &self,
                m: &[u8; 32],
            ) -> Result<($ct, SharedSecret), KyberLibError> {
                let (ct, ss) = encapsulate_from_seed::<$p, $ct_bytes>(
                    self.as_bytes(),
                    m,
                )?;
                Ok((<$ct>::from_bytes(ct), ss))
            }
        }
    };
}

seeded_encapsulate!(
    MlKem512,
    MlKem512EncapKey,
    MlKem512Ciphertext,
    768
);
seeded_encapsulate!(
    MlKem768,
    MlKem768EncapKey,
    MlKem768Ciphertext,
    1088
);
seeded_encapsulate!(
    MlKem1024,
    MlKem1024EncapKey,
    MlKem1024Ciphertext,
    1568
);

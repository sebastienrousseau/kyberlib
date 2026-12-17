// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Strict typed decapsulation: `try_decapsulate` on every decapsulation
//! key type.
//!
//! `decapsulate` is infallible: with the `fips` feature it falls back to
//! the pure-Rust code when the AWS-LC module rejects the key or fails.
//! `try_decapsulate` never falls back; callers that must report a
//! backend failure, such as a TLS stack sending `internal_error`, use it.

use crate::backend::backend_try_decapsulate;
use crate::error::KyberLibError;
use crate::ml_kem::{
    MlKem1024, MlKem1024Ciphertext, MlKem1024DecapKey, MlKem512,
    MlKem512Ciphertext, MlKem512DecapKey, MlKem768, MlKem768Ciphertext,
    MlKem768DecapKey, SharedSecret,
};

macro_rules! strict_decapsulate {
    ($p:ty, $dk:ty, $ct:ty) => {
        impl $dk {
            /// Decapsulate without any fallback between backends.
            ///
            /// FIPS 203 implicit rejection still applies: a tampered
            /// ciphertext of the right size returns `Ok` with an
            /// unrelated secret, so this is not a validity oracle.
            /// Without the `fips` feature it always returns `Ok`.
            ///
            /// # Errors
            ///
            /// With the `fips` feature, [`KyberLibError::InvalidKey`]
            /// when the AWS-LC module rejects the key,
            /// [`KyberLibError::Decapsulation`] when the module fails,
            /// and [`KyberLibError::InvalidLength`] on an unexpected
            /// output length.
            pub fn try_decapsulate(
                &self,
                ct: &$ct,
            ) -> Result<SharedSecret, KyberLibError> {
                backend_try_decapsulate::<$p>(
                    self.as_bytes(),
                    ct.as_bytes(),
                    self.1.view::<$p>(),
                )
            }
        }
    };
}

strict_decapsulate!(MlKem512, MlKem512DecapKey, MlKem512Ciphertext);
strict_decapsulate!(MlKem768, MlKem768DecapKey, MlKem768Ciphertext);
strict_decapsulate!(MlKem1024, MlKem1024DecapKey, MlKem1024Ciphertext);

#[cfg(test)]
mod tests {
    use crate::{KemCore, MlKem1024, MlKem512, MlKem768};
    use rand::rngs::OsRng;

    macro_rules! agrees_with_decapsulate {
        ($name:ident, $p:ty) => {
            #[test]
            fn $name() {
                let (dk, ek) = <$p>::generate(&mut OsRng).unwrap();
                let (ct, ss) = ek.encapsulate(&mut OsRng).unwrap();
                let strict = dk.try_decapsulate(&ct).unwrap();
                assert_eq!(strict, ss);
                assert_eq!(strict, dk.decapsulate(&ct));
            }
        };
    }

    agrees_with_decapsulate!(strict_matches_512, MlKem512);
    agrees_with_decapsulate!(strict_matches_768, MlKem768);
    agrees_with_decapsulate!(strict_matches_1024, MlKem1024);
}

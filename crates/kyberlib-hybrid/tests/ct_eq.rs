// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Hybrid shared secrets compare through `kyberlib::ct::ct_eq` (WP-K14):
//! equal for both sides of one handshake and for a clone, unequal for
//! two independent handshakes.

#![cfg(any(
    feature = "x25519",
    feature = "xwing",
    feature = "secp256r1",
    feature = "secp384r1"
))]

use rand::rngs::OsRng;

macro_rules! tls_group {
    ($feature:literal, $m:ident, $client:ident, $server:ident) => {
        #[cfg(feature = $feature)]
        mod $m {
            use super::*;
            use kyberlib_hybrid::{$client, $server};

            #[test]
            fn equality() {
                let (c, share) = $client::generate(&mut OsRng).unwrap();
                let (reply, ss) =
                    $server::encapsulate(&mut OsRng, &share).unwrap();
                let ss_client = c.decapsulate(&reply).unwrap();
                assert_eq!(ss_client, ss);
                assert_eq!(ss, ss.clone());
                let (_, other) =
                    $server::encapsulate(&mut OsRng, &share).unwrap();
                assert_ne!(ss, other);
            }
        }
    };
}

tls_group!(
    "x25519",
    x25519,
    X25519MlKem768Client,
    X25519MlKem768Server
);
tls_group!(
    "secp256r1",
    secp256r1,
    SecP256r1MlKem768Client,
    SecP256r1MlKem768Server
);
tls_group!(
    "secp384r1",
    secp384r1,
    SecP384r1MlKem1024Client,
    SecP384r1MlKem1024Server
);

#[cfg(feature = "xwing")]
#[test]
fn xwing_equality() {
    use kyberlib_hybrid::XWingDecapKey;
    let (dk, ek) = XWingDecapKey::generate(&mut OsRng).unwrap();
    let (ct, ss) = ek.encapsulate(&mut OsRng).unwrap();
    assert_eq!(dk.decapsulate(&ct), ss);
    assert_eq!(ss, ss.clone());
    let (_, other) = ek.encapsulate(&mut OsRng).unwrap();
    assert_ne!(ss, other);
}

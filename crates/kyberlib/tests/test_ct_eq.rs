// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Equality on secret types goes through `kyberlib::ct::ct_eq` (WP-K14).
//! These tests pin that it still means byte equality: equal for a clone,
//! unequal for a fresh key or a one-byte change at either end.

use kyberlib::{
    KemCore, Keypair, MlKem1024, MlKem1024DecapKey, MlKem512,
    MlKem512DecapKey, MlKem768,
};
use rand::rngs::OsRng;

macro_rules! decap_key_equality {
    ($name:ident, $kem:ty) => {
        #[test]
        fn $name() {
            let (dk, _) = <$kem>::generate(&mut OsRng).unwrap();
            let (other, _) = <$kem>::generate(&mut OsRng).unwrap();
            assert_eq!(dk, dk.clone());
            assert_ne!(dk, other);
        }
    };
}

decap_key_equality!(mlkem512_decap_key, MlKem512);
decap_key_equality!(mlkem768_decap_key, MlKem768);
decap_key_equality!(mlkem1024_decap_key, MlKem1024);

// One-byte changes at either end. `MlKem768DecapKey` has no byte
// constructor, but all three types share the same macro-generated `eq`.
macro_rules! decap_key_byte_flip {
    ($name:ident, $kem:ty, $dk:ty) => {
        #[test]
        fn $name() {
            let (dk, _) = <$kem>::generate(&mut OsRng).unwrap();
            for i in [0, dk.as_bytes().len() - 1] {
                let mut bytes = *dk.as_bytes();
                bytes[i] ^= 1;
                assert_ne!(dk, <$dk>::from_bytes(bytes), "byte {i}");
                bytes[i] ^= 1;
                assert_eq!(
                    dk,
                    <$dk>::from_bytes(bytes),
                    "restored {i}"
                );
            }
        }
    };
}

decap_key_byte_flip!(mlkem512_byte_flip, MlKem512, MlKem512DecapKey);
decap_key_byte_flip!(mlkem1024_byte_flip, MlKem1024, MlKem1024DecapKey);

#[test]
fn shared_secret_equality() {
    let (dk, ek) = MlKem768::generate(&mut OsRng).unwrap();
    let (ct, ss) = ek.encapsulate(&mut OsRng).unwrap();
    assert_eq!(dk.decapsulate(&ct), ss);
    let (_, other) = ek.encapsulate(&mut OsRng).unwrap();
    assert_ne!(ss, other);
}

#[test]
fn keypair_equality_covers_both_keys() {
    let keys = Keypair::generate(&mut OsRng).unwrap();
    assert_eq!(keys, keys.clone());
    let mut changed = keys.clone();
    changed.secret[0] ^= 1;
    assert_ne!(keys, changed, "secret");
    let mut changed = keys.clone();
    changed.public[0] ^= 1;
    assert_ne!(keys, changed, "public");
}

#[test]
fn ct_eq_rejects_unequal_lengths() {
    assert!(kyberlib::ct::ct_eq(b"abc", b"abc"));
    assert!(!kyberlib::ct::ct_eq(b"abc", b"abcd"));
}

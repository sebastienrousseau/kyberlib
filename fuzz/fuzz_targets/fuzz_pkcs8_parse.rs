// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Fuzz target for PKCS#8 / SPKI / encrypted DER parsing (`kyberlib-pkcs8`).

#![no_main]
use kyberlib::MlKem768;
use kyberlib_pkcs8::{DecodePrivateKey, DecodePublicKey, PrivateKey, PublicKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = PrivateKey::<MlKem768>::from_pkcs8_der(data);
    let _ = PublicKey::<MlKem768>::from_public_key_der(data);
    let _ = PrivateKey::<MlKem768>::decrypt_pkcs8_der(data, b"fuzz");
});

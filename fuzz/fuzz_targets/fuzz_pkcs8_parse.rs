// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Fuzz target for PKCS#8 / SPKI / encrypted DER parsing (`kyberlib-pkcs8`).

#![no_main]
use kyberlib::MlKem768;
use kyberlib_pkcs8::{
    DecodePrivateKey, DecodePublicKey, DecryptLimits, PrivateKey,
    PublicKey,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = PrivateKey::<MlKem768>::from_pkcs8_der(data);
    let _ = PublicKey::<MlKem768>::from_public_key_der(data);
    // Tight KDF limits: the defaults (10M PBKDF2 rounds, 256 MiB scrypt)
    // let one input cost seconds, which libFuzzer reports as a timeout.
    let limits = DecryptLimits::default()
        .with_max_pbkdf2_iterations(1_000)
        .with_max_scrypt_memory(1 << 20)
        .with_max_scrypt_parallelization(1);
    // The password comes from the input (first byte = length, up to 16),
    // so password handling is fuzzed too and no constant is hard-coded.
    if let Some((&n, rest)) = data.split_first() {
        let (password, der) =
            rest.split_at(usize::from(n % 17).min(rest.len()));
        let _ = PrivateKey::<MlKem768>::decrypt_pkcs8_der_with_limits(
            der, password, &limits,
        );
    }
});

// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Fuzz target for hybrid KEM wire-format parsing (`kyberlib-hybrid`).

#![no_main]
use kyberlib_hybrid::xwing::{XWingCiphertext, XWingEncapKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = XWingEncapKey::try_from_slice(data);
    let _ = XWingCiphertext::try_from_slice(data);
});

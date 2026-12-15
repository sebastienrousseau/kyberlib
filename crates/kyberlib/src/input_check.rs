// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! FIPS 203 input checks: §7.2 (encapsulation key modulus check) and
//! §7.3 (decapsulation key hash check).

use crate::kem::{dk_bytes, ek_bytes};
use crate::params::{KYBER_POLY_BYTES, KYBER_Q, KYBER_SYM_BYTES};
use crate::symmetric::hash_h;

/// FIPS 203 §7.2 modulus check on the encoded polynomial vector of an
/// encapsulation key: every 12-bit coefficient must be below q.
///
/// This is equivalent to `ByteEncode12(ByteDecode12(ek)) == ek` and
/// works on public data, so it need not run in constant time.
pub(crate) fn coefficients_reduced(polyvec_bytes: &[u8]) -> bool {
    // An index loop, not `as_chunks().iter().all()`: Aeneas's Lean
    // library models neither (plan P3.1). A trailing partial chunk is
    // ignored, as `as_chunks` does.
    for i in 0..polyvec_bytes.len() / 3 {
        let b = &polyvec_bytes[3 * i..3 * i + 3];
        if !pair_reduced(b[0], b[1], b[2]) {
            return false;
        }
    }
    true
}

/// Whether both 12-bit values packed in three bytes are below q.
fn pair_reduced(b0: u8, b1: u8, b2: u8) -> bool {
    let q = KYBER_Q as u16;
    let lo = u16::from(b0) | (u16::from(b1 & 0x0F) << 8);
    let hi = u16::from(b1 >> 4) | (u16::from(b2) << 4);
    lo < q && hi < q
}

/// FIPS 203 §7.3 hash check on a decapsulation key for parameter set
/// `P`: the stored `H(ek)` must equal the hash of the embedded `ek`.
pub(crate) fn dk_hash_check<P: crate::paramsets::MlKemParams>(
    dk: &[u8],
) -> bool {
    let sk_pv = P::K * KYBER_POLY_BYTES;
    let ek_len = ek_bytes::<P>();
    let h_at = sk_pv + ek_len;
    if dk.len() != dk_bytes::<P>() {
        return false;
    }
    let mut h = [0u8; KYBER_SYM_BYTES];
    hash_h(&mut h, &dk[sk_pv..h_at], ek_len);
    h == dk[h_at..h_at + KYBER_SYM_BYTES]
}

#[cfg(test)]
mod tests {
    use super::coefficients_reduced;

    /// Packs two 12-bit values the way ByteEncode12 does.
    fn pack(lo: u16, hi: u16) -> [u8; 3] {
        [
            lo as u8,
            ((lo >> 8) as u8) | ((hi << 4) as u8),
            (hi >> 4) as u8,
        ]
    }

    #[test]
    fn accepts_q_minus_one_and_rejects_q_in_either_half() {
        assert!(coefficients_reduced(&pack(3328, 3328)));
        assert!(!coefficients_reduced(&pack(3329, 0)));
        assert!(!coefficients_reduced(&pack(0, 3329)));
        let mut bytes = [0u8; 9];
        bytes[6..].copy_from_slice(&pack(4095, 0));
        assert!(!coefficients_reduced(&bytes), "last chunk is checked");
    }

    #[test]
    fn ignores_a_trailing_partial_chunk_like_as_chunks() {
        assert!(coefficients_reduced(&[0, 0, 0, 0xFF, 0xFF]));
        assert!(coefficients_reduced(&[]));
    }
}

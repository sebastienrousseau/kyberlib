// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Keccak-f\[1600\] on one state, for the sponge in `fips202`: with the
//! `simd` feature, kyberlib-simd's kernel where it has one faster than
//! the scalar code (AVX-512), otherwise the scalar
//! `keccakf1600_statepermute`.

use super::fips202::keccakf1600_statepermute;

/// Permute `state`, which holds the 25 lanes.
pub(crate) fn keccakf1600(state: &mut [u64]) {
    #[cfg(feature = "simd")]
    if let Ok(s) = <&mut [u64; 25]>::try_from(&mut *state) {
        if kyberlib_simd::keccak_f1600(s) {
            return;
        }
    }
    keccakf1600_statepermute(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The dispatching permutation (the SIMD kernel, where the CPU has
    /// one) gives the scalar permutation's output.
    #[test]
    fn keccakf1600_matches_the_scalar_permutation() {
        let mut x = 0x0bad_5eed_dead_beefu64;
        for _ in 0..if cfg!(miri) { 2 } else { 2000 } {
            let mut a = [0u64; 25];
            for v in &mut a {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *v = x;
            }
            let mut b = a;
            keccakf1600(&mut a);
            keccakf1600_statepermute(&mut b);
            assert_eq!(a, b);
        }
    }
}

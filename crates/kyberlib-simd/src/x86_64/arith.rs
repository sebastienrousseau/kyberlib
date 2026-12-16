// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arithmetic mod q on 16 lanes of `i16`, bit-identical to kyberlib's
//! scalar `fqmul`, `barrett_reduce` and `montgomery_reduce`.

use core::arch::x86_64::{
    __m256i, _mm256_add_epi16, _mm256_loadu_si256, _mm256_mulhi_epi16,
    _mm256_mullo_epi16, _mm256_set1_epi16, _mm256_srai_epi16,
    _mm256_sub_epi16,
};

use crate::consts::V;
pub(super) use crate::consts::{PAIR_ZETAS, Q, QINV, ZETAS};

/// Sixteen multipliers `z` with `z * q^-1 mod 2^16` alongside, for
/// [`fqmul`].
#[derive(Clone, Copy)]
pub(super) struct Lanes {
    z: __m256i,
    zq: __m256i,
}

impl Lanes {
    /// Every lane `x`.
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) fn splat(x: i16) -> Self {
        Self {
            z: _mm256_set1_epi16(x),
            zq: _mm256_set1_epi16(x.wrapping_mul(QINV)),
        }
    }

    /// Lane `i` is `t[i]`.
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) fn load(t: &[i16; 16]) -> Self {
        // SAFETY: `t` is 32 readable bytes; the load is unaligned.
        let z = unsafe { _mm256_loadu_si256(t.as_ptr().cast()) };
        Self {
            z,
            zq: _mm256_mullo_epi16(z, _mm256_set1_epi16(QINV)),
        }
    }
}

/// `b * z * 2^-16 mod q` per lane, as kyberlib's `fqmul`:
/// `mulhi(b, z) - mulhi(b * z * q^-1 mod 2^16, q)`.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) fn fqmul(b: __m256i, z: Lanes) -> __m256i {
    let u = _mm256_mullo_epi16(b, z.zq);
    _mm256_sub_epi16(
        _mm256_mulhi_epi16(b, z.z),
        _mm256_mulhi_epi16(u, _mm256_set1_epi16(Q)),
    )
}

/// The centred representative of `x` mod q, as kyberlib's
/// `barrett_reduce`: `t = (v * x + 2^25) >> 26`, computed exactly as
/// `(mulhi(x, v) + 2^9) >> 10` since the low 16 bits of `v * x` cannot
/// carry into bit 26; then `x - t * q`.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) fn barrett(x: __m256i) -> __m256i {
    let h = _mm256_mulhi_epi16(x, _mm256_set1_epi16(V));
    let t = _mm256_srai_epi16::<10>(_mm256_add_epi16(
        h,
        _mm256_set1_epi16(1 << 9),
    ));
    _mm256_sub_epi16(x, _mm256_mullo_epi16(t, _mm256_set1_epi16(Q)))
}

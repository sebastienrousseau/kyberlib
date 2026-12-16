// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! FIPS 203 `Compress_d` for d = 10 and 11 with AVX2, 16 coefficients at
//! a time, as kyberlib's scalar `compress_coeff` computes it:
//! `t = c + ((c >> 15) & q)` in 16 bits (wrapping), then
//! `((t << d) + q/2) * 20642679 >> 36`, masked to d bits. The product
//! needs 64 bits, so it is formed in the even and odd 32-bit lanes
//! separately. The input can be secret (the re-encryption in
//! decapsulation): only lane-wise arithmetic, no branch or index on it.

use core::arch::x86_64::{
    __m128i, __m256i, _mm256_add_epi16, _mm256_add_epi32,
    _mm256_and_si256, _mm256_castsi256_si128, _mm256_cvtepu16_epi32,
    _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_mul_epu32,
    _mm256_or_si256, _mm256_packus_epi32, _mm256_permute4x64_epi64,
    _mm256_set1_epi16, _mm256_set1_epi32, _mm256_sll_epi32,
    _mm256_slli_epi64, _mm256_srai_epi16, _mm256_srli_epi64,
    _mm256_storeu_si256, _mm_cvtsi32_si128,
};

/// `((x << d) + 1664) * 20642679 >> 36` for eight u32 lanes, each
/// result in the low bits of its lane.
#[inline]
#[target_feature(enable = "avx2")]
fn scale8(t: __m256i, d: __m128i) -> __m256i {
    let x = _mm256_add_epi32(
        _mm256_sll_epi32(t, d),
        _mm256_set1_epi32(1664),
    );
    let m = _mm256_set1_epi32(20_642_679);
    let even = _mm256_srli_epi64::<36>(_mm256_mul_epu32(x, m));
    let odd = _mm256_srli_epi64::<36>(_mm256_mul_epu32(
        _mm256_srli_epi64::<32>(x),
        m,
    ));
    _mm256_or_si256(even, _mm256_slli_epi64::<32>(odd))
}

/// `out[i] = Compress_d(coeffs[i])` for d = 10 or 11, as the scalar
/// code computes it for every i16.
///
/// # Safety
///
/// The CPU and OS must support AVX2 (see `detect::avx2`).
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn compress(
    coeffs: &[i16; 256],
    d: u32,
    out: &mut [u16; 256],
) {
    let q = _mm256_set1_epi16(3329);
    let mask = _mm256_set1_epi32((1 << d) - 1);
    let shift = _mm_cvtsi32_si128(d as i32);
    let (ins, _) = coeffs.as_chunks::<16>();
    let (outs, _) = out.as_chunks_mut::<16>();
    for (inp, o) in ins.iter().zip(outs) {
        // SAFETY: `inp` is 32 readable bytes; the load is unaligned.
        let c = unsafe { _mm256_loadu_si256(inp.as_ptr().cast()) };
        let t = _mm256_add_epi16(
            c,
            _mm256_and_si256(_mm256_srai_epi16::<15>(c), q),
        );
        let lo = _mm256_cvtepu16_epi32(_mm256_castsi256_si128(t));
        let hi =
            _mm256_cvtepu16_epi32(_mm256_extracti128_si256::<1>(t));
        let lo = _mm256_and_si256(scale8(lo, shift), mask);
        let hi = _mm256_and_si256(scale8(hi, shift), mask);
        // packus works per 128-bit half; restore the order.
        let r = _mm256_permute4x64_epi64::<0xD8>(_mm256_packus_epi32(
            lo, hi,
        ));
        // SAFETY: `o` is 32 writable bytes; the store is unaligned.
        unsafe { _mm256_storeu_si256(o.as_mut_ptr().cast(), r) };
    }
}

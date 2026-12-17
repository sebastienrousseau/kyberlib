// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The centred binomial distribution with eta = 2 (FIPS 203
//! Algorithm 8) with AVX2: 16 bytes give 32 coefficients. The input is
//! secret, so only lane-wise arithmetic is used: no branch or memory
//! index depends on it.

use core::arch::x86_64::{
    __m128i, _mm256_cvtepi8_epi16, _mm256_storeu_si256, _mm_add_epi8,
    _mm_and_si128, _mm_loadu_si128, _mm_set1_epi8, _mm_srli_epi16,
    _mm_sub_epi8, _mm_unpackhi_epi8, _mm_unpacklo_epi8,
};

/// Store the 16 bytes of `v`, as signed 16-bit values, to `out`.
#[inline]
#[target_feature(enable = "avx2")]
fn store16(out: &mut [i16; 16], v: __m128i) {
    // SAFETY: `out` is 32 writable bytes; the store is unaligned.
    unsafe {
        _mm256_storeu_si256(
            out.as_mut_ptr().cast(),
            _mm256_cvtepi8_epi16(v),
        );
    }
}

/// `r[i] = a - b`, where for coefficient `i` (nibble `i` of `buf`, low
/// nibble first) a and b are the bit counts of its low and high pairs.
///
/// # Safety
///
/// The CPU and OS must support AVX2 (see `detect::avx2`).
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn cbd2(r: &mut [i16; 256], buf: &[u8; 128]) {
    let m55 = _mm_set1_epi8(0x55);
    let m33 = _mm_set1_epi8(0x33);
    let m0f = _mm_set1_epi8(0x0F);
    let three = _mm_set1_epi8(3);
    let (ins, _) = buf.as_chunks::<16>();
    let (outs, _) = r.as_chunks_mut::<32>();
    for (inp, out) in ins.iter().zip(outs) {
        // SAFETY: `inp` is 16 readable bytes; the load is unaligned.
        let t = unsafe { _mm_loadu_si128(inp.as_ptr().cast()) };
        // Each bit pair holds the count of its two bits.
        let d = _mm_add_epi8(
            _mm_and_si128(t, m55),
            _mm_and_si128(_mm_srli_epi16::<1>(t), m55),
        );
        // Each nibble holds a - b + 3, in 0..=6.
        let a = _mm_and_si128(d, m33);
        let b = _mm_and_si128(_mm_srli_epi16::<2>(d), m33);
        let e = _mm_sub_epi8(_mm_add_epi8(a, m33), b);
        let lo = _mm_sub_epi8(_mm_and_si128(e, m0f), three);
        let hi = _mm_sub_epi8(
            _mm_and_si128(_mm_srli_epi16::<4>(e), m0f),
            three,
        );
        let (first, second) = out.split_at_mut(16);
        if let (Ok(first), Ok(second)) = (
            <&mut [i16; 16]>::try_from(first),
            <&mut [i16; 16]>::try_from(second),
        ) {
            store16(first, _mm_unpacklo_epi8(lo, hi));
            store16(second, _mm_unpackhi_epi8(lo, hi));
        }
    }
}

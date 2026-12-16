// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `r = sum a_i * b_i` in the NTT domain (FIPS 203 Algorithms 11-12,
//! summed over the module rank), giving exactly the values of
//! kyberlib's scalar `basemul_acc_term` and `basemul_acc_finish`.
//!
//! Each coefficient pair `(a0, a1) * (b0, b1)` needs `a0 b0 + a1 b1 z`
//! and `a0 b1 + a1 b0`; `vpmaddwd` computes both as 32-bit sums of two
//! 16-bit products, from `b` with its odd lanes replaced by `b1 z`
//! (Montgomery), and from `b` with each pair swapped. The sums are kept
//! in 32 bits across the terms, then Montgomery- and Barrett-reduced.

use super::arith::{barrett, fqmul, Lanes, PAIR_ZETAS, Q, QINV};
use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_blend_epi16, _mm256_loadu_si256,
    _mm256_madd_epi16, _mm256_mulhi_epi16, _mm256_mullo_epi16,
    _mm256_packs_epi32, _mm256_set1_epi16, _mm256_setzero_si256,
    _mm256_shufflehi_epi16, _mm256_shufflelo_epi16, _mm256_slli_epi32,
    _mm256_srai_epi32, _mm256_storeu_si256, _mm256_sub_epi16,
    _mm256_unpackhi_epi32, _mm256_unpacklo_epi32,
};

/// For the 16 coefficients from `16 c`: the pair zeta in each odd lane.
const fn pair_table() -> [[i16; 16]; 16] {
    let mut t = [[0i16; 16]; 16];
    let mut c = 0;
    while c < 16 {
        let mut j = 0;
        while j < 8 {
            t[c][2 * j + 1] = PAIR_ZETAS[8 * c + j];
            j += 1;
        }
        c += 1;
    }
    t
}

const PAIRS: [[i16; 16]; 16] = pair_table();

/// 16 coefficients of `x` from `16 c`.
#[inline]
#[target_feature(enable = "avx2")]
fn load(x: &[i16; 256], c: usize) -> __m256i {
    let chunk = &x.as_chunks::<16>().0[c];
    // SAFETY: `chunk` is 32 readable bytes; the load is unaligned.
    unsafe { _mm256_loadu_si256(chunk.as_ptr().cast()) }
}

/// Add one term's products for coefficients `16 c ..` to the even
/// (`a0 b0 + a1 b1 z`) and odd (`a0 b1 + a1 b0`) sums.
#[inline]
#[target_feature(enable = "avx2")]
fn term(
    sums: &mut (__m256i, __m256i),
    a: __m256i,
    b: __m256i,
    z: Lanes,
) {
    let bz = _mm256_blend_epi16::<0xAA>(b, fqmul(b, z));
    // Swap each pair: 0b10_11_00_01 picks words 1, 0, 3, 2.
    let swapped = _mm256_shufflehi_epi16::<0xB1>(
        _mm256_shufflelo_epi16::<0xB1>(b),
    );
    sums.0 = _mm256_add_epi32(sums.0, _mm256_madd_epi16(a, bz));
    sums.1 = _mm256_add_epi32(sums.1, _mm256_madd_epi16(a, swapped));
}

/// `barrett(montgomery_reduce(sum))` for the 16 coefficients whose
/// even and odd 32-bit sums are given. For a 32-bit `s` with halves
/// `h` (high, arithmetic) and `l` (low), `montgomery_reduce(s)` is
/// exactly `h - mulhi(l * q^-1 mod 2^16, q)`.
#[inline]
#[target_feature(enable = "avx2")]
fn finish(sums: (__m256i, __m256i)) -> __m256i {
    // Back to coefficient order: even, odd, even, odd, ...
    let x = _mm256_unpacklo_epi32(sums.0, sums.1);
    let y = _mm256_unpackhi_epi32(sums.0, sums.1);
    let hi = _mm256_packs_epi32(
        _mm256_srai_epi32::<16>(x),
        _mm256_srai_epi32::<16>(y),
    );
    let lo = _mm256_packs_epi32(
        _mm256_srai_epi32::<16>(_mm256_slli_epi32::<16>(x)),
        _mm256_srai_epi32::<16>(_mm256_slli_epi32::<16>(y)),
    );
    let u = _mm256_mullo_epi16(lo, _mm256_set1_epi16(QINV));
    barrett(_mm256_sub_epi16(
        hi,
        _mm256_mulhi_epi16(u, _mm256_set1_epi16(Q)),
    ))
}

/// `r = sum over terms of a * b`, reduced as kyberlib's scalar code.
///
/// # Safety
///
/// The CPU and OS must support AVX2 (see `detect::avx2`).
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn basemul_acc<'a, I>(r: &mut [i16; 256], terms: I)
where
    I: Iterator<Item = (&'a [i16; 256], &'a [i16; 256])> + Clone,
{
    for (c, out) in r.as_chunks_mut::<16>().0.iter_mut().enumerate() {
        let z = Lanes::load(&PAIRS[c]);
        let mut sums = (_mm256_setzero_si256(), _mm256_setzero_si256());
        for (a, b) in terms.clone() {
            term(&mut sums, load(a, c), load(b, c), z);
        }
        // SAFETY: `out` is 32 writable bytes; the store is unaligned.
        unsafe {
            _mm256_storeu_si256(out.as_mut_ptr().cast(), finish(sums))
        };
    }
}

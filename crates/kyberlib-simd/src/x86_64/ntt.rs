// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The ML-KEM NTT and inverse NTT (FIPS 203 Algorithms 9 and 10) with
//! AVX2, giving exactly the values of kyberlib's scalar `ntt` and
//! `invntt`, in the same order: the same Montgomery multiplication, the
//! same Barrett rounding, the same butterflies.
//!
//! The 256 coefficients are 16 registers of 16. Layers 128 to 16 pair
//! whole registers. For layers 8, 4 and 2, each pair of registers is
//! shuffled so that the butterfly's two halves sit in the same lanes of
//! two registers; each shuffle is its own inverse, so applying them in
//! reverse order restores the standard order.

use super::arith::{barrett, fqmul, Lanes, ZETAS};
use core::arch::x86_64::{
    __m256i, _mm256_add_epi16, _mm256_blend_epi32, _mm256_loadu_si256,
    _mm256_permute2x128_si256, _mm256_setzero_si256, _mm256_slli_epi64,
    _mm256_srli_epi64, _mm256_storeu_si256, _mm256_sub_epi16,
    _mm256_unpackhi_epi64, _mm256_unpacklo_epi64,
};

/// Montgomery factor `mont^2 / 128` that ends the inverse NTT.
const F: i16 = 1441;

/// Per-lane zetas for one shuffled layer, and the same times q^-1.
type Table = [[i16; 16]; 8];

/// Zeta `ZETAS[base + sign * (m * per + lane / width)]` for lane `lane`
/// of register pair `m`: `width` lanes share a butterfly block, and a
/// pair spans `per` blocks.
const fn table(
    base: usize,
    per: usize,
    width: usize,
    fwd: bool,
) -> Table {
    let mut t = [[0i16; 16]; 8];
    let mut m = 0;
    while m < 8 {
        let mut lane = 0;
        while lane < 16 {
            let block = m * per + lane / width;
            let k = if fwd { base + block } else { base - block };
            t[m][lane] = ZETAS[k];
            lane += 1;
        }
        m += 1;
    }
    t
}

const FWD8: Table = table(16, 2, 8, true);
const FWD4: Table = table(32, 4, 4, true);
const FWD2: Table = table(64, 8, 2, true);
const INV8: Table = table(31, 2, 8, false);
const INV4: Table = table(63, 4, 4, false);
const INV2: Table = table(127, 8, 2, false);

/// Swap the 128-bit halves between two registers.
#[inline]
#[target_feature(enable = "avx2")]
fn shuffle8(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    (
        _mm256_permute2x128_si256::<0x20>(a, b),
        _mm256_permute2x128_si256::<0x31>(a, b),
    )
}

/// Interleave the 64-bit words of two registers.
#[inline]
#[target_feature(enable = "avx2")]
fn shuffle4(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    (_mm256_unpacklo_epi64(a, b), _mm256_unpackhi_epi64(a, b))
}

/// Interleave the 32-bit words of two registers: even words of `a`
/// and `b`, then odd words.
#[inline]
#[target_feature(enable = "avx2")]
fn shuffle2(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    (
        _mm256_blend_epi32::<0xAA>(a, _mm256_slli_epi64::<32>(b)),
        _mm256_blend_epi32::<0xAA>(_mm256_srli_epi64::<32>(a), b),
    )
}

/// Forward butterfly: `(a + t, a - t)` with `t = zeta * b * R^-1`.
#[inline]
#[target_feature(enable = "avx2")]
fn fwd(a: &mut __m256i, b: &mut __m256i, z: Lanes) {
    let t = fqmul(*b, z);
    *b = _mm256_sub_epi16(*a, t);
    *a = _mm256_add_epi16(*a, t);
}

/// Inverse butterfly: `(barrett(a + b), zeta * (b - a) * R^-1)`.
#[inline]
#[target_feature(enable = "avx2")]
fn inv(a: &mut __m256i, b: &mut __m256i, z: Lanes) {
    let t = *a;
    *a = barrett(_mm256_add_epi16(t, *b));
    *b = fqmul(_mm256_sub_epi16(*b, t), z);
}

/// The broadcast zeta `ZETAS[k]`.
#[inline]
#[target_feature(enable = "avx2")]
fn zeta(k: usize) -> Lanes {
    Lanes::splat(ZETAS[k])
}

/// Layers 128, 64, 32 and 16: butterflies between whole registers.
#[inline]
#[target_feature(enable = "avx2")]
fn fwd_wide(v: &mut [__m256i; 16]) {
    let mut len = 8;
    let mut k = 1;
    while len >= 1 {
        let mut start = 0;
        while start < 16 {
            let z = zeta(k);
            for j in start..start + len {
                let (lo, hi) = v.split_at_mut(j + len);
                fwd(&mut lo[j], &mut hi[0], z);
            }
            k += 1;
            start += 2 * len;
        }
        len /= 2;
    }
}

/// Layers 16 to 128 of the inverse.
#[inline]
#[target_feature(enable = "avx2")]
fn inv_wide(v: &mut [__m256i; 16]) {
    let mut len = 1;
    let mut k = 15;
    while len <= 8 {
        let mut start = 0;
        while start < 16 {
            let z = zeta(k);
            for j in start..start + len {
                let (lo, hi) = v.split_at_mut(j + len);
                inv(&mut lo[j], &mut hi[0], z);
            }
            k -= 1;
            start += 2 * len;
        }
        len *= 2;
    }
}

/// Layers 8, 4 and 2 on registers `2m` and `2m + 1`.
#[inline]
#[target_feature(enable = "avx2")]
fn fwd_narrow(a: &mut __m256i, b: &mut __m256i, m: usize) {
    let (mut x, mut y) = shuffle8(*a, *b);
    fwd(&mut x, &mut y, Lanes::load(&FWD8[m]));
    (x, y) = shuffle4(x, y);
    fwd(&mut x, &mut y, Lanes::load(&FWD4[m]));
    (x, y) = shuffle2(x, y);
    fwd(&mut x, &mut y, Lanes::load(&FWD2[m]));
    (x, y) = shuffle2(x, y);
    (x, y) = shuffle4(x, y);
    (*a, *b) = shuffle8(x, y);
}

/// Layers 2, 4 and 8 of the inverse on registers `2m` and `2m + 1`.
#[inline]
#[target_feature(enable = "avx2")]
fn inv_narrow(a: &mut __m256i, b: &mut __m256i, m: usize) {
    let (mut x, mut y) = shuffle8(*a, *b);
    (x, y) = shuffle4(x, y);
    (x, y) = shuffle2(x, y);
    inv(&mut x, &mut y, Lanes::load(&INV2[m]));
    (x, y) = shuffle2(x, y);
    inv(&mut x, &mut y, Lanes::load(&INV4[m]));
    (x, y) = shuffle4(x, y);
    inv(&mut x, &mut y, Lanes::load(&INV8[m]));
    (*a, *b) = shuffle8(x, y);
}

/// Load the 256 coefficients into 16 registers.
#[inline]
#[target_feature(enable = "avx2")]
fn load(r: &[i16; 256]) -> [__m256i; 16] {
    let mut v = [_mm256_setzero_si256(); 16];
    for (x, chunk) in v.iter_mut().zip(r.as_chunks::<16>().0) {
        // SAFETY: `chunk` is 32 readable bytes; the load is unaligned.
        *x = unsafe { _mm256_loadu_si256(chunk.as_ptr().cast()) };
    }
    v
}

/// Store 16 registers back as 256 coefficients.
#[inline]
#[target_feature(enable = "avx2")]
fn store(r: &mut [i16; 256], v: &[__m256i; 16]) {
    for (x, chunk) in v.iter().zip(r.as_chunks_mut::<16>().0) {
        // SAFETY: `chunk` is 32 writable bytes; the store is unaligned.
        unsafe { _mm256_storeu_si256(chunk.as_mut_ptr().cast(), *x) };
    }
}

/// kyberlib's `ntt`, in place.
///
/// # Safety
///
/// The CPU and OS must support AVX2 (see `detect::avx2`).
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn ntt(r: &mut [i16; 256]) {
    let mut v = load(r);
    fwd_wide(&mut v);
    for (m, pair) in v.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        let [a, b] = pair;
        fwd_narrow(a, b, m);
    }
    store(r, &v);
}

/// kyberlib's `invntt`, in place, ending with the factor `F`.
///
/// # Safety
///
/// The CPU and OS must support AVX2 (see `detect::avx2`).
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn invntt(r: &mut [i16; 256]) {
    let mut v = load(r);
    for (m, pair) in v.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        let [a, b] = pair;
        inv_narrow(a, b, m);
    }
    inv_wide(&mut v);
    let f = Lanes::splat(F);
    for x in &mut v {
        *x = fqmul(*x, f);
    }
    store(r, &v);
}

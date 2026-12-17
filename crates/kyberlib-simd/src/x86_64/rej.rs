// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Rejection sampling of matrix coefficients (FIPS 203 Algorithm 7)
//! with AVX2: 24 bytes give 16 candidates of 12 bits; those below q are
//! packed to the front of each half by a byte shuffle chosen from a
//! table by the comparison mask, and appended.
//!
//! The matrix is public (it is expanded from the public seed rho), so
//! the table lookup and the counts may depend on the candidates.

use core::arch::x86_64::{
    __m128i, _mm256_and_si256, _mm256_blend_epi16,
    _mm256_castsi256_si128, _mm256_cmpgt_epi16,
    _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_movemask_epi8,
    _mm256_packs_epi16, _mm256_permute4x64_epi64, _mm256_set1_epi16,
    _mm256_setr_epi8, _mm256_shuffle_epi8, _mm256_srli_epi16,
    _mm_loadu_si128, _mm_shuffle_epi8, _mm_storeu_si128,
};

/// The byte shuffle that packs the 16-bit values whose bits are set in
/// the keep mask `m` to the front; the other bytes become zero.
const fn compact(m: usize) -> [u8; 16] {
    let mut t = [0x80u8; 16];
    let (mut n, mut b) = (0, 0);
    while b < 8 {
        if m & (1 << b) != 0 {
            t[2 * n] = 2 * b as u8;
            t[2 * n + 1] = 2 * b as u8 + 1;
            n += 1;
        }
        b += 1;
    }
    t
}

/// [`compact`] for every 8-bit keep mask.
const fn compact_table() -> [[u8; 16]; 256] {
    let mut t = [[0u8; 16]; 256];
    let mut m = 0;
    while m < 256 {
        t[m] = compact(m);
        m += 1;
    }
    t
}

const COMPACT: [[u8; 16]; 256] = compact_table();

/// Append the kept values among 8 candidates in `v` to `out[ctr..]`,
/// which has room for 8; returns the new count.
#[inline]
#[target_feature(enable = "avx2")]
fn append8(
    out: &mut [i16; 256],
    ctr: usize,
    v: __m128i,
    mask: u32,
) -> usize {
    let m = (mask & 0xFF) as usize;
    // SAFETY: `COMPACT[m]` is 16 readable bytes; the load is unaligned.
    let idx = unsafe { _mm_loadu_si128(COMPACT[m].as_ptr().cast()) };
    if let Some(dst) = out[ctr..].first_chunk_mut::<8>() {
        // SAFETY: `dst` is 16 writable bytes; the store is unaligned.
        unsafe {
            _mm_storeu_si128(
                dst.as_mut_ptr().cast(),
                _mm_shuffle_epi8(v, idx),
            )
        };
    }
    ctr + m.count_ones() as usize
}

/// Append to `out[ctr..]` the values below q from whole 24-byte steps
/// of `buf`, while 16 more values fit and 32 bytes can be read; returns
/// the new count and the bytes used. The caller finishes with scalar
/// code from there.
///
/// # Safety
///
/// The CPU and OS must support AVX2 (see `detect::avx2`).
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn rej_uniform(
    out: &mut [i16; 256],
    mut ctr: usize,
    buf: &[u8],
) -> (usize, usize) {
    // Bytes 0..12 of each step to the low half, 12..24 to the high
    // half, as pairs (0, 1), (1, 2), (3, 4), (4, 5), ...
    let idx = _mm256_setr_epi8(
        0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11, 4, 5, 5, 6,
        7, 8, 8, 9, 10, 11, 11, 12, 13, 14, 14, 15,
    );
    let q = _mm256_set1_epi16(3329);
    let mut pos = 0;
    while ctr + 16 <= 256 {
        let Some(bytes) = buf[pos..].first_chunk::<32>() else {
            break;
        };
        // SAFETY: `bytes` is 32 readable bytes; the load is unaligned.
        let f = unsafe { _mm256_loadu_si256(bytes.as_ptr().cast()) };
        // Words 0, 1, 1, 2: bytes 0..16 low, 8..24 high.
        let f = _mm256_shuffle_epi8(
            _mm256_permute4x64_epi64::<0x94>(f),
            idx,
        );
        let f =
            _mm256_blend_epi16::<0xAA>(f, _mm256_srli_epi16::<4>(f));
        let f = _mm256_and_si256(f, _mm256_set1_epi16(0x0FFF));
        let keep = _mm256_cmpgt_epi16(q, f);
        let mask =
            _mm256_movemask_epi8(_mm256_packs_epi16(keep, keep)) as u32;
        ctr = append8(out, ctr, _mm256_castsi256_si128(f), mask);
        ctr = append8(
            out,
            ctr,
            _mm256_extracti128_si256::<1>(f),
            mask >> 16,
        );
        pos += 24;
    }
    (ctr, pos)
}

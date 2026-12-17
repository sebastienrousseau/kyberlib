// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `r = sum a_i * b_i` in the NTT domain (FIPS 203 Algorithms 11-12,
//! summed over the module rank) with NEON, giving exactly the values of
//! kyberlib's scalar `basemul_acc_term` and `basemul_acc_finish`.
//!
//! `vld2q_s16` loads eight coefficient pairs as their first and second
//! elements. Each pair `(a0, a1) * (b0, b1)` needs `a0 b0 + a1 b1 z`
//! (with `b1 z` Montgomery-multiplied, as the scalar code does) and
//! `a0 b1 + a1 b0`, summed in 32 bits across the terms with widening
//! multiply-accumulates, then Montgomery- and Barrett-reduced.

use super::arith::{barrett, fqmul, Lanes};
use crate::consts::{PAIR_ZETAS, Q, QINV};
use core::arch::aarch64::{
    int16x8_t, int16x8x2_t, int32x4_t, vcombine_s16, vdup_n_s16,
    vdupq_n_s16, vdupq_n_s32, vget_low_s16, vld2q_s16, vmlal_high_s16,
    vmlal_s16, vmlsl_high_s16, vmlsl_s16, vmovn_s32, vmulq_s16,
    vshrn_n_s32, vst2q_s16,
};

/// The pair zetas of the eight pairs from coefficient `16 c`.
const fn pair_table() -> [[i16; 8]; 16] {
    let mut t = [[0i16; 8]; 16];
    let mut c = 0;
    while c < 16 {
        let mut j = 0;
        while j < 8 {
            t[c][j] = PAIR_ZETAS[8 * c + j];
            j += 1;
        }
        c += 1;
    }
    t
}

const PAIRS: [[i16; 8]; 16] = pair_table();

/// Eight 32-bit sums in two halves.
type Sum = (int32x4_t, int32x4_t);

/// `s += x * y`, lane by lane, widened to 32 bits.
#[inline]
#[target_feature(enable = "neon")]
fn mla(s: &mut Sum, x: int16x8_t, y: int16x8_t) {
    s.0 = vmlal_s16(s.0, vget_low_s16(x), vget_low_s16(y));
    s.1 = vmlal_high_s16(s.1, x, y);
}

/// `montgomery_reduce` on eight 32-bit sums: `u` is the low half times
/// q^-1 mod 2^16, and `(s - u q) >> 16` is exact, in 32 bits.
#[inline]
#[target_feature(enable = "neon")]
fn montgomery(s: Sum) -> int16x8_t {
    let u = vmulq_s16(
        vcombine_s16(vmovn_s32(s.0), vmovn_s32(s.1)),
        vdupq_n_s16(QINV),
    );
    let lo = vmlsl_s16(s.0, vget_low_s16(u), vdup_n_s16(Q));
    let hi = vmlsl_high_s16(s.1, u, vdupq_n_s16(Q));
    vcombine_s16(vshrn_n_s32::<16>(lo), vshrn_n_s32::<16>(hi))
}

/// `r = sum over terms of a * b`, reduced as kyberlib's scalar code.
///
/// # Safety
/// The CPU must support NEON (see `detect::neon`).
#[target_feature(enable = "neon")]
pub(crate) unsafe fn basemul_acc<'a, I>(r: &mut [i16; 256], terms: I)
where
    I: Iterator<Item = (&'a [i16; 256], &'a [i16; 256])> + Clone,
{
    for (c, out) in r.as_chunks_mut::<16>().0.iter_mut().enumerate() {
        let z = Lanes::load(&PAIRS[c]);
        let zero = (vdupq_n_s32(0), vdupq_n_s32(0));
        let (mut even, mut odd) = (zero, zero);
        for (a, b) in terms.clone() {
            // SAFETY: each chunk is 16 readable i16s.
            let a =
                unsafe { vld2q_s16(a.as_chunks::<16>().0[c].as_ptr()) };
            // SAFETY: as above.
            let b =
                unsafe { vld2q_s16(b.as_chunks::<16>().0[c].as_ptr()) };
            mla(&mut even, a.0, b.0);
            mla(&mut even, a.1, fqmul(b.1, z));
            mla(&mut odd, a.0, b.1);
            mla(&mut odd, a.1, b.0);
        }
        let v = int16x8x2_t(
            barrett(montgomery(even)),
            barrett(montgomery(odd)),
        );
        // SAFETY: `out` is 16 writable i16s.
        unsafe { vst2q_s16(out.as_mut_ptr(), v) };
    }
}

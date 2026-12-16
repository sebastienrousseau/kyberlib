// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The ML-KEM NTT and inverse NTT (FIPS 203 Algorithms 9 and 10) with
//! NEON, giving exactly the values of kyberlib's scalar `ntt` and
//! `invntt`, in the same order: the same Montgomery multiplication, the
//! same Barrett rounding, the same butterflies.
//!
//! The 256 coefficients are 32 registers of 8. Layers 128 to 8 pair
//! whole registers. For layers 4 and 2, each pair of registers is
//! unzipped (64-bit, then 32-bit halves) so that the butterfly's two
//! halves sit in the same lanes, and zipped back after.

use super::arith::{barrett, fqmul, Lanes};
use crate::consts::ZETAS;
use core::arch::aarch64::{
    int16x8_t, vaddq_s16, vdupq_n_s16, vld1q_s16,
    vreinterpretq_s16_s32, vreinterpretq_s16_s64,
    vreinterpretq_s32_s16, vreinterpretq_s64_s16, vst1q_s16, vsubq_s16,
    vuzp1q_s32, vuzp1q_s64, vuzp2q_s32, vuzp2q_s64, vzip1q_s32,
    vzip1q_s64, vzip2q_s32, vzip2q_s64,
};

/// Montgomery factor `mont^2 / 128` that ends the inverse NTT.
const F: i16 = 1441;

/// The 256 coefficients as registers.
type Regs = [int16x8_t; 32];

/// Per-lane zetas for one unzipped layer, one row per register pair.
type Table = [[i16; 8]; 16];

/// Zeta `ZETAS[base +- (m * per + lane / width)]` for lane `lane` of
/// pair `m`: `width` lanes share a butterfly block, and a pair spans
/// `per` blocks.
const fn table(
    base: usize,
    per: usize,
    width: usize,
    fwd: bool,
) -> Table {
    let mut t = [[0i16; 8]; 16];
    let mut m = 0;
    while m < 16 {
        let mut lane = 0;
        while lane < 8 {
            let block = m * per + lane / width;
            let k = if fwd { base + block } else { base - block };
            t[m][lane] = ZETAS[k];
            lane += 1;
        }
        m += 1;
    }
    t
}

const FWD4: Table = table(32, 2, 4, true);
const FWD2: Table = table(64, 4, 2, true);
const INV4: Table = table(63, 2, 4, false);
const INV2: Table = table(127, 4, 2, false);

/// Forward butterfly: `(a, b) <- (a + zb, a - zb)`.
#[inline]
#[target_feature(enable = "neon")]
fn fwd(a: &mut int16x8_t, b: &mut int16x8_t, z: Lanes) {
    let t = fqmul(*b, z);
    *b = vsubq_s16(*a, t);
    *a = vaddq_s16(*a, t);
}

/// Inverse butterfly: `(a, b) <- (barrett(a + b), z (b - a))`.
#[inline]
#[target_feature(enable = "neon")]
fn inv(a: &mut int16x8_t, b: &mut int16x8_t, z: Lanes) {
    let t = *a;
    *a = barrett(vaddq_s16(t, *b));
    *b = fqmul(vsubq_s16(*b, t), z);
}

/// Split a pair into the first and second halves of its `w`-lane
/// blocks (`w` = 4: 64-bit units; `w` = 2: 32-bit units).
#[inline]
#[target_feature(enable = "neon")]
fn unzip<const W: usize>(
    x: int16x8_t,
    y: int16x8_t,
) -> (int16x8_t, int16x8_t) {
    if W == 4 {
        let (x, y) =
            (vreinterpretq_s64_s16(x), vreinterpretq_s64_s16(y));
        (
            vreinterpretq_s16_s64(vuzp1q_s64(x, y)),
            vreinterpretq_s16_s64(vuzp2q_s64(x, y)),
        )
    } else {
        let (x, y) =
            (vreinterpretq_s32_s16(x), vreinterpretq_s32_s16(y));
        (
            vreinterpretq_s16_s32(vuzp1q_s32(x, y)),
            vreinterpretq_s16_s32(vuzp2q_s32(x, y)),
        )
    }
}

/// The inverse of [`unzip`].
#[inline]
#[target_feature(enable = "neon")]
fn zip<const W: usize>(
    a: int16x8_t,
    b: int16x8_t,
) -> (int16x8_t, int16x8_t) {
    if W == 4 {
        let (a, b) =
            (vreinterpretq_s64_s16(a), vreinterpretq_s64_s16(b));
        (
            vreinterpretq_s16_s64(vzip1q_s64(a, b)),
            vreinterpretq_s16_s64(vzip2q_s64(a, b)),
        )
    } else {
        let (a, b) =
            (vreinterpretq_s32_s16(a), vreinterpretq_s32_s16(b));
        (
            vreinterpretq_s16_s32(vzip1q_s32(a, b)),
            vreinterpretq_s16_s32(vzip2q_s32(a, b)),
        )
    }
}

/// Load 256 coefficients as 32 registers.
#[inline]
#[target_feature(enable = "neon")]
fn load(r: &[i16; 256]) -> Regs {
    let mut v = [vdupq_n_s16(0); 32];
    for (x, chunk) in v.iter_mut().zip(r.as_chunks::<8>().0) {
        // SAFETY: `chunk` is 8 readable i16s.
        *x = unsafe { vld1q_s16(chunk.as_ptr()) };
    }
    v
}

/// Store 32 registers back as 256 coefficients.
#[inline]
#[target_feature(enable = "neon")]
fn store(r: &mut [i16; 256], v: &Regs) {
    for (x, chunk) in v.iter().zip(r.as_chunks_mut::<8>().0) {
        // SAFETY: `chunk` is 8 writable i16s.
        unsafe { vst1q_s16(chunk.as_mut_ptr(), *x) };
    }
}

/// Forward layers 128 to 8: blocks of `2 len` registers, one zeta
/// each, `ZETAS[1..32]` in order.
#[inline]
#[target_feature(enable = "neon")]
fn fwd_wide(v: &mut Regs) {
    let mut k = 1;
    let mut len = 16;
    while len >= 1 {
        // Stepping by hand: `chunks_exact_mut` divides the length by
        // the block size, a hardware divide at opt-level z.
        let mut start = 0;
        while start < v.len() {
            let z = Lanes::splat(ZETAS[k]);
            k += 1;
            let (a, b) = v[start..start + 2 * len].split_at_mut(len);
            for (x, y) in a.iter_mut().zip(b) {
                fwd(x, y, z);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

/// Inverse layers 8 to 128, `ZETAS[31..=1]` downwards.
#[inline]
#[target_feature(enable = "neon")]
fn inv_wide(v: &mut Regs) {
    let mut k = 31;
    let mut len = 1;
    while len <= 16 {
        // Stepping by hand: `chunks_exact_mut` divides the length by
        // the block size, a hardware divide at opt-level z.
        let mut start = 0;
        while start < v.len() {
            let z = Lanes::splat(ZETAS[k]);
            k -= 1;
            let (a, b) = v[start..start + 2 * len].split_at_mut(len);
            for (x, y) in a.iter_mut().zip(b) {
                inv(x, y, z);
            }
            start += 2 * len;
        }
        len *= 2;
    }
}

/// kyberlib's `ntt`, in place.
///
/// # Safety
/// The CPU must support NEON (see `detect::neon`).
#[target_feature(enable = "neon")]
pub(crate) unsafe fn ntt(r: &mut [i16; 256]) {
    let mut v = load(r);
    fwd_wide(&mut v);
    for (m, pair) in v.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        let (mut a, mut b) = unzip::<4>(pair[0], pair[1]);
        fwd(&mut a, &mut b, Lanes::load(&FWD4[m]));
        let (x, y) = zip::<4>(a, b);
        let (mut a, mut b) = unzip::<2>(x, y);
        fwd(&mut a, &mut b, Lanes::load(&FWD2[m]));
        (pair[0], pair[1]) = zip::<2>(a, b);
    }
    store(r, &v);
}

/// kyberlib's `invntt`, in place, ending with the factor `F`.
///
/// # Safety
/// The CPU must support NEON (see `detect::neon`).
#[target_feature(enable = "neon")]
pub(crate) unsafe fn invntt(r: &mut [i16; 256]) {
    let mut v = load(r);
    for (m, pair) in v.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        let (mut a, mut b) = unzip::<2>(pair[0], pair[1]);
        inv(&mut a, &mut b, Lanes::load(&INV2[m]));
        let (x, y) = zip::<2>(a, b);
        let (mut a, mut b) = unzip::<4>(x, y);
        inv(&mut a, &mut b, Lanes::load(&INV4[m]));
        (pair[0], pair[1]) = zip::<4>(a, b);
    }
    inv_wide(&mut v);
    let f = Lanes::splat(F);
    for x in &mut v {
        *x = fqmul(*x, f);
    }
    store(r, &v);
}

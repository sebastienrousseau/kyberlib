// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Rejection sampling of matrix coefficients (FIPS 203 Algorithm 7)
//! with NEON: `vld3_u8` splits 24 bytes into the first, second and third
//! bytes of eight 3-byte groups, giving 16 candidates of 12 bits; those
//! below q are packed to the front of each eight by a table lookup
//! chosen from the comparison mask, and appended.
//!
//! The matrix is public (it is expanded from the public seed rho), so
//! the table lookup and the counts may depend on the candidates.

use core::arch::aarch64::{
    uint16x8_t, vaddvq_u16, vandq_u16, vcltq_u16, vdupq_n_u16,
    vld1q_u16, vld1q_u8, vld3_u8, vmovl_u8, vorrq_u16, vqtbl1q_u8,
    vreinterpretq_u16_u8, vreinterpretq_u8_u16, vshlq_n_u16,
    vshrq_n_u16, vst1q_u16, vzip1q_u16, vzip2q_u16,
};

/// The byte table lookup that packs the 16-bit values whose bits are
/// set in the keep mask `m` to the front; the other bytes become zero
/// (an index of 16 or more reads zero).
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

/// Lane `i` has bit `i` set, to turn a comparison into a mask.
const BITS: [u16; 8] = [1, 2, 4, 8, 16, 32, 64, 128];

/// Append the values below q among the 8 candidates in `v` to
/// `out[ctr..]`, which has room for 8; returns the new count.
#[inline]
#[target_feature(enable = "neon")]
fn append8(out: &mut [i16; 256], ctr: usize, v: uint16x8_t) -> usize {
    // SAFETY: `BITS` is 8 readable u16s.
    let bits = unsafe { vld1q_u16(BITS.as_ptr()) };
    let keep = vcltq_u16(v, vdupq_n_u16(3329));
    let m = usize::from(vaddvq_u16(vandq_u16(keep, bits)));
    // SAFETY: `COMPACT[m]` is 16 readable bytes.
    let idx = unsafe { vld1q_u8(COMPACT[m].as_ptr()) };
    let packed =
        vreinterpretq_u16_u8(vqtbl1q_u8(vreinterpretq_u8_u16(v), idx));
    if let Some(dst) = out[ctr..].first_chunk_mut::<8>() {
        // SAFETY: `dst` is 8 writable i16s; u16 and i16 share a layout.
        unsafe { vst1q_u16(dst.as_mut_ptr().cast(), packed) };
    }
    ctr + m.count_ones() as usize
}

/// Append to `out[ctr..]` the values below q from whole 24-byte steps
/// of `buf`, while 16 more values fit; returns the new count and the
/// bytes used. The caller finishes with scalar code from there.
///
/// # Safety
/// The CPU must support NEON (see `detect::neon`).
#[target_feature(enable = "neon")]
pub(crate) unsafe fn rej_uniform(
    out: &mut [i16; 256],
    mut ctr: usize,
    buf: &[u8],
) -> (usize, usize) {
    let mut pos = 0;
    while ctr + 16 <= 256 {
        let Some(bytes) = buf[pos..].first_chunk::<24>() else {
            break;
        };
        // SAFETY: `bytes` is 24 readable bytes.
        let b = unsafe { vld3_u8(bytes.as_ptr()) };
        let (b0, b1, b2) =
            (vmovl_u8(b.0), vmovl_u8(b.1), vmovl_u8(b.2));
        // First value: b0 | (b1 & 0xF) << 8; second: b1 >> 4 | b2 << 4.
        let lo = vorrq_u16(
            b0,
            vshlq_n_u16::<8>(vandq_u16(b1, vdupq_n_u16(0x0F))),
        );
        let hi = vorrq_u16(vshrq_n_u16::<4>(b1), vshlq_n_u16::<4>(b2));
        ctr = append8(out, ctr, vzip1q_u16(lo, hi));
        ctr = append8(out, ctr, vzip2q_u16(lo, hi));
        pos += 24;
    }
    (ctr, pos)
}

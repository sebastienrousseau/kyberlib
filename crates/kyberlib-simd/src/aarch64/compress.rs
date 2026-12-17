// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! FIPS 203 `Compress_d` for d = 10 and 11 with NEON, 8 coefficients at
//! a time, as kyberlib's scalar `compress_coeff` computes it:
//! `t = c + ((c >> 15) & q)` in 16 bits (wrapping), then
//! `((t << d) + q/2) * 20642679 >> 36`, truncated to 16 bits and
//! masked to d bits. `t << d` fits 32 bits; the product is widened to
//! 64, its high half taken, then shifted by the remaining 4. The input
//! can be secret (the re-encryption in decapsulation): only lane-wise
//! arithmetic, no branch or index on it.

use core::arch::aarch64::{
    uint16x8_t, uint32x4_t, vaddq_s16, vaddq_u32, vandq_s16, vandq_u16,
    vcombine_u16, vcombine_u32, vdup_n_u32, vdupq_n_s16, vdupq_n_s32,
    vdupq_n_u16, vdupq_n_u32, vget_high_u16, vget_low_u16,
    vget_low_u32, vld1q_s16, vmovl_u16, vmovn_u32, vmull_high_u32,
    vmull_u32, vreinterpretq_u16_s16, vshlq_u32, vshrn_n_u64,
    vshrq_n_s16, vshrq_n_u32, vst1q_u16,
};

/// `((x << d) + 1664) * 20642679 >> 36` for four u32 lanes.
#[inline]
#[target_feature(enable = "neon")]
fn scale4(t: uint32x4_t, d: i32) -> uint32x4_t {
    let x = vaddq_u32(vshlq_u32(t, vdupq_n_s32(d)), vdupq_n_u32(1664));
    let lo = vmull_u32(vget_low_u32(x), vdup_n_u32(20_642_679));
    let hi = vmull_high_u32(x, vdupq_n_u32(20_642_679));
    vshrq_n_u32::<4>(vcombine_u32(
        vshrn_n_u64::<32>(lo),
        vshrn_n_u64::<32>(hi),
    ))
}

/// `out[i] = Compress_d(coeffs[i])` for d = 10 or 11, as the scalar
/// code computes it for every i16.
///
/// # Safety
/// The CPU must support NEON (see `detect::neon`).
#[target_feature(enable = "neon")]
pub(crate) unsafe fn compress(
    coeffs: &[i16; 256],
    d: u32,
    out: &mut [u16; 256],
) {
    let q = vdupq_n_s16(3329);
    let mask: uint16x8_t = vdupq_n_u16((1 << d) - 1);
    let d = d as i32;
    let (ins, _) = coeffs.as_chunks::<8>();
    let (outs, _) = out.as_chunks_mut::<8>();
    for (inp, o) in ins.iter().zip(outs) {
        // SAFETY: `inp` is 8 readable i16s.
        let c = unsafe { vld1q_s16(inp.as_ptr()) };
        let t = vreinterpretq_u16_s16(vaddq_s16(
            c,
            vandq_s16(vshrq_n_s16::<15>(c), q),
        ));
        let lo = scale4(vmovl_u16(vget_low_u16(t)), d);
        let hi = scale4(vmovl_u16(vget_high_u16(t)), d);
        let r =
            vandq_u16(vcombine_u16(vmovn_u32(lo), vmovn_u32(hi)), mask);
        // SAFETY: `o` is 8 writable u16s.
        unsafe { vst1q_u16(o.as_mut_ptr(), r) };
    }
}

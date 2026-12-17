// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The centred binomial distribution with eta = 2 and 3 (FIPS 203
//! Algorithm 8) with NEON: for eta = 2, 16 bytes give 32 coefficients;
//! for eta = 3, 24 bytes do. The input is
//! secret, so only lane-wise arithmetic is used: no branch or memory
//! index depends on it.

use core::arch::aarch64::{
    int8x16_t, uint16x4_t, uint32x4_t, vaddq_u32, vaddq_u8, vandq_u32,
    vandq_u8, vdupq_n_s8, vdupq_n_u32, vdupq_n_u8, vget_high_s8,
    vget_high_u16, vget_low_s8, vget_low_u16, vld1q_u8, vld3_u8,
    vmovl_s8, vmovl_u16, vmovl_u8, vorrq_u32, vreinterpretq_s8_u32,
    vreinterpretq_s8_u8, vshlq_n_u32, vshrq_n_u32, vshrq_n_u8,
    vst1q_s16, vsubq_s8, vsubq_u32, vsubq_u8, vzip1q_s8, vzip2q_s8,
};

/// Store 16 signed bytes as 16-bit values to `out`.
#[inline]
#[target_feature(enable = "neon")]
fn store16(out: &mut [i16; 16], v: int8x16_t) {
    let (lo, hi) = out.split_at_mut(8);
    // SAFETY: `lo` and `hi` are 8 writable i16s each.
    unsafe {
        vst1q_s16(lo.as_mut_ptr(), vmovl_s8(vget_low_s8(v)));
        vst1q_s16(hi.as_mut_ptr(), vmovl_s8(vget_high_s8(v)));
    }
}

/// `r[i] = a - b`, where for coefficient `i` (nibble `i` of `buf`, low
/// nibble first) a and b are the bit counts of its low and high pairs.
///
/// # Safety
/// The CPU must support NEON (see `detect::neon`).
#[target_feature(enable = "neon")]
pub(crate) unsafe fn cbd2(r: &mut [i16; 256], buf: &[u8; 128]) {
    let m55 = vdupq_n_u8(0x55);
    let m33 = vdupq_n_u8(0x33);
    let m0f = vdupq_n_u8(0x0F);
    let three = vdupq_n_s8(3);
    let (ins, _) = buf.as_chunks::<16>();
    let (outs, _) = r.as_chunks_mut::<32>();
    for (inp, out) in ins.iter().zip(outs) {
        // SAFETY: `inp` is 16 readable bytes.
        let t = unsafe { vld1q_u8(inp.as_ptr()) };
        // Each bit pair holds the count of its two bits.
        let d = vaddq_u8(
            vandq_u8(t, m55),
            vandq_u8(vshrq_n_u8::<1>(t), m55),
        );
        // Each nibble holds a - b + 3, in 1..=5.
        let a = vandq_u8(d, m33);
        let b = vandq_u8(vshrq_n_u8::<2>(d), m33);
        let e = vsubq_u8(vaddq_u8(a, m33), b);
        let lo = vsubq_s8(vreinterpretq_s8_u8(vandq_u8(e, m0f)), three);
        let hi =
            vsubq_s8(vreinterpretq_s8_u8(vshrq_n_u8::<4>(e)), three);
        let (first, second) = out.split_at_mut(16);
        if let (Ok(first), Ok(second)) = (
            <&mut [i16; 16]>::try_from(first),
            <&mut [i16; 16]>::try_from(second),
        ) {
            store16(first, vzip1q_s8(lo, hi));
            store16(second, vzip2q_s8(lo, hi));
        }
    }
}

/// The centred binomial distribution with eta = 3 (FIPS 203
/// Algorithm 8): `r[i]` from the 6-bit field `i` of `buf`, read as
/// 24-bit little-endian groups, its low 3 bits counted as `a` and its
/// high 3 bits as `b`. `vld3_u8` splits 24 bytes into eight groups.
///
/// # Safety
/// The CPU must support NEON (see `detect::neon`).
#[target_feature(enable = "neon")]
pub(crate) unsafe fn cbd3(r: &mut [i16; 256], buf: &[u8; 192]) {
    let (ins, _) = buf.as_chunks::<24>();
    let (outs, _) = r.as_chunks_mut::<32>();
    // By index: zipping the 24-byte chunks divides a pointer difference
    // by 24, a hardware divide at opt-level z.
    for c in 0..8 {
        let (inp, out) = (&ins[c], &mut outs[c]);
        // SAFETY: `inp` is 24 readable bytes.
        let b = unsafe { vld3_u8(inp.as_ptr()) };
        let (b0, b1, b2) =
            (vmovl_u8(b.0), vmovl_u8(b.1), vmovl_u8(b.2));
        let (first, second) = out.split_at_mut(16);
        if let (Ok(first), Ok(second)) = (
            <&mut [i16; 16]>::try_from(first),
            <&mut [i16; 16]>::try_from(second),
        ) {
            store16(
                first,
                groups3([
                    vget_low_u16(b0),
                    vget_low_u16(b1),
                    vget_low_u16(b2),
                ]),
            );
            store16(
                second,
                groups3([
                    vget_high_u16(b0),
                    vget_high_u16(b1),
                    vget_high_u16(b2),
                ]),
            );
        }
    }
}

/// The 16 coefficients of four 24-bit groups given by their bytes:
/// byte `4g + j` of the result is coefficient `j` of group `g`.
#[inline]
#[target_feature(enable = "neon")]
fn groups3(b: [uint16x4_t; 3]) -> int8x16_t {
    let m = vdupq_n_u32(0x0024_9249);
    let t = vorrq_u32(
        vorrq_u32(vmovl_u16(b[0]), vshlq_n_u32::<8>(vmovl_u16(b[1]))),
        vshlq_n_u32::<16>(vmovl_u16(b[2])),
    );
    // Each 3-bit field holds the count of its three bits.
    let d = vaddq_u32(
        vaddq_u32(vandq_u32(t, m), vandq_u32(vshrq_n_u32::<1>(t), m)),
        vandq_u32(vshrq_n_u32::<2>(t), m),
    );
    let seven = vdupq_n_u32(7);
    let three = vdupq_n_u32(3);
    // Byte j of each lane: a_j - b_j + 3, in 0..=6.
    let field = |a: uint32x4_t, b: uint32x4_t| {
        vsubq_u32(
            vaddq_u32(vandq_u32(a, seven), three),
            vandq_u32(b, seven),
        )
    };
    let e = vorrq_u32(
        vorrq_u32(
            field(d, vshrq_n_u32::<3>(d)),
            vshlq_n_u32::<8>(field(
                vshrq_n_u32::<6>(d),
                vshrq_n_u32::<9>(d),
            )),
        ),
        vorrq_u32(
            vshlq_n_u32::<16>(field(
                vshrq_n_u32::<12>(d),
                vshrq_n_u32::<15>(d),
            )),
            vshlq_n_u32::<24>(field(
                vshrq_n_u32::<18>(d),
                vshrq_n_u32::<21>(d),
            )),
        ),
    );
    vsubq_s8(vreinterpretq_s8_u32(e), vdupq_n_s8(3))
}

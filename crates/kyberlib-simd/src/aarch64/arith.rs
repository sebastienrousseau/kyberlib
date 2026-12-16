// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arithmetic mod q on 8 lanes of `i16` with NEON, bit-identical to
//! kyberlib's scalar `fqmul`, `barrett_reduce` and `montgomery_reduce`.
//!
//! NEON has no plain high-half multiply; `vqdmulhq_s16` gives the high
//! half of the doubled product, `(2ab) >> 16`, which saturates only for
//! `a = b = -2^15`. No call here multiplies two such values: one factor
//! is always q, a zeta, or the Barrett or inverse-NTT constant.

use core::arch::aarch64::{
    int16x8_t, vdupq_n_s16, vhsubq_s16, vld1q_s16, vmlsq_s16,
    vmulq_s16, vqdmulhq_s16, vrshrq_n_s16,
};

use crate::consts::{Q, QINV, V};

/// Eight multipliers `z` with `z * q^-1 mod 2^16` alongside, for
/// [`fqmul`].
#[derive(Clone, Copy)]
pub(super) struct Lanes {
    z: int16x8_t,
    zq: int16x8_t,
}

impl Lanes {
    /// Every lane `x`.
    #[inline]
    #[target_feature(enable = "neon")]
    pub(super) fn splat(x: i16) -> Self {
        Self {
            z: vdupq_n_s16(x),
            zq: vdupq_n_s16(x.wrapping_mul(QINV)),
        }
    }

    /// Lane `i` is `t[i]`.
    #[inline]
    #[target_feature(enable = "neon")]
    pub(super) fn load(t: &[i16; 8]) -> Self {
        // SAFETY: `t` is 8 readable i16s.
        let z = unsafe { vld1q_s16(t.as_ptr()) };
        Self {
            z,
            zq: vmulq_s16(z, vdupq_n_s16(QINV)),
        }
    }
}

/// `b * z * 2^-16 mod q` per lane, as kyberlib's `fqmul`. With
/// `u = b * z * q^-1 mod 2^16`, the products `2bz` and `2uq` agree in
/// their low 16 bits, so the difference of their high halves is exactly
/// `2 (bz - uq) / 2^16`, and the halving subtract gives
/// `(bz - uq) >> 16`.
#[inline]
#[target_feature(enable = "neon")]
pub(super) fn fqmul(b: int16x8_t, z: Lanes) -> int16x8_t {
    let u = vmulq_s16(b, z.zq);
    vhsubq_s16(vqdmulhq_s16(b, z.z), vqdmulhq_s16(u, vdupq_n_s16(Q)))
}

/// The centred representative of `x` mod q, as kyberlib's
/// `barrett_reduce`: `t = (v * x + 2^25) >> 26`, computed exactly as
/// `((2 v x) >> 16)` rounded right by 11 (nested floor divisions
/// compose); then `x - t * q`, which wraps to the same 16 bits.
#[inline]
#[target_feature(enable = "neon")]
pub(super) fn barrett(x: int16x8_t) -> int16x8_t {
    let t = vrshrq_n_s16::<11>(vqdmulhq_s16(x, vdupq_n_s16(V)));
    vmlsq_s16(x, t, vdupq_n_s16(Q))
}

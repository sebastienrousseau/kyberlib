// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Keccak-f\[1600\] (FIPS 202) on two states at once with the FEAT_SHA3
//! instructions: lane `i` of both states sits in one 128-bit register,
//! one state per 64-bit element. EOR3 computes theta's column parities,
//! RAX1 its D values, XAR theta's XOR with rho's rotation, and BCAX
//! chi. Data-independent: the same instructions run whatever the state
//! holds.

use core::arch::aarch64::{
    uint64x2_t, vbcaxq_u64, vdupq_n_u64, veor3q_u64, veorq_u64,
    vgetq_lane_u64, vld1q_u64, vrax1q_u64, vsetq_lane_u64, vst1q_u64,
    vxarq_u64,
};

use crate::consts::RC;

/// Two states, lane by lane.
type State = [uint64x2_t; 25];

/// One round. Rho and pi as `(destination, source, XAR immediate)`:
/// lane `x + 5y` moves to `y + 5((2x + 3y) mod 5)`, rotated left by
/// rho's offset, which XAR, a right rotation, takes as `64 - offset`.
#[inline]
#[target_feature(enable = "neon,sha3")]
fn round(a: &mut State, rc: u64) {
    let c: [uint64x2_t; 5] = core::array::from_fn(|x| {
        veor3q_u64(
            veor3q_u64(a[x], a[x + 5], a[x + 10]),
            a[x + 15],
            a[x + 20],
        )
    });
    // D[x] = C[x - 1] ^ rol(C[x + 1], 1).
    let d: [uint64x2_t; 5] = core::array::from_fn(|x| {
        vrax1q_u64(c[(x + 4) % 5], c[(x + 1) % 5])
    });
    macro_rules! rho_pi {
        ($(($dst:literal, $src:literal, $imm:literal)),* $(,)?) => {{
            let mut b = [vdupq_n_u64(0); 25];
            $( b[$dst] = vxarq_u64::<$imm>(a[$src], d[$src % 5]); )*
            b
        }};
    }
    let b = rho_pi!(
        (0, 0, 0),
        (1, 6, 20),
        (2, 12, 21),
        (3, 18, 43),
        (4, 24, 50),
        (5, 3, 36),
        (6, 9, 44),
        (7, 10, 61),
        (8, 16, 19),
        (9, 22, 3),
        (10, 1, 63),
        (11, 7, 58),
        (12, 13, 39),
        (13, 19, 56),
        (14, 20, 46),
        (15, 4, 37),
        (16, 5, 28),
        (17, 11, 54),
        (18, 17, 49),
        (19, 23, 8),
        (20, 2, 2),
        (21, 8, 9),
        (22, 14, 25),
        (23, 15, 23),
        (24, 21, 62),
    );
    // Chi: A[x] = B[x] ^ (B[x + 2] & !B[x + 1]), row by row.
    for y in (0..25).step_by(5) {
        for x in 0..5 {
            a[y + x] = vbcaxq_u64(
                b[y + x],
                b[y + (x + 2) % 5],
                b[y + (x + 1) % 5],
            );
        }
    }
    a[0] = veorq_u64(a[0], vdupq_n_u64(rc));
}

/// The 24 rounds on two states.
#[inline]
#[target_feature(enable = "neon,sha3")]
fn permute(a: &mut State) {
    for rc in RC {
        round(a, rc);
    }
}

/// Keccak-f\[1600\] on the first `2 * pairs` of four interleaved
/// states, `lanes[i][j]` lane `i` of state `j`: states 0 and 1, then 2
/// and 3, as pairs. `pairs` above 2 counts as 2.
///
/// # Safety
/// The CPU must support NEON and FEAT_SHA3 (see `detect::sha3`).
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn f1600_x4(
    lanes: &mut [[u64; 4]; 25],
    pairs: usize,
) {
    for half in 0..pairs.min(2) {
        let mut a = [vdupq_n_u64(0); 25];
        for (v, lane) in a.iter_mut().zip(lanes.iter()) {
            // SAFETY: `lane[2 * half..]` holds at least two u64s.
            *v = unsafe { vld1q_u64(lane[2 * half..].as_ptr()) };
        }
        permute(&mut a);
        for (lane, v) in lanes.iter_mut().zip(a) {
            // SAFETY: as above, for the store.
            unsafe { vst1q_u64(lane[2 * half..].as_mut_ptr(), v) };
        }
    }
}

/// Keccak-f\[1600\] on one state, in the first element of each
/// register; the second runs on zeros and is discarded.
///
/// # Safety
/// The CPU must support NEON and FEAT_SHA3 (see `detect::sha3`).
#[target_feature(enable = "neon,sha3")]
pub(crate) unsafe fn f1600(state: &mut [u64; 25]) {
    let mut a = [vdupq_n_u64(0); 25];
    for (v, &s) in a.iter_mut().zip(state.iter()) {
        *v = vsetq_lane_u64::<0>(s, *v);
    }
    permute(&mut a);
    for (s, v) in state.iter_mut().zip(a) {
        *s = vgetq_lane_u64::<0>(v);
    }
}

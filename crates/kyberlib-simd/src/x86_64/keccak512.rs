// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Keccak-f\[1600\] (FIPS 202) on four states at once, with AVX-512VL
//! on 256-bit registers: `vprolq` rotates in one instruction and
//! `vpternlogq` computes chi and three-way XORs in one. Same layout and
//! structure as the AVX2 version in `keccak.rs`.

use crate::consts::RC;
use core::arch::x86_64::{
    __m256i, _mm256_loadu_si256, _mm256_rol_epi64, _mm256_set1_epi64x,
    _mm256_setzero_si256, _mm256_storeu_si256,
    _mm256_ternarylogic_epi64, _mm256_xor_si256,
};

/// Rotate each 64-bit element of `$x` left by the literal `$n`,
/// `0 <= $n < 64`: one `vprolq`.
macro_rules! rol {
    ($x:expr, 0) => {
        $x
    };
    ($x:expr, $n:literal) => {
        _mm256_rol_epi64::<$n>($x)
    };
}

/// Theta then rho for lane `$s` (column `$x`), rotated by `$r`: one
/// lane of the row that pi gathers.
macro_rules! lane {
    ($a:ident, $d:ident, $s:literal, $x:literal, $r:tt) => {
        rol!(_mm256_xor_si256($a[$s], $d[$x]), $r)
    };
}

/// Chi on one row of five lanes, written to `$e[$base..$base + 5]`.
macro_rules! chi_row {
    ($e:ident, $base:literal, $($b:expr),+ $(,)?) => {{
        let b = [$($b),+];
        for x in 0..5 {
            // b[x] ^ (!b[x + 1] & b[x + 2]): truth table 0xD2.
            $e[$base + x] = _mm256_ternarylogic_epi64::<0xD2>(
                b[x],
                b[(x + 1) % 5],
                b[(x + 2) % 5],
            );
        }
    }};
}

/// The parity of column `x`.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn column(a: &[__m256i; 25], x: usize) -> __m256i {
    // Three-way XOR: truth table 0x96.
    _mm256_ternarylogic_epi64::<0x96>(
        _mm256_ternarylogic_epi64::<0x96>(a[x], a[x + 5], a[x + 10]),
        a[x + 15],
        a[x + 20],
    )
}

/// Theta's column effect: `d[x] = c[x - 1] ^ rol(c[x + 1], 1)`, where
/// `c[x]` is the parity of column `x`.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn theta_d(a: &[__m256i; 25]) -> [__m256i; 5] {
    let c = [
        column(a, 0),
        column(a, 1),
        column(a, 2),
        column(a, 3),
        column(a, 4),
    ];
    [
        _mm256_xor_si256(c[4], rol!(c[1], 1)),
        _mm256_xor_si256(c[0], rol!(c[2], 1)),
        _mm256_xor_si256(c[1], rol!(c[3], 1)),
        _mm256_xor_si256(c[2], rol!(c[4], 1)),
        _mm256_xor_si256(c[3], rol!(c[0], 1)),
    ]
}

/// One round of `a`. Output row `y` takes, by pi (FIPS 202 §3.2.3),
/// lane `x' + 5y'` with `y' = x`, `x' = 3(y - 3x) mod 5` at position
/// `x`, after theta and rho (offsets from §3.2.2); chi mixes the row
/// and iota adds the round constant.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn round(a: &[__m256i; 25], rc: u64) -> [__m256i; 25] {
    let d = theta_d(a);
    let mut e = [_mm256_setzero_si256(); 25];
    chi_row!(
        e,
        0,
        lane!(a, d, 0, 0, 0),
        lane!(a, d, 6, 1, 44),
        lane!(a, d, 12, 2, 43),
        lane!(a, d, 18, 3, 21),
        lane!(a, d, 24, 4, 14)
    );
    chi_row!(
        e,
        5,
        lane!(a, d, 3, 3, 28),
        lane!(a, d, 9, 4, 20),
        lane!(a, d, 10, 0, 3),
        lane!(a, d, 16, 1, 45),
        lane!(a, d, 22, 2, 61)
    );
    chi_row!(
        e,
        10,
        lane!(a, d, 1, 1, 1),
        lane!(a, d, 7, 2, 6),
        lane!(a, d, 13, 3, 25),
        lane!(a, d, 19, 4, 8),
        lane!(a, d, 20, 0, 18)
    );
    chi_row!(
        e,
        15,
        lane!(a, d, 4, 4, 27),
        lane!(a, d, 5, 0, 36),
        lane!(a, d, 11, 1, 10),
        lane!(a, d, 17, 2, 15),
        lane!(a, d, 23, 3, 56)
    );
    chi_row!(
        e,
        20,
        lane!(a, d, 2, 2, 62),
        lane!(a, d, 8, 3, 55),
        lane!(a, d, 14, 4, 39),
        lane!(a, d, 15, 0, 41),
        lane!(a, d, 21, 1, 2)
    );
    e[0] = _mm256_xor_si256(e[0], _mm256_set1_epi64x(rc as i64));
    e
}

/// Keccak-f\[1600\] on four interleaved states: `lanes[i][j]` is lane
/// `i` of state `j`.
///
/// # Safety
///
/// The CPU and OS must support AVX-512F and AVX-512VL (see
/// `detect::avx512`).
#[target_feature(enable = "avx2,avx512f,avx512vl")]
pub(crate) unsafe fn f1600_x4(lanes: &mut [[u64; 4]; 25]) {
    let mut a = [_mm256_setzero_si256(); 25];
    for i in 0..25 {
        // SAFETY: `lanes[i]` is 32 readable bytes; the load is
        // unaligned.
        a[i] = unsafe { _mm256_loadu_si256(lanes[i].as_ptr().cast()) };
    }
    for rc in RC {
        a = round(&a, rc);
    }
    for i in 0..25 {
        // SAFETY: `lanes[i]` is 32 writable bytes; the store is
        // unaligned.
        unsafe {
            _mm256_storeu_si256(lanes[i].as_mut_ptr().cast(), a[i])
        };
    }
}

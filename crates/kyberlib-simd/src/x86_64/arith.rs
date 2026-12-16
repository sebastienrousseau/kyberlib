// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arithmetic mod q on 16 lanes of `i16`, bit-identical to kyberlib's
//! scalar `fqmul`, `barrett_reduce` and `montgomery_reduce`.

use core::arch::x86_64::{
    __m256i, _mm256_add_epi16, _mm256_loadu_si256, _mm256_mulhi_epi16,
    _mm256_mullo_epi16, _mm256_set1_epi16, _mm256_srai_epi16,
    _mm256_sub_epi16,
};

/// q, the ML-KEM modulus.
pub(super) const Q: i16 = 3329;

/// q^-1 mod 2^16, as a signed 16-bit value.
pub(super) const QINV: i16 = -3327;

/// The Barrett constant `floor(2^26 / q) + 1`.
const V: i16 = 20159;

/// Powers of the 256th root of unity 17 in Montgomery form, in
/// bit-reversed order: kyberlib's `ZETAS`.
pub(super) const ZETAS: [i16; 128] = [
    -1044, -758, -359, -1517, 1493, 1422, 287, 202, -171, 622, 1577,
    182, 962, -1202, -1474, 1468, 573, -1325, 264, 383, -829, 1458,
    -1602, -130, -681, 1017, 732, 608, -1542, 411, -205, -1571, 1223,
    652, -552, 1015, -1293, 1491, -282, -1544, 516, -8, -320, -666,
    -1618, -1162, 126, 1469, -853, -90, -271, 830, 107, -1421, -247,
    -951, -398, 961, -1508, -725, 448, -1065, 677, -1275, -1103, 430,
    555, 843, -1251, 871, 1550, 105, 422, 587, 177, -235, -291, -460,
    1574, 1653, -246, 778, 1159, -147, -777, 1483, -602, 1119, -1590,
    644, -872, 349, 418, 329, -156, -75, 817, 1097, 603, 610, 1322,
    -1285, -1465, 384, -1215, -136, 1218, -1335, -874, 220, -1187,
    -1659, -1185, -1530, -1278, 794, -1510, -854, -870, 478, -108,
    -308, 996, 991, 958, -1460, 1522, 1628,
];

/// The zeta of each coefficient pair for basemul: kyberlib's
/// `PAIR_ZETAS`, `+-zeta^(2 BitRev7(i) + 1)` in Montgomery form.
pub(super) const PAIR_ZETAS: [i16; 128] = [
    -1103, 1103, 430, -430, 555, -555, 843, -843, -1251, 1251, 871,
    -871, 1550, -1550, 105, -105, 422, -422, 587, -587, 177, -177,
    -235, 235, -291, 291, -460, 460, 1574, -1574, 1653, -1653, -246,
    246, 778, -778, 1159, -1159, -147, 147, -777, 777, 1483, -1483,
    -602, 602, 1119, -1119, -1590, 1590, 644, -644, -872, 872, 349,
    -349, 418, -418, 329, -329, -156, 156, -75, 75, 817, -817, 1097,
    -1097, 603, -603, 610, -610, 1322, -1322, -1285, 1285, -1465, 1465,
    384, -384, -1215, 1215, -136, 136, 1218, -1218, -1335, 1335, -874,
    874, 220, -220, -1187, 1187, -1659, 1659, -1185, 1185, -1530, 1530,
    -1278, 1278, 794, -794, -1510, 1510, -854, 854, -870, 870, 478,
    -478, -108, 108, -308, 308, 996, -996, 991, -991, 958, -958, -1460,
    1460, 1522, -1522, 1628, -1628,
];

/// Sixteen multipliers `z` with `z * q^-1 mod 2^16` alongside, for
/// [`fqmul`].
#[derive(Clone, Copy)]
pub(super) struct Lanes {
    z: __m256i,
    zq: __m256i,
}

impl Lanes {
    /// Every lane `x`.
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) fn splat(x: i16) -> Self {
        Self {
            z: _mm256_set1_epi16(x),
            zq: _mm256_set1_epi16(x.wrapping_mul(QINV)),
        }
    }

    /// Lane `i` is `t[i]`.
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) fn load(t: &[i16; 16]) -> Self {
        // SAFETY: `t` is 32 readable bytes; the load is unaligned.
        let z = unsafe { _mm256_loadu_si256(t.as_ptr().cast()) };
        Self {
            z,
            zq: _mm256_mullo_epi16(z, _mm256_set1_epi16(QINV)),
        }
    }
}

/// `b * z * 2^-16 mod q` per lane, as kyberlib's `fqmul`:
/// `mulhi(b, z) - mulhi(b * z * q^-1 mod 2^16, q)`.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) fn fqmul(b: __m256i, z: Lanes) -> __m256i {
    let u = _mm256_mullo_epi16(b, z.zq);
    _mm256_sub_epi16(
        _mm256_mulhi_epi16(b, z.z),
        _mm256_mulhi_epi16(u, _mm256_set1_epi16(Q)),
    )
}

/// The centred representative of `x` mod q, as kyberlib's
/// `barrett_reduce`: `t = (v * x + 2^25) >> 26`, computed exactly as
/// `(mulhi(x, v) + 2^9) >> 10` since the low 16 bits of `v * x` cannot
/// carry into bit 26; then `x - t * q`.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) fn barrett(x: __m256i) -> __m256i {
    let h = _mm256_mulhi_epi16(x, _mm256_set1_epi16(V));
    let t = _mm256_srai_epi16::<10>(_mm256_add_epi16(
        h,
        _mm256_set1_epi16(1 << 9),
    ));
    _mm256_sub_epi16(x, _mm256_mullo_epi16(t, _mm256_set1_epi16(Q)))
}

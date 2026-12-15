// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Per-coefficient `Compress_d` and `Decompress_d` (FIPS 203 §4.2.1),
//! written straight-line so Charon and Aeneas can translate them
//! (plan P3.1) and so each is one small unit to prove.

use crate::params::{KYBER_N, KYBER_Q};
use crate::reference::poly::Poly;

/// FIPS 203 `Compress_d` of one coefficient, without division.
///
/// Maps `c` (a representative of a value mod q, possibly negative) to
/// `round(2^d * c / q) mod 2^d`. The `/ q` is a multiply by
/// `20642679 = round(2^36 / q)` and a shift, so no secret-dependent
/// division is emitted (KyberSlash, ADR 0003). Index loops over arrays
/// of these calls replace `iter_mut().enumerate()`, which Aeneas cannot
/// translate inside nested loops (plan P3.1).
#[inline]
pub(crate) fn compress_coeff(c: i16, d: u32, mask: u16) -> u16 {
    let mut t = c as u16;
    t = t.wrapping_add((((t as i16) >> 15) & KYBER_Q as i16) as u16);
    let mut tmp: u64 = ((t as u64) << d) + (KYBER_Q as u64 / 2);
    tmp *= 20642679;
    tmp >>= 36;
    (tmp as u16) & mask
}

/// `Compress_10` of the four coefficients starting at `base`.
#[inline]
pub(crate) fn compress4_d10(
    coeffs: &[i16; KYBER_N],
    base: usize,
) -> [u16; 4] {
    [
        compress_coeff(coeffs[base], 10, 0x3ff),
        compress_coeff(coeffs[base + 1], 10, 0x3ff),
        compress_coeff(coeffs[base + 2], 10, 0x3ff),
        compress_coeff(coeffs[base + 3], 10, 0x3ff),
    ]
}

/// `Compress_11` of the eight coefficients starting at `base`.
#[inline]
pub(crate) fn compress8_d11(
    coeffs: &[i16; KYBER_N],
    base: usize,
) -> [u16; 8] {
    [
        compress_coeff(coeffs[base], 11, 0x7ff),
        compress_coeff(coeffs[base + 1], 11, 0x7ff),
        compress_coeff(coeffs[base + 2], 11, 0x7ff),
        compress_coeff(coeffs[base + 3], 11, 0x7ff),
        compress_coeff(coeffs[base + 4], 11, 0x7ff),
        compress_coeff(coeffs[base + 5], 11, 0x7ff),
        compress_coeff(coeffs[base + 6], 11, 0x7ff),
        compress_coeff(coeffs[base + 7], 11, 0x7ff),
    ]
}

/// FIPS 203 `Compress_4` of one coefficient `c` in `[-q, q)`. The `/ q`
/// is a multiply by `315 / 2^20`: not a division for every input, but
/// exact after the mask on this domain (the Lean model checks each one).
#[inline]
pub(crate) fn compress_d4(c: i16) -> u8 {
    let u = c + ((c >> 15) & KYBER_Q as i16);
    let mut tmp: u32 = (((u as u16) << 4) + KYBER_Q as u16 / 2) as u32;
    tmp *= 315;
    tmp >>= 20;
    ((tmp as u16) & 15) as u8
}

/// FIPS 203 `Compress_5` of one coefficient `c` in `[-q, q)`, as
/// [`compress_d4`].
#[inline]
pub(crate) fn compress_d5(c: i16) -> u8 {
    let u = c + ((c >> 15) & KYBER_Q as i16);
    let mut tmp: u32 = ((u as u32) << 5) + KYBER_Q as u32 / 2;
    tmp *= 315;
    tmp >>= 20;
    ((tmp as u16) & 31) as u8
}

/// FIPS 203 `Compress_1` of one coefficient `c` in `[-(q-1)/2, (q-1)/2]`,
/// the output of `barrett_reduce`: the message bit `poly_tomsg` decodes.
/// Wrapping 32-bit arithmetic; `80635 / 2^28` stands in for `/ q`.
#[inline]
pub(crate) fn compress_d1(c: i16) -> u8 {
    let mut t = c as u32;
    t <<= 1;
    t = t.wrapping_add(1665);
    t = t.wrapping_mul(80635);
    t >>= 28;
    (t & 1) as u8
}

/// FIPS 203 `Decompress_5` of one 5-bit value: `round(q * x / 32)`.
#[inline]
pub(crate) fn decompress_d5(x: u8) -> i16 {
    ((((x as u32) & 31) * KYBER_Q as u32 + 16) >> 5) as i16
}

/// Writes `Decompress_5` of the eight values in `t` to
/// `r.coeffs[base..base + 8]`. Straight-line on purpose: Aeneas cannot
/// translate the inner `for j in 0..8` loop this replaces (plan P3.1).
#[inline]
pub(crate) fn decompress8_d5(r: &mut Poly, base: usize, t: [u8; 8]) {
    r.coeffs[base] = decompress_d5(t[0]);
    r.coeffs[base + 1] = decompress_d5(t[1]);
    r.coeffs[base + 2] = decompress_d5(t[2]);
    r.coeffs[base + 3] = decompress_d5(t[3]);
    r.coeffs[base + 4] = decompress_d5(t[4]);
    r.coeffs[base + 5] = decompress_d5(t[5]);
    r.coeffs[base + 6] = decompress_d5(t[6]);
    r.coeffs[base + 7] = decompress_d5(t[7]);
}

/// Packs four 10-bit values into five bytes, little-endian bit order.
pub(crate) fn pack4_d10(t: [u16; 4]) -> [u8; 5] {
    [
        t[0] as u8,
        ((t[0] >> 8) | (t[1] << 2)) as u8,
        ((t[1] >> 6) | (t[2] << 4)) as u8,
        ((t[2] >> 4) | (t[3] << 6)) as u8,
        (t[3] >> 2) as u8,
    ]
}

/// Packs eight 11-bit values into eleven bytes, little-endian bit order.
pub(crate) fn pack8_d11(t: [u16; 8]) -> [u8; 11] {
    [
        t[0] as u8,
        ((t[0] >> 8) | (t[1] << 3)) as u8,
        ((t[1] >> 5) | (t[2] << 6)) as u8,
        (t[2] >> 2) as u8,
        ((t[2] >> 10) | (t[3] << 1)) as u8,
        ((t[3] >> 7) | (t[4] << 4)) as u8,
        ((t[4] >> 4) | (t[5] << 7)) as u8,
        (t[5] >> 1) as u8,
        ((t[5] >> 9) | (t[6] << 2)) as u8,
        ((t[6] >> 6) | (t[7] << 5)) as u8,
        (t[7] >> 3) as u8,
    ]
}

/// Compresses one polynomial with `d = 10` and packs it into
/// `r[idx..idx + 320]`; returns the index after it. One loop per
/// function, so Aeneas can translate the callers (plan P3.1).
pub(crate) fn pack_poly_d10(
    r: &mut [u8],
    mut idx: usize,
    coeffs: &[i16; KYBER_N],
) -> usize {
    for j in 0..KYBER_N / 4 {
        let b = pack4_d10(compress4_d10(coeffs, 4 * j));
        r[idx] = b[0];
        r[idx + 1] = b[1];
        r[idx + 2] = b[2];
        r[idx + 3] = b[3];
        r[idx + 4] = b[4];
        idx += 5;
    }
    idx
}

/// Compresses one polynomial with `d = 11` and packs it into
/// `r[idx..idx + 352]`; returns the index after it.
pub(crate) fn pack_poly_d11(
    r: &mut [u8],
    mut idx: usize,
    coeffs: &[i16; KYBER_N],
) -> usize {
    for j in 0..KYBER_N / 8 {
        let b = pack8_d11(compress8_d11(coeffs, 8 * j));
        write11(r, idx, b);
        idx += 11;
    }
    idx
}

/// Writes `b` to `r[idx..idx + 11]`.
fn write11(r: &mut [u8], idx: usize, b: [u8; 11]) {
    r[idx] = b[0];
    r[idx + 1] = b[1];
    r[idx + 2] = b[2];
    r[idx + 3] = b[3];
    r[idx + 4] = b[4];
    r[idx + 5] = b[5];
    r[idx + 6] = b[6];
    r[idx + 7] = b[7];
    r[idx + 8] = b[8];
    r[idx + 9] = b[9];
    r[idx + 10] = b[10];
}

/// FIPS 203 `Decompress_d` of one `d`-bit value: `round(q * y / 2^d)`.
#[inline]
pub(crate) fn decompress_coeff(y: u16, d: u32, mask: u16) -> i16 {
    ((((y & mask) as u32) * KYBER_Q as u32 + (1 << (d - 1))) >> d)
        as i16
}

/// Unpacks five bytes at `a[idx..]` into four 10-bit values.
pub(crate) fn unpack4_d10(a: &[u8], idx: usize) -> [u16; 4] {
    let b = |k: usize| a[idx + k] as u16;
    [
        b(0) | b(1) << 8,
        b(1) >> 2 | b(2) << 6,
        b(2) >> 4 | b(3) << 4,
        b(3) >> 6 | b(4) << 2,
    ]
}

/// Unpacks eleven bytes at `a[idx..]` into eight 11-bit values.
pub(crate) fn unpack8_d11(a: &[u8], idx: usize) -> [u16; 8] {
    let b = |k: usize| a[idx + k] as u16;
    [
        b(0) | b(1) << 8,
        b(1) >> 3 | b(2) << 5,
        b(2) >> 6 | b(3) << 2 | b(4) << 10,
        b(4) >> 1 | b(5) << 7,
        b(5) >> 4 | b(6) << 4,
        b(6) >> 7 | b(7) << 1 | b(8) << 9,
        b(8) >> 2 | b(9) << 6,
        b(9) >> 5 | b(10) << 3,
    ]
}

/// Unpacks and decompresses one `d = 10` polynomial from `a[idx..idx +
/// 320]` into `coeffs`; returns the index after it.
pub(crate) fn unpack_poly_d10(
    coeffs: &mut [i16; KYBER_N],
    a: &[u8],
    mut idx: usize,
) -> usize {
    for j in 0..KYBER_N / 4 {
        let t = unpack4_d10(a, idx);
        coeffs[4 * j] = decompress_coeff(t[0], 10, 0x3ff);
        coeffs[4 * j + 1] = decompress_coeff(t[1], 10, 0x3ff);
        coeffs[4 * j + 2] = decompress_coeff(t[2], 10, 0x3ff);
        coeffs[4 * j + 3] = decompress_coeff(t[3], 10, 0x3ff);
        idx += 5;
    }
    idx
}

/// Unpacks and decompresses one `d = 11` polynomial from `a[idx..idx +
/// 352]` into `coeffs`; returns the index after it.
pub(crate) fn unpack_poly_d11(
    coeffs: &mut [i16; KYBER_N],
    a: &[u8],
    mut idx: usize,
) -> usize {
    for j in 0..KYBER_N / 8 {
        write8_d11(coeffs, 8 * j, unpack8_d11(a, idx));
        idx += 11;
    }
    idx
}

/// Writes `Decompress_11` of the eight values in `t` to
/// `coeffs[base..base + 8]`.
fn write8_d11(coeffs: &mut [i16; KYBER_N], base: usize, t: [u16; 8]) {
    coeffs[base] = decompress_coeff(t[0], 11, 0x7ff);
    coeffs[base + 1] = decompress_coeff(t[1], 11, 0x7ff);
    coeffs[base + 2] = decompress_coeff(t[2], 11, 0x7ff);
    coeffs[base + 3] = decompress_coeff(t[3], 11, 0x7ff);
    coeffs[base + 4] = decompress_coeff(t[4], 11, 0x7ff);
    coeffs[base + 5] = decompress_coeff(t[5], 11, 0x7ff);
    coeffs[base + 6] = decompress_coeff(t[6], 11, 0x7ff);
    coeffs[base + 7] = decompress_coeff(t[7], 11, 0x7ff);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 203 §4.2.1 with exact rational rounding (half up), written
    /// with division on public test inputs only.
    fn spec_compress(x: i64, d: u32) -> u16 {
        let q = i64::from(KYBER_Q as u16);
        let x = x.rem_euclid(q);
        (((x << d) * 2 + q) / (2 * q) % (1 << d)) as u16
    }

    fn spec_decompress(y: u16, d: u32) -> i16 {
        let q = i64::from(KYBER_Q as u16);
        (((i64::from(y) * q * 2) + (1 << d)) / (2 << d)) as i16
    }

    /// `Compress_4` and `Compress_5` are exact on every `c` in `[-q, q)`
    /// despite the `315 / 2^20` approximation of `/ q`.
    #[test]
    fn compress_d4_d5_match_fips203_on_reduced_inputs() {
        let q = KYBER_Q as i16;
        for c in -q..q {
            assert_eq!(
                u16::from(compress_d4(c)),
                spec_compress(c.into(), 4),
                "c = {c}"
            );
            assert_eq!(
                u16::from(compress_d5(c)),
                spec_compress(c.into(), 5),
                "c = {c}"
            );
        }
    }

    /// `Compress_1` is exact on the centred range `barrett_reduce`
    /// returns, and on `[0, q)`. It is wrong at `c = -2497`, which no
    /// caller passes: `poly_tomsg` always follows `poly_reduce`.
    #[test]
    fn compress_d1_matches_fips203_on_barrett_output() {
        let q = KYBER_Q as i16;
        for c in -(q - 1) / 2..q {
            assert_eq!(
                u16::from(compress_d1(c)),
                spec_compress(c.into(), 1),
                "c = {c}"
            );
        }
        assert_ne!(
            u16::from(compress_d1(-2497)),
            spec_compress(-2497, 1)
        );
        for a in i16::MIN..=i16::MAX {
            let r = crate::reference::reduce::barrett_reduce(a);
            assert_eq!(
                u16::from(compress_d1(r)),
                spec_compress(a.into(), 1),
                "a = {a}"
            );
        }
    }

    #[test]
    fn decompress_d4_matches_fips203() {
        for y in 0..16u16 {
            assert_eq!(
                decompress_coeff(y, 4, 0xf),
                spec_decompress(y, 4),
                "y = {y}"
            );
        }
    }

    #[test]
    fn compress_coeff_matches_fips203_on_every_input() {
        for c in -(KYBER_Q as i32)..(KYBER_Q as i32) {
            let c = c as i16;
            assert_eq!(
                compress_coeff(c, 10, 0x3ff),
                spec_compress(c.into(), 10)
            );
            assert_eq!(
                compress_coeff(c, 11, 0x7ff),
                spec_compress(c.into(), 11)
            );
        }
    }

    #[test]
    fn decompress_d5_matches_fips203_on_every_input() {
        for y in 0u8..32 {
            assert_eq!(decompress_d5(y), spec_decompress(y.into(), 5));
        }
    }

    #[test]
    fn decompress8_d5_writes_eight_coefficients() {
        let mut r = Poly::new();
        let t = [0, 1, 2, 3, 28, 29, 30, 31];
        decompress8_d5(&mut r, 8, t);
        for (k, &y) in t.iter().enumerate() {
            assert_eq!(r.coeffs[8 + k], decompress_d5(y));
        }
        assert!(r.coeffs[..8]
            .iter()
            .chain(&r.coeffs[16..])
            .all(|&c| c == 0));
    }

    #[test]
    fn compress_blocks_match_single_coefficients() {
        let mut coeffs = [0i16; KYBER_N];
        for (i, c) in coeffs.iter_mut().enumerate() {
            *c = (i as i16 * 13) - 1600;
        }
        let four = compress4_d10(&coeffs, 4);
        let eight = compress8_d11(&coeffs, 8);
        for k in 0..4 {
            assert_eq!(
                four[k],
                compress_coeff(coeffs[4 + k], 10, 0x3ff)
            );
        }
        for k in 0..8 {
            assert_eq!(
                eight[k],
                compress_coeff(coeffs[8 + k], 11, 0x7ff)
            );
        }
    }

    #[test]
    fn decompress_coeff_matches_fips203_on_every_input() {
        for d in [10u32, 11] {
            let mask = (1u16 << d) - 1;
            for y in 0..=mask {
                assert_eq!(
                    decompress_coeff(y, d, mask),
                    spec_decompress(y, d)
                );
            }
        }
    }

    #[test]
    fn unpack_inverts_pack_for_every_block_value() {
        for v in 0u16..2048 {
            let t10 = [
                v & 0x3ff,
                (v * 7) & 0x3ff,
                (v * 13) & 0x3ff,
                0x3ff - (v & 0x3ff),
            ];
            // Unpacking leaves high bits set; decompress_coeff masks them.
            assert_eq!(
                unpack4_d10(&pack4_d10(t10), 0).map(|x| x & 0x3ff),
                t10
            );
            let t11: [u16; 8] = core::array::from_fn(|k| {
                (v * (2 * k as u16 + 1) + k as u16) & 0x7ff
            });
            assert_eq!(
                unpack8_d11(&pack8_d11(t11), 0).map(|x| x & 0x7ff),
                t11
            );
        }
    }

    #[test]
    fn unpack_poly_round_trips_through_pack_poly() {
        let mut coeffs = [0i16; KYBER_N];
        for (i, c) in coeffs.iter_mut().enumerate() {
            *c = ((i as i32 * 977) % 3329) as i16;
        }
        let mut buf = [0u8; 352];
        assert_eq!(pack_poly_d10(&mut buf, 0, &coeffs), 320);
        let mut out = [0i16; KYBER_N];
        assert_eq!(unpack_poly_d10(&mut out, &buf, 0), 320);
        for (c, o) in coeffs.iter().zip(out.iter()) {
            assert_eq!(
                *o,
                decompress_coeff(
                    compress_coeff(*c, 10, 0x3ff),
                    10,
                    0x3ff
                )
            );
        }
        assert_eq!(pack_poly_d11(&mut buf, 0, &coeffs), 352);
        assert_eq!(unpack_poly_d11(&mut out, &buf, 0), 352);
        for (c, o) in coeffs.iter().zip(out.iter()) {
            assert_eq!(
                *o,
                decompress_coeff(
                    compress_coeff(*c, 11, 0x7ff),
                    11,
                    0x7ff
                )
            );
        }
    }
}

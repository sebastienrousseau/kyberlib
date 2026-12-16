// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Tests of `compress.rs`: each helper against FIPS 203 on every input.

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
    assert_ne!(u16::from(compress_d1(-2497)), spec_compress(-2497, 1));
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
        assert_eq!(four[k], compress_coeff(coeffs[4 + k], 10, 0x3ff));
    }
    for k in 0..8 {
        assert_eq!(eight[k], compress_coeff(coeffs[8 + k], 11, 0x7ff));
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
            decompress_coeff(compress_coeff(*c, 10, 0x3ff), 10, 0x3ff)
        );
    }
    assert_eq!(pack_poly_d11(&mut buf, 0, &coeffs), 352);
    assert_eq!(unpack_poly_d11(&mut out, &buf, 0), 352);
    for (c, o) in coeffs.iter().zip(out.iter()) {
        assert_eq!(
            *o,
            decompress_coeff(compress_coeff(*c, 11, 0x7ff), 11, 0x7ff)
        );
    }
}

/// What `pack_poly_d{d}` gives for `coeffs`, padded to 352 bytes.
fn packed(coeffs: &[i16; KYBER_N], d: u32) -> [u8; 352] {
    let mut out = [0u8; 352];
    let n = if d == 10 {
        pack_poly_d10(&mut out, 0, coeffs)
    } else {
        pack_poly_d11(&mut out, 0, coeffs)
    };
    assert_eq!(n, 32 * d as usize);
    out
}

/// The same bytes from the scalar `compress_coeff` and the bit packers.
fn packed_scalar(coeffs: &[i16; KYBER_N], d: u32) -> [u8; 352] {
    let mask = (1u16 << d) - 1;
    let t = coeffs.map(|c| compress_coeff(c, d, mask));
    let mut out = [0u8; 352];
    for (j, eight) in t.as_chunks::<8>().0.iter().enumerate() {
        let n = d as usize;
        let bytes = if d == 11 {
            pack8_d11(*eight)
        } else {
            let mut bytes = [0u8; 11];
            let (lo, hi) = eight.split_at(4);
            bytes[..5]
                .copy_from_slice(&pack4_d10(lo.try_into().unwrap()));
            bytes[5..10]
                .copy_from_slice(&pack4_d10(hi.try_into().unwrap()));
            bytes
        };
        out[n * j..n * j + n].copy_from_slice(&bytes[..n]);
    }
    out
}

/// `pack_poly_d10` and `pack_poly_d11` (with the SIMD kernel, where the
/// CPU has one) pack what the scalar `compress_coeff` gives, for every
/// i16 in every lane position.
#[test]
fn packing_matches_scalar_compress_on_every_i16() {
    let step = if cfg!(miri) { 4099 } else { 1 };
    let mut start = i32::from(i16::MIN);
    while start <= i32::from(i16::MAX) {
        let coeffs: [i16; KYBER_N] =
            core::array::from_fn(|k| (start + k as i32 * step) as i16);
        for d in [10, 11] {
            assert_eq!(
                packed(&coeffs, d),
                packed_scalar(&coeffs, d),
                "d = {d}, start = {start}"
            );
        }
        start += KYBER_N as i32 * step;
    }
}

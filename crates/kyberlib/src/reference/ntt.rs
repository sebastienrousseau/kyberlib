#![allow(clippy::needless_range_loop)]

use crate::params::{KYBER_N, KYBER_Q};
use crate::reduce::*;
use crate::reference::poly::{poly_reduce, Poly};

// Code to generate zetas used in the number-theoretic transform:
//
//#define KYBER_ROOT_OF_UNITY 17
//
//static const uint8_t tree[128] = {
//  0, 64, 32, 96, 16, 80, 48, 112, 8, 72, 40, 104, 24, 88, 56, 120,
//  4, 68, 36, 100, 20, 84, 52, 116, 12, 76, 44, 108, 28, 92, 60, 124,
//  2, 66, 34, 98, 18, 82, 50, 114, 10, 74, 42, 106, 26, 90, 58, 122,
//  6, 70, 38, 102, 22, 86, 54, 118, 14, 78, 46, 110, 30, 94, 62, 126,
//  1, 65, 33, 97, 17, 81, 49, 113, 9, 73, 41, 105, 25, 89, 57, 121,
//  5, 69, 37, 101, 21, 85, 53, 117, 13, 77, 45, 109, 29, 93, 61, 125,
//  3, 67, 35, 99, 19, 83, 51, 115, 11, 75, 43, 107, 27, 91, 59, 123,
//  7, 71, 39, 103, 23, 87, 55, 119, 15, 79, 47, 111, 31, 95, 63, 127};
//
//
// static int16_t fqmul(int16_t a, int16_t b) {
//  return montgomery_reduce((int32_t)a*b);
//}
//
// void init_ntt() {
//  unsigned int i;
//  int16_t tmp[128];
//
//  tmp[0] = MONT;
//  for(i = 1; i < 128; ++i)
//    tmp[i] = fqmul(tmp[i-1], MONT*KYBER_ROOT_OF_UNITY % KYBER_Q);
//
//  for(i = 0; i < 128; ++i)
//    zetas[i] = tmp[tree[i]];
//
//  if(zetas[i] > KYBER_Q/2)
//    zetas[i] -= KYBER_Q;
//  if(zetas[i] < -KYBER_Q/2)
//    zetas[i] += KYBER_Q;
//}

pub(crate) const ZETAS: [i16; 128] = [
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

/// High half of the 32-bit product, `(a * b) >> 16`. Written this way,
/// compilers map lanes of it to a 16-bit multiply-high SIMD instruction
/// (`pmulhw` on x86_64, `sqdmulh`-based on AArch64).
#[inline]
fn mulhi(a: i16, b: i16) -> i16 {
    ((a as i32 * b as i32) >> 16) as i16
}

/// Name:  fqmul
///
/// Description: Multiplication followed by Montgomery reduction,
///  `montgomery_reduce(a * b)`, computed as two high halves:
///  with `u = a * b * q^-1 mod 2^16`, the low halves of `a * b` and
///  `u * q` are equal, so `(a * b - u * q) >> 16` is
///  `mulhi(a, b) - mulhi(u, q)` exactly.
///
/// Returns 16-bit integer congruent to a*b*R^{-1} mod q
#[inline]
pub(crate) fn fqmul(a: i16, b: i16) -> i16 {
    let u = a.wrapping_mul(b).wrapping_mul(QINV16);
    mulhi(a, b).wrapping_sub(mulhi(u, KYBER_Q as i16))
}

/// `q^-1 mod 2^16` as a signed 16-bit value (62209 - 65536).
const QINV16: i16 = -3327;

/// Forward butterflies on 8 lanes held in local arrays, which the
/// compiler keeps in one vector register: `(a, b) <- (a + zeta*b,
/// a - zeta*b)`, the product Montgomery-reduced.
#[inline]
fn ntt_lanes(a: &mut [i16; 8], b: &mut [i16; 8], zeta: i16) {
    for i in 0..8 {
        let t = fqmul(zeta, b[i]);
        b[i] = a[i] - t;
        a[i] += t;
    }
}

/// [`ntt_lanes`] on `r[lo..lo + 8]` against `r[hi..hi + 8]`. The bounds
/// are tested in a form that cannot overflow, so the compiler drops the
/// per-lane index checks. `lo` and `hi` are public.
#[inline]
fn ntt_butterfly8(r: &mut [i16; 256], lo: usize, hi: usize, zeta: i16) {
    if lo > 248 || hi > 248 {
        return;
    }
    let mut a = [0i16; 8];
    let mut b = [0i16; 8];
    a.copy_from_slice(&r[lo..lo + 8]);
    b.copy_from_slice(&r[hi..hi + 8]);
    ntt_lanes(&mut a, &mut b, zeta);
    r[lo..lo + 8].copy_from_slice(&a);
    r[hi..hi + 8].copy_from_slice(&b);
}

/// One forward butterfly on `r[lo]` and `r[hi]`.
#[inline]
fn ntt_butterfly1(r: &mut [i16; 256], lo: usize, hi: usize, zeta: i16) {
    if lo > 255 || hi > 255 {
        return;
    }
    let t = fqmul(zeta, r[hi]);
    r[hi] = r[lo] - t;
    r[lo] += t;
}

/// The butterflies of one block, `r[start..start + 2*len]`, with one
/// zeta: 8 lanes at a time when `len` allows it.
fn ntt_block(r: &mut [i16; 256], start: usize, len: usize, zeta: i16) {
    let mut j = 0;
    if len >= 8 {
        while j < len {
            ntt_butterfly8(r, start + j, start + len + j, zeta);
            j += 8;
        }
    } else {
        while j < len {
            ntt_butterfly1(r, start + j, start + len + j, zeta);
            j += 1;
        }
    }
}

/// One layer of the forward NTT with butterfly distance `len`, using
/// `ZETAS[k0..]`.
fn ntt_layer(r: &mut [i16; 256], len: usize, k0: usize) {
    let mut k = k0;
    let mut start = 0;
    while start < 256 {
        ntt_block(r, start, len, ZETAS[k]);
        k += 1;
        start += 2 * len;
    }
}

/// Name:  ntt
///
/// Description: Inplace number-theoretic transform (NTT) in Rq
///  input is in standard order, output is in bitreversed order
///
/// Arguments:   - i16 r[256]: input/output vector of elements of Zq
pub(crate) fn ntt(r: &mut [i16; 256]) {
    #[cfg(feature = "simd")]
    if kyberlib_simd::ntt(r) {
        return;
    }
    ntt_scalar(r);
}

/// [`ntt`] without SIMD: the fallback, and the oracle for the SIMD
/// kernel's tests.
pub(crate) fn ntt_scalar(r: &mut [i16; 256]) {
    ntt_layer(r, 128, 1);
    ntt_layer(r, 64, 2);
    ntt_layer(r, 32, 4);
    ntt_layer(r, 16, 8);
    ntt_layer(r, 8, 16);
    ntt_layer(r, 4, 32);
    ntt_layer(r, 2, 64);
}

/// Inverse butterflies on 8 lanes: `(a, b) <- (a + b, zeta*(b - a))`,
/// the sum Barrett-reduced and the product Montgomery-reduced.
#[inline]
fn invntt_lanes(a: &mut [i16; 8], b: &mut [i16; 8], zeta: i16) {
    for i in 0..8 {
        let t = a[i];
        a[i] = barrett_reduce(t + b[i]);
        b[i] = fqmul(zeta, b[i] - t);
    }
}

/// [`invntt_lanes`] on `r[lo..lo + 8]` against `r[hi..hi + 8]`; see
/// [`ntt_butterfly8`].
#[inline]
fn invntt_butterfly8(
    r: &mut [i16; 256],
    lo: usize,
    hi: usize,
    zeta: i16,
) {
    if lo > 248 || hi > 248 {
        return;
    }
    let mut a = [0i16; 8];
    let mut b = [0i16; 8];
    a.copy_from_slice(&r[lo..lo + 8]);
    b.copy_from_slice(&r[hi..hi + 8]);
    invntt_lanes(&mut a, &mut b, zeta);
    r[lo..lo + 8].copy_from_slice(&a);
    r[hi..hi + 8].copy_from_slice(&b);
}

/// One inverse butterfly on `r[lo]` and `r[hi]`.
#[inline]
fn invntt_butterfly1(
    r: &mut [i16; 256],
    lo: usize,
    hi: usize,
    zeta: i16,
) {
    if lo > 255 || hi > 255 {
        return;
    }
    let t = r[lo];
    r[lo] = barrett_reduce(t + r[hi]);
    r[hi] = fqmul(zeta, r[hi] - t);
}

/// The inverse butterflies of one block; see [`ntt_block`].
fn invntt_block(
    r: &mut [i16; 256],
    start: usize,
    len: usize,
    zeta: i16,
) {
    let mut j = 0;
    if len >= 8 {
        while j < len {
            invntt_butterfly8(r, start + j, start + len + j, zeta);
            j += 8;
        }
    } else {
        while j < len {
            invntt_butterfly1(r, start + j, start + len + j, zeta);
            j += 1;
        }
    }
}

/// One layer of the inverse NTT with butterfly distance `len`, using
/// `ZETAS[..=k0]` downwards.
fn invntt_layer(r: &mut [i16; 256], len: usize, k0: usize) {
    let mut k = k0;
    let mut start = 0;
    while start < 256 {
        invntt_block(r, start, len, ZETAS[k]);
        k -= 1;
        start += 2 * len;
    }
}

/// Name:  invntt_tomont
///
/// Description: Inplace inverse number-theoretic transform in Rq and
///  multiplication by Montgomery factor 2^16.
///  Input is in bitreversed order, output is in standard order
///
/// Arguments:   - i16 r[256]: input/output vector of elements of Zq
pub(crate) fn invntt(r: &mut [i16; 256]) {
    #[cfg(feature = "simd")]
    if kyberlib_simd::invntt(r) {
        return;
    }
    invntt_scalar(r);
}

/// [`invntt`] without SIMD: the fallback, and the oracle for the SIMD
/// kernel's tests.
pub(crate) fn invntt_scalar(r: &mut [i16; 256]) {
    const F: i16 = 1441; // mont^2/128
    invntt_layer(r, 2, 127);
    invntt_layer(r, 4, 63);
    invntt_layer(r, 8, 31);
    invntt_layer(r, 16, 15);
    invntt_layer(r, 32, 7);
    invntt_layer(r, 64, 3);
    invntt_layer(r, 128, 1);
    for j in 0..256 {
        r[j] = fqmul(r[j], F);
    }
}

/// The zeta of each coefficient pair in the NTT domain: pair `2i` uses
/// `ZETAS[64 + i]` and pair `2i + 1` its negation.
pub(crate) const PAIR_ZETAS: [i16; 128] = [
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

/// Name:  basemul_acc_term
///
/// Description: Adds one product `a * b` of two polynomials in the NTT
///  domain to the 32-bit accumulator `acc`, one pair of coefficients
///  per degree-one factor mod `X^2 - zeta`:
///  `acc0 += a0*b0 + a1*(b1*zeta)`, `acc1 += a0*b1 + a1*b0`.
///  [`basemul_acc_finish`] then reduces once. The result is the value
///  of Montgomery-reducing every product, adding, then Barrett-reducing:
///  the same value mod q, and the centred representative is unique.
///
/// Bounds: coefficients of `a` and `b` are at most 4095 in absolute
///  value (12-bit decoded keys) and `b1*zeta` is below q, so one term is
///  below 4095*(4095 + 3328) < 2^25 and four terms below 2^27, far from
///  `i32` overflow.
pub(crate) fn basemul_acc_term(
    acc: &mut [i32; 256],
    a: &[i16; 256],
    b: &[i16; 256],
) {
    for p in 0..128 {
        let (a0, a1) = (a[2 * p] as i32, a[2 * p + 1] as i32);
        let (b0, b1) = (b[2 * p] as i32, b[2 * p + 1]);
        let b1z = fqmul(b1, PAIR_ZETAS[p]) as i32;
        acc[2 * p] += a0 * b0 + a1 * b1z;
        acc[2 * p + 1] += a0 * b1 as i32 + a1 * b0;
    }
}

/// Name:  basemul_acc_finish
///
/// Description: Reduces the accumulator of [`basemul_acc_term`] to the
///  centred representative: one Montgomery and one Barrett reduction
///  per coefficient.
pub(crate) fn basemul_acc_finish(r: &mut [i16; 256], acc: &[i32; 256]) {
    for j in 0..256 {
        r[j] = barrett_reduce(montgomery_reduce(acc[j]));
    }
}

/// Name:  poly_ntt
///
/// Description: Computes negacyclic number-theoretic transform (NTT) of
///  a polynomial in place;
///  inputs assumed to be in normal order, output in bitreversed order
///
/// Arguments:   - Poly r: in/output polynomial
pub(crate) fn poly_ntt(r: &mut Poly) {
    ntt(&mut r.coeffs);
    poly_reduce(r);
}

/// Name:  poly_invntt
///
/// Description: Computes inverse of negacyclic number-theoretic transform (NTT) of
///  a polynomial in place;
///  inputs assumed to be in bitreversed order, output in normal order
///
/// Arguments:   - Poly a: in/output polynomial
pub(crate) fn poly_invntt_tomont(r: &mut Poly) {
    invntt(&mut r.coeffs);
}

/// Name:  poly_basemul_acc
///
/// Description: `r = sum_i a[i] * b[i]` in the NTT domain over the
///  first `min(a.len(), b.len())` terms, reduced to the centred
///  representative (see [`basemul_acc_term`]).
///
/// Arguments:   - poly *r:   output polynomial
///  - const poly *a: first factors
///  - const poly *b: second factors
pub(crate) fn poly_basemul_acc(r: &mut Poly, a: &[Poly], b: &[Poly]) {
    #[cfg(feature = "simd")]
    if kyberlib_simd::basemul_acc(
        &mut r.coeffs,
        a.iter().zip(b).map(|(x, y)| (&x.coeffs, &y.coeffs)),
    ) {
        return;
    }
    poly_basemul_acc_scalar(r, a, b);
}

/// [`poly_basemul_acc`] without SIMD: the fallback, and the oracle for
/// the SIMD kernel's tests.
pub(crate) fn poly_basemul_acc_scalar(
    r: &mut Poly,
    a: &[Poly],
    b: &[Poly],
) {
    let mut acc = [0i32; KYBER_N];
    let mut i = 0;
    while i < a.len() && i < b.len() {
        basemul_acc_term(&mut acc, &a[i].coeffs, &b[i].coeffs);
        i += 1;
    }
    basemul_acc_finish(&mut r.coeffs, &acc);
}

#[cfg(test)]
#[path = "ntt_tests.rs"]
mod tests;

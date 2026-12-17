// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Sampling for the parameter-generic IND-CPA code: the matrix Â by
//! rejection from SHAKE128 (FIPS 203 Algorithm 7) and noise by CBD from
//! SHAKE256 (Algorithms 8 and 13-14). With the `simd` feature and AVX2,
//! [`super::batch`] does both four XOF calls at a time; the scalar code
//! here is the fallback and the reference the tests compare it with.

use super::poly::{
    poly_getnoise_eta1_generic, poly_getnoise_eta2_generic, Poly,
};
use crate::params::{KYBER_N, KYBER_Q};
use crate::symmetric::{
    xof_absorb, xof_squeezeblocks, XofState, XOF_BLOCKBYTES,
};

/// Generic port of [`gen_matrix`].
///
/// `a` is a flat slice of `P::K * P::K` polynomials laid out
/// row-major: `a[i * P::K + j]` is the (i,j)-th entry of the matrix
/// (or its transpose if `transposed`).
#[allow(dead_code)]
pub(crate) fn gen_matrix_generic<P: crate::paramsets::MlKemParams>(
    a: &mut [Poly],
    seed: &[u8],
    transposed: bool,
) {
    debug_assert_eq!(a.len(), P::K * P::K);

    #[cfg(all(feature = "simd", not(feature = "90s")))]
    if kyberlib_simd::has_keccak_x4() {
        super::batch::gen_matrix::<P>(a, seed, transposed);
        return;
    }
    gen_matrix_scalar::<P>(a, seed, transposed);
}

/// [`gen_matrix_generic`] one XOF at a time.
pub(super) fn gen_matrix_scalar<P: crate::paramsets::MlKemParams>(
    a: &mut [Poly],
    seed: &[u8],
    transposed: bool,
) {
    let mut buf = [0u8; GEN_MATRIX_BUF];
    let mut state = XofState::new();

    for i in 0..P::K {
        for j in 0..P::K {
            if transposed {
                xof_absorb(&mut state, seed, i as u8, j as u8);
            } else {
                xof_absorb(&mut state, seed, j as u8, i as u8);
            }
            xof_squeezeblocks(&mut buf, GEN_MATRIX_NBLOCKS, &mut state);
            fill_entry(&mut a[i * P::K + j], &mut buf, &mut state);
        }
    }
}

/// XOF blocks squeezed up front for one matrix entry: enough for 256
/// coefficients with overwhelming probability.
// kyberslash-guard: safe — compile-time const expression sizes buf.
pub(super) const GEN_MATRIX_NBLOCKS: usize =
    (12 * KYBER_N / 8 * (1 << 12) / KYBER_Q + XOF_BLOCKBYTES)
        / XOF_BLOCKBYTES;

/// Buffer for one matrix entry: the first blocks, plus two bytes for
/// carrying a split 3-byte group over to the next block.
pub(super) const GEN_MATRIX_BUF: usize =
    GEN_MATRIX_NBLOCKS * XOF_BLOCKBYTES + 2;

/// Sample one matrix entry by rejection from `buf`, which holds the
/// first [`GEN_MATRIX_NBLOCKS`] blocks of its XOF; squeeze more from
/// `state` in the rare case they are not enough.
pub(super) fn fill_entry(
    r: &mut Poly,
    buf: &mut [u8; GEN_MATRIX_BUF],
    state: &mut XofState,
) {
    // Two spare slots: candidates are stored before they are checked.
    let mut out = [0i16; KYBER_N + 2];
    let mut buflen = GEN_MATRIX_NBLOCKS * XOF_BLOCKBYTES;
    let (mut ctr, mut used) = rej_append(&mut out, 0, buf, buflen);
    while ctr < KYBER_N {
        // Short of 256, every whole 3-byte group was used: carry the
        // rest (`buflen % 3` bytes, found without dividing) over.
        let off = buflen - used;
        for k in 0..off {
            buf[k] = buf[used + k];
        }
        xof_squeezeblocks(&mut buf[off..], 1, state);
        buflen = off + XOF_BLOCKBYTES;
        (ctr, used) = rej_append(&mut out, ctr, buf, buflen);
    }
    r.coeffs.copy_from_slice(&out[..KYBER_N]);
}

/// Append to `out[ctr..]` the 12-bit values in `buf[..buflen]` that are
/// below q, in order, until there are [`KYBER_N`]; returns the new count
/// (at most `KYBER_N`) and the number of bytes used. As `rej_uniform`
/// (FIPS 203 Algorithm 7), but each candidate is stored and the count
/// advanced by whether it is kept, so the loop does not branch on the
/// data: about one candidate in five is rejected, too often for a
/// branch predictor.
fn rej_append(
    out: &mut [i16; KYBER_N + 2],
    ctr: usize,
    buf: &[u8],
    buflen: usize,
) -> (usize, usize) {
    let (ctr, pos) = simd_prefix(out, ctr, &buf[..buflen]);
    let (mut ctr, used) = scalar_append(out, ctr, &buf[pos..buflen]);
    // A value kept after the 256th lands in a spare slot; drop it.
    if ctr > KYBER_N {
        ctr = KYBER_N;
    }
    (ctr, pos + used)
}

/// [`rej_append`]'s scalar loop, over all of `buf`; the count it
/// returns may be one over [`KYBER_N`].
fn scalar_append(
    out: &mut [i16; KYBER_N + 2],
    mut ctr: usize,
    buf: &[u8],
) -> (usize, usize) {
    let mut pos = 0;
    while ctr < KYBER_N && pos + 3 <= buf.len() {
        let (v0, v1) = decode12(buf[pos], buf[pos + 1], buf[pos + 2]);
        ctr = keep(out, ctr, v0);
        ctr = keep(out, ctr, v1);
        pos += 3;
    }
    (ctr, pos)
}

/// The part of [`rej_append`] that kyberlib-simd's kernel does, where
/// the CPU has one: whole 24-byte steps while 16 more values fit.
#[cfg(feature = "simd")]
fn simd_prefix(
    out: &mut [i16; KYBER_N + 2],
    ctr: usize,
    buf: &[u8],
) -> (usize, usize) {
    out.first_chunk_mut::<KYBER_N>()
        .and_then(|o| kyberlib_simd::rej_uniform(o, ctr, buf))
        .unwrap_or((ctr, 0))
}

/// Without the `simd` feature, no prefix: the scalar loop does it all.
#[cfg(not(feature = "simd"))]
const fn simd_prefix(
    _out: &mut [i16; KYBER_N + 2],
    ctr: usize,
    _buf: &[u8],
) -> (usize, usize) {
    (ctr, 0)
}

/// The two 12-bit values packed in three bytes, low first.
fn decode12(b0: u8, b1: u8, b2: u8) -> (u16, u16) {
    let lo = u16::from(b0) | (u16::from(b1 & 0x0F) << 8);
    let hi = u16::from(b1 >> 4) | (u16::from(b2) << 4);
    (lo, hi)
}

/// Store `v` at `out[ctr]` and return the count, advanced if `v < q`.
fn keep(out: &mut [i16; KYBER_N + 2], ctr: usize, v: u16) -> usize {
    out[ctr] = v as i16;
    if v < KYBER_Q as u16 {
        ctr + 1
    } else {
        ctr
    }
}

/// Noise polynomials `out[i]` = CBD_η(PRF(seed, nonce + i)), with η
/// = `P::ETA1` if `eta1`, else `P::ETA2` (FIPS 203 Algorithms 13-14).
pub(super) fn noise_vec<P: crate::paramsets::MlKemParams>(
    out: &mut [Poly],
    seed: &[u8],
    nonce: u8,
    eta1: bool,
) {
    #[cfg(all(feature = "simd", not(feature = "90s")))]
    if kyberlib_simd::has_keccak_x4() {
        super::batch::getnoise::<P>(out, seed, nonce, eta1);
        return;
    }
    noise_scalar::<P>(out, seed, nonce, eta1);
}

/// [`noise_vec`] one PRF call at a time.
pub(super) fn noise_scalar<P: crate::paramsets::MlKemParams>(
    out: &mut [Poly],
    seed: &[u8],
    nonce: u8,
    eta1: bool,
) {
    // A while loop: Aeneas's Lean library does not model
    // `iter_mut().enumerate()`.
    let mut i = 0;
    while i < out.len() {
        let n = nonce + i as u8;
        if eta1 {
            poly_getnoise_eta1_generic::<P>(&mut out[i], seed, n);
        } else {
            poly_getnoise_eta2_generic::<P>(&mut out[i], seed, n);
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference::indcpa::rej_uniform;

    fn next(s: &mut u64) -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }

    /// A buffer whose bytes are 0xFF (pushing values to rejection) with
    /// probability `bias`/8.
    fn buffer(s: &mut u64, bias: u64) -> [u8; 504] {
        let mut buf = [0u8; 504];
        for b in &mut buf {
            let x = next(s);
            *b = if x % 8 < bias { 0xFF } else { (x >> 8) as u8 };
        }
        buf
    }

    /// The same values, in the same order, and the same count as the
    /// reference, from any starting count: from empty, partway (as in
    /// the continuation), and with the count reaching 256 on either
    /// value of a pair.
    #[test]
    fn rej_append_matches_rej_uniform() {
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        for trial in 0..3000 {
            let buf = buffer(&mut s, (trial % 8) as u64);
            let start = (next(&mut s) % 300) as usize % (KYBER_N + 1);
            let len = [504, 168, 3, 0][trial % 4];
            let mut expected = [0i16; KYBER_N];
            let n = rej_uniform(
                &mut expected[start..],
                KYBER_N - start,
                &buf,
                len,
            );
            let mut out = [0i16; KYBER_N + 2];
            let (ctr, used) = rej_append(&mut out, start, &buf, len);
            assert_eq!(ctr, start + n, "trial {trial}");
            if ctr < KYBER_N {
                assert_eq!(used, len - len % 3, "trial {trial}");
            }
            assert_eq!(out[start..ctr], expected[start..ctr]);
        }
    }
}

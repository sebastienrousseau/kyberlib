// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Sampling for the parameter-generic IND-CPA code: the matrix Â by
//! rejection from SHAKE128 (FIPS 203 Algorithm 7) and noise by CBD from
//! SHAKE256 (Algorithms 8 and 13-14). With the `simd` feature and AVX2,
//! [`super::batch`] does both four XOF calls at a time; the scalar code
//! here is the fallback and the reference the tests compare it with.

use super::indcpa::rej_uniform;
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
    if kyberlib_simd::avx2() {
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
    let mut buflen = GEN_MATRIX_NBLOCKS * XOF_BLOCKBYTES;
    let mut ctr = rej_uniform(&mut r.coeffs, KYBER_N, buf, buflen);
    while ctr < KYBER_N {
        let off = buflen % 3;
        for k in 0..off {
            buf[k] = buf[buflen - off + k];
        }
        xof_squeezeblocks(&mut buf[off..], 1, state);
        buflen = off + XOF_BLOCKBYTES;
        ctr += rej_uniform(
            &mut r.coeffs[ctr..],
            KYBER_N - ctr,
            buf,
            buflen,
        );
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
    if kyberlib_simd::avx2() {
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
    for (i, p) in out.iter_mut().enumerate() {
        let n = nonce + i as u8;
        if eta1 {
            poly_getnoise_eta1_generic::<P>(p, seed, n);
        } else {
            poly_getnoise_eta2_generic::<P>(p, seed, n);
        }
    }
}

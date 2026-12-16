// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The batched SHAKE code against the scalar code it replaces. On a
//! machine with AVX2 this compares the SIMD permutation with the scalar
//! one; without AVX2 both sides are scalar.

use super::*;
use crate::reference::sample::{gen_matrix_scalar, noise_scalar};
use crate::symmetric::{xof_absorb, xof_squeezeblocks, XofState};
use crate::{MlKem1024, MlKem512, MlKem768};

fn next(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

fn seed32(s: &mut u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    for chunk in out.as_chunks_mut::<8>().0 {
        chunk.copy_from_slice(&next(s).to_le_bytes());
    }
    out
}

/// The first `live` states are permuted as the scalar code would, for
/// every `live`; the others are permuted or left as they were.
#[test]
fn permute4_matches_four_scalar_permutations() {
    let mut s = 0x0123_4567_89ab_cdefu64;
    for trial in 0..500 {
        let live = 1 + trial % 4;
        let mut l = [[0u64; 4]; 25];
        for lane in &mut l {
            for v in lane.iter_mut() {
                *v = next(&mut s);
            }
        }
        let (before, mut expected) = (l, l);
        permute4_scalar(&mut expected);
        permute4(&mut l, live);
        for j in 0..4 {
            let got: Vec<u64> = l.iter().map(|lane| lane[j]).collect();
            let want: Vec<u64> =
                expected.iter().map(|lane| lane[j]).collect();
            let kept: Vec<u64> =
                before.iter().map(|lane| lane[j]).collect();
            assert!(
                got == want || (j >= live && got == kept),
                "trial {trial}, live {live}, state {j}"
            );
        }
    }
}

/// After the first blocks, each of the four states is where a scalar
/// XOF would be: `fill_entry` continues from it when a matrix entry
/// needs more bytes.
#[test]
fn squeezed_states_match_the_scalar_xof() {
    let mut s = 7u64;
    let seed = seed32(&mut s);
    let mut msgs = [[0u8; KYBER_SYM_BYTES + 2]; 4];
    for (j, m) in msgs.iter_mut().enumerate() {
        m[..KYBER_SYM_BYTES].copy_from_slice(&seed);
        m[KYBER_SYM_BYTES] = j as u8;
        m[KYBER_SYM_BYTES + 1] = 3 - j as u8;
    }
    let mut l = absorb4(&msgs, SHAKE128_RATE);
    let mut bufs = [[0u8; GEN_MATRIX_BUF]; 4];
    squeeze4(&mut l, &mut bufs, GEN_MATRIX_NBLOCKS, SHAKE128_RATE, 4);
    for (j, buf) in bufs.iter().enumerate() {
        let mut st = XofState::new();
        xof_absorb(&mut st, &seed, j as u8, 3 - j as u8);
        let mut expected = [0u8; GEN_MATRIX_BUF];
        xof_squeezeblocks(&mut expected, GEN_MATRIX_NBLOCKS, &mut st);
        assert_eq!(buf, &expected, "state {j}");
        assert_eq!(state(&l, j), st.s, "state {j}");
    }
}

fn matrices_agree<P: MlKemParams>(seed: &[u8; 32], transposed: bool) {
    let n = P::K * P::K;
    let mut batched = [Poly::new(); 16];
    let mut scalar = [Poly::new(); 16];
    gen_matrix::<P>(&mut batched[..n], seed, transposed);
    gen_matrix_scalar::<P>(&mut scalar[..n], seed, transposed);
    for (b, s) in batched.iter().zip(&scalar) {
        assert_eq!(b.coeffs, s.coeffs, "k={} t={transposed}", P::K);
    }
}

#[test]
fn gen_matrix_matches_the_scalar_code() {
    let mut s = 11u64;
    for _ in 0..50 {
        let seed = seed32(&mut s);
        for transposed in [false, true] {
            matrices_agree::<MlKem512>(&seed, transposed);
            matrices_agree::<MlKem768>(&seed, transposed);
            matrices_agree::<MlKem1024>(&seed, transposed);
        }
    }
}

fn noise_agrees<P: MlKemParams>(seed: &[u8; 32], nonce: u8, n: usize) {
    for eta1 in [true, false] {
        let mut batched = [Poly::new(); 9];
        let mut scalar = [Poly::new(); 9];
        getnoise::<P>(&mut batched[..n], seed, nonce, eta1);
        noise_scalar::<P>(&mut scalar[..n], seed, nonce, eta1);
        for (b, s) in batched.iter().zip(&scalar) {
            assert_eq!(b.coeffs, s.coeffs, "k={} n={n}", P::K);
        }
    }
}

/// Every batch length from 1 to 9 (partial and full groups of four),
/// both widths, and every parameter set.
#[test]
fn getnoise_matches_the_scalar_code() {
    let mut s = 13u64;
    for n in 1..=9 {
        let seed = seed32(&mut s);
        let nonce = (next(&mut s) % 8) as u8;
        noise_agrees::<MlKem512>(&seed, nonce, n);
        noise_agrees::<MlKem768>(&seed, nonce, n);
        noise_agrees::<MlKem1024>(&seed, nonce, n);
    }
}

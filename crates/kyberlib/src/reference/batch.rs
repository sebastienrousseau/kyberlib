// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Four SHAKE instances in step, for the `simd` feature: the matrix
//! entries and noise polynomials are independent, so four of them share
//! each Keccak permutation through `kyberlib_simd::keccak_f1600_x4`.
//!
//! Only used when kyberlib-simd has a kernel (AVX2 or AVX-512);
//! otherwise the scalar code in `sample` runs, and it is what builds
//! without `simd` (and the Lean extraction) see. The tests compare the
//! two byte for byte.
//!
//! Secret data (the noise seed) only flows through the permutation,
//! byte copies and the CBD samplers: no branch or index depends on it.
//! Rejection sampling for the matrix branches on the public seed only.

use super::cbd::{poly_cbd_eta1_generic, poly_cbd_eta2_generic};
use super::fips202::{
    keccakf1600_statepermute, SHAKE128_RATE, SHAKE256_RATE,
};
use super::poly::Poly;
use super::sample::{fill_entry, GEN_MATRIX_BUF, GEN_MATRIX_NBLOCKS};
use crate::params::KYBER_SYM_BYTES;
use crate::paramsets::MlKemParams;
use crate::symmetric::KeccakState;

/// Four Keccak states, interleaved: `l[i][j]` is lane `i` of state `j`.
type Lanes = [[u64; 4]; 25];

/// SHAKE256 blocks for one noise polynomial: η·64 bytes, η ≤ 3.
const NOISE_NBLOCKS_MAX: usize = 2;

/// Keccak-f\[1600\] on the first `live` of the four states; the others
/// are permuted or left as they were (their output is unused).
fn permute4(l: &mut Lanes, live: usize) {
    if kyberlib_simd::keccak_f1600_x4_live(l, live) {
        return;
    }
    permute4_scalar(l);
}

/// The same, one state at a time: the fallback, and the tests' oracle.
pub(super) fn permute4_scalar(l: &mut Lanes) {
    for j in 0..4 {
        let mut s = state(l, j);
        keccakf1600_statepermute(&mut s);
        for (lane, v) in l.iter_mut().zip(s) {
            lane[j] = v;
        }
    }
}

/// State `j` of four.
fn state(l: &Lanes, j: usize) -> [u64; 25] {
    let mut s = [0u64; 25];
    for (v, lane) in s.iter_mut().zip(l) {
        *v = lane[j];
    }
    s
}

/// Absorb four messages shorter than `rate` and pad them for SHAKE
/// (domain bits `1111`, FIPS 202 §6.2), a 64-bit word at a time.
fn absorb4<const N: usize>(msgs: &[[u8; N]; 4], rate: usize) -> Lanes {
    debug_assert!(N < rate);
    let mut l = [[0u64; 4]; 25];
    for (j, m) in msgs.iter().enumerate() {
        let (words, tail) = m.as_chunks::<8>();
        for (lane, w) in l.iter_mut().zip(words) {
            lane[j] = u64::from_le_bytes(*w);
        }
        // The last partial word, then the padding's first byte.
        let mut last = [0u8; 8];
        last[..tail.len()].copy_from_slice(tail);
        last[tail.len()] = 0x1F;
        l[words.len()][j] = u64::from_le_bytes(last);
        l[(rate - 1) / 8][j] ^= 1 << 63;
    }
    l
}

/// Squeeze `nblocks` full blocks from each of the four states; only the
/// first `live` outputs are meaningful.
fn squeeze4<const M: usize>(
    l: &mut Lanes,
    out: &mut [[u8; M]; 4],
    nblocks: usize,
    rate: usize,
    live: usize,
) {
    debug_assert!(nblocks * rate <= M);
    for b in 0..nblocks {
        permute4(l, live);
        for (j, o) in out.iter_mut().enumerate() {
            let block = &mut o[b * rate..(b + 1) * rate];
            for (bytes, lane) in
                block.as_chunks_mut::<8>().0.iter_mut().zip(&*l)
            {
                bytes.copy_from_slice(&lane[j].to_le_bytes());
            }
        }
    }
}

/// The XOF indices `(x, y)` of each matrix entry, row-major, found
/// without dividing.
fn coordinates<P: MlKemParams>(transposed: bool) -> [(u8, u8); 16] {
    let mut xy = [(0u8, 0u8); 16];
    let mut e = 0;
    for row in 0..P::K as u8 {
        for col in 0..P::K as u8 {
            xy[e] = if transposed { (row, col) } else { (col, row) };
            e += 1;
        }
    }
    xy
}

/// [`super::sample::gen_matrix_generic`], four entries at a time.
pub(crate) fn gen_matrix<P: MlKemParams>(
    a: &mut [Poly],
    seed: &[u8],
    transposed: bool,
) {
    let n = P::K * P::K;
    let xy = coordinates::<P>(transposed);
    for first in (0..n).step_by(4) {
        let mut msgs = [[0u8; KYBER_SYM_BYTES + 2]; 4];
        for (j, m) in msgs.iter_mut().enumerate() {
            // Past the end, repeat the last entry; its output is unused.
            let (x, y) = xy[(first + j).min(n - 1)];
            m[..KYBER_SYM_BYTES].copy_from_slice(seed);
            m[KYBER_SYM_BYTES] = x;
            m[KYBER_SYM_BYTES + 1] = y;
        }
        let mut l = absorb4(&msgs, SHAKE128_RATE);
        let mut bufs = [[0u8; GEN_MATRIX_BUF]; 4];
        squeeze4(
            &mut l,
            &mut bufs,
            GEN_MATRIX_NBLOCKS,
            SHAKE128_RATE,
            n - first,
        );
        for (j, buf) in bufs.iter_mut().enumerate().take(n - first) {
            let mut st = KeccakState::new();
            st.s = state(&l, j);
            st.pos = SHAKE128_RATE;
            fill_entry(&mut a[first + j], buf, &mut st);
        }
    }
}

/// Noise polynomials `out[i]` = CBD_η(PRF(seed, nonce + i)), four PRF
/// calls at a time; η is `P::ETA1` if `eta1`, else `P::ETA2`.
pub(crate) fn getnoise<P: MlKemParams>(
    out: &mut [Poly],
    seed: &[u8],
    nonce: u8,
    eta1: bool,
) {
    let eta = if eta1 { P::ETA1 } else { P::ETA2 };
    let len = eta * 64;
    // η ≤ 3, so one or two blocks; no division on the secret path.
    let nblocks = if len > SHAKE256_RATE { 2 } else { 1 };
    for (g, polys) in out.chunks_mut(4).enumerate() {
        let mut msgs = [[0u8; KYBER_SYM_BYTES + 1]; 4];
        for (j, m) in msgs.iter_mut().enumerate() {
            m[..KYBER_SYM_BYTES].copy_from_slice(seed);
            m[KYBER_SYM_BYTES] = nonce.wrapping_add((4 * g + j) as u8);
        }
        let mut l = absorb4(&msgs, SHAKE256_RATE);
        let mut bufs = [[0u8; NOISE_NBLOCKS_MAX * SHAKE256_RATE]; 4];
        squeeze4(
            &mut l,
            &mut bufs,
            nblocks,
            SHAKE256_RATE,
            polys.len(),
        );
        // By index: zipping with the 272-byte buffers would divide a
        // pointer difference by 272, which the KyberSlash check flags.
        for (j, p) in polys.iter_mut().enumerate() {
            let buf = &bufs[j];
            if eta1 {
                poly_cbd_eta1_generic::<P>(p, &buf[..len]);
            } else {
                poly_cbd_eta2_generic::<P>(p, &buf[..len]);
            }
        }
    }
}

#[cfg(test)]
#[path = "batch_tests.rs"]
mod tests;

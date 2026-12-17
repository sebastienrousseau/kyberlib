// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unit tests for `ntt.rs`: the vectorisable NTT, inverse NTT and
//! lazy-reduction basemul against the implementations they replaced,
//! which must agree exactly. A child module of `ntt`, so private items
//! stay reachable.

#![allow(clippy::needless_range_loop)]

use super::*;
use crate::reduce::{barrett_reduce, montgomery_reduce};

// The implementations before the vectorisable rewrite, kept as the
// oracle: the new code must match them exactly.
fn fqmul_ref(a: i16, b: i16) -> i16 {
    montgomery_reduce(a as i32 * b as i32)
}

fn ntt_ref(r: &mut [i16]) {
    let mut j;
    let mut k = 1usize;
    let mut len = 128;
    let (mut t, mut zeta);

    while len >= 2 {
        let mut start = 0;
        while start < 256 {
            zeta = ZETAS[k];
            k += 1;
            j = start;
            while j < (start + len) {
                t = fqmul_ref(zeta, r[j + len]);
                r[j + len] = r[j] - t;
                r[j] += t;
                j += 1;
            }
            start = j + len;
        }
        len >>= 1;
    }
}

fn invntt_ref(r: &mut [i16]) {
    let mut j;
    let mut k = 127usize;
    let mut len = 2;
    let (mut t, mut zeta);
    const F: i16 = 1441; // mont^2/128
    while len <= 128 {
        let mut start = 0;
        while start < 256 {
            zeta = ZETAS[k];
            k -= 1;
            j = start;
            while j < (start + len) {
                t = r[j];
                r[j] = barrett_reduce(t + r[j + len]);
                r[j + len] -= t;
                r[j + len] = fqmul_ref(zeta, r[j + len]);
                j += 1
            }
            start = j + len;
        }
        len <<= 1;
    }

    times_f_ref(r, F);
}

fn times_f_ref(r: &mut [i16], f: i16) {
    for j in 0..256 {
        r[j] = fqmul_ref(r[j], f);
    }
}

fn basemul_ref(r: &mut [i16], a: &[i16], b: &[i16], zeta: i16) {
    r[0] = fqmul_ref(a[1], b[1]);
    r[0] = fqmul_ref(r[0], zeta);
    r[0] += fqmul_ref(a[0], b[0]);
    r[1] = fqmul_ref(a[0], b[1]);
    r[1] += fqmul_ref(a[1], b[0]);
}

fn poly_basemul_ref(
    t: &mut [i16; 256],
    a: &[i16; 256],
    b: &[i16; 256],
) {
    for i in 0..64 {
        let z = ZETAS[64 + i];
        basemul_ref(&mut t[4 * i..], &a[4 * i..], &b[4 * i..], z);
        basemul_ref(
            &mut t[4 * i + 2..],
            &a[4 * i + 2..],
            &b[4 * i + 2..],
            -z,
        );
    }
}

fn basemul_acc_ref(
    r: &mut [i16; 256],
    a: &[[i16; 256]],
    b: &[[i16; 256]],
) {
    let mut t = [0i16; 256];
    *r = [0; 256];
    for k in 0..a.len() {
        poly_basemul_ref(&mut t, &a[k], &b[k]);
        for j in 0..256 {
            r[j] += t[j];
        }
    }
    for j in 0..256 {
        r[j] = barrett_reduce(r[j]);
    }
}

/// Under Miri, which interprets every instruction, run a thinned
/// sample (as tests/test_cctv.rs does); natively, the full set.
const fn scaled(native: usize, miri: usize) -> usize {
    if cfg!(miri) {
        miri
    } else {
        native
    }
}

fn next(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

#[test]
fn fqmul_matches_montgomery_reduce() {
    for a in (i16::MIN..=i16::MAX).step_by(scaled(7, 4099)) {
        for b in (i16::MIN..=i16::MAX).step_by(scaled(13, 4111)) {
            assert_eq!(fqmul(a, b), fqmul_ref(a, b), "a={a} b={b}");
        }
    }
    for a in (i16::MIN..=i16::MAX).step_by(scaled(1, 997)) {
        for &z in ZETAS.iter().chain(PAIR_ZETAS.iter()) {
            assert_eq!(fqmul(z, a), fqmul_ref(z, a));
            assert_eq!(fqmul(a, z), fqmul_ref(a, z));
        }
        assert_eq!(fqmul(a, 1441), fqmul_ref(a, 1441));
    }
}

#[test]
fn pair_zetas_follow_zetas() {
    for i in 0..64 {
        assert_eq!(PAIR_ZETAS[2 * i], ZETAS[64 + i]);
        assert_eq!(PAIR_ZETAS[2 * i + 1], -ZETAS[64 + i]);
    }
}

#[test]
fn ntt_and_invntt_match_the_reference() {
    let mut s = 0x9e37_79b9_7f4a_7c15u64;
    for trial in 0..scaled(5000, 4) {
        let mut a = [0i16; 256];
        let lim = if trial % 2 == 0 { 3329 } else { 4096 };
        for x in a.iter_mut() {
            *x = (next(&mut s) % lim) as i16 - (lim / 2) as i16;
        }
        let (mut x, mut y) = (a, a);
        ntt_ref(&mut x);
        ntt_scalar(&mut y);
        assert_eq!(x, y, "ntt, trial {trial}");
        let (mut x, mut y) = (a, a);
        invntt_ref(&mut x);
        invntt_scalar(&mut y);
        assert_eq!(x, y, "invntt, trial {trial}");
    }
}

/// The dispatching `ntt` and `invntt` (the SIMD kernels, where the CPU
/// has them) give the scalar code's values, including on inputs at the
/// edge of the scalar code's range.
#[test]
fn ntt_and_invntt_match_the_scalar_code() {
    let mut s = 0x2545_f491_4f6c_dd1du64;
    for trial in 0..scaled(5000, 4) {
        let mut a = [0i16; 256];
        let lim = [3329, 4096, 6658][trial % 3];
        for x in a.iter_mut() {
            *x = (next(&mut s) % lim) as i16 - (lim / 2) as i16;
        }
        let (mut x, mut y) = (a, a);
        ntt_scalar(&mut x);
        ntt(&mut y);
        assert_eq!(x, y, "ntt, trial {trial}");
        let (mut x, mut y) = (a, a);
        invntt_scalar(&mut x);
        invntt(&mut y);
        assert_eq!(x, y, "invntt, trial {trial}");
    }
}

/// Up to four factor pairs; only the first `k` are used.
type Factors = ([[i16; 256]; 4], [[i16; 256]; 4]);

/// The extreme case: every `a` at +-4095, every `b` at +-1664.
fn extreme_inputs(k: usize) -> Factors {
    let mut a = [[4095i16; 256]; 4];
    let mut b = [[1664i16; 256]; 4];
    for p in 0..k {
        for j in (0..256).step_by(3) {
            a[p][j] = -4095;
        }
        for j in (1..256).step_by(2) {
            b[p][j] = -1664;
        }
    }
    (a, b)
}

/// `k` factor pairs: `a` as decoded (below q, or 12-bit up to 4095
/// on odd trials), `b` as a reduced NTT output; every third trial is
/// the extreme case.
fn basemul_inputs(k: usize, trial: usize, s: &mut u64) -> Factors {
    if trial.is_multiple_of(3) {
        return extreme_inputs(k);
    }
    let lim = if trial.is_multiple_of(2) { 3329 } else { 4096 };
    let mut a = [[0i16; 256]; 4];
    let mut b = [[0i16; 256]; 4];
    for p in 0..k {
        for j in 0..256 {
            a[p][j] = (next(s) % lim) as i16;
            b[p][j] = (next(s) % 3329) as i16 - 1664;
        }
    }
    (a, b)
}

fn basemul_acc_new(a: &[[i16; 256]], b: &[[i16; 256]]) -> [i16; 256] {
    let mut acc = [0i32; 256];
    for p in 0..a.len() {
        basemul_acc_term(&mut acc, &a[p], &b[p]);
    }
    let mut r = [0i16; 256];
    basemul_acc_finish(&mut r, &acc);
    r
}

#[test]
fn basemul_acc_matches_the_reference() {
    let mut s = 0x1234_5678_9abc_def1u64;
    for k in 1..=4usize {
        for trial in 0..scaled(3000, 3) {
            let (a, b) = basemul_inputs(k, trial, &mut s);
            let mut x = [0i16; 256];
            basemul_acc_ref(&mut x, &a, &b);
            assert_eq!(
                x,
                basemul_acc_new(&a, &b),
                "k={k} trial={trial}"
            );
        }
    }
}

/// The dispatching `poly_basemul_acc` (the SIMD kernel, where the CPU
/// has it) gives the scalar code's values for every rank, on random
/// and extreme factors.
#[test]
fn poly_basemul_acc_matches_the_scalar_code() {
    use crate::reference::poly::Poly;
    let mut s = 0x1234_5678_9abc_def0u64;
    for k in 1..=4 {
        for trial in 0..scaled(500, 2) {
            let (fa, fb) = if trial == 0 {
                extreme_inputs(k)
            } else {
                basemul_inputs(k, trial, &mut s)
            };
            let mut a = [Poly::new(); 4];
            let mut b = [Poly::new(); 4];
            for i in 0..k {
                a[i].coeffs = fa[i];
                b[i].coeffs = fb[i];
            }
            let (mut x, mut y) = (Poly::new(), Poly::new());
            poly_basemul_acc_scalar(&mut x, &a[..k], &b[..k]);
            poly_basemul_acc(&mut y, &a[..k], &b[..k]);
            assert_eq!(x.coeffs, y.coeffs, "k={k} trial={trial}");
        }
    }
}

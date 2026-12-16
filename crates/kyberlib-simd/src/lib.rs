// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! SIMD kernels for [kyberlib](https://docs.rs/kyberlib).
//!
//! kyberlib itself is `#![forbid(unsafe_code)]`. Running vector code
//! chosen at run time needs `unsafe` in Rust, so it lives here, behind
//! a safe API. Every function either does its work and returns `true`,
//! or does nothing and returns `false` (no AVX2, or not x86_64); the
//! caller then runs its own scalar code. kyberlib's tests check that
//! both give the same bytes.
//!
//! Rules for the `unsafe` here:
//! - a `#[target_feature]` function is only called after detection
//!   returned `true` for every feature it enables;
//! - memory is only touched through references to fixed-size arrays,
//!   with unaligned loads and stores;
//! - no branch or memory index depends on secret data.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

#[cfg(feature = "std")]
extern crate std;

#[cfg(target_arch = "x86_64")]
mod x86_64;

/// Whether [`keccak_f1600_x4`] has a SIMD kernel here (AVX-512VL or
/// AVX2 on x86_64): detected at run time with the `std` feature,
/// otherwise only when the build targets it.
#[must_use]
pub fn has_keccak_x4() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::detect::avx2() || x86_64::detect::avx512()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Keccak-f\[1600\] on four independent states at once, interleaved:
/// `lanes[i][j]` is lane `i` of state `j`.
///
/// Returns `false`, leaving the states untouched, when no SIMD kernel
/// can run; the caller then permutes them one by one.
pub fn keccak_f1600_x4(lanes: &mut [[u64; 4]; 25]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if x86_64::detect::avx512() {
            // SAFETY: `avx512()` returned true, so the CPU and OS
            // support AVX-512F and AVX-512VL (and with them AVX2).
            unsafe { x86_64::keccak512::f1600_x4(lanes) };
            return true;
        }
        if x86_64::detect::avx2() {
            // SAFETY: `avx2()` returned true, so the CPU and OS
            // support the AVX2 instructions this function is compiled
            // for.
            unsafe { x86_64::keccak::f1600_x4(lanes) };
            return true;
        }
    }
    let _ = lanes;
    false
}

/// kyberlib's forward NTT (FIPS 203 Algorithm 9), in place, with the
/// same values in the same order. Returns `false`, leaving `r` as it
/// was, when no SIMD kernel can run.
pub fn ntt(r: &mut [i16; 256]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if x86_64::detect::avx2() {
            // SAFETY: `avx2()` returned true.
            unsafe { x86_64::ntt::ntt(r) };
            return true;
        }
    }
    let _ = r;
    false
}

/// kyberlib's inverse NTT (FIPS 203 Algorithm 10, times the Montgomery
/// factor `mont^2 / 128`), in place, with the same values. Returns
/// `false`, leaving `r` as it was, when no SIMD kernel can run.
pub fn invntt(r: &mut [i16; 256]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if x86_64::detect::avx2() {
            // SAFETY: `avx2()` returned true.
            unsafe { x86_64::ntt::invntt(r) };
            return true;
        }
    }
    let _ = r;
    false
}

/// kyberlib's `poly_basemul_acc`: `r` is the sum of the products `a * b`
/// of the pairs in `terms`, in the NTT domain, reduced to the centred
/// representative, with the same values as the scalar code. Returns
/// `false`, leaving `r` as it was, when no SIMD kernel can run.
pub fn basemul_acc<'a, I>(r: &mut [i16; 256], terms: I) -> bool
where
    I: Iterator<Item = (&'a [i16; 256], &'a [i16; 256])> + Clone,
{
    #[cfg(target_arch = "x86_64")]
    {
        if x86_64::detect::avx2() {
            // SAFETY: `avx2()` returned true.
            unsafe { x86_64::basemul::basemul_acc(r, terms) };
            return true;
        }
    }
    let _ = (r, terms);
    false
}

/// Keccak-f\[1600\] on one state, where a SIMD kernel beats scalar
/// code: with AVX-512VL, the state runs in one lane of the four-state
/// kernel. Returns `false`, leaving `state` as it was, otherwise (the
/// AVX2 four-state kernel is slower than scalar code for one state).
pub fn keccak_f1600(state: &mut [u64; 25]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if x86_64::detect::avx512() {
            let mut lanes = [[0u64; 4]; 25];
            for (lane, &v) in lanes.iter_mut().zip(state.iter()) {
                lane[0] = v;
            }
            // SAFETY: `avx512()` returned true.
            unsafe { x86_64::keccak512::f1600_x4(&mut lanes) };
            for (v, lane) in state.iter_mut().zip(&lanes) {
                *v = lane[0];
            }
            return true;
        }
    }
    let _ = state;
    false
}

/// Rejection sampling for the public matrix (FIPS 203 Algorithm 7):
/// append to `out[ctr..]` the 12-bit values of `buf` below q, in order,
/// for as many whole 24-byte steps as fit while 16 more values fit in
/// `out`. Returns the new count and the bytes used, for the caller's
/// scalar code to finish from; `None` when no SIMD kernel can run.
#[must_use]
pub fn rej_uniform(
    out: &mut [i16; 256],
    ctr: usize,
    buf: &[u8],
) -> Option<(usize, usize)> {
    #[cfg(target_arch = "x86_64")]
    {
        // A count past the end leaves nothing to append.
        if ctr <= 256 && x86_64::detect::avx2() {
            // SAFETY: `avx2()` returned true.
            return Some(unsafe {
                x86_64::rej::rej_uniform(out, ctr, buf)
            });
        }
    }
    let _ = (out, ctr, buf);
    None
}

/// The centred binomial distribution with eta = 2 (FIPS 203
/// Algorithm 8): `r[i]` from nibble `i` of `buf`, low nibble first.
/// Constant time: the input is secret noise. Returns `false`, leaving
/// `r` as it was, when no SIMD kernel can run.
pub fn cbd2(r: &mut [i16; 256], buf: &[u8; 128]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if x86_64::detect::avx2() {
            // SAFETY: `avx2()` returned true.
            unsafe { x86_64::cbd::cbd2(r, buf) };
            return true;
        }
    }
    let _ = (r, buf);
    false
}

/// FIPS 203 `Compress_d` for d = 10 or 11, as kyberlib's scalar
/// `compress_coeff` computes it for every i16: `out[i]` from
/// `coeffs[i]`. Constant time (the re-encryption in decapsulation
/// compresses secret-derived values). Returns `false`, leaving `out` as
/// it was, for another `d` or when no SIMD kernel can run.
pub fn compress(
    coeffs: &[i16; 256],
    d: u32,
    out: &mut [u16; 256],
) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if (d == 10 || d == 11) && x86_64::detect::avx2() {
            // SAFETY: `avx2()` returned true.
            unsafe { x86_64::compress::compress(coeffs, d, out) };
            return true;
        }
    }
    let _ = (coeffs, d, out);
    false
}

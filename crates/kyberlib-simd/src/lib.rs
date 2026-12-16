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
//! - a `#[target_feature(enable = "avx2")]` function is only called
//!   after [`avx2`] returned `true`;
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

/// Whether the AVX2 kernels can run on this CPU and operating system:
/// detected at run time with the `std` feature, otherwise only when the
/// build targets AVX2.
#[must_use]
pub fn avx2() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::detect::avx2()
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

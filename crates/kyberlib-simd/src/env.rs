// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The `KYBERLIB_SIMD` override, shared by every architecture.

/// The highest kernel level the environment allows: `KYBERLIB_SIMD=off`
/// (or `scalar`) allows none; `avx2` allows AVX2 but not AVX-512 on
/// x86_64, and NEON but not the FEAT_SHA3 Keccak on aarch64; anything
/// else, or no variable, allows all. Read once. It can only turn
/// kernels off, never on: for tests of every path on one machine (CI)
/// and as an operational kill switch.
#[cfg(feature = "std")]
pub(crate) fn allowed() -> u8 {
    static LEVEL: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *LEVEL.get_or_init(|| {
        match std::env::var("KYBERLIB_SIMD").as_deref() {
            Ok("off" | "scalar") => 0,
            Ok("avx2") => 1,
            _ => 2,
        }
    })
}

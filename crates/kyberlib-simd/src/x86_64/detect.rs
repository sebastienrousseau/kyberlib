// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! AVX2 and AVX-512 detection. With `std`, the standard library asks the CPU and
//! the operating system at run time (and caches the answer). Without
//! it, AVX2 is used only when the build targets it, e.g. with
//! `-C target-feature=+avx2` or `-C target-cpu=native`.

/// The highest kernel level the environment allows: `KYBERLIB_SIMD=off`
/// (or `scalar`) allows none, `avx2` allows AVX2 but not AVX-512, and
/// anything else, or no variable, allows all. Read once. It can only
/// turn kernels off, never on: for tests of every path on one machine
/// (CI) and as an operational kill switch.
#[cfg(feature = "std")]
fn allowed() -> u8 {
    static LEVEL: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *LEVEL.get_or_init(|| {
        match std::env::var("KYBERLIB_SIMD").as_deref() {
            Ok("off" | "scalar") => 0,
            Ok("avx2") => 1,
            _ => 2,
        }
    })
}

/// Whether AVX2 can run here.
#[cfg(feature = "std")]
pub(crate) fn avx2() -> bool {
    allowed() >= 1 && std::is_x86_feature_detected!("avx2")
}

/// Whether AVX2 can run here.
#[cfg(not(feature = "std"))]
pub(crate) const fn avx2() -> bool {
    cfg!(target_feature = "avx2")
}

/// Whether AVX-512F and AVX-512VL, and AVX2, can run here. The kernels
/// that use AVX-512 are compiled for AVX2 too, and a hypervisor may
/// report AVX-512 with AVX2 masked, so AVX2 is checked as well.
#[cfg(feature = "std")]
pub(crate) fn avx512() -> bool {
    allowed() >= 2
        && std::is_x86_feature_detected!("avx2")
        && std::is_x86_feature_detected!("avx512f")
        && std::is_x86_feature_detected!("avx512vl")
}

/// Whether AVX-512F and AVX-512VL, and AVX2, can run here.
#[cfg(not(feature = "std"))]
pub(crate) const fn avx512() -> bool {
    cfg!(all(
        target_feature = "avx2",
        target_feature = "avx512f",
        target_feature = "avx512vl"
    ))
}

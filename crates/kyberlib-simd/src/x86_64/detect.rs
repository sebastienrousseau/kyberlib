// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! AVX2 detection. With `std`, the standard library asks the CPU and
//! the operating system at run time (and caches the answer). Without
//! it, AVX2 is used only when the build targets it, e.g. with
//! `-C target-feature=+avx2` or `-C target-cpu=native`.

/// Whether AVX2 can run here.
#[cfg(feature = "std")]
pub(crate) fn avx2() -> bool {
    std::is_x86_feature_detected!("avx2")
}

/// Whether AVX2 can run here.
#[cfg(not(feature = "std"))]
pub(crate) const fn avx2() -> bool {
    cfg!(target_feature = "avx2")
}

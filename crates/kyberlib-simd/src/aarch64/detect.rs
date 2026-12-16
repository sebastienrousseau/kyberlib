// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! NEON and FEAT_SHA3 detection. NEON is part of every aarch64 target
//! kyberlib supports with an FPU, so it is a build-time question. SHA3
//! (EOR3, RAX1, XAR, BCAX) is optional before Armv8.4: with `std` the
//! standard library asks the CPU at run time (and caches the answer);
//! without it, SHA3 is used only when the build targets it. Apple
//! targets always do.

#[cfg(feature = "std")]
use crate::env::allowed;

/// Whether the NEON kernels can run here.
#[cfg(feature = "std")]
pub(crate) fn neon() -> bool {
    cfg!(target_feature = "neon") && allowed() >= 1
}

/// Whether the NEON kernels can run here.
#[cfg(not(feature = "std"))]
pub(crate) const fn neon() -> bool {
    cfg!(target_feature = "neon")
}

/// Whether NEON and the FEAT_SHA3 instructions can run here, and
/// `KYBERLIB_SIMD` allows every kernel (`avx2` stops at NEON, as it
/// stops at AVX2 on x86_64).
#[cfg(feature = "std")]
pub(crate) fn sha3() -> bool {
    neon()
        && allowed() >= 2
        && std::arch::is_aarch64_feature_detected!("sha3")
}

/// Whether NEON and the FEAT_SHA3 instructions can run here.
#[cfg(not(feature = "std"))]
pub(crate) const fn sha3() -> bool {
    neon() && cfg!(target_feature = "sha3")
}

// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! aarch64 kernels: NEON, and the FEAT_SHA3 instructions for Keccak.

pub(crate) mod arith;
pub(crate) mod basemul;
pub(crate) mod cbd;
pub(crate) mod compress;
pub(crate) mod detect;
pub(crate) mod keccak;
pub(crate) mod ntt;
pub(crate) mod rej;

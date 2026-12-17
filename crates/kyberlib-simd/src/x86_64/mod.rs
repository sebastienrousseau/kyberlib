// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! x86_64 kernels.

pub(crate) mod arith;
pub(crate) mod basemul;
pub(crate) mod cbd;
pub(crate) mod compress;
pub(crate) mod detect;
pub(crate) mod keccak;
pub(crate) mod keccak512;
pub(crate) mod ntt;
pub(crate) mod rej;

#[cfg(test)]
mod tests {
    use super::{detect, keccak, keccak512};

    /// The AVX2 and AVX-512 kernels agree, so a machine with both
    /// checks the one kyberlib's tests do not reach through dispatch.
    #[test]
    fn avx2_and_avx512_kernels_agree() {
        if !(detect::avx2() && detect::avx512()) {
            return;
        }
        let mut x = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..1000 {
            let mut a = [[0u64; 4]; 25];
            for v in a.iter_mut().flatten() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *v = x;
            }
            let mut b = a;
            // SAFETY: both features were detected above.
            unsafe {
                keccak::f1600_x4(&mut a);
                keccak512::f1600_x4(&mut b);
            }
            assert_eq!(a, b);
        }
    }
}

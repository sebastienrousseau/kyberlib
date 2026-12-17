// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The expanded matrix Âᵀ and the decoded vector t̂ of an encapsulation
//! key, computed once when a typed key is made, as RustCrypto's
//! `ml-kem` does with its default `alloc` feature. Encapsulation, and
//! the re-encryption in decapsulation, then skip FIPS 203 Algorithm 14
//! lines 2 to 8 (decode t̂, sample Â). Both are functions of the public
//! key bytes, so the cache holds no secret.
//!
//! With the `key-cache` feature off, or with the `fips` backend (which
//! does its own encryption), [`Prepared`] is empty and [`Prepared::view`]
//! returns `None`: the callers then expand the key on every call.

use super::poly::Poly;
use crate::paramsets::MlKemParams;

/// Âᵀ (row-major, `k·k` polynomials) then t̂ (`k`), so `N = k·k + k`,
/// and whether the key passed the FIPS 203 §7.2 modulus check.
#[derive(Clone, Copy)]
pub(crate) struct Prepared<const N: usize> {
    #[cfg(all(feature = "key-cache", not(feature = "fips")))]
    polys: [Poly; N],
    #[cfg(all(feature = "key-cache", not(feature = "fips")))]
    reduced: bool,
}

/// What encryption reads from a [`Prepared`] key.
pub(crate) struct View<'a> {
    /// Âᵀ, row-major.
    pub(crate) at: &'a [Poly],
    /// t̂.
    pub(crate) t: &'a [Poly],
    /// Whether the key passed the FIPS 203 §7.2 modulus check.
    pub(crate) reduced: bool,
}

/// Every cache is a function of its key's bytes, which the key types
/// compare: two keys with equal bytes have equal caches.
impl<const N: usize> PartialEq for Prepared<N> {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl<const N: usize> Eq for Prepared<N> {}

impl<const N: usize> Prepared<N> {
    /// An empty cache, to be filled by [`Self::fill`] or keygen.
    pub(crate) fn empty() -> Self {
        Self {
            #[cfg(all(feature = "key-cache", not(feature = "fips")))]
            polys: [Poly::new(); N],
            #[cfg(all(feature = "key-cache", not(feature = "fips")))]
            reduced: false,
        }
    }

    /// The cache of the encapsulation key `ek`: Âᵀ sampled from its
    /// seed rho, and t̂ decoded.
    pub(crate) fn new<P: MlKemParams>(ek: &[u8]) -> Self {
        let mut p = Self::empty();
        p.fill::<P>(ek, false);
        p
    }

    /// Where key generation writes Âᵀ, so that the cache need not
    /// sample it again; empty when there is no cache.
    pub(crate) fn matrix_slot<P: MlKemParams>(
        &mut self,
    ) -> &mut [Poly] {
        #[cfg(all(feature = "key-cache", not(feature = "fips")))]
        {
            &mut self.polys[..P::K * P::K]
        }
        #[cfg(not(all(feature = "key-cache", not(feature = "fips"))))]
        {
            let _ = (self, P::K);
            &mut []
        }
    }

    /// Decode t̂ and run the modulus check from `ek`; unless
    /// `have_matrix` (key generation wrote it), also sample Âᵀ. Key
    /// generation's `ek` passes the check by construction (`poly_tobytes`
    /// encodes Barrett-reduced coefficients as values in `0..q`), so with
    /// `have_matrix` the check is not run.
    pub(crate) fn fill<P: MlKemParams>(
        &mut self,
        ek: &[u8],
        have_matrix: bool,
    ) {
        #[cfg(all(feature = "key-cache", not(feature = "fips")))]
        {
            use super::polyvec::{
                polyvec_bytes_len, polyvec_frombytes_generic,
            };
            debug_assert_eq!(N, P::K * P::K + P::K);
            let len = polyvec_bytes_len::<P>();
            let (at, t) = self.polys.split_at_mut(P::K * P::K);
            if !have_matrix {
                super::sample::gen_matrix_generic::<P>(
                    at,
                    &ek[len..len + 32],
                    true,
                );
            }
            polyvec_frombytes_generic::<P>(t, &ek[..len]);
            self.reduced = have_matrix
                || crate::input_check::coefficients_reduced(&ek[..len]);
        }
        #[cfg(not(all(feature = "key-cache", not(feature = "fips"))))]
        let _ = (self, ek, have_matrix, P::K);
    }

    /// The cache, for encryption; `None` when there is none.
    pub(crate) fn view<P: MlKemParams>(&self) -> Option<View<'_>> {
        #[cfg(all(feature = "key-cache", not(feature = "fips")))]
        {
            let (at, t) = self.polys.split_at(P::K * P::K);
            Some(View {
                at,
                t,
                reduced: self.reduced,
            })
        }
        #[cfg(not(all(feature = "key-cache", not(feature = "fips"))))]
        {
            let _ = (self, P::K);
            None
        }
    }
}

#[cfg(all(test, feature = "key-cache", not(feature = "fips")))]
#[path = "prepared_tests.rs"]
mod tests;

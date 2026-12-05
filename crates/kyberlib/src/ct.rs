// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Constant-time equality for secret types (WP-K14).
//!
//! Hidden from the docs: this exists so that `kyberlib` and its
//! satellite crates compare secret bytes through the barrier-checked
//! `reference::verify::verify`, never through a derived `==`
//! that may stop at the first differing byte. `scripts/ct-asm-check.sh`
//! fails when a secret type derives or hand-writes `PartialEq`.

/// `true` when `a` and `b` hold the same bytes.
///
/// Runs in time that depends only on the lengths, which are public:
/// unequal lengths return `false` at once; equal lengths are compared
/// in full with no data-dependent branch.
#[must_use]
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && crate::reference::verify::verify(a, b, a.len()) == 0
}

/// Implement `PartialEq` and `Eq` for a secret type through [`ct_eq`].
///
/// `ct_partial_eq!(T)` compares a newtype's `.0`;
/// `ct_partial_eq!(T { a, b })` compares the named fields and combines
/// the results without short-circuiting.
#[macro_export]
#[doc(hidden)]
macro_rules! ct_partial_eq {
    ($t:ty) => {
        impl ::core::cmp::PartialEq for $t {
            fn eq(&self, other: &Self) -> bool {
                $crate::ct::ct_eq(&self.0[..], &other.0[..])
            }
        }
        impl ::core::cmp::Eq for $t {}
    };
    ($t:ty { $($f:ident),+ $(,)? }) => {
        impl ::core::cmp::PartialEq for $t {
            fn eq(&self, other: &Self) -> bool {
                let mut eq = true;
                $(eq &= $crate::ct::ct_eq(&self.$f[..], &other.$f[..]);)+
                eq
            }
        }
        impl ::core::cmp::Eq for $t {}
    };
}

// The hazmat key-exchange states hold the session secret and ephemeral
// keys. Implemented here rather than in `hazmat/kex.rs`, which is at its
// file-length ceiling in `complexity-baseline.json`.
#[cfg(feature = "hazmat")]
ct_partial_eq!(crate::hazmat::kex::Uake {
    shared_secret,
    send_a,
    send_b,
    temp_key,
    eska,
});
#[cfg(feature = "hazmat")]
ct_partial_eq!(crate::hazmat::kex::Ake {
    shared_secret,
    send_a,
    send_b,
    temp_key,
    eska,
});

#[cfg(test)]
mod tests {
    use super::ct_eq;

    #[test]
    fn equal_and_unequal_slices() {
        assert!(ct_eq(&[1, 2, 3], &[1, 2, 3]));
        assert!(!ct_eq(&[1, 2, 3], &[1, 2, 4]));
        assert!(!ct_eq(&[9, 2, 3], &[1, 2, 3]));
        assert!(!ct_eq(&[1, 2], &[1, 2, 3]));
        assert!(ct_eq(&[], &[]));
    }
}

pub(crate) mod aes256ctr;
#[cfg(all(feature = "simd", not(feature = "90s")))]
pub(crate) mod batch;
pub(crate) mod cbd;
pub(crate) mod compress;
pub(crate) mod fips202;
pub(crate) mod ntt;
pub(crate) mod permute;
pub(crate) mod poly;
pub(crate) mod polyvec;
pub(crate) mod prepared;
pub(crate) mod reduce;
pub(crate) mod sample;
pub(crate) mod verify;

#[cfg(not(feature = "hazmat"))]
pub(crate) mod indcpa;

/// IND-CPA primitive layer beneath the CCA-secure KEM. Exposed only with
/// the `hazmat` feature; using this surface directly bypasses the
/// Fujisaki–Okamoto transform and is unsafe for production use.
#[cfg(feature = "hazmat")]
pub mod indcpa;

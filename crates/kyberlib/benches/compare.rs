// Copyright © 2024-2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Same-machine comparison with RustCrypto's `ml-kem`, for the white
//! paper's performance table (`make paper-bench`).
//!
//! Both libraries draw randomness from the same `rand` 0.8 `ThreadRng`:
//! `ml-kem` (rand_core 0.10) reaches it through [`SharedRng`], so the
//! RNG costs the same on both sides. Both use their default features, so
//! both keep the expanded matrix in the key (`ml-kem`'s `alloc`,
//! kyberlib's `key-cache`), and on x86_64 and aarch64 both select SIMD
//! code at run time. Keys are made outside the timed calls.
//!
//! ```sh
//! cargo bench -p kyberlib --bench compare
//! ```

use criterion::{criterion_group, criterion_main, Criterion};
use kyberlib::{KemCore, MlKem1024, MlKem512, MlKem768};
use ml_kem::kem::common::rand_core::{
    Infallible, TryCryptoRng, TryRng,
};
use ml_kem::{Decapsulate, Encapsulate, Kem};
use rand::rngs::ThreadRng;
use rand::{thread_rng, RngCore};
use std::hint::black_box;

/// `rand` 0.8's `ThreadRng` behind the rand_core 0.10 traits `ml-kem`
/// takes. `ThreadRng` is a CSPRNG (ChaCha12 seeded by the OS).
struct SharedRng(ThreadRng);

impl TryRng for SharedRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.0.next_u32())
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.0.next_u64())
    }
    fn try_fill_bytes(
        &mut self,
        dst: &mut [u8],
    ) -> Result<(), Infallible> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}

impl TryCryptoRng for SharedRng {}

macro_rules! compare_set {
    ($fn_name:ident, $ours:ty, $theirs:ty, $set:literal) => {
        fn $fn_name(c: &mut Criterion) {
            {
                let mut rng = thread_rng();
                let mut group = c.benchmark_group(concat!(
                    "compare/",
                    $set,
                    "/kyberlib"
                ));
                group.bench_function("keygen", |b| {
                    b.iter(|| {
                        black_box(<$ours>::generate(black_box(
                            &mut rng,
                        )))
                    })
                });
                let (dk, ek) =
                    <$ours>::generate(&mut rng).expect("keygen");
                group.bench_function("encaps", |b| {
                    b.iter(|| {
                        black_box(ek.encapsulate(black_box(&mut rng)))
                    })
                });
                let (ct, _) = ek.encapsulate(&mut rng).expect("encap");
                group.bench_function("decaps", |b| {
                    b.iter(|| black_box(dk.decapsulate(black_box(&ct))))
                });
                group.finish();
            }
            {
                let mut rng = SharedRng(thread_rng());
                let mut group = c.benchmark_group(concat!(
                    "compare/", $set, "/ml-kem"
                ));
                group.bench_function("keygen", |b| {
                    b.iter(|| {
                        black_box(<$theirs>::generate_keypair_from_rng(
                            black_box(&mut rng),
                        ))
                    })
                });
                let (dk, ek) =
                    <$theirs>::generate_keypair_from_rng(&mut rng);
                group.bench_function("encaps", |b| {
                    b.iter(|| {
                        black_box(
                            ek.encapsulate_with_rng(black_box(
                                &mut rng,
                            )),
                        )
                    })
                });
                let (ct, _) = ek.encapsulate_with_rng(&mut rng);
                group.bench_function("decaps", |b| {
                    b.iter(|| black_box(dk.decapsulate(black_box(&ct))))
                });
                group.finish();
            }
        }
    };
}

compare_set!(compare_512, MlKem512, ml_kem::MlKem512, "ML-KEM-512");
compare_set!(compare_768, MlKem768, ml_kem::MlKem768, "ML-KEM-768");
compare_set!(compare_1024, MlKem1024, ml_kem::MlKem1024, "ML-KEM-1024");

criterion_group!(benches, compare_512, compare_768, compare_1024);
criterion_main!(benches);

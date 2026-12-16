# ADR 0011 — SIMD kernels live in kyberlib-simd

* **Status:** Accepted (v0.0.26)
* **Date of decision:** 2026-12-16
* **Authors:** sebastienrousseau
* **Tracking issue:** none; recorded from PR #297

## Context

ADR 0009 removed the broken AVX2 backend and left SIMD speed to the
libcrux backend (#171), which is deferred. Meanwhile ml-kem 0.3.8, the
RustCrypto implementation, gained AVX2 and AVX-512 Keccak (keccak 0.2.3),
batched sampling and AVX2 Montgomery arithmetic. On a Zen 5 core
(pinned), kyberlib's scalar code was 1.2 to 1.3 times slower than
ml-kem with only its Keccak SIMD turned off, and further behind with it
on. The release goal is to be as fast or faster.

`crates/kyberlib` must keep `#![forbid(unsafe_code)]` (AGENTS.md), and
SIMD intrinsics need `unsafe`: they are `#[target_feature]` functions,
callable safely only where the CPU has the feature.

## Decision

- A new workspace crate, `kyberlib-simd`, holds all of kyberlib's
  `unsafe` code. Its API is safe: each kernel checks the CPU (with
  `std`, by runtime detection; without it, by the compile-time target
  features) and returns `false` or `None` when it cannot run, and the
  caller runs its scalar code.
- Kernels: Keccak-f[1600] on four states (AVX-512VL, else AVX2) and on
  one state (AVX-512VL); NTT, inverse NTT and basemul (AVX2); matrix
  rejection sampling (AVX2); the eta = 2 binomial sampler (AVX2);
  `Compress_10` and `Compress_11` (AVX2, constant time).
- On aarch64: Keccak-f[1600] on two states at once with FEAT_SHA3,
  for the four-state batches and single states; NEON NTT, inverse NTT,
  basemul, matrix rejection sampling, the eta = 2 and eta = 3 binomial
  samplers and `Compress_10` and `Compress_11`. `KYBERLIB_SIMD=avx2`
  keeps the NEON kernels and turns off the FEAT_SHA3 Keccak.
- `KYBERLIB_SIMD=off` (or `scalar`) and `KYBERLIB_SIMD=avx2`, read
  once with `std`, cap the kernels used at run time. They only turn
  kernels off: CI runs the tests at each level on one machine, and an
  operator can fall back to the scalar code without a rebuild.
- kyberlib's `simd` feature, on by default, calls them, and generates
  the matrix and samples noise four XOF calls at a time. Turning it off
  gives a build without kyberlib-simd; the Lean extraction is built
  that way.
- Each kernel gives the scalar code's exact output, and kyberlib's
  tests compare them on random and extreme inputs. Kernels on secret
  data use only lane-wise arithmetic; the CT Valgrind check runs the
  AVX2 kernels at every optimisation level. (Valgrind has no AVX-512,
  so the AVX-512 Keccak, which has no data-dependent branch or address
  by construction, is not run there.)

## Consequences

- `#![forbid(unsafe_code)]` still holds for `crates/kyberlib` in every
  build. The default build now depends on a crate with `unsafe` code,
  as it already did through the standard library and `zeroize`.
- The Lean theorems are about the `simd`-off build. That the kernels
  match the scalar code is tested, not proved.
- kyberlib is faster than ml-kem 0.3.8 at every operation of every
  parameter set on the pinned Zen 5 core (see the CHANGELOG).
- `Cargo.lock` gains one first-party entry; third-party dependencies
  are unchanged.
- The aarch64 kernels (added after this decision, under the same
  rules) make kyberlib faster than ml-kem 0.3.8 on an Apple M1 Pro at
  every operation but ML-KEM-512 key generation, where the two are
  level (ratios 0.81 to 1.00, `docs/BENCHMARKS.md`). The CT Valgrind check runs only on
  x86_64, so the aarch64 kernels on secret data rest on their
  construction (lane-wise arithmetic, no table lookup) and on dudect
  runs on the M1.
- A separate `key-cache` feature (on by default, off under `fips`)
  keeps Âᵀ and t̂ in each typed key, sampled once at key generation or
  import, as RustCrypto's `ml-kem` does with `alloc`. Encapsulation
  and the decapsulation re-encryption then skip the matrix expansion.
  It costs `(k² + k) × 512` bytes per key (6, 12 or 20 KiB) and moves
  the expansion to `from_bytes`; keys stay `Copy` and comparisons
  still use only the bytes. Off, keys are the encoded bytes only.

## Alternatives considered

- **Wait for libcrux (#171).** Deferred until 2027-03-01 at the
  earliest; it would also add a large third-party dependency.
- **Depend on the `keccak` crate's SIMD backends.** A new third-party
  dependency, and it covers only Keccak, not the NTT or sampling.
- **Lift `forbid(unsafe_code)` behind a feature.** Rejected in ADR 0009:
  the guarantee would no longer be unconditional.

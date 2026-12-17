<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Architecture

`kyberlib` is a Rust workspace implementing FIPS 203 ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism) with strict separation between the pure-Rust safe core and optional protocol or target bindings.

## Workspace crates

| Crate | Purpose | Safety posture |
| --- | --- | --- |
| `crates/kyberlib` | Core FIPS 203 ML-KEM-512, -768, -1024 (`KemCore`, `MlKem512`, `MlKem768`, `MlKem1024`) | `#![forbid(unsafe_code)]`, `no_std` + `alloc` |
| `crates/kyberlib-simd` | AVX2 and AVX-512 kernels on x86_64, NEON and FEAT_SHA3 kernels on aarch64 (Keccak, NTT, basemul, sampling, compression), used by `kyberlib`'s default `simd` feature | All of kyberlib's `unsafe` code, behind a safe API that declines without the CPU features ([ADR 0011](adr/0011-kyberlib-simd.md)) |
| `crates/kyberlib-hybrid` | Hybrid classical + post-quantum KEMs (e.g. X25519MLKEM768) | Safe Rust over `kyberlib` + audited ECC crates |
| `crates/kyberlib-pkcs8` | PKCS#8 / SubjectPublicKeyInfo DER encoding and decoding | Safe Rust, length-validated parsing |
| `crates/kyberlib-wasm` | `wasm-bindgen` JS/TS bindings for `wasm32-unknown-unknown` | `cdylib` + `rlib` wrapper |
| `crates/atty-compat` | Local `atty` replacement using `std::io::IsTerminal` | Eliminates `RUSTSEC-2021-0145` in dev deps |
| `crates/xtask` | Workspace automation CLI (`cargo xtask`) | Dev-only (`publish = false`) |

## Key invariants

- **Constant-time arithmetic**: Division and modulo by `KYBER_Q` are forbidden in hot paths without explicit audit annotations, enforced by `scripts/kyberslash-guard.sh` (see [ADR 0003](adr/0003-kyberslash-audit.md)).
- **Forward-compatible public types**: Public structs and enums carry `#[non_exhaustive]` where required, enforced by `scripts/non-exhaustive-guard.sh`.
- **Safe core**: `crates/kyberlib` uses `#![forbid(unsafe_code)]`; the legacy AVX2 C/assembly backend was removed per [ADR 0009](adr/0009-remove-avx2-backend.md), and SIMD kernels live in `crates/kyberlib-simd` per [ADR 0011](adr/0011-kyberlib-simd.md).

## Detailed documentation

- Core crate architecture: [docs/kyberlib/architecture.md](kyberlib/architecture.md)
- Hybrid KEM architecture: [docs/kyberlib-hybrid/architecture.md](kyberlib-hybrid/architecture.md)
- PKCS#8 architecture: [docs/kyberlib-pkcs8/architecture.md](kyberlib-pkcs8/architecture.md)
- WASM architecture: [docs/kyberlib-wasm/architecture.md](kyberlib-wasm/architecture.md)
- Architecture Decision Records: [docs/adr/](adr/)

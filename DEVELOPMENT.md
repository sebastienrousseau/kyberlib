<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Development

This is the single developer entry point for `kyberlib`: toolchain setup, local reproduction of every CI gate, test layout, and release verification.

## Prerequisites

- **Rust toolchain**: `stable` (pinned in [`rust-toolchain.toml`](rust-toolchain.toml)), minimum supported version **1.89** (`Cargo.toml` `rust-version = "1.89"`).
- **Optional tools** used by specific `Makefile` targets:
  - `cargo-deny` (`cargo install cargo-deny --locked`)
  - `cargo-vet` (`cargo install cargo-vet --locked`)
  - `cargo-machete` (`cargo install cargo-machete --locked`)
  - `cargo-llvm-cov` (`cargo install cargo-llvm-cov --locked`)
  - `cargo-cyclonedx` (`cargo install cargo-cyclonedx --locked`)
  - `cargo-fuzz` + `nightly` (`cargo install cargo-fuzz --locked`)
  - `miri` (`rustup +nightly component add miri`)
  - `reuse` (`pipx install reuse`)
  - `vhs` (for regenerating `.github/demo.gif` from `.github/demo.tape`)

## Running the local CI gate

Run the full local gate before pushing:

```bash
make ci
```

`make ci` runs `fmt-check`, `clippy`, `doc`, `test`, `deny`, `machete`, `kyberslash-guard`, `non-exhaustive-guard`, and `reuse`.

Additional checks in CI and `Makefile`:

- `make acvp` — runs all 240 NIST ACVP ML-KEM-512/768/1024 test vectors (keyGen, encapsulation, decapsulation and the FIPS 203 §7 key checks)
- `make vet` — verifies dependency audits against `supply-chain/`
- `make msrv` — checks `kyberlib` against Rust 1.89
- `make no-std` — checks `#![no_std]` + `alloc` build
- `make miri` — runs the focused Miri UB check subset
- `make coverage` — runs `cargo-llvm-cov` (CI gate >= 80%)
- `make fuzz-smoke` — 10-second smoke fuzz against `fuzz_decap`
- `make examples` — builds and runs workspace examples
- `make check-docs` — validates README structure, version carriers, and PR template sync

## Repository layout

- `crates/kyberlib` — safe core (`#![forbid(unsafe_code)]`), FIPS 203 ML-KEM-512/768/1024
- `crates/kyberlib-hybrid` — hybrid X25519MLKEM768 / P256 / P384 KEMs
- `crates/kyberlib-pkcs8` — PKCS#8 / SPKI DER key encoding
- `crates/kyberlib-wasm` — `wasm-bindgen` WebAssembly bindings
- `crates/atty-compat` — MSRV-compatible `atty` shim for `dudect-bencher`
- `crates/xtask` — internal developer task runner (`cargo xtask`)
- `fuzz/` — `cargo-fuzz` targets (`fuzz_ct_parse`, `fuzz_decap`, `fuzz_pk_parse`, `fuzz_roundtrip`)
- `docs/` — architecture, ADRs, policies, audits, and per-crate manuals
- `scripts/` — CI guards and verification scripts
- `supply-chain/` — `cargo-vet` audits, config, and dependency baseline

## Release model

`kyberlib` follows `0.0.x` incremental SemVer (`0.0.18` -> `0.0.19`). Work for the next release lives on `feat/v<next-version>`. Releases are tag-triggered (`v<VERSION>`) via [`.github/workflows/release.yml`](.github/workflows/release.yml) and support `workflow_dispatch` with `dry_run: true`. See [docs/VERIFYING.md](docs/VERIFYING.md) for artifact verification.

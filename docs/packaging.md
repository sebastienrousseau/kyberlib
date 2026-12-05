<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Packaging Guide

This document is addressed to distribution maintainers and downstream packagers of `kyberlib`.

## Crate structure and targets

`kyberlib` is a pure-Rust library workspace (`Cargo.toml`). It does not ship a standalone CLI binary; `GNUmakefile`, manpages, and shell completions are not applicable.

Publishable crates:

- `crates/kyberlib` — core FIPS 203 ML-KEM library (`no_std` + `alloc`)
- `crates/kyberlib-wasm` — `wasm-bindgen` bindings

## License grant

Dual-licensed under `Apache-2.0 OR MIT`:

- [`LICENSE-APACHE`](../LICENSE-APACHE) / [`LICENSES/Apache-2.0.txt`](../LICENSES/Apache-2.0.txt)
- [`LICENSE-MIT`](../LICENSE-MIT) / [`LICENSES/MIT.txt`](../LICENSES/MIT.txt)

REUSE 3.3 metadata is maintained in [`REUSE.toml`](../REUSE.toml) and checked in CI via `reuse lint`.

## Minimum toolchain policy

The declared MSRV is **Rust 1.89** (`rust-version = "1.89"` in `Cargo.toml`), verified on every push in CI (`msrv` job). See [`docs/POLICIES.md`](POLICIES.md) for the MSRV bump policy.

## Dependency pin model and offline builds

`Cargo.lock` is committed and enforced via `--locked` in CI. To run an air-gapped / vendored build and test suite:

```bash
make vendor
cargo test --offline --locked -p kyberlib
```

## Signature and provenance verification

See [`docs/VERIFYING.md`](VERIFYING.md) for verifying `.crate` archives (SHA-256, SLSA L3 provenance, Cosign bundles) and Git tags against [`KEYS.asc`](../KEYS.asc).

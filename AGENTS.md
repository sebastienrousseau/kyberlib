<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# AGENTS.md — kyberlib

`kyberlib` is a pure-Rust FIPS 203 ML-KEM (ML-KEM-512, -768, and -1024) post-quantum key-encapsulation library workspace, verified against all 240 NIST ACVP vectors, supporting `std`, `no_std` (no allocator needed), and WebAssembly (`kyberlib-wasm`).

All global standards in <https://github.com/sebastienrousseau/standards> (`AGENTS.md` §0–15, `REPO-STANDARD.md`, `README-TEMPLATE.md`, `PR-TEMPLATE.md`) apply here. Where this file is stricter or more specific, this file wins.

## Order of work

1. **Orient**: Read this file, [`README.md`](README.md), [`DEVELOPMENT.md`](DEVELOPMENT.md), and [`CONTRIBUTING.md`](CONTRIBUTING.md).
2. **Hygiene**: Confirm zero open Dependabot alerts, zero open Dependabot PRs, and green CI on `main`.
3. **Branching**: Work for the next `0.0.x` iteration belongs on `feat/v<next-version>` (e.g. `feat/v0.0.19`). Never commit directly to `main`, and never merge a PR without explicit human instruction.
4. **Invariants**:
   - `crates/kyberlib` MUST retain `#![forbid(unsafe_code)]`.
   - Never introduce division or modulo by `KYBER_Q` in hot paths without a verified constant-time annotation (`scripts/kyberslash-guard.sh`, [ADR 0003](docs/adr/0003-kyberslash-audit.md)).
   - Never add third-party dependencies without explicit human approval by name; keep `Cargo.lock` and `supply-chain/dependency-baseline.json` strictly non-increasing.
   - Never edit generated output (`target/`, `lcov.info`, `vendor/`).
   - Every commit MUST carry the human's `Signed-off-by:` trailer (`git commit -s`) and an `Assisted-by:` trailer when an agent contributed.
5. **Verify**: Run the repository's local CI gate before handing over:

```bash
make ci
make acvp
make check-docs
```

## What to leave alone

- `LICENSE-APACHE`, `LICENSE-MIT`, `LICENSES/`, and `KEYS.asc` unless explicitly tasked.
- Committed NIST ACVP and KAT test vectors under `crates/kyberlib/tests/` unless refreshing via `make acvp-refresh`.
- `supply-chain/audits.toml` and `supply-chain/imports.lock` except when recording `cargo vet` audits for approved dependency updates.

# Contributing to kyberlib

Thanks for considering a contribution. kyberlib is a cryptographic library —
that means contributions face a higher bar than your average crate, and the
review cycle takes correspondingly longer. This document explains the bar
and the process.

If you only have a few minutes, the bullet version is at the bottom.

## Code of conduct

By participating, you agree to the [Code of Conduct][coc].

[coc]: CODE_OF_CONDUCT.md

## Prerequisites

- **Rust toolchain:** stable, pinned via `rust-toolchain.toml`. Run
  `rustup show` once in the repo to install the right components.
- **MSRV:** Rust **1.89.0**. Every PR is checked against this in CI; if you
  use a feature introduced after 1.89, the build fails.
- **Optional but useful:**
  - `cargo-deny` (`cargo install cargo-deny`)
  - `cargo-vet`  (`cargo install cargo-vet`)
  - `cargo-machete` (`cargo install cargo-machete`)
  - `cargo-fuzz` (nightly only) for `fuzz/`
  - `miri` (`rustup +nightly component add miri`)

## Repository layout

kyberlib is a Cargo workspace:

```
crates/
  kyberlib/         # the library: no_std, no alloc, #![forbid(unsafe_code)]
  kyberlib-simd/    # SIMD kernels, all of the workspace's unsafe code (ADR 0011)
  kyberlib-wasm/    # wasm-bindgen JS bindings
  kyberlib-hybrid/  # hybrid TLS groups and X-Wing (publish = false until the audit)
  kyberlib-pkcs8/   # PKCS#8 and SPKI key encodings (publish = false until the audit)
  atty-compat/      # internal shim (publish = false)
  xtask/            # internal release tooling (publish = false)
fuzz/               # cargo-fuzz targets, outside the workspace (nightly)
proofs/lean/        # Lean 4 extraction of the scalar code
```

## Branch naming

We use Conventional-Commits-style prefixes:

| Prefix       | When to use it                                          |
|--------------|---------------------------------------------------------|
| `feat/…`     | New public-facing capability                            |
| `fix/…`      | Bug fix to existing behaviour                           |
| `perf/…`     | Performance optimisation; no behaviour change           |
| `refactor/…` | Code reshape; no behaviour change, no perf claim        |
| `docs/…`     | Documentation only                                      |
| `test/…`     | Test changes only                                       |
| `ci/…`       | CI / build pipeline only                                |
| `chore/…`    | Dependency bumps, housekeeping                          |
| `security/…` | Security-relevant fix (report it privately first;       |
|              | see SECURITY.md)                                        |

Example: `fix/keypair-import-secret-zeroize`.

## Commit messages

Conventional Commits 1.0 — `<type>(<scope>): <subject>`.

Types: `feat | fix | perf | refactor | docs | test | ci | chore | build |
revert`.

Examples:

```
fix(api): drop Copy from Keypair to honor ZeroizeOnDrop
docs(security): document FIPS 203 conformance path
ci: pin reusable workflow to commit SHA, not @main
```

Subject is imperative ("add" not "added"), ≤ 70 chars. Body wrapped at 72.
Reference the issue number (`Closes #138`) on the last line of the body
when applicable.

## Developer Certificate of Origin

Every commit carries a `Signed-off-by:` line with your name and email,
added by `git commit -s`. It certifies that you wrote the change or
have the right to submit it under the project's licences, as the
[Developer Certificate of Origin 1.1](https://developercertificate.org/)
states. `make check-commits` (part of `make ci`) fails a commit
without one.

## Signed commits required

`main` rejects unsigned commits. Configure GPG or SSH commit signing
([GitHub guide][sign]). Enforcement is GitHub branch protection on
`main` ("Require signed commits"), not a CI job: a pull request with
a commit GitHub cannot verify cannot be merged.

[sign]: https://docs.github.com/en/authentication/managing-commit-signature-verification

## Pull request checklist

Before opening a PR, your branch must pass:

```sh
make ci            # fmt, clippy, tests per feature set, MSRV, deny, vet, docs
make acvp          # the 240 NIST ACVP ML-KEM vectors
make check-docs    # README, PR template and version carriers
```

`make ci` runs every feature set CI runs except `fips`, which needs
CMake, Go and a C compiler (`cargo test -p kyberlib --features fips`).
New or changed behaviour needs a test in the same pull request, one
seen to fail without the change.

For changes that touch crypto paths (`crates/kyberlib/src/reference/`,
`crates/kyberlib/src/symmetric.rs`, `crates/kyberlib/src/kem.rs`),
additionally:

```sh
make miri                                   # focused Miri subset
make fuzz FUZZ_TARGET=fuzz_decap RUNS=1000000
```

Open the PR with:

- **Title** matching the Conventional Commits commit subject.
- **Description** that answers: *what changed*, *why*, *risk*, *test plan*.
  For breaking changes, include a "Migration" section.
- **Linked issues** (`Closes #N`, `Refs #N`).
- **CI green** — re-run failures only if you've addressed them; don't
  flake-retry.

## Tests

- **Unit/integration tests** live in `tests/`. New behaviour ships with a
  test in the same PR.
- **KAT / ACVP vectors:** the authoritative vectors are the NIST ACVP
  ML-KEM JSON files in `crates/kyberlib/tests/acvp/` (checksums in its
  `SHA256SUMS`), run by `make acvp`. They replaced the pq-crystals
  Kyber R3 KATs ([#148][i148]).
- **Doctests:** every `pub` function / type has a doctest exercising the
  golden path. `cargo test --doc` must stay green.

## Documentation

- Every `pub` item carries rustdoc (`#![deny(missing_docs)]` at the crate
  root). The format is: summary line · `# Examples` · `# Errors` ·
  `# Panics` (if any).
- For security-relevant changes, update `SECURITY.md`.
- For breaking changes, add a `CHANGELOG.md` entry under `[Unreleased] →
  Changed` (and `→ Migration` if user action is required).

## ADR process

For decisions that change the **public API**, **algorithm conformance**, or
**security posture**, write an Architecture Decision Record under
`docs/adr/`:

```
docs/adr/
  0001-fips203-migration.md
  0002-asm-quarantine.md
  ...
  TEMPLATE.md
```

The ADR ships in the same PR as the change. Use `docs/adr/TEMPLATE.md`.

## Crypto-specific conventions

These overrule the general Rust style guide where they conflict.

1. **No `/` or `%` on secret-derived integers.** Use Barrett or Montgomery
   reduction. KyberSlash (TCHES 2025) and CVE-2026-22705 (Feb 2026) both
   exploited this exact class of bug.
2. **No data-dependent branches on secret material.** Use the constant-time
   `verify` and `cmov` helpers in `src/reference/verify.rs`.
3. **No allocations in the hot path.** kyberlib must build `no_std` without `alloc`.
4. **Public types holding secrets:** `!Copy`, `ZeroizeOnDrop`, redacted
   `Debug` impl.
5. **No `unsafe`.** The core crate is `#![forbid(unsafe_code)]` in every
   build. SIMD intrinsics belong in `crates/kyberlib-simd`, behind a
   safe API, with a test against the scalar code
   ([ADR 0011](docs/adr/0011-kyberlib-simd.md)).

## Bug reports

[Open an issue][issues]. Include:

- kyberlib version (`cargo pkgid kyberlib` output),
- Rust toolchain version (`rustc -V`),
- target triple (`rustc -Vv | grep host`),
- enabled features,
- minimal reproducer (a 30-line `main.rs` ideally),
- expected vs observed behaviour.

For **security** bugs, use GitHub's private vulnerability reporting, as
`SECURITY.md` describes. **Do not** open a public issue.

[issues]: https://github.com/sebastienrousseau/kyberlib/issues

## Feature requests

Open an issue first, *before* writing code. Cryptographic libraries earn
trust by saying "no" to features more often than "yes" — please don't be
surprised if we push back on additions to the API surface.

## License

kyberlib is dual-licensed under [MIT][mit] **or** [Apache-2.0][apl] at the
user's option. By submitting a contribution, you agree that your work is
licensed under both.

[mit]: https://github.com/sebastienrousseau/kyberlib/blob/main/LICENSE-MIT
[apl]: https://github.com/sebastienrousseau/kyberlib/blob/main/LICENSE-APACHE

## The bullet version

- Branch: `feat/…` / `fix/…` / etc.
- Conventional Commits, signed.
- `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --all-features`,
  `cargo doc --no-deps -- -D warnings` all green.
- Test for every new behaviour.
- For crypto changes: add a doctest, run `dudect`, run fuzz for 1M iters.
- For breaking changes: CHANGELOG entry + ADR.

[i148]: https://github.com/sebastienrousseau/kyberlib/issues/148

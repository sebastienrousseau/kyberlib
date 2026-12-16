<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
<!--
README template. Global rules: see ~/Code/AGENTS.md and ~/Code/REPO-STANDARD.md.
Releases adhere strictly to https://github.com/sebastienrousseau/passmcp/releases/tag/v0.0.5
-->

<p align="center">
  <img src="https://cloudcdn.pro/kyberlib/v1/logos/kyberlib.svg" alt="kyberlib logo" width="128" />
</p>

<h1 align="center">kyberlib</h1>

<p align="center">
  Pure-Rust FIPS 203 ML-KEM (ML-KEM-512, -768 and -1024) post-quantum key encapsulation, checked against all 240 NIST ACVP vectors, for std, no_std and WebAssembly.
</p>

<p align="center">
  <a href="https://github.com/sebastienrousseau/kyberlib/actions"><img src="https://img.shields.io/github/actions/workflow/status/sebastienrousseau/kyberlib/ci.yml?style=for-the-badge&logo=github" alt="Build" height="28" /></a>
  <a href="https://crates.io/crates/kyberlib"><img src="https://img.shields.io/crates/v/kyberlib.svg?style=for-the-badge&color=fc8d62&logo=rust" alt="Registry" height="28" /></a>
  <a href="https://docs.rs/kyberlib"><img src="https://img.shields.io/docsrs/kyberlib?style=for-the-badge&labelColor=555555&logo=docs.rs" alt="Docs" height="28" /></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/sebastienrousseau/kyberlib"><img src="https://img.shields.io/ossf-scorecard/github.com/sebastienrousseau/kyberlib?style=for-the-badge&label=OpenSSF%20Scorecard&logo=openssf" alt="OpenSSF Scorecard" height="28" /></a>
  <a href="https://www.bestpractices.dev/projects/17546"><img src="https://img.shields.io/cii/level/17546?style=for-the-badge&label=OpenSSF%20Best%20Practices&logo=openssf" alt="OpenSSF Best Practices" height="28" /></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg?style=for-the-badge" alt="License: Apache-2.0 OR MIT" height="28" /></a>
  <a href="https://github.com/sebastienrousseau/kyberlib/blob/main/docs/POLICIES.md"><img src="https://img.shields.io/badge/MSRV-1.89-93450a.svg?style=for-the-badge&logo=rust" alt="Minimum Rust version: 1.89" height="28" /></a>
</p>

<p align="center">
  <img src="https://cloudcdn.pro/kyberlib/v1/images/demo-0.0.25.gif" alt="A terminal running cargo run --example typed_kem, which establishes a 32-byte ML-KEM-768 shared secret, then make acvp, which passes all 180 NIST ACVP vectors for ML-KEM-512, -768 and -1024" width="100%" />
</p>

---

## Contents

**Getting started**

- [Install](#install) — crates.io, no_std, WebAssembly, from source, verified release artefacts
- [Requirements](#requirements) — toolchain floor, platforms
- [Quick Start](#quick-start) — one ML-KEM-768 key agreement in a dozen lines

**The kyberlib ecosystem**

- [The kyberlib ecosystem](#the-kyberlib-ecosystem) — the library, its four crates, the experimental CLI, C library and SDKs, and the websites

**Library reference**

- [Capabilities at a glance](#capabilities-at-a-glance) — the current surface by theme
- [Ecosystem comparison](#ecosystem-comparison) — short matrix; full table at [`docs/COMPARISON.md`](docs/COMPARISON.md)
- [Benchmarks](#benchmarks) — headline numbers; full table at [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)
- [Features](#features) — module-level capability list
- [Configuration](#configuration) — core options
- [Examples](#examples) — runnable example index

**Operational**

- [When not to use kyberlib](#when-not-to-use-kyberlib) — limitations
- [Development](#development) — make targets, fuzzing, CI
- [Security](#security) — guarantees and compliance
- [Documentation](#documentation) — all reference docs
- [Stability guarantees](#stability-guarantees) — SemVer axis, output stability, minimum toolchain discipline
- [License](#license)

---

## Install

### As a Rust library

```toml
[dependencies]
kyberlib = "0.0.26"
```

Or `cargo add kyberlib`.

**`no_std`.** Turn off the default `std` feature. The parameter set is a
type (`MlKem512`, `MlKem768`, `MlKem1024`), all three in every build. No
allocator is needed: the core crate never allocates.

```toml
[dependencies]
kyberlib = { version = "0.0.26", default-features = false }
```

**WebAssembly.** The core crate builds for `wasm32-unknown-unknown`; for
JavaScript bindings use [`kyberlib-wasm`](crates/kyberlib-wasm/README.md)
and build it with `wasm-pack build crates/kyberlib-wasm --release --target web`
(there is no npm package).

**From source.**

```bash
git clone https://github.com/sebastienrousseau/kyberlib.git
cd kyberlib
make ci
```

**Verified release artefacts.** Each GitHub release attaches the `.crate`
file with a keyless cosign bundle, SLSA build provenance, a CycloneDX
cryptography bill of materials and checksums; see [Security](#security)
for the verification commands.

---

## Requirements

- **Rust 1.89 or newer** (the declared minimum, checked in CI; policy in
  [`docs/POLICIES.md`](docs/POLICIES.md)).
- Linux, macOS or Windows on x86_64 or aarch64, or any `no_std` target;
  no allocator is needed.
- **Randomness from the caller.** Every key generation and encapsulation
  takes `&mut R` where `R: rand_core::RngCore + rand_core::CryptoRng`. On
  hosted platforms pass `rand::rngs::OsRng`; on bare metal pass a vetted
  hardware RNG. The library never looks for randomness on its own.
- The `fips` feature additionally needs CMake, Go and a C compiler to build
  the AWS-LC FIPS module.

---

## Quick Start

```rust
use kyberlib::{KemCore, MlKem768};

fn main() -> Result<(), kyberlib::KyberLibError> {
    let mut rng = rand::thread_rng();

    // The receiver generates a key pair. `dk` is !Copy and zeroized on drop.
    let (dk, ek) = MlKem768::generate(&mut rng)?;

    // The sender encapsulates to the public key `ek`.
    let (ct, ss_sender) = ek.encapsulate(&mut rng)?;

    // The receiver decapsulates. Implicit rejection (FIPS 203 §6.3):
    // a tampered ciphertext yields an unrelated secret, never a panic.
    let ss_receiver = dk.decapsulate(&ct);

    assert_eq!(ss_sender, ss_receiver);
    Ok(())
}
```

The 32-byte shared secret is a key for a symmetric cipher such as an AEAD.
`MlKem512` and `MlKem1024` work the same way.

---

## The kyberlib ecosystem

kyberlib is one library and the tools built around it, all at version
0.0.26. `kyberlib`, `kyberlib-simd` and `kyberlib-wasm` are on crates.io.
`kyberlib-hybrid` and `kyberlib-pkcs8` are complete but stay
unpublished until the third-party audit. The CLI, the C library and the
two SDKs are experimental previews: built from source, not published,
and smaller than the library, as each row says.

| Component | Purpose | Use case |
| :--- | :--- | :--- |
| [`kyberlib`](https://github.com/sebastienrousseau/kyberlib/tree/main/crates/kyberlib) | FIPS 203 ML-KEM-512, -768 and -1024; typed `KemCore` API; optional `fips` backend. On crates.io | Any Rust program that needs post-quantum key exchange |
| [`kyberlib-wasm`](https://github.com/sebastienrousseau/kyberlib/tree/main/crates/kyberlib-wasm) | `wasm-bindgen` bindings for ML-KEM-768. On crates.io; no npm package | Browsers, Node.js, Deno, Cloudflare Workers |
| [`kyberlib-hybrid`](https://github.com/sebastienrousseau/kyberlib/tree/main/crates/kyberlib-hybrid) | RFC 10024 TLS hybrid groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, and the X-Wing KEM. Unpublished until the audit | TLS stacks; HPKE-style protocols that need one hybrid secret |
| [`kyberlib-pkcs8`](https://github.com/sebastienrousseau/kyberlib/tree/main/crates/kyberlib-pkcs8) | RFC 9935 PKCS#8, SubjectPublicKeyInfo and PEM, including encrypted PKCS#8. Unpublished until the audit | Key files that OpenSSL 3.5 reads and writes |
| [`kyberlib-cli`](https://github.com/sebastienrousseau/kyberlib-cli) | Experimental preview: runs an ML-KEM-768 round trip, and all three parameter sets in an interactive terminal UI. Build from source | Trying kyberlib from a terminal |
| [`kyberlib-c`](https://github.com/sebastienrousseau/kyberlib-c) | Experimental preview: a C ABI with one function, which checks that an ML-KEM-768 encapsulation key is 1,184 bytes long (no FIPS 203 modulus check yet). Build from source | Early C integration testing |
| [`kyberlib-sdk-python`](https://github.com/sebastienrousseau/kyberlib-sdk-python) | Experimental preview: checks ML-KEM-768 key lengths in pure Python; it does not call kyberlib yet. Build from source | Following the Python API as it takes shape |
| [`kyberlib-sdk-typescript`](https://github.com/sebastienrousseau/kyberlib-sdk-typescript) | Experimental preview: checks ML-KEM-768 key lengths in TypeScript; it does not call `kyberlib-wasm` yet. Build from source | Following the TypeScript API as it takes shape |
| [kyberlib.com](https://kyberlib.com/) | Project website ([source](https://github.com/sebastienrousseau/kyberlib.github.io)) | Guides, security notes and the changelog |
| [docs.kyberlib.com](https://docs.kyberlib.com/kyberlib/index.html) | API reference for every crate in the workspace | Looking up types and functions |

---

## Capabilities at a glance

| Area | Capability | Status |
| :--- | :--- | :--- |
| Standard | FIPS 203 ML-KEM-512, -768 and -1024 key generation, encapsulation, decapsulation | ✓ 240/240 NIST ACVP vectors |
| Standard | NIST security categories 1, 3 and 5 (ML-KEM-512, -768, -1024), standard FIPS 203 parameters | ✓ |
| Standard | Input checks: encapsulation-key modulus check (§7.2), decapsulation-key hash check (§7.3) | ✓ |
| Correctness | Differential tests against two independent implementations: AWS-LC (FIPS module) and RustCrypto `ml-kem` | ✓ |
| API | Typed `KemCore` API with separate key types; seeded key generation and encapsulation (`generate_from_seed`, `encapsulate_from_seed`), so any `rand` version works | ✓ |
| API | Legacy byte-array functions (`keypair`, `encapsulate`, `decapsulate`) | ✓ soft-deprecated |
| Secret hygiene | Secret keys `!Copy`, zeroized on drop, redacted `Debug` | ✓ |
| Side channels | KyberSlash-clean: no division on secret data in the compiled code for x86_64, aarch64, Cortex-M4, RISC-V and wasm32 at opt-level 3, s and z, checked in CI; source guard with a self-test | ✓ ([ADR 0003](docs/adr/0003-kyberslash-audit.md); the source guard matched nothing before 0.0.26) |
| Targets | `no_std`, no allocator needed; `wasm32` | ✓ |
| Backends | AWS-LC FIPS module via `aws-lc-rs` (`fips` feature) | ✓ ([`docs/FIPS.md`](docs/FIPS.md)) |
| Backends | libcrux (`verified`), bringing AVX2 and NEON | deferred until the eprint 2026/192 fixes land, recheck 2027-03-01 ([#171](https://github.com/sebastienrousseau/kyberlib/issues/171), [#172](https://github.com/sebastienrousseau/kyberlib/issues/172)); the never-working in-tree AVX2 code was removed ([ADR 0009](docs/adr/0009-remove-avx2-backend.md)) |
| Hybrids | Three TLS groups and X-Wing, checked against rustls and the draft's vectors | ✓ in `kyberlib-hybrid` |
| Key files | RFC 9935 PKCS#8 / SPKI / PEM, encrypted PKCS#8, byte-for-byte with OpenSSL 3.5 | ✓ in `kyberlib-pkcs8` |
| Releases | SLSA build provenance, keyless cosign signature, CycloneDX 1.6 CBOM | ✓ |
| Audit | Third-party security audit | not started ([RFP](docs/audits/RFP-v1.0.md); [capability & evidence matrix](docs/audits/READINESS.md)) |

---

## Ecosystem comparison

Other Rust options for ML-KEM, on three facts that decide most choices.
[`docs/COMPARISON.md`](docs/COMPARISON.md) has the longer matrix.

| Project | Standard | Implementation | Route to a FIPS 140-3 module |
| :--- | :---: | :---: | :---: |
| **kyberlib** | FIPS 203 | Rust | `fips` feature (AWS-LC) |
| `ml-kem` (RustCrypto) | FIPS 203 | Rust | — |
| `libcrux-ml-kem` | FIPS 203 | Rust, verified with F\* and hax | — |
| `aws-lc-rs` | FIPS 203 | C (AWS-LC) through FFI | AWS-LC FIPS module |
| `oqs` (liboqs) | FIPS 203 | C through FFI | — |
| `pqcrypto-kyber` | CRYSTALS-Kyber Round 3 | C through FFI | — |

See [`docs/COMPARISON.md`](docs/COMPARISON.md) for the evidence and complete matrix.

---

## Benchmarks

Mean time per operation for ML-KEM-768 with the typed API, from full
Criterion windows on the release reference host, pinned to one compact
core. Each release is checked against the previous one and fails on a
slowdown above 5%; 0.0.26, with the `kyberlib-simd` kernels and cached
keys, is 29% to 91% faster than 0.0.25 on every operation.

| Scenario | Result | Environment |
| :--- | ---: | :--- |
| Key generation | 10.59 µs | AMD Ryzen AI 9 HX 370, Zen 5c core, Linux, rustc 1.100.1, kyberlib 0.0.26, AVX-512 kernels |
| Encapsulation | 3.10 µs | same |
| Decapsulation | 7.29 µs | same |
| Full handshake (generate, encapsulate, decapsulate) | 21.07 µs | same |

See [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for methodology and full results.

---

## Features

**Two APIs over the same primitives.**

| Action | Typed `KemCore` (preferred) | Legacy free functions |
| :--- | :--- | :--- |
| Generate a key pair | `MlKem768::generate(&mut rng)?` | `kyberlib::keypair(&mut rng)?` |
| Encapsulate | `ek.encapsulate(&mut rng)?` | `kyberlib::encapsulate(&pk, &mut rng)?` |
| Decapsulate | `dk.decapsulate(&ct)` (no `Result`) | `kyberlib::decapsulate(&ct, &sk)?` |
| Secret type | `MlKem768DecapKey` (`!Copy`, redacted `Debug`) | `Keypair { public, secret }` |

The typed API keeps secret hygiene in the types; the legacy functions take
and return byte arrays and leave that to the caller.

**Conformance.** Byte-for-byte NIST ACVP agreement for all three parameter
sets (`crates/kyberlib/tests/test_acvp.rs`). Imported keys are checked:
`MlKem*EncapKey::validate()` and `MlKem*DecapKey::try_from_slice()` run
the FIPS 203 §7.2 and §7.3 checks, and encapsulation always runs §7.2.

**Implicit rejection.** `decapsulate` never panics and never branches on
ciphertext validity; a tampered ciphertext gives `J(z‖c)`.

**No `unsafe` in the core.** The core crate is `#![forbid(unsafe_code)]`
in every build. Its default `simd` feature calls `kyberlib-simd`, which
holds the AVX2, AVX-512 and aarch64 NEON kernels behind a safe API, each tested
against the scalar code; turn `simd` off to leave it out
([ADR 0011](docs/adr/0011-kyberlib-simd.md)).

**Constant time.** Arithmetic on secrets uses Barrett multiply-and-shift,
never `/` or `%` against `KYBER_Q`; `scripts/kyberslash-guard.sh` fails CI
on a new occurrence. The dudect harness (`cargo xtask dudect`) tests
decapsulation timing.

**Memory hygiene.** Secret keys and shared secrets are zeroized on drop
and print as `[REDACTED <n> bytes]`. Public types derive `Copy`.

**Hazardous APIs.** The `hazmat` feature exposes the IND-CPA primitives and
the `Uake` / `Ake` key exchanges (`kyberlib::hazmat::kex`), which have only
implicit authentication ([ADR 0008](docs/adr/0008-kex-to-hazmat.md)).

---

## Configuration

kyberlib is configured through Cargo features. All are off unless marked
default.

| Feature | Default | Effect |
| :--- | :---: | :--- |
| `std` | ✓ | `std::error::Error` for `KyberLibError` |
| `fips` | | Typed API runs inside the AWS-LC FIPS module ([`docs/FIPS.md`](docs/FIPS.md)) |
| `hazmat` | | IND-CPA primitives and `hazmat::kex::{Uake, Ake}` |
| `90s`, `90s-fixslice` | | CRYSTALS-Kyber "90s" variant (AES/SHA-2); not in FIPS 203 |
| `verified` | | No-op; reserved for a libcrux backend ([#171](https://github.com/sebastienrousseau/kyberlib/issues/171)) |
| `wasm`, `zeroize` | | No-ops kept for compatibility with 0.0.6 |

```toml
# Run ML-KEM inside the AWS-LC FIPS module.
[dependencies]
kyberlib = { version = "0.0.26", features = ["fips"] }
```

---

## Examples

From the repository root:

| Command | What it shows |
| :--- | :--- |
| `cargo run -p kyberlib --example typed_kem` | ML-KEM-768 round trip with the typed API |
| `cargo run -p kyberlib --example kem` | The same with the legacy byte-array functions |
| `cargo run -p kyberlib --example deterministic_seed` | Key generation from a fixed seed |
| `cargo run -p kyberlib --example uake --features hazmat` | `Uake` key exchange |
| `cargo run -p kyberlib --example ake --features hazmat` | `Ake` key exchange |
| `cargo run -p kyberlib-pkcs8 --example pem_roundtrip --features pem,std` | Write and read an ML-KEM key as PEM |

---

## When not to use kyberlib

- **You need an audited library today.** No third-party audit has been
  done; the RFP is ready ([`docs/audits/RFP-v1.0.md`](docs/audits/RFP-v1.0.md))
  and `v1.0.0` will not ship without one.
- **You need a certified module and cannot check coverage yourself.** The
  `fips` feature runs ML-KEM inside the AWS-LC FIPS module, but kyberlib
  holds no certificate ([ADR 0007](docs/adr/0007-no-cmvp-submission.md));
  coverage depends on the AWS-LC version and your environment.
- **You need SIMD speed today.** kyberlib is pure Rust; SIMD arrives with
  the libcrux backend ([#171](https://github.com/sebastienrousseau/kyberlib/issues/171)).
- **You want the hybrid or key-file crates from crates.io.** They are
  unpublished until the audit; use them as git or path dependencies.
- **You want a command-line tool.** kyberlib is a library.

---

## Development

```bash
make ci                    # fmt, clippy, strict docs, tests, deny, machete, guards, REUSE
make acvp                  # NIST ACVP vectors, all three parameter sets
make test-no-std           # the core crate without std
make miri                  # focused Miri run (nightly); make miri-full for everything
make fuzz-smoke            # 10-second cargo-fuzz run of fuzz_decap
make kyberslash-guard      # no `/` or `%` against KYBER_Q in sources
make non-exhaustive-guard  # every public type is #[non_exhaustive]
make demo                  # re-render .github/demo.gif (needs vhs)
```

`make help` lists every target. CI runs the same checks on Linux, macOS
and Windows, plus jobs for MSRV, Miri, fuzzing, coverage, cargo-vet,
cargo-semver-checks, the `fips`, `hazmat`, hybrid and PKCS#8 feature
sets, and an offline vendored build. Contributions follow
[`CONTRIBUTING.md`](CONTRIBUTING.md): signed, signed-off commits and an
ADR for decisions that change the API, conformance or security posture.

---

## Security

**Threat model.** In scope: decapsulation oracles, timing side channels
on secret data, leaks of secret material, panics on malformed input.
Out of scope: physical attacks (power, EM, fault injection), a compromised
OS or RNG. Details and per-function constant-time claims are in
[`SECURITY.md`](SECURITY.md). The argument that these hold, boundary by
boundary and weakness by weakness, is in
[`docs/ASSURANCE-CASE.md`](docs/ASSURANCE-CASE.md); what comes next is
in [`docs/ROADMAP.md`](docs/ROADMAP.md).

**Supply chain.** cargo-deny and cargo-vet gate every pull request
(cargo-vet imports audits from Mozilla, Google, the Bytecode Alliance,
Embark, Fermyon, ISRG and Zcash); every GitHub Action is pinned to a
commit; `Cargo.lock` is committed and CI builds `--locked`; commits on
`main` must be signed.

**Verifying a release.**

```bash
gh release download v0.0.26 -R sebastienrousseau/kyberlib \
  --pattern 'kyberlib-0.0.26.crate*' --pattern SHA256SUMS
gh attestation verify --owner sebastienrousseau kyberlib-0.0.26.crate
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/sebastienrousseau/kyberlib/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle kyberlib-0.0.26.crate.sigstore.json kyberlib-0.0.26.crate
shasum -a 256 --ignore-missing -c SHA256SUMS
```

Report vulnerabilities according to [`SECURITY.md`](SECURITY.md).

---

## Documentation

| Document | Contents |
| :--- | :--- |
| [docs.rs/kyberlib](https://docs.rs/kyberlib) | API reference |
| [`DEVELOPMENT.md`](DEVELOPMENT.md) | Toolchain setup, local CI gates, test layout, release model |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Workspace crate architecture and key invariants |
| [`docs/VERIFYING.md`](docs/VERIFYING.md) | Verifying release checksums, SLSA provenance, Cosign bundles, and tags |
| [`docs/packaging.md`](docs/packaging.md) | Distribution maintainer guide and offline vendored builds |
| [`docs/kyberlib/cookbook.md`](docs/kyberlib/cookbook.md) | Recipes: AEAD, serialisation, no_std, key exchanges |
| [`docs/MIGRATION.md`](docs/MIGRATION.md) | Moving from kyberlib 0.0.6, `pqcrypto-kyber`, `ml-kem`, `libcrux-ml-kem` or `oqs` |
| [`docs/FIPS.md`](docs/FIPS.md) | The `fips` backend and certificate coverage |
| [`docs/POLICIES.md`](docs/POLICIES.md) | Versioning, MSRV and stability policy |
| [`docs/COMPARISON.md`](docs/COMPARISON.md), [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Comparison with other crates; benchmark method and results |
| [`docs/adr/`](docs/adr/) | Architecture decision records |
| [`docs/audits/`](docs/audits/), [`docs/RELEASE-1.0-CHECKLIST.md`](docs/RELEASE-1.0-CHECKLIST.md) | Audit RFP and materials; the v1.0.0 bar |
| [`CHANGELOG.md`](CHANGELOG.md), [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md) | Release history, security policy, contributing |

Per-crate documents live under `docs/<crate>/`.

---

## Stability guarantees

- **SemVer axis.** kyberlib is `0.0.x`: the patch number is the breaking
  axis, and each release's CHANGELOG section says what broke. Versions go
  up by `0.0.1`; `v1.0.0` freezes the API once
  [`docs/RELEASE-1.0-CHECKLIST.md`](docs/RELEASE-1.0-CHECKLIST.md) is met.
- **Output stability.** Keys, ciphertexts and shared secrets follow
  FIPS 203 byte for byte, and key files follow RFC 9935. Changing those
  bytes is a breaking change even when no signature moves. The hybrid wire
  format follows the drafts named above; a new draft revision that changes
  bytes ships as a breaking release that names it.
- **Minimum toolchain.** Rust 1.89, checked in CI. Raising it is allowed
  in any release and is recorded, with the reason, in the CHANGELOG.

Full policy: [`docs/POLICIES.md`](docs/POLICIES.md).

---

## License

Dual-licensed under either of

- [Apache License 2.0](LICENSE-APACHE) (`Apache-2.0`)
- [MIT License](LICENSE-MIT) (`MIT`)

at your option (SPDX expression `Apache-2.0 OR MIT`). Unless you
state otherwise, any contribution you submit for inclusion is licensed as
above, without additional terms.

### Independence disclaimer

kyberlib is an independent open-source project maintained in a personal capacity. It is not affiliated with or endorsed by any employer.

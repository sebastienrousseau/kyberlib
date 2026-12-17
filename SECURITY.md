# Security Policy

## Supported Versions

kyberlib is pre-1.0 software. Only the **latest published `0.0.x` release**
is supported with security fixes. Older `0.0.x` releases are unsupported —
upstream consumers should track the latest patch number.

| Version  | Supported |
|----------|:---------:|
| `0.0.27`  |     ✅    |
| `< 0.0.27`|     ❌    |

A `v1.0.0` will not be tagged until the
[third-party security audit](docs/audits/README.md#status)
is complete and all findings have been resolved + re-verified.
The audit RFP, materials package, and readiness checklist live at
[`docs/audits/`](docs/audits/README.md).

## Reporting a Vulnerability

**Please do not file public GitHub issues for security bugs.**

Report it privately through GitHub's
[private vulnerability reporting](https://github.com/sebastienrousseau/kyberlib/security/advisories/new)
(the repository's Security tab, then *Report a vulnerability*), with:

- a clear description of the bug,
- the affected version(s) (commit SHA preferred),
- a proof-of-concept or reproducer,
- the impact you've assessed (key recovery, decapsulation oracle, timing
  leak, panic-on-malformed-input, etc.).

We accept reports in English or French.

### Response SLA

- **Initial acknowledgement:** within 48 hours.
- **Triage + severity assignment:** within 7 days.
- **Fix target:** within 30 days for critical issues; longer for low-severity
  issues with appropriate mitigations in place.

### Disclosure

We follow coordinated disclosure. Once a fix is available, we publish:

- a patched release,
- a CVE (if applicable),
- a `RUSTSEC-` advisory in the
  [rustsec/advisory-db](https://github.com/rustsec/advisory-db),
- credit to the reporter (with permission).

## Threat Model

### In scope

kyberlib is a **library implementing the FIPS 203 ML-KEM key encapsulation
mechanism**. It is the responsibility of the caller to:

- supply a cryptographically secure RNG implementing
  `rand_core::CryptoRng + RngCore`,
- handle private keys per their organisation's key-management policy,
- transport ciphertexts and public keys over a channel that provides the
  integrity properties the caller expects.

Within those constraints, kyberlib defends against:

| Class | Coverage |
|---|---|
| Decapsulation oracles | Implicit rejection per FIPS 203 §6.3 (no validity branch) |
| Timing side-channels on `decapsulate` (secret-dependent) | Constant-time `verify` / `cmov` (`src/reference/verify.rs`); KyberSlash-class division audit clean ([ADR 0003][adr3]) with `scripts/kyberslash-guard.sh` regression gate in CI |
| Memory leaks of secret material | `ZeroizeOnDrop` on `Keypair` and `DecapsulationKey`; non-`Copy` to prevent stack copies |
| Malformed input panics | `try_from` paths return `Err(InvalidInput / InvalidLength)`; never panic on caller-controlled bytes (fuzz-validated in [#159][i159]) |
| Algorithm confusion | OIDs registered per IETF LAMPS draft ([#150][i150]); `Algorithm` ID const string per parameter set |

### Out of scope

- Physical-access attacks (cold-boot, JTAG, fault injection on attacker-held
  hardware).
- Compromise of the host kernel, hypervisor, or RNG source.
- Side-channels exclusive to the **caller's** allocator (e.g. heap layout
  leaks from an arena allocator the caller plugs in).
- Attacks against the operating system's syscall surface used to read
  `/dev/urandom` or equivalent.

## Constant-time Guarantees

kyberlib's CT claims are **per-function** and per-implementation:

Labels: `measured` means a recorded statistical run (dudect) found no
leak; `reviewed` means source or assembly review, enforced by a CI check
where one is named; `inferred` means it follows from other claims but
nothing measures it directly. None of them is a proof.

| Claim | Evidence | Label |
|---|---|---|
| `decapsulate` (implicit rejection in secret key & ciphertext) | [`docs/audits/dudect/0.0.26.md`](docs/audits/dudect/0.0.26.md) (full run, three benches including the typed SIMD path, 200k samples per class, `max \|t\| = 2.59` against ±4.5; pinned laptop core, not an isolated host), [`scripts/ct-asm-check.sh`](scripts/ct-asm-check.sh) | `measured` |
| `encapsulate` (in public key) | [`docs/adr/0003-kyberslash-audit.md`](docs/adr/0003-kyberslash-audit.md), [`scripts/kyberslash-guard.sh`](scripts/kyberslash-guard.sh) | `reviewed` |
| `verify`, `cmov`, `poly_frommsg` (no secret-dependent branches) | [`scripts/ct-asm-check.sh`](scripts/ct-asm-check.sh) (static branch count in `x86_64` + `aarch64` release asm, run in CI); [`scripts/ct-valgrind.sh`](scripts/ct-valgrind.sh) (Valgrind memcheck over keygen, encapsulation and decapsulation with secret RNG output, `x86_64` at opt-level 0, 1, 2, 3, s and z, run in CI; GHSA-h7mh-pvcw-w44r) | `reviewed` |
| Equality on every secret type (`SharedSecret`, decapsulation keys, `Keypair`, hazmat `Uake`/`Ake`, `kyberlib-hybrid` shared secrets) | [`crates/kyberlib/src/ct.rs`](crates/kyberlib/src/ct.rs) (`ct_eq` via `verify`); [`scripts/ct-asm-check.sh`](scripts/ct-asm-check.sh) fails if a secret type derives or hand-writes `PartialEq`, and counts `ct_eq` branches in release asm | `reviewed` |
| `poly_compress`, `poly_tomsg`, key serialisation | [`docs/adr/0003-kyberslash-audit.md`](docs/adr/0003-kyberslash-audit.md) | `reviewed` |

With the `fips` feature these operations run in the AWS-LC FIPS module
and its own constant-time properties apply.

[adr3]: https://github.com/sebastienrousseau/kyberlib/blob/main/docs/adr/0003-kyberslash-audit.md

The CT property is validated statistically by `dudect` ([#161][i161]) — see
`scripts/dudect.sh`. KyberSlash 1 & 2 (TCHES 2025) and the analogous
RustCrypto/ml-dsa CVE-2026-22705 (Feb 2026) both proved that "looks CT" is
not enough — every secret-dependent `/` or `%` is audited and replaced with
Barrett-style multiplication. The audit is documented in
[ADR 0003][adr3] and enforced going forward by the
`scripts/kyberslash-guard.sh` static check, which runs in CI on every PR.

## Supply Chain

| Control | Status |
|---|---|
| `cargo audit` | CI gate (Phase 0.8) |
| `cargo deny` | CI gate ([#141][i141]) |
| `cargo vet` | Audit imports from Mozilla, Google, Bytecode Alliance, ISRG, Embark, Fermyon ([#165][i165]) |
| Reproducible build | `vendor-build` CI job using `cargo vendor --offline --locked` |
| `Cargo.lock` committed | ✅ |
| Reusable workflows pinned to commit SHA | ✅ (pre-v0.0.7 used `@main` — fixed in [#141][i141]) |
| SLSA L3 build provenance | Every release from v0.0.23 (`release.yml`; [`docs/VERIFYING.md`](docs/VERIFYING.md)) |
| Keyless cosign signing | Every release from v0.0.23 (`release.yml`; [`docs/VERIFYING.md`](docs/VERIFYING.md)) |
| CycloneDX 1.6 CBOM | Every release from v0.0.23 (`scripts/cbom.sh`; validated by `scripts/check_cbom.py` from v0.0.25) |
| Signed commits on `main` | Enforced by branch protection (require signed commits) |

## FIPS / Regulatory Path

A pure-Rust crate cannot itself be FIPS 140-3 validated. For workloads
that require a CMVP-listed module (FedRAMP High, NIST SP 800-53 control
SC-13, CNSA 2.0) the **`fips` feature** ([#170][i170]) runs the typed
ML-KEM API inside the AWS-LC FIPS module through `aws-lc-rs`, keeping
kyberlib's API and the FIPS 203 key encodings. Which operations stay
outside the module, and what you must check for certificate coverage,
is in [`docs/FIPS.md`](docs/FIPS.md).

The **`verified` feature** ([#171][i171]) is reserved for a
`libcrux-ml-kem` backend (F\* + hax-verified panic-freedom, functional
correctness and secret-independence). It is a no-op today. Documented
caveat: Symbolic Software (eprint 2026/192, Feb 2026) found 3 bugs in
libcrux's verified code — verification is necessary, not sufficient.

[i141]: https://github.com/sebastienrousseau/kyberlib/issues/141
[i150]: https://github.com/sebastienrousseau/kyberlib/issues/150
[i159]: https://github.com/sebastienrousseau/kyberlib/issues/159
[i161]: https://github.com/sebastienrousseau/kyberlib/issues/161
[i165]: https://github.com/sebastienrousseau/kyberlib/issues/165
[i170]: https://github.com/sebastienrousseau/kyberlib/issues/170
[i171]: https://github.com/sebastienrousseau/kyberlib/issues/171

## Safe Harbour

We will not pursue legal action against researchers who:

- act in good faith,
- give us a reasonable window (≥ 90 days, or the published fix date,
  whichever is sooner) before public disclosure,
- avoid privacy violations, data destruction, and service disruption,
- limit testing to keys / inputs they themselves control.

# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)
with the pre-1.0 caveat that the **patch** number is the breaking-change axis:
`0.0.x` → `0.0.(x+1)` may break source compatibility. See `SECURITY.md` for the
versioning and support policy.

## [Unreleased]

### Changed

- `make bench-compare` compares against the `v0.0.27` baseline.

### Fixed

- `scripts/bench_regression.py` read every criterion comparison under
  `target/criterion`, including ones an earlier run had left, such as
  `compare/*` from `make paper-bench`. For 0.0.27 it counted 35
  benchmarks where the check measured 17, and a stale slowdown could
  have failed the gate. `--since FILE` now keeps only results written
  after FILE, and `make bench-compare` touches it before measuring;
  `make check-bench-gate` tests both cases. `docs/BENCHMARKS.md`
  records the 0.0.27 check with its 17 benchmarks, and the 0.0.27
  changelog entry is corrected.

## [0.0.27] - 2026-12-17

### Changed

- `make bench-compare` compares against the `v0.0.26` baseline, saved
  on the reference host for all 17 `api` benchmarks.
- Version 0.0.27. `cargo vet` records kyberlib and kyberlib-wasm
  0.0.27 as unpublished, audited as 0.0.26, and treats `kyberlib-simd`,
  on crates.io since 0.0.26, as a workspace crate built from its path.
- `docs/ROADMAP.md` marks the SIMD row released in 0.0.26.
- Release evidence from the reference host at `3edf84b`: the full
  dudect run passes on three benches, `max |t|` 2.11
  (`docs/audits/dudect/0.0.27.md`), and every latest-run reference
  points at it; `make bench-compare` against `v0.0.26` finds no
  regression (all 17 `api` benchmarks within 5%; first recorded as
  35, see Unreleased); the paper benchmark is rerun,
  so the paper's timings match its sources again.

### Fixed

- `CONTRIBUTING.md` described moving the test vectors to NIST ACVP as
  future work; it now says where the ACVP vectors are and how they run.
- The README's "When not to use" section still said kyberlib is pure
  Rust and SIMD would come from the libcrux backend, as did
  `docs/BENCHMARKS.md`, `docs/kyberlib/architecture.md`, the crate
  README and `scripts/miri.sh`. They
  now point to `kyberlib-simd` (ADR 0011); `miri.sh` says Miri runs
  without the `simd` feature. `docs/COMPARISON.md` names 0.0.26.
- The `unsafe` policy comment in `crates/kyberlib/src/lib.rs` said SIMD
  speed was the libcrux backend's job; it points to `kyberlib-simd`.

## [0.0.26] - 2026-12-16

### Added

- `docs/audits/dudect/0.0.26-aarch64.md`: a full dudect run of the
  aarch64 kernels (NEON, FEAT_SHA3) on an Apple M1 Pro, `max |t|` 2.52
  against 4.5, beside the x86_64 release report. `scripts/dudect.sh`
  now prints the CPU and its features on macOS (from `sysctl`), where
  it printed empty lines.
- `docs/ASSURANCE-CASE.md` section 6 names the source of each security
  claim the docs make: IND-CPA from Module-LWE, IND-CCA through the
  Fujisaki-Okamoto transform with implicit rejection, its EasyCrypt
  proof, the NIST categories and the failure rates (recomputed in CI).
  These are proofs about the scheme, not about this code. The glossary
  called IND-CCA a "correctness bar"; it is a security notion.
- `kyberlib-simd`, a new workspace crate that holds all of kyberlib's
  `unsafe` code, behind a safe API that declines (returns `false`) when
  the CPU lacks the features: a four-state Keccak-f[1600] (AVX-512VL,
  else AVX2), and the NTT, inverse NTT and basemul (AVX2). kyberlib
  keeps `#![forbid(unsafe_code)]`. Its new `simd` feature, on by
  default, uses them, and generates the matrix and samples noise four
  XOF calls at a time. The output is the same bytes: tests compare each
  kernel with the scalar code on random and extreme inputs, for every
  parameter set. Turn `simd` off for a build with no `unsafe` code in
  kyberlib's own crates; the Lean extraction is built that way.
- More kyberlib-simd kernels: one-state Keccak-f[1600] (AVX-512VL,
  as one lane of the four-state kernel), matrix rejection sampling
  (AVX2) and the eta = 2 binomial sampler (AVX2, constant time). With
  them kyberlib is faster than ml-kem 0.3.8 at every operation of every
  parameter set on an AVX-512 machine.
- A `key-cache` feature, on by default (off under `fips`): the typed
  keys of every parameter set keep the expanded matrix Âᵀ and the
  decoded t̂, built once by key generation or `from_bytes`, so
  encapsulation and decapsulation skip the matrix expansion. Each key
  grows by 6, 12 or 20 KiB; turn the feature off for small stacks. The
  modulus check of the encapsulation key is cached with them. Tests
  compare every result with the uncached functions, for real and
  tampered ciphertexts.
- A kyberlib-simd kernel for `Compress_10` and `Compress_11` (AVX2,
  constant time), tested against the scalar code on every i16.
- `KYBERLIB_SIMD=off|scalar|avx2` caps the kernels kyberlib-simd uses at
  run time (with `std`), so each path can be tested on one machine.
- CI job `simd-levels`: the unit and ACVP tests with kyberlib-simd
  capped at scalar, at AVX2 and uncapped (AVX-512 where the runner has
  it), and a no_std build with AVX2 enabled at compile time.
- `scripts/ct-valgrind.sh --canary`, run in CI: a build with a
  deliberate secret-indexed load and branch in the noise sampler, which
  memcheck must report. The suppressions now name each function by its
  full path instead of `*fill_entry*` and `*rej_uniform*`.
- A third dudect bench, on typed `MlKem768` keys (the cached, SIMD
  path the default build uses); `scripts/dudect.sh` prints the binary
  hash, commit, compiler, CPU features and SIMD cap.
- The white paper benchmark compares with `ml-kem` built with its
  default features (the matrix cache), and records the object ids of
  both crates, the manifests, the lock file and the harness.
- Fewer bounds checks in the codecs, the constant-time compare and
  select, and Keccak absorption: each now slices its input once.
- Matrix rejection sampling no longer branches on the candidate values
  (about one in five is rejected, too often for a branch predictor),
  and carries leftover bytes without dividing.

- `scripts/failure_probability.py` (`make check-failure-rate`, run in
  `make ci` and the docs-lint job) recomputes the ML-KEM decryption failure
  rate from the parameters in `paramsets.rs` and fails unless it is at most
  the FIPS 203 value and within half a bit of it: 2^-138.94, 2^-165.01 and
  2^-174.96 with the FIPS 203 decoder, against 2^-138.8, 2^-164.8 and
  2^-174.8 published.
- `proofs/lean/`: the Lean 4 project for the Charon and Aeneas track,
  with the toolchain pinned in `toolchain.env`;
  `scripts/lean-extract.sh` and the manual `Lean extraction` workflow
  extract the crate. Every function extracts, and the Lean model builds
  with no `sorry`. The theorems proved on it are listed below.
- `scripts/lean_dedup_fields.py` works around AeneasVerif/aeneas#1245.
- `tests/test_acvp_key_checks.rs` runs the 60 NIST ACVP
  `encapsulationKeyCheck` and `decapsulationKeyCheck` cases through the
  public API, so `make acvp` now runs all 240 vectors. Every invalid
  encapsulation key in this vector set has the wrong length; unit tests
  cover the modulus check.
- Lean theorems for every compression the crate performs:
  `Compress_1` (alone and after `barrett_reduce`), `Compress_4`,
  `Compress_5` and `Decompress_4`, besides `d = 5, 10, 11`.
- `encapsulate_from_seed(&m)` on `MlKem512EncapKey`, `MlKem768EncapKey`
  and `MlKem1024EncapKey`: FIPS 203 `ML-KEM.Encaps_internal`. With
  `KemCore::generate_from_seed` it lets an RNG from any `rand` version
  drive every operation. Before, `rand` 0.9 RNGs failed with "multiple
  different versions of crate `rand_core`" (users.rust-lang.org topic
  129281); the crate README shows both routes. `tests/test_seeded_encaps.rs`
  checks it against the 75 ACVP encapsulation vectors.
- `scripts/kyberslash_asm.py` (`make kyberslash-asm`, CI job
  `kyberslash-asm`) checks the compiled library for KyberSlash: release
  assembly for x86_64, aarch64, Cortex-M4, RISC-V and wasm32 at
  opt-level 3, s and z must divide only on public operands. At opt-level
  z the compiler turns `/ 3329` into a divide instruction, as the paper
  found for C at `-Os`; kyberlib has none on a secret path.
- `tests/test_differential_mlkem.rs`: for 256 seeds per parameter set,
  kyberlib and RustCrypto `ml-kem` must agree byte for byte on
  `KeyGen_internal`, `Encaps_internal`, cross decapsulation and the
  implicit-rejection secret of a tampered ciphertext. With the `fips`
  backend tests (AWS-LC), kyberlib is now cross-tested against two
  independent implementations.
- `benches/compare.rs` (`make paper-bench`) times kyberlib against
  RustCrypto `ml-kem` 0.3.8 in one run on one machine; `ml-kem` is a new
  dev-dependency, approved by name, and is not linked into the library.
- `paper/`: a white paper on kyberlib built with inclusio, whose facts
  `scripts/paper_facts.py` generates from the repository
  (`make paper`, `make check-paper`).

- `make paper-arxiv` (`scripts/paper_arxiv.py`): an arXiv source bundle
  of the white paper that compiles with pdfLaTeX and inclusio's
  `pub-arxiv` class, with the facts pre-generated.
- CI prints the axioms of every Lean theorem (`PrintAxioms.lean`).
- The paper generator checks the ACVP files against
  `tests/acvp/SHA256SUMS`, the NTT factorisation, the FIPS 203 decoding
  intervals, and whether the core crate changed since the benchmark run.
- aarch64 kernels in kyberlib-simd: Keccak-f[1600] on two states at
  once with FEAT_SHA3 (`EOR3`, `RAX1`, `XAR`, `BCAX`), used for the
  four-state batches and for single states; and NEON kernels for the
  NTT, inverse NTT, basemul, `Compress_10` and `Compress_11`, matrix
  rejection sampling and the eta = 2 and eta = 3 binomial samplers
  (constant time). Detection runs at run time with `std`
  (`KYBERLIB_SIMD=off` caps them like the x86 kernels), from the build's
  target features without it. kyberlib's tests compare each with the
  scalar code. On an Apple M1 Pro, against ml-kem 0.3.8 with its
  default features (`cargo bench -p kyberlib --bench compare`), kyberlib
  now takes 0.81 to 0.95 of the time for encapsulation and
  decapsulation and 0.92 to 1.00 for key generation; before, these
  kernels did nothing on aarch64 and it took 1.44 to 1.70 times as
  long. Against ml-kem with its `zeroize` feature on (kyberlib always
  wipes its keys), it is faster at every operation (0.79 to 0.96, an
  interleaved run outside the repository). `docs/BENCHMARKS.md` has
  the table.
- `kyberlib_simd::keccak_f1600_x4_live` permutes only the states a
  batch uses (on aarch64, one pass of two states for a batch of one
  or two), and `kyberlib_simd::cbd3` adds the eta = 3 sampler.
- A CI job on a Linux aarch64 runner (`SIMD level aarch64 Linux`) runs
  the kyberlib-simd and kyberlib tests and the ACVP vectors at
  `KYBERLIB_SIMD` off, avx2 and max, and the no_std build with
  FEAT_SHA3 enabled at compile time. On Linux the SHA-3 Keccak is
  chosen by run-time detection, which the macOS job never exercises.
- `docs/ROADMAP.md` (what is planned for 2027 and what is not) and
  `docs/ASSURANCE-CASE.md` (trust boundaries, secure design principles
  and common weaknesses, each with its evidence), and a Developer
  Certificate of Origin section in `CONTRIBUTING.md`.

### Changed

- The third-party audit is tracked in the status checklist of
  `docs/audits/README.md` instead of issue #280, which is closed: the
  audit gates `v1.0.0`, not each `0.0.x` release, and an open tracker
  kept the repository from ever reaching zero open issues before a tag.
  `SECURITY.md`, the roadmap, the assurance case, the v1.0 checklist,
  the RFP, the audit materials and the two unpublished crates' READMEs
  link the checklist.
- Faster, still safe Rust: the NTT and inverse NTT run 8 lanes at a
  time (16-bit multiply-high lanes on SSE2 and NEON), and basemul
  accumulates all k products in 32 bits with one reduction per
  coefficient. Pinned micro-benchmarks: NTT 479 to 320 ns, inverse NTT
  960 to 351 ns, k = 3 accumulation 789 to 326 ns. Outputs are
  bit-identical to the old code, which the new tests keep as an oracle.
- Encapsulation keys keep `H(ek)`, computed once at construction (or
  copied from the decapsulation key at key generation), instead of
  hashing the whole key on every encapsulation. `from_bytes` and
  `try_from_slice` on an encapsulation key now cost one SHA3-256.

- Loops that mutate through an iterator are index loops, and
  `Compress_d` and `Decompress_d` are per-coefficient helpers in
  `reference/compress.rs`, so Charon and Aeneas can translate the crate.
  Behaviour is unchanged: ACVP passes 180/180, and new tests check the
  helpers against FIPS 203 on every input.
- The `rng` parameter of `rng::randombytes` is now `random`. A parameter
  name is not part of the API.
- The README demo GIF is served from cloudcdn.pro
  (`kyberlib/v1/images/demo-0.0.25.gif`), a versioned copy that is
  byte-identical to `.github/demo.gif`, so the image no longer depends
  on `raw.githubusercontent.com`. `make demo` still renders
  `.github/demo.gif`.

### Fixed

- The white paper still said kyberlib runs its scalar code on AArch64,
  that its SIMD kernels are for `x86_64` only, and cited the 0.0.25
  dudect run. It now names the aarch64 kernels, summarises the M1
  comparison with `ml-kem` (0.81 to 1.00 times its time, outside the
  table, which stays the pinned x86 run) and cites both 0.0.26 dudect
  reports.
- `make bench-compare` stopped at the first benchmark added since the
  baseline release (criterion has nothing to compare it with), so the
  release regression check could not run against `v0.0.25`. It passes
  `--baseline-lenient` now, and `scripts/bench_regression.py` lists
  every benchmark it could not compare, so a renamed benchmark cannot
  leave the gate unnoticed; `scripts/test_bench_regression.py`
  (`make check-bench-gate`, run in CI) tests the gate.
- `kyberlib-wasm`'s README linked the root README's "Release
  artefacts" section, which the README rewrite removed; it links
  `docs/VERIFYING.md` now.
- The audit RFP targeted `v0.0.22` and told vendors kyberlib had no
  `unsafe` code; it now proposes `v0.0.26` and puts `kyberlib-simd` in
  scope. `docs/COMPARISON.md` and `docs/kyberlib/safety.md` say where
  the `unsafe` code is.
- `SECURITY.md` listed SLSA, cosign and the CBOM as planned (they ship
  with every release from 0.0.23), and `CONTRIBUTING.md` described a
  single-crate layout and an email channel for security reports that
  no longer exist.
- `scripts/ct-asm-check.sh` failed on macOS: Mach-O assembly omits
  most `.cfi_endproc` lines, so the checked functions' bodies ran into
  the functions after them (78, 74 and 29 branches counted where 4, 4
  and 1 are allowed). A body now also ends at the next global label;
  a planted branch is still caught. Introduced in 8aa9dba.
- `Poly::new` is now an inline `const fn`: `[Poly::new(); N]`
  workspaces were filled by calling it once and copying the result
  into each slot.
- dudect-bencher 0.7.0 writes class 0 for both classes in its raw log;
  `scripts/dudect.sh` relabels it by position (Left, Right pairs).
- The white paper's abstract still gave the earlier ratio against
  `ml-kem`, and said the Lean extraction builds with default features
  (it builds with `--no-default-features --features std`).
- kyberlib-simd's AVX-512 detection also checks AVX2, which the
  AVX-512 kernels use too (a hypervisor can mask one without the
  other), and `rej_uniform` declines a start count past 256 instead of
  overflowing (found by an independent review of the kernels; neither
  was reachable from kyberlib).
- Docs said `no_std` needs an allocator; the core crate never allocates,
  and a Cortex-M4 binary links without one.
- `failure_probability.py` reports the strict, per-bit, mean and
  conservative events; `--check` now requires the conservative tail
  (|T| >= 832) to round to the FIPS 203 rate, as it does for all three
  sets, instead of a half-bit tolerance.
- White paper revised after two external reviews: the NTT root argument,
  the decoding intervals, the Barrett overflow description, the scope of
  the proofs, input checks, zeroization conformance, test and timing
  claims, and references.
- `scripts/kyberslash-guard.sh` never matched: its awk patterns ended in
  `\b`, a backspace in awk, so the KyberSlash source guard passed any
  input since 0.0.7. It now catches the paper's three vulnerable lines,
  which `scripts/test-kyberslash-guard.sh` checks in CI. The library
  source was clean: re-audited against the paper, see ADR 0003.

- `barrett_reduce` subtracted in `i16`, which overflowed for the 2285
  inputs with |a| ≥ 31626: a panic in builds with overflow checks (the
  dev and test profiles), a correct wrapped result in release. It now
  subtracts in `i32`. No caller reaches those inputs; the Lean model
  found it, and a new test covers every `i16`.

- The docs of `MlKem512DecapKey::from_bytes`,
  `MlKem1024DecapKey::from_bytes` and the deprecated
  `api::decapsulate` now say that they skip the FIPS 203 §7.3 hash
  check, and point to `try_from_slice` for untrusted bytes. A test
  pins that behaviour.

## [0.0.25] - 2026-12-12

### Added

- **Strict FIPS decapsulation.** `kyberlib::fips::try_decapsulate::<P>`
  (raw bytes) and `try_decapsulate` on `MlKem512DecapKey`,
  `MlKem768DecapKey` and `MlKem1024DecapKey` never fall back to the
  pure-Rust code. With the `fips` feature, a key the AWS-LC module
  rejects or a failure inside the module is returned as `InvalidKey`,
  `Decapsulation` or `InvalidLength`; FIPS 203 implicit rejection still
  returns `Ok` for a tampered ciphertext of the right size. Without
  `fips`, `try_decapsulate` always returns `Ok`. The infallible
  `decapsulate` keeps its fallback.

### Changed

- **kyberlib-hybrid's TLS clients propagate backend failures.** The
  `X25519MlKem768`, `SecP256r1MlKem768` and `SecP384r1MlKem1024` client
  `decapsulate` methods use `try_decapsulate`, so with `fips` an AWS-LC
  failure reaches the TLS stack as an error it can answer with
  `internal_error` (RFC 10024). X-Wing keeps its infallible interface,
  as its draft defines it.
- **Dependencies.** 45 lockfile updates that the imported cargo-vet
  audits cover, among them aws-lc-rs 1.20.0 and aws-lc-fips-sys 0.14.5,
  and serde, serde_core and serde_derive 1.0.230, replacing the yanked
  1.0.229. 37 other available updates have no published audit and stay
  at their audited versions. Third-party packages: 251 to 250.
- **criterion 0.8.2** (benchmarks only, from 0.5.1), without default
  features: eleven packages leave the lockfile (plotters, rayon,
  crossbeam and their dependencies) and two arrive (`alloca`,
  `page_size`), so third-party packages go from 250 to 241. The
  benchmarks use `std::hint::black_box`. The one cargo-vet exemption
  moves from criterion 0.5.1 to 0.8.2.

### Fixed

- **kyberlib-hybrid client errors follow RFC 10024 §4.2.** A client-side
  ML-KEM failure (possible only with the `fips` backend) is now always
  `KyberLibError::Decapsulation` (`internal_error`), so it can never be
  confused with the `InvalidKey` a bad peer share returns
  (`illegal_parameter`).
- **The release CBOM is valid CycloneDX 1.6.** The 0.0.24 CBOM used
  enum values the schema does not define (`mode: cca`,
  `padding: implicit-rejection`, `browser-wasm`, `wasm32`), carried
  v0.0.7-era metadata and described only ML-KEM-768. It now has one
  cryptographic asset per parameter set, linked through `provides`, and
  `scripts/check_cbom.py` validates it in the release workflow.

### Documentation

- `docs/audits/READINESS.md` is the single capability and evidence
  matrix, reconciled with the v1.0 checklist and `docs/FIPS.md`;
  `docs/kyberlib-hybrid/spec.md` records RFC 10024 as published.
- `docs/COMPARISON.md` refreshed for 0.0.25 with dated crates.io facts.
- `docs/audits/dudect/0.0.25.md`: a full dudect run on this release
  (200,000 samples per class on a pinned core) finds no leak in
  either decapsulation test: |t| = 2.06 and 2.70, under the 4.5 gate.
- `docs/kyberlib-hybrid/spec.md` reconciles kyberlib-hybrid with RFC 10024
  clause by clause: each of its six normative statements, the check that
  meets it, the error it returns, the TLS alert it maps to, and the test.
  The crate README, rustdoc, guide and `docs/POLICIES.md` cite RFC 10024
  in place of the draft.
- [ADR 0010](docs/adr/0010-c-ffi-boundary.md): the C ABI stays in
  `kyberlib-c`, outside the `#![forbid(unsafe_code)]` core, and stays
  unpublished until it has the full API, a checked header, C-side ACVP
  tests and a third-party review.
- The README's ecosystem table states each component's real status; the
  CLI, C library and SDKs are marked experimental previews.
- Benchmarks re-measured on the release reference host; every operation is
  within 1.5% of 0.0.24 (`docs/BENCHMARKS.md`). The demo GIF is re-rendered.
- The README states that kyberlib is maintained in a personal capacity,
  independent of any employer.

## [0.0.24] - 2026-12-08

No change to the library: `crates/kyberlib/src` is identical to 0.0.23.
This release corrects what the release ships and records the evidence
0.0.23 left open.

### Changed

- **Release SBOMs for published crates only.** The release attaches the
  CycloneDX SBOMs of `kyberlib` and `kyberlib-wasm`, the crates on
  crates.io, and fails if either is missing. 0.0.23 also attached those of
  the unpublished `atty`, `xtask`, `kyberlib-hybrid` and `kyberlib-pkcs8`.
- **`mise.toml` pins the tools `make ci` and the release audit use**
  (cargo-machete, cargo-deny, cargo-vet, cargo-cyclonedx, cosign,
  actionlint and others), so their mise shims resolve in this repository
  instead of stopping with "No version is set".

### Documentation

- **v1.0 checklist item 3 met.** The full Miri sweep, big-endian
  included, passed on the 0.0.23 release commit
  ([run 47948771365](https://github.com/sebastienrousseau/kyberlib/actions/runs/47948771365)).
- **Signed releases now count.** OpenSSF Scorecard's Signed-Releases
  check reads the 0.0.23 assets: it rose from 0 to 2 and the overall
  score from 7.7 to 7.9.

## [0.0.23] - 2026-12-07

### Security

- **curve25519-dalek >= 5.1.0 (RUSTSEC-2026-0620).** kyberlib-hybrid
  moves to x25519-dalek 3.0 and sets a curve25519-dalek floor of 5.1.0,
  so no version with the AVX-512 scalar-multiplication bug resolves; the
  advisory's deny.toml ignore is gone. The X25519 secrets are now held
  as bytes, because x25519-dalek 3's `StaticSecret` is wiped only on
  drop and not by `Zeroize`; a `StaticSecret` is built for each use. The
  secret is still 32 bytes drawn from the caller's RNG, so outputs are
  unchanged, and the public API stays on rand_core 0.6. Cargo.lock also
  leaves yanked chacha20 0.10.0 and pin-project-lite 0.2.17 and unsound
  rustix 1.1.4 (RUSTSEC-2026-0486).
- **serde_json >= 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650).** The
  workspace floor moves from 1.0 to 1.0.157, so no version with the
  `RawValue` validation skip or the stack overflow on deeply nested
  input resolves. serde_json is a dev-dependency only (the ACVP and
  Wycheproof vector parsers, and criterion); no published crate links
  it. `cargo update --precise` also moved errno, rustix and tempfile's
  Windows-only `windows-sys` requirement to 0.61.2, already in the lock.
- GHSA-h7mh-pvcw-w44r:
  in 0.0.18 and earlier, LLVM compiled the masks in `poly_frommsg`,
  `cmov` and `verify` into secret-dependent branches or addresses at
  some optimisation levels, including the default opt level 3 for
  `verify`. Fixed in 0.0.19. Reported by Gabriel Byers.

### Added

- `CT Valgrind check` CI job and `make ct-valgrind`
  (`scripts/ct-valgrind.sh`, `examples/ct_valgrind.rs`): memcheck
  tracks secret RNG output through keygen, encapsulation and
  decapsulation at opt-level 0, 1, 2, 3, s and z.

### Changed

- **The API docs move to docs.kyberlib.com**, on Cloudflare Workers
  instead of GitHub Pages, through the shared `docs.yml` with `host:
  cloudflare`. `/` and `/kyberlib` answer with a 301 to
  `/kyberlib/index.html`, every page gets security headers, a missing
  page gets a 404 status, and doc.kyberlib.com answers with a 301 to the
  same path on docs.kyberlib.com.
- **Release assets Scorecard can see, and the SBOM that was missing.**
  The cosign signature is now `kyberlib-<v>.crate.sigstore.json` (was
  `.cosign-bundle.json`) and the SLSA provenance bundle is attached as
  `kyberlib-<v>.crate.intoto.jsonl`, the names OpenSSF Scorecard's
  Signed-Releases check looks for; it scored 0 although every release
  was signed. The CycloneDX SBOM step wrote every crate's SBOM under one
  fixed name that the copy pattern never matched, so releases up to
  0.0.22 shipped without one; each crate's `<package>.cdx.json` is now
  attached. `SHA256SUMS` and `SHA512SUMS` are computed last, so they
  cover the signature and provenance bundles too. `docs/VERIFYING.md`
  shows the offline `gh attestation verify --bundle` check.
- CI actions: `taiki-e/install-action` 2.90.13, and the shared docs
  pipeline at `sebastienrousseau/pipelines` `c7ae0ef`, which puts the
  rustdoc stub 301s before the dynamic rules (Dependabot #284).

### Fixed

- **The weekly full Miri sweep fits its 240-minute limit again.** The
  CCTV `modulus` walk and the Wycheproof suites ran every vector under
  Miri, so the 2026-12-07 sweep was cancelled at the limit with
  `test_cctv` alone at 3 h 15 min; the last green sweep predated those
  suites. Under Miri only, they now check a fixed sample (every edge
  case and every 64th modulus edit; every 16th Wycheproof case), so
  Miri still runs each decoding and rejection path. Native runs, and the
  required `Extra vectors (Wycheproof)` job, still check every vector
  and the upstream digest.

## [0.0.22] - 2026-12-06

### Added

- `.github/workflows/devcontainer.yml` builds the dev container whenever
  `.devcontainer/` changes, checks the tools it promises and runs its
  `postCreateCommand` as the `vscode` user.
- `docs/audits/dudect/0.0.22.md`: a full dudect run on this release
  passes (`max |t|` 1.95 against the ±4.5 gate).
- The project holds the OpenSSF Best Practices passing badge
  ([project 17546](https://www.bestpractices.dev/projects/17546)); the
  README shows it beside the Scorecard badge. This answers Scorecard's
  best-practices check (code-scanning alert #27).

### Fixed

- The dev container's `postCreateCommand` failed for the `vscode` user:
  the image's `cargo install` ran as root and left a root-owned crate
  cache in `/usr/local/cargo`, so `cargo fetch` was denied. The image now
  drops that cache, as the base image ships without one. The new
  devcontainer job found it.
- `make vet` runs `cargo vet --locked`, as CI does. `cargo vet check`
  fetched missing records in memory, so a version bump without its
  `[[unpublished.*]]` entries in `supply-chain/imports.lock` passed
  locally and failed in CI; the release process now says to record them.

### Changed

- The third-party audit is tracked in #280, which replaces the closed
  #177. Decision D1 is made: the audit follows M2, which is done, so the
  RFP (`docs/audits/RFP-v1.0.md`) now targets `v0.0.22`. Decision D2 is
  made too: `kyberlib-hybrid` and `kyberlib-pkcs8` stay unpublished until
  the audit closes.
- `docs/RELEASE-1.0-CHECKLIST.md` is refreshed with current evidence for
  items 2 and 4 to 7: no SemVer-breaking change since `v0.0.19`, the fuzz
  soak and the API freeze can both be met from 2027-01-02, and only the
  `criterion` exemption remains in `cargo vet`.
- `SECURITY.md` cites the 0.0.22 dudect run as the constant-time
  evidence for decapsulation.

### Dependencies

- `sha2` 0.11.3 and `hybrid-array` 0.4.15, from Dependabot #275 without
  its move of `bindgen` to `syn` 3, which breaks the `fips` build.
  `hybrid-array` is trusted through the RustCrypto/hybrid-array trusted
  publisher in `cargo vet`, as `sha2` and `kem` already are.
- GitHub Actions updates from Dependabot #276: `taiki-e/install-action`
  2.90.12, `cargo-deny-action` 2.1.5, `cargo-semver-checks-action` 2.10
  and `setup-node` 7.2.0, each pinned to its release commit.
- The devcontainer image moves from `devcontainers/rust` 1 to 2.1
  (Dependabot #274), still pinned by digest. Built and checked locally:
  Rust 1.100.0 on Debian bookworm, the `vscode` user, cargo-deny and
  cargo-machete install, and the `postCreateCommand` passes.

## [0.0.21] - 2026-12-05

### Added

- The `kem-traits` feature implements the RustCrypto `kem` 0.3 traits
  (`Kem`, `Encapsulate`, `Decapsulate`, `Generate`, `FromSeed`) for
  `MlKem512`, `MlKem768` and `MlKem1024`, in `kyberlib::kem_traits`
  (#155). This lets kyberlib work with HPKE crates and other code
  written against those traits. Its `EncapsulationKey` can only be
  imported through the FIPS 203 §7.2 modulus check, and it runs the same
  code as the typed API, including the `fips` backend. New dependencies:
  `kem` 0.3.0 and `hybrid-array` (already in the graph), both approved
  by name and both optional. The parameter-set markers now also derive
  `Default`, `PartialOrd` and `Ord`.

### Changed

- GitHub release notes follow the standards layout. The highlights are
  written by hand in `.github/releases/v<VERSION>.md`.
  `scripts/release_notes.py` adds the rest:
  - What's Changed lists each pull request from the GitHub API, where the
    notes for 0.0.19 and 0.0.20 had a placeholder line;
  - the checksums cover every attached asset, where they listed only 2 of 5;
  - the Full Changelog link is back, because the publish job now fetches
    every tag.
- The release workflow stops before publishing when the highlights are
  missing or malformed, or when the tag is not exactly 0.0.1 above the
  previous one (standards `AGENTS.md` section 3).
- Highlights for every published release, 0.0.1 to 0.0.20, are recorded
  in `.github/releases/`, so each release page can be regenerated.
- Versions 0.0.8, 0.0.9 and 0.0.12 to 0.0.16 now have signed tags and
  GitHub releases on the commits that carried them. None of them went to
  crates.io; each release says so and names the version that carried it
  there (0.0.10 or 0.0.17). Each has a source tarball and its SHA-256.
- The devcontainer base image is pinned by digest, and Dependabot keeps it
  current. CI installs wasm-pack 0.15.1 from its release tarball after
  checking the SHA-256, instead of piping an installer script into `sh`.
  This clears OpenSSF Scorecard's two Pinned-Dependencies alerts.

## [0.0.20] - 2026-12-05

### Security

- Every secret type except `SharedSecret` (done in 0.0.19) now compares
  in constant time too: `MlKem512/768/1024DecapKey`,
  `Keypair`, hazmat `Uake` and `Ake`, and the `kyberlib-hybrid` shared
  secrets (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024,
  X-Wing). `ct-asm-check.sh` fails if a secret type derives `PartialEq`.
- A full dudect run (200k samples per class, pinned core) finds no leak
  in decapsulation: `max |t|` 1.78 against ±4.5
  (`docs/audits/dudect/0.0.20.md`). The release workflow now refuses a
  tag without a full, passing dudect report for that version.

### Added

- C2SP CCTV `strcmp` and `modulus` vectors (all 2,595 invalid
  encapsulation keys, regenerated and digest-checked) and Go
  `crypto/mlkem`'s final-FIPS-203 accumulated test (10,000 vectors), in
  `tests/test_cctv.rs`.
- A nightly fuzz crash keeps its input as a workflow artifact and opens
  or updates a `Fuzz soak failure` issue.
- `make bench-compare` and `scripts/bench_regression.py`: a release
  fails on any operation more than 5% slower than the previous release.
- `scripts/check_complexity_metrics.py`: cyclomatic, cognitive and
  Halstead-difficulty ceilings against a baseline that may only shrink.

### Changed

- `sha2` 0.11.2 (kyberlib's `90s` feature, and `pkcs5`) and `clap` 4.6.10
  (`xtask` only).
  `check_lock.py` fails if `bindgen` resolves to `syn` 3, which breaks
  the `fips` build.

## [0.0.19] - 2026-12-05

### Security

- `SharedSecret`'s `PartialEq` compares in constant time through the
  internal `verify`, instead of a slice `==` that may exit early.
- `poly_frommsg`, `cmov` and `verify` pass their secret masks through a
  `core::hint::black_box` value barrier (Clangover, CVE-2024-37880), and a
  `CT assembly check` CI job counts branches in their release assembly.
- `SECURITY.md` labels each constant-time claim with its evidence.

### Added

- Wycheproof ML-KEM vectors for all three parameter sets
  (`tests/test_extra_vectors.rs`, `Extra vectors (Wycheproof)` job).
- Fuzz seed corpus, `fuzz_pkcs8_parse` and `fuzz_hybrid_decap` targets, a
  60-second smoke job that can fail, a nightly soak and ClusterFuzzLite.
- OpenSSF Scorecard workflow, governance files and a docs-lint job.

### Removed

- The legacy pq-crystals Round 3 KAT harness (`tests/test_kat.rs`); its
  vectors predate FIPS 203 and it never ran in CI.

## [0.0.18] - 2026-11-27

### Changed

- **kyberlib no longer depends on `zeroize_derive` or `syn`.** Its
  `Zeroize` and `ZeroizeOnDrop` impls are written in the crate (a
  private `zeroize_fields!` macro) instead of derived, so the
  workspace's `zeroize` no longer turns on `derive` and a dependent's
  lockfile no longer gains a proc-macro build of `syn` 2 through
  kyberlib. Every impl stays, and clears the same fields: `Keypair`
  (both keys), `SharedSecret`, `MlKem512/768/1024DecapKey`, and all five
  fields of `Uake` and `Ake`, each zeroized on drop.
  `kyberlib-hybrid` keeps its derives (`x25519-dalek` enables `derive`
  there regardless).

### Fixed

- `kyberlib-pkcs8`'s `rejects` test declares that it needs `alloc`, so
  a build without default features skips it instead of failing.
- `atty-compat` inherits the workspace lints (a cargo 1.100 warning).

## [0.0.17] - 2026-11-27

The first release since 0.0.11: it also ships everything listed under
0.0.12 to 0.0.16 below.

### Security

- **kyberlib-pkcs8: a crafted encrypted key no longer panics**
  (GHSA-ppxp-qw4c-43c9, low). `decrypt_pkcs8_der`,
  `decrypt_pkcs8_der_with_limits` and `decrypt_pkcs8_pem` panicked in
  `pkcs5` 0.8.1 on scrypt `N = 0`, which passed the memory limit
  (`128 * r * N = 0`). Parameters RFC 7914 forbids (`N` not a power of
  two from 2, `r` or `p` of 0, `r * p` from 2^30) are now refused with
  `AlgorithmParametersInvalid`. The trait method
  `DecodePrivateKey::from_pkcs8_encrypted_der` calls `pkcs5` directly
  and panics until a `pkcs5` release carries RustCrypto/formats#2537.
- `SECURITY.md` named an address that cannot receive mail; reports now
  go through GitHub's private vulnerability reporting.

### Removed

- **BREAKING: the `kyber512`, `kyber768` and `kyber1024` features**
  (#158). The parameter set is a type: `MlKem512`, `MlKem768` and
  `MlKem1024` in every build. The soft-deprecated untyped API
  (`keypair`, `encapsulate`, `decapsulate`, the `KYBER_*` constants) is
  ML-KEM-768, as every default build already had it. A build that names
  one of the features fails to resolve; drop `"kyber768"`, and use the
  typed API for 512 and 1024.
- `sha3` and six crates it brought (`keccak`, `digest`,
  `crypto-common`, `block-buffer`, `generic-array`, `version_check`):
  X-Wing now uses kyberlib's own FIPS 202 routines.

### Added

- `kyberlib::hash::{sha3_256, shake256}`: the FIPS 202 hashes ML-KEM
  runs, for constructions on top of it such as X-Wing.
- `sha3_256` in kyberlib-wasm: browsers' WebCrypto has no SHA-3, and a
  browser X-Wing (ML-KEM-768 + X25519) combines with SHA3-256.
- REUSE 3.3 lint in CI (#126).

### Fixed

- `keccak_squeeze` wrote whole 64-bit words, so a SHAKE output whose
  length is not a multiple of 8 overran the buffer and underflowed its
  counter. ML-KEM only asks for multiples of 8 and was not affected;
  the squeeze now works byte by byte, as the C reference does.
- `make ci` failed on `--all-features`, which enabled the three
  security levels together; it now runs what CI runs.

### Changed

- `taiki-e/install-action` 2.90.6 to 2.90.8 (#263).

## [0.0.16] - 2026-11-27 (shipped in 0.0.17)

### Removed

- **BREAKING: the AVX2 backend, the `avx2` and `nasm` features and the
  `kyberlib-asm` crate** (#143, ADR 0009). The backend never compiled,
  back to the first commit; SIMD will come from the libcrux backend
  (#171, #172). `#![forbid(unsafe_code)]` now holds in every build, and
  the `cc` and `nasm-rs` build dependencies are gone.

### Added

- CI runs the NIST ACVP vectors (all 180). The test only compiles its
  cases under `--cfg KYBER_SECURITY_PARAMETERat`, so the plain test run
  had never executed them.
- `make reuse` (part of `make ci`): the repository is now REUSE 3.3
  compliant (it was not on `main`).
- `make demo` and `.github/demo.gif`, rendered with VHS from
  `.github/demo.tape`.
- `docs/POLICIES.md` (versioning, MSRV, what counts as breaking),
  `docs/MIGRATION.md`, `docs/adr/TEMPLATE.md`, ADR 0009.

### Changed

- Documentation lives under one `docs/` root: the root `doc/` and each
  crate's `doc/` moved to `docs/` and `docs/<crate>/`.
- The root README follows the house README template.
- The `insta` snapshot tests do not run under Miri (they spawn
  processes); the full weekly Miri sweep now passes, including the
  big-endian target (v1.0 checklist item 3 met).

### Fixed

- Documentation that described the AVX2 backend as working (including
  constant-time guarantees in SECURITY.md), a kyberlib comparison column
  stuck at 0.0.7, the crate README's "60 / 60" ACVP count (it is 180),
  stale statements in PLAN.md, four broken links, and a missing ADR
  template that CONTRIBUTING.md told contributors to copy.
- `bindgen` (build dependency of the `fips` backend) is locked to
  `syn` 2 again; a lock refresh had moved it to `syn` 3, which it
  cannot compile against.
- Nine reference-backend loops iterate the polynomial vector instead
  of indexing it, for Rust 1.100's `needless_range_loop`; output is
  unchanged.

### Dependencies

- Minor and patch updates from Dependabot #260 (`aes` 0.9.4,
  `crypto-bigint` 0.7.11, `cc` 1.11.3) and GitHub Actions updates
  from #257.
- `sha3` stays at 0.10 (#259 is open): 0.12 brings `cpufeatures` 0.3
  next to the 0.2 that `x25519-dalek` 2 uses, and `x25519-dalek` 3
  needs `rand_core` 0.10.

## [0.0.15] - 2026-11-27 (shipped in 0.0.17)

### Changed

- **BREAKING: `Uake` and `Ake` moved to `kyberlib::hazmat::kex`**
  behind the `hazmat` feature (#156, ADR 0008), with their constants,
  message types and the `kyberlib_uake_*` / `kyberlib_ake_*` macros.
  Their authentication is implicit only (no key confirmation or
  transcript binding) and neither protocol is standardised; the module
  now documents that threat model. The legacy aliases `PublicKey`,
  `SecretKey`, `SharedSecret`, `Encapsulated` and `Decapsulated` stay at
  the crate root.
- **BREAKING: public types are `#[non_exhaustive]`** across kyberlib,
  kyberlib-hybrid, kyberlib-pkcs8 and kyberlib-wasm (#157); struct
  literals and exhaustive matches no longer compile outside the crate.
  `Keypair` is the annotated exception. `DecryptLimits` gains
  `with_max_*` builders.
- The ML-KEM-512/1024 wrappers moved from `ml_kem.rs` to
  `ml_kem_sized.rs` (no API change), bringing `ml_kem.rs` from 742 to
  594 lines.

### Added

- `doc/RELEASE-1.0-CHECKLIST.md`: the v1.0.0 criteria with today's
  status (#178).
- ADR 0007: kyberlib will not be submitted for CMVP validation; use the
  `fips` feature (#179). ADR 0008: the `Uake` / `Ake` move.
- CI: a `hazmat` job and a `#[non_exhaustive]` guard
  (`make non-exhaustive-guard`).

### Fixed

- The weekly full Miri sweep timed out every week since at least
  2026-10-19; property tests now run 4 cases under Miri and the job has
  240 minutes.
- ADR 0005 and 0006 described the `fips` and seeded-keygen work as
  planned; they now record what shipped and how it differs.
- `crates/kyberlib/doc/release-process.md` and
  `doc/audits/MATERIALS.md` contained stale statements (draft releases,
  tag message, ML-KEM-512/1024 "not built", dudect "not wired").
- The READMEs were stuck at 0.0.11 and wrong in places: they listed
  `fips` as a planned stub (shipped in 0.0.12), the hybrid and PKCS#8
  crates as skeletons, linked unpublished crates to crates.io, cited
  closed Dependabot PRs (#180, #181) as plans, and recommended `avx2`
  for production. They now describe 0.0.15.

### Known issues

- `--features avx2` (and `nasm`) does not compile: a CI run on x86_64
  (42357137681) reported 20 errors, and its key generation also lacks
  the FIPS 203 domain-separation byte. Do not enable it; the port is
  #143.

## [0.0.14] - 2026-11-27 (shipped in 0.0.17)

### Added

- **Password-encrypted PKCS#8** in kyberlib-pkcs8 (feature `encryption`):
  `PrivateKey::decrypt_pkcs8_der` / `decrypt_pkcs8_pem` read PBES2
  `EncryptedPrivateKeyInfo` files (PBKDF2 with HMAC-SHA-2, or scrypt;
  AES-CBC) as `openssl pkcs8 -topk8` writes them, and
  `encrypt_to_pkcs8_der` / `encrypt_to_pkcs8_pem` write scrypt +
  AES-256-CBC, which OpenSSL 3.5 decrypts. Encryption takes the same
  RNG type as `PrivateKey::generate`.
- `DecryptLimits`: decryption refuses a file whose KDF cost exceeds
  10,000,000 PBKDF2 iterations, 256 MiB of scrypt memory or scrypt
  p > 16 (all adjustable) before running the KDF, so a hostile file
  cannot stall or exhaust the process. PBKDF2 with HMAC-SHA-1 is refused.

### Changed

- Dev and test builds optimise `scrypt`, `salsa20`, `pbkdf2`, `hmac` and
  `sha2`, so KDF tests take seconds instead of minutes.
- The audit RFP targets v0.0.14 and adds PBES2 decryption to the scope.

## [0.0.13] - 2026-11-27 (shipped in 0.0.17)

### Added

- **kyberlib-pkcs8** ([#168](https://github.com/sebastienrousseau/kyberlib/issues/168)):
  PKCS#8, `SubjectPublicKeyInfo` and PEM encodings for ML-KEM-512, -768
  and -1024 keys per RFC 9935. Reads all three private-key forms (seed,
  expanded, both) and writes the seed form by default. Decoding checks
  the OID, absent parameters, exact sizes, the seed/expanded consistency
  of the `both` form, an optional `publicKey`, and the FIPS 203 §7.2 /
  §7.3 checks. Keys made by OpenSSL 3.5.9 decode and re-encode byte for
  byte. Built on RustCrypto `der` 0.8, `spki` 0.8 and `pkcs8` 0.11.
  The crate stays `publish = false` until the audit (#177).
- `MlKem512EncapKey` / `MlKem768EncapKey` / `MlKem1024EncapKey::validate()`:
  the FIPS 203 §7.2 modulus check, callable at import.
- `MlKem768DecapKey::try_from_slice`: ML-KEM-768 decapsulation keys can
  now be imported from bytes (with the §7.3 hash check), like 512 and
  1024 already could.

### Changed

- The audit RFP (`doc/audits/RFP-v1.0.md`) targets v0.0.13 and adds the
  key encodings to the scope.
- CI: a `kyberlib-pkcs8 (all features)` job, and the MSRV job also
  checks kyberlib-pkcs8.

### Fixed

- `kyberlib-pkcs8` docs described a pre-standard private-key layout and
  an 11-byte OID encoding; both are corrected (the OID is 9 bytes).
- The root README's crate table described kyberlib-hybrid as
  unfinished.

## [0.0.12] - 2026-11-27 (shipped in 0.0.17)

### Fixed

- **FIPS 203 input checks.** Encapsulation now rejects an encapsulation
  key whose coefficients are not reduced mod q (§7.2 modulus check)
  with `KyberLibError::InvalidKey`, through both the typed API and the
  legacy `encapsulate`; kyberlib 0.0.7 to 0.0.11 encapsulated to such
  keys. `MlKem512DecapKey` / `MlKem1024DecapKey::try_from_slice` now
  run the §7.3 hash check and reject mismatched keys. The UAKE/AKE
  tests that corrupted a public key now expect the rejection.
- **kyberlib-hybrid X25519MLKEM768 wire layout.** The server share is
  `ct_mlkem ‖ pk_x25519` as in draft-ietf-tls-ecdhe-mlkem; the crate
  had them reversed and could not interoperate with rustls. Both peers
  now reject an all-zero X25519 secret. (The crate is unpublished, so
  no released version is affected.)
- `examples/deterministic_seed.rs` prints the format's size constants
  rather than lengths read from the secret key (CodeQL
  `rust/cleartext-logging`).

### Added

- **`fips` feature** ([#170](https://github.com/sebastienrousseau/kyberlib/issues/170)):
  the typed ML-KEM API runs inside the AWS-LC FIPS module via
  `aws-lc-rs`, keeping the FIPS 203 encodings. `kyberlib::fips::fips_mode()`,
  `kyberlib::BACKEND` and `KyberLibError::FipsModeUnavailable` are new.
  Scope and certificate checks: `doc/FIPS.md`.
- **`KemCore::generate_from_seed(d, z)`**: FIPS 203
  `ML-KEM.KeyGen_internal` for all three parameter sets (the seed form
  of a private key).
- **kyberlib-hybrid** ([#167](https://github.com/sebastienrousseau/kyberlib/issues/167)):
  `SecP256r1MlKem768` and `SecP384r1MlKem1024` (features `secp256r1`,
  `secp384r1`) and the X-Wing KEM from
  draft-connolly-cfrg-xwing-kem-11 (feature `xwing`, default). Every TLS
  group is checked against rustls in both directions; X-Wing against
  the draft's Appendix C vectors.
- CI jobs `fips` and `hybrid-all-features`.

### Changed

- The `verified` feature is documented as a reservation (#171): still
  a no-op.

### Dependencies

- `sha3` 0.10.9 (X-Wing), `p256` / `p384` 0.14.0 and a `crypto-bigint`
  >= 0.7.6 floor (NIST-curve hybrids; RUSTSEC-2026-0387 affects
  crypto-bigint < 0.7.6), `aws-lc-rs` 1.19.0 (`fips` only).
- Minor and patch updates from Dependabot #250 and #251.
- cargo-vet: publisher trust for `cc`, `zeroize_derive` and the new
  crates above; see `supply-chain/audits.toml`.
- `deny.toml`: the OpenSSL licence is allowed for `aws-lc-fips-sys`
  only.

## [0.0.11] - 2026-10-26

### Security

- **`Debug` output no longer discloses secret material**
  ([GHSA-3g97-82p7-9p2w](https://github.com/sebastienrousseau/kyberlib/security/advisories/GHSA-3g97-82p7-9p2w)).
  Several types derived `Debug`, so formatting one with `{:?}` or
  `{:#?}` (in a log line, a panic message or `dbg!`) printed its
  secret bytes. Each now implements `Debug` by hand and prints secret
  buffers as `[REDACTED <n> bytes]` and public ones as
  `[<n> bytes; not secret]`, the format the typed ML-KEM keys already
  used:
  - `Keypair`: the secret key. Affected: kyberlib 0.0.2 to 0.0.10.
  - `Uake` and `Ake`: the shared secret, `temp_key` and the ephemeral
    secret key `eska`. Affected: kyberlib 0.0.2 to 0.0.10. Both types
    now also derive `Zeroize` and `ZeroizeOnDrop`.
  - `symmetric::KeccakState`: the sponge lanes, which hold absorbed
    input. Affected: kyberlib 0.0.4 to 0.0.10.
  - `symmetric::XofState` with the `90s` feature (`Aes256CtrCtx`): the
    expanded AES-256 key schedule. Affected: kyberlib 0.0.2 to 0.0.10.
  - `kyberlib_wasm::Keys` and `Kex`: the secret key and the shared
    secret. Affected: kyberlib-wasm 0.0.7 and 0.0.10, and the `wasm`
    module of kyberlib 0.0.2 to 0.0.6.

  kyberlib never logs these values itself; an application is exposed
  only if it formats one of them. Treat any long-term key that
  appears in existing logs as compromised and replace it.

### Fixed

- The `90s-fixslice` feature builds again. The `aes` 0.9 update had
  moved to `cipher` 0.5 while `ctr` stayed on 0.9; `ctr` is now 0.10.1
  and a new `fixslice-90s` CI job tests that feature set.

### Changed

- **The MSRV is now Rust 1.89** (was 1.74), the floor shared by the
  maintainer's Rust crates. `rust-version`, `clippy.toml`, the `msrv` CI
  job, `make msrv`, the READMEs, CONTRIBUTING.md and the audit documents
  move together. The `msrv` job no longer rewrites `Cargo.lock` to the v3
  format, and Dependabot no longer holds back `zeroize` 1.9 and
  `zeroize_derive` 1.5, both of which were there only for Rust 1.74.
- The release workflow attaches the signed artefacts to the one
  public release, titled `kyberlib <version>`, instead of opening a
  second draft release titled `v<version>`. It creates the release
  with this version's CHANGELOG section as the notes when none exists.
- `cargo vet` runs in CI and gates pull requests.
- Documentation: version and ACVP claims now read 0.0.11 and 180/180
  (60 vectors each for ML-KEM-512, -768 and -1024); the kyberlib-wasm
  README describes `wasm-pack` builds and ML-KEM-768 only, with no npm
  package; signed commits on `main` are enforced by branch protection.
- Updated dependencies: `cc` 1.8.0, `ctr` 0.10.1, `sha2` 0.11.1 (90s
  feature), `serde_json` 1.0.154, and `proptest` 1.12.0 (tests only).
  Updated GitHub Actions: `dtolnay/rust-toolchain`,
  `Swatinem/rust-cache` 2.9.3, `taiki-e/install-action` 2.87.31,
  `rust-lang/crates-io-auth-action` 1.0.6, `actions/upload-artifact`
  7.0.2, `actions/download-artifact` 8.0.2.

## [0.0.10] - 2026-10-11

### Changed

- Bumped workspace crates to version 0.0.10.
- Updated dependencies: thiserror (2.0.21), log (0.4.34), clap (4.5.32).
- Updated GitHub Actions: actions/cache (v4.3.0), actions/upload-artifact (v4.6.2), actions/download-artifact (v4.3.1), crate-ci/typos (v1.43.3).

## [0.0.9] - 2026-08-03

### Security

- Replaced the vulnerable `atty` transitive dependency used by the
  dudect benchmark harness with an MSRV-compatible compatibility crate
  backed by the sound standard-library `IsTerminal` API.
- Pinned `zeroize_derive` to 1.4.2 so the declared Rust 1.74 MSRV can
  parse and build the complete locked dependency graph.

### Changed

- Updated workspace and inter-crate versions to 0.0.9.

## [0.0.8] — 2026-07-24

(Work for the next milestones lives on `feat/v0.0.8-byoe` and
`feat/v0.0.9-fips` per ADRs 0005 and 0006.)

## [0.0.7] — 2026-05-22

This release retargets kyberlib for enterprise consumption: FIPS 203
conformance, RustCrypto-style trait API, multi-crate workspace, supply-chain
hardening, and a signed release pipeline. The detailed plan lives in
[#126][i126].

### Changed

- **MSRV declared:** `rust-version = "1.74"` (was implicit edition-2018).
- **Edition bumped:** `2018` → `2021`.
- **Default features expanded:** `default = ["kyber768", "std"]`. The library
  remains `no_std`-capable via `default-features = false`. See README.
- **Crate type narrowed:** `[lib] crate-type = ["rlib"]` only. The previous
  `cdylib`/`staticlib` outputs only compiled because the non-optional
  `wasm-bindgen` dep transitively supplied a panic_handler under `no_std`.
  Making `wasm-bindgen` optional (see below) exposed the gap. A dedicated
  `kyberlib-wasm` workspace crate ([#144][i144]) restores the cdylib path.
- **`wasm-bindgen` is now optional**, gated behind the `wasm` feature.
- **`Keypair` no longer derives `Copy`.** This is a deliberate footgun fix —
  a `Copy` secret defeats `ZeroizeOnDrop` by leaving uncleared stack copies
  whenever the value was passed by value. `Zeroize` and `ZeroizeOnDrop` are
  now derived unconditionally; the `zeroize` Cargo feature is retained as a
  no-op opt-out and will be removed in a future release. See [#136][i136].
- **`Keypair::import` zeroizes the caller-supplied `secret` slice on success.**
  Public keys are not zeroized (they are not sensitive and zeroizing them
  surprised callers). Subsequent imports against the same buffer will return
  `KyberLibError::InvalidKey`; this is intentional.
- **`[package.metadata.docs.rs]` moved to the end of `Cargo.toml`.** It was
  previously *inside* the `[features]` table, orphaning `hazmat`, `90s`,
  `90s-fixslice`, `avx2`, `wasm`, `nasm`, and `std` from being recognised as
  features. The orphaning would have caused `cargo build --features 90s` etc.
  to fail at the next compiler upgrade that enforces `unexpected_cfgs`.
- **`reference::indcpa` visibility:** `pub` under `hazmat`, `pub(crate)`
  otherwise. Fixes an `E0365` re-export error surfaced by edition 2021.

### Added

- `rust-toolchain.toml` pinning `channel = "stable"` with `clippy` + `rustfmt`
  components.
- `CHANGELOG.md` (this file), Keep-a-Changelog 1.1.0 format. See [#139][i139].
- Stricter cfg checking — `[lints.rust] unexpected_cfgs` declares
  `KYBER_SECURITY_PARAMETERat`, `fuzzing`, `docsrs`, `kyber512`, `kyber1024`,
  and `benchmarking` as known cfg values.
- Crate-root `#![deny(missing_docs)]` ([#137][i137]) — every public item now
  carries rustdoc.
- `#![cfg_attr(docsrs, feature(doc_cfg))]` to render feature-gated items on
  docs.rs with their gate.

### Removed

- **Git dependency on `commons`** (`commons = { git = ..., tag = "v0.0.1" }`).
  Procurement blocker for FedRAMP / EU CRA buyers and a reproducibility hole
  (git tags can move). The dependency was already unused in `src/`. See
  [#135][i135].
- **`pqc_core` dependency.** The only consumer was a single `zero!` macro
  call in `src/api.rs`, replaced with direct `zeroize::Zeroize::zeroize`.
  See [#138][i138].
- **`rlg` dependency.** Used only by unrelated logging tests in
  `tests/test_macros.rs` that had nothing to do with kyber/ML-KEM — those
  tests were removed.
- **`tokio` dependency.** Declared as optional but never referenced in
  `src/`.
- **Duplicate `pub mod wasm;`** in `src/lib.rs` (the unconditional
  declaration pulled the WASM bindings in even when `wasm-bindgen` was
  optional).
- **Stale lints** `pointer_structural_match` and `missing_fragment_specifier`
  from `[lints.rust]` — both converted to hard errors in modern rustc.

### Fixed

- `Cargo.toml` features layout (`[package.metadata.docs.rs]` was inside the
  `[features]` table). Now `cargo build --features hazmat,90s,avx2,wasm,std`
  works as intended.
- `tests/utils/mod.rs::FailingRng::try_fill_bytes` constructed `Error::new`
  which is gated behind `rand_core`'s `std` feature. Replaced with
  `Error::from(NonZeroU32)` (no_std-safe).
- 19 missing `use rand::SeedableRng;` imports next to `use rand::rngs::StdRng;`
  in `tests/test_lib.rs` (edition 2021 stopped treating trait-method
  resolution leniently on inherent paths).
- `tests/test_wasm.rs` is now gated `#![cfg(feature = "wasm")]`; previously
  it failed to compile when the `wasm` feature was off.

### Tracking issue

- Enterprise upgrade roadmap: [#126][i126]
- Phase epics: [#127][i127] · [#128][i128] · [#129][i129] · [#130][i130] ·
  [#131][i131] · [#132][i132] · [#133][i133]

[i126]: https://github.com/sebastienrousseau/kyberlib/issues/126
[i127]: https://github.com/sebastienrousseau/kyberlib/issues/127
[i128]: https://github.com/sebastienrousseau/kyberlib/issues/128
[i129]: https://github.com/sebastienrousseau/kyberlib/issues/129
[i130]: https://github.com/sebastienrousseau/kyberlib/issues/130
[i131]: https://github.com/sebastienrousseau/kyberlib/issues/131
[i132]: https://github.com/sebastienrousseau/kyberlib/issues/132
[i133]: https://github.com/sebastienrousseau/kyberlib/issues/133
[i135]: https://github.com/sebastienrousseau/kyberlib/issues/135
[i136]: https://github.com/sebastienrousseau/kyberlib/issues/136
[i137]: https://github.com/sebastienrousseau/kyberlib/issues/137
[i138]: https://github.com/sebastienrousseau/kyberlib/issues/138
[i139]: https://github.com/sebastienrousseau/kyberlib/issues/139
[i144]: https://github.com/sebastienrousseau/kyberlib/issues/144

## [0.0.6] — 2024

Pre-enterprise-upgrade baseline. CRYSTALS-Kyber Round 3 reference + AVX2
implementations, KAT-validated, dual MIT / Apache-2.0 licensed.

[0.0.16]: https://github.com/sebastienrousseau/kyberlib/compare/v0.0.15...feat/v0.0.16
[0.0.15]: https://github.com/sebastienrousseau/kyberlib/compare/v0.0.14...v0.0.15
[0.0.14]: https://github.com/sebastienrousseau/kyberlib/compare/v0.0.13...v0.0.14
[0.0.13]: https://github.com/sebastienrousseau/kyberlib/compare/v0.0.12...v0.0.13
[0.0.12]: https://github.com/sebastienrousseau/kyberlib/compare/v0.0.11...v0.0.12
[0.0.11]: https://github.com/sebastienrousseau/kyberlib/compare/v0.0.10...v0.0.11
[0.0.10]: https://github.com/sebastienrousseau/kyberlib/compare/v0.0.7...v0.0.10

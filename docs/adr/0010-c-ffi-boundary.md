# ADR 0010 — C FFI lives in kyberlib-c, outside the safe core

* **Status:** Accepted (v0.0.25)
* **Date of decision:** 2026-12-12
* **Authors:** sebastienrousseau
* **Tracking issue:** none; recorded from the implementation plan (Packaging, C5)

## Context

The repository standard asks for a written decision on a C FFI. Three
facts frame it:

- `crates/kyberlib` is `#![forbid(unsafe_code)]` in every build
  (`AGENTS.md`; ADR 0009 removed the last `unsafe` backend). A C ABI
  needs `unsafe`: `extern "C"` functions take raw pointers and lengths
  from callers the compiler cannot check.
- A C library already exists as a separate repository,
  [`kyberlib-c`](https://github.com/sebastienrousseau/kyberlib-c). At
  0.0.25 it is an experimental preview with one exported function,
  `kyberlib_mlkem768_validate_ek(ptr, len) -> i32`, which returns 0
  when the input is 1,184 bytes long and -1 otherwise (including a
  null pointer). Despite its name it does not run the FIPS 203 §7.2
  modulus check: it calls `MlKem768EncapKey::try_from_slice`, which
  checks only the length. It has no header file, no encapsulation or
  decapsulation, and no C-side tests. It is not on crates.io.
- No third-party audit has been done (#280). The audit RFP covers the
  core and the workspace crates, not FFI code.

## Decision

1. **The C ABI stays out of this workspace.** All `unsafe` FFI code
   lives in `kyberlib-c`, which depends on the published `kyberlib`
   crate. `crates/kyberlib` keeps `#![forbid(unsafe_code)]`; no
   `ffi` feature is added to it.
2. **`kyberlib-c` tracks the workspace version** (0.0.25 now) and pins
   the same `kyberlib` version, so a fix in the core reaches C users in
   the same release.
3. **`kyberlib-c` stays unpublished, and labelled an experimental
   preview, until all of the following hold:**
   - key validation runs the FIPS 203 §7.2 and §7.3 checks, or the
     function is renamed to say it checks only the length;
   - key generation, encapsulation and decapsulation for ML-KEM-512,
     -768 and -1024 are exported, with secrets written only to
     caller-provided buffers and zeroized on every error path;
   - every exported function documents its safety contract (pointer
     validity, lengths, aliasing) and checks null pointers and lengths
     before use, returning an error code instead of panicking across
     the boundary;
   - a C header is generated from the Rust source and checked in CI
     against the committed copy (the generator is a new build
     dependency and needs the owner's approval by name);
   - a C test program links the static and shared libraries and runs
     the NIST ACVP vectors through the C ABI in CI, under
     AddressSanitizer;
   - the FFI layer is in scope of a third-party review, either the
     audit in #280 or a follow-up.
4. **What is said publicly matches the code.** Until point 3 is met,
   every README in the family describes `kyberlib-c` by what it
   exports today, as the 0.0.25 ecosystem table does.

## Consequences

- The safe-core guarantee stays simple to state and check: one
  attribute in one crate.
- C users wait for a published library; they can build the preview from
  source today, with one function.
- `kyberlib-c` carries its own `unsafe` review burden, and its release
  depends on the core's release (it pins the published crate).
- Follow-up work, in `kyberlib-c`: the full API, the header and its CI
  check, the C test harness, and the scope note for the audit.

## Alternatives considered

- **An `ffi` feature in `crates/kyberlib`.** Rejected: it would end
  `#![forbid(unsafe_code)]` for every build that enables it, and put
  `unsafe` inside the crate the audit and the PQCTools listing describe
  as having none.
- **A `crates/kyberlib-ffi` crate in this workspace.** Rejected for now:
  it would bring `unsafe` into the workspace's CI, cargo-vet and audit
  scope before the core audit, while `kyberlib-c` already exists.
  Reconsider if keeping two repositories in step proves costly.
- **Publish `kyberlib-c` as it is.** Rejected: a crates.io package
  claims more than one key-check function can deliver, and the name
  would be permanent.
- **No C ABI.** Rejected as a permanent answer: `kyberlib-c` is part of
  the ecosystem the README lists, and C and C++ programs are the main
  route into many systems; the decision is about when and where, not
  whether.

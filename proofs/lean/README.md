<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# kyberlib in Lean 4

Machine-checked correctness for kyberlib's pure-Rust ML-KEM, plan track P3
([`docs/IMPLEMENTATION-PLAN.md`](../../docs/IMPLEMENTATION-PLAN.md),
section 7). Charon lowers `crates/kyberlib` to LLBC; Aeneas turns that into
pure Lean 4 functions in `Kyberlib/`; the theorems in `KyberlibProofs/`
compare them with a Lean specification of FIPS 203.

## Status

Nothing is proved yet. This directory holds the pinned toolchain and the
Lake project; the first extraction (P3.1) runs in the manual
[`Lean extraction`](../../.github/workflows/lean.yml) workflow.

| Item | State |
| --- | --- |
| P3.1 Extraction spike | Toolchain pinned; first run pending |
| P3.2 FIPS 203 specification in Lean | Open |
| P3.3 Arithmetic layer: no panic, matches the specification | Open |
| P3.4 K-PKE and ML-KEM end to end | Open |
| P3.10 Failure probability recomputed | Done: `make check-failure-rate` |

## What the proofs will and will not cover

They will cover values: for every input within stated bounds, each
extracted function returns the specification's result and cannot panic.
They will not cover timing (dudect, the assembly check and Valgrind stay),
code generation below MIR, the `fips` backend, `kyberlib-hybrid`,
`kyberlib-pkcs8`, the wasm bindings or the random-number generator.

## Run it

```bash
scripts/lean-extract.sh          # Charon + Aeneas -> proofs/lean/Kyberlib/
cd proofs/lean && lake build     # needs elan; lean-toolchain pins Lean
```

`toolchain.env` pins the Aeneas release (with its SHA-256), the Charon
commit, the Rust nightly Charon was built with, and the Lean version. Bump
them together.

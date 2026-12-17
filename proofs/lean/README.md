<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# kyberlib in Lean 4

Machine-checked correctness for kyberlib's pure-Rust ML-KEM, plan track P3
([`docs/IMPLEMENTATION-PLAN.md`](../../docs/IMPLEMENTATION-PLAN.md),
section 7). Charon lowers `crates/kyberlib` to LLBC; Aeneas turns that into
pure Lean 4 functions in `Kyberlib/`; the theorems in `KyberlibProofs/`
compare them with a Lean specification of FIPS 203.

## Status

The extraction works end to end (P3.1). Charon and Aeneas translate every
function of `crates/kyberlib` with no errors, and `lake build Kyberlib`
type-checks the model with no `sorry`. The model has 677 definitions in
about 12,000 lines of Lean. The
[`Lean extraction`](../../.github/workflows/lean.yml) workflow redoes this
weekly, on pull requests that touch the crate's source, and on demand.
Nothing is proved yet.

| Item | State |
| --- | --- |
| P3.1 Extraction spike | Done: 0 extraction errors, model builds |
| P3.2 FIPS 203 specification in Lean | Open |
| P3.3 Arithmetic layer: no panic, matches the specification | Open |
| P3.4 K-PKE and ML-KEM end to end | Open |
| P3.10 Failure probability recomputed | Done: `make check-failure-rate` |

## Trusted boundary

Aeneas leaves what it does not translate as Lean axioms in
`Kyberlib/TypesExternal.lean` and `Kyberlib/FunsExternal.lean`, which
`scripts/lean-extract.sh` copies from Aeneas's templates.
`scripts/lean_externals.py` then defines `core::hint::black_box` (identity)
and `wrapping_neg` on u8, u16 and u64 (two's-complement negation), which
constant-time selection (`cmov`) uses. The 28 axioms left, listed one per
line in [`axioms.txt`](axioms.txt) (the workflow fails if it is stale), are:

| Group | Axioms | Effect on proofs |
| --- | --- | --- |
| Formatting: `Debug` impls, kept opaque | 16 | None: formatting only |
| RNG error path: `NonZero`, `rand_core::Error` | 8 | None: error path of the RNG wrapper (3 are types) |
| Slice equality, `Hash` for isize | 2 | Slice equality is next (P3.2): the decapsulation check uses it |
| Zeroization | 2 | None for values: memory clearing |

Two kinds of source change make the crate extractable. Both are checked by
`make ci` and the 180 ACVP vectors. First, every loop that mutates through
an iterator (`iter_mut`, `zip`, `all`) is an index loop. The pinned Aeneas
Lean library cannot model those iterators. Second, the per-coefficient
`Compress_d` and `Decompress_d` live in `crates/kyberlib/src/reference/compress.rs`,
one loop per function. `scripts/lean_dedup_fields.py` works around
AeneasVerif/aeneas#1245 (duplicate parent-clause field names); remove it when
that issue is fixed.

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

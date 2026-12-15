#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Give definitions to the Aeneas external axioms the proofs depend on (P3.2).

Aeneas leaves std functions it does not model as axioms in
FunsExternal.lean. An axiom says nothing about the value it returns, so
no proof about code that calls it can go through. This replaces the ones
on the ML-KEM path with their Rust semantics:

- core::hint::black_box is the identity on values (it only blocks
  optimisation, which has no meaning in Lean).
- uN::wrapping_neg is two's-complement negation, BitVec negation.

Each axiom must appear exactly as Aeneas writes it today; if Aeneas
changes one, this fails instead of leaving a stale definition.

Usage: lean_externals.py FunsExternal.lean   (rewrites in place)
"""
import sys

DEFINITIONS = {
    "axiom core.hint.black_box {T : Type _} : T → Result T":
        "def core.hint.black_box {T : Type _} (x : T) : Result T := ok x",
}
for bits in (8, 16, 64):
    DEFINITIONS[
        f"axiom core.num.U{bits}.wrapping_neg : Std.U{bits} → Result Std.U{bits}"
    ] = (
        f"def core.num.U{bits}.wrapping_neg (x : Std.U{bits}) : Result Std.U{bits} :=\n"
        "  ok { bv := -x.bv }"
    )


def main(path: str) -> int:
    with open(path, encoding="utf-8") as f:
        text = f.read()
    for axiom, definition in DEFINITIONS.items():
        if text.count(axiom) != 1:
            print(f"ERROR: {path}: expected one `{axiom}`", file=sys.stderr)
            return 1
        text = text.replace(axiom, definition)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"{path}: defined {len(DEFINITIONS)} external axiom(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))

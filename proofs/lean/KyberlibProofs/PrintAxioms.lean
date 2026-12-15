/-
SPDX-FileCopyrightText: 2026 Sebastien Rousseau
SPDX-License-Identifier: Apache-2.0 OR MIT

The axioms each theorem of `Arith.lean` depends on, for the trusted
base. Not imported by the library: CI runs `lake env lean` on this file
after `lake build` and compares the output with `theorem-axioms.txt`.
-/
import KyberlibProofs.Arith

#print axioms KyberlibProofs.Arith.decompress_d5_correct
decompress_coeff_d10_correct
decompress_coeff_d4_correct
decompress_coeff_d11_correct
compress_coeff_d10_correct
compress_coeff_d11_correct
compress_coeff_total
compress_d4_correct
compress_d5_correct
barrett_reduce_correct
compress_d1_correct
barrett_then_compress_d1_correct

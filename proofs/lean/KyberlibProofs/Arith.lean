/-
SPDX-FileCopyrightText: 2026 Sebastien Rousseau
SPDX-License-Identifier: Apache-2.0 OR MIT

P3.3, first step: the coefficient arithmetic of the extracted model meets
FIPS 203 on every input of its domain.

Each theorem runs the extracted Lean function (from Aeneas, in
`Kyberlib/Funs.lean`) on every input and compares the result with the
FIPS 203 formula. Aeneas's `Result` is an interaction tree, observed
through `Result.match`. The check is discharged by `native_decide`, so these
theorems trust the Lean compiler as well as the kernel: since Lean 4.29
each use adds its own axiom (`<theorem>._native.native_decide.ax_N`),
which `PrintAxioms.lean` lists. Replacing them with kernel-checked proofs
(`bv_decide` or Aeneas's `progress`) is later P3.3 work.
-/
import Kyberlib.Funs

open Aeneas Aeneas.Std Result

namespace KyberlibProofs.Arith

/-- The ML-KEM modulus. -/
def q : Nat := 3329

/-- `p n` holds for every `n < bound`, checked by evaluation. -/
def allBelow (bound : Nat) (p : Nat → Bool) : Bool :=
  (List.range bound).all p

theorem allBelow_spec {bound : Nat} {p : Nat → Bool}
    (h : allBelow bound p = true) : ∀ n, n < bound → p n = true := by
  intro n hn
  simp only [allBelow, List.all_eq_true, List.mem_range] at h
  exact h n hn

/-- The unsigned scalar with value `n` (taken mod 2^w). -/
def u8 (n : Nat) : Std.U8 := { bv := BitVec.ofNat _ n }
def u16 (n : Nat) : Std.U16 := { bv := BitVec.ofNat _ n }
/-- The signed 16-bit scalar with value `c` (taken mod 2^16). -/
def i16 (c : Int) : Std.I16 := { bv := BitVec.ofInt _ c }

/-! ## Decompress_5 (FIPS 203 §4.2.1, d_v = 5) -/

/-- `Decompress_d(y) = round(q * y / 2^d)`, for `y < 2^d`. -/
def specDecompress (d y : Nat) : Nat := (y * q + 2 ^ (d - 1)) / 2 ^ d

def d5Ok (n : Nat) : Bool :=
  match (kyberlib.reference.compress.decompress_d5 (u8 n)).match with
  | .ok y => y.val == ((specDecompress 5 (n % 32) : Nat) : Int)
  | _ => false

/-- `decompress_d5` never panics, and returns `Decompress_5` of the low
five bits, for all 256 inputs. -/
theorem decompress_d5_correct : ∀ n, n < 256 → d5Ok n = true :=
  allBelow_spec (by native_decide : allBelow 256 d5Ok = true)

/-! ## Decompress_10 and Decompress_11 (d_u) -/

def decompressOk (d : Nat) (n : Nat) : Bool :=
  let r := match d with
    | 4 => kyberlib.reference.compress.decompress_coeff (u16 n) 4#u32 0xf#u16
    | 10 => kyberlib.reference.compress.decompress_coeff (u16 n) 10#u32 0x3ff#u16
    | _ => kyberlib.reference.compress.decompress_coeff (u16 n) 11#u32 0x7ff#u16
  match r.match with
  | .ok y => y.val == ((specDecompress d (n % 2 ^ d) : Nat) : Int)
  | _ => false

/-- `decompress_coeff` with `d = 10` is `Decompress_10` of the low ten
bits, for all 65536 inputs. -/
theorem decompress_coeff_d10_correct :
    ∀ n, n < 65536 → decompressOk 10 n = true :=
  allBelow_spec (by native_decide : allBelow 65536 (decompressOk 10) = true)

/-- As above, `d = 4` (the `d_v` of ML-KEM-512 and ML-KEM-768). -/
theorem decompress_coeff_d4_correct :
    ∀ n, n < 65536 → decompressOk 4 n = true :=
  allBelow_spec (by native_decide : allBelow 65536 (decompressOk 4) = true)

/-- As above, `d = 11`. -/
theorem decompress_coeff_d11_correct :
    ∀ n, n < 65536 → decompressOk 11 n = true :=
  allBelow_spec (by native_decide : allBelow 65536 (decompressOk 11) = true)

/-! ## Compress_10 and Compress_11 -/

/-- `Compress_d(x) = round(2^d * x / q) mod 2^d`, for `0 ≤ x < q`,
rounding half up. -/
def specCompress (d x : Nat) : Nat := ((x * 2 ^ d) * 2 + q) / (2 * q) % 2 ^ d

def compressRun (d : Nat) (c : Int) : Result Std.U16 :=
  match d with
  | 10 => kyberlib.reference.compress.compress_coeff (i16 c) 10#u32 0x3ff#u16
  | _ => kyberlib.reference.compress.compress_coeff (i16 c) 11#u32 0x7ff#u16

/-- Inputs indexed from `-q`: `n < 2q` stands for `c = n - q`. -/
def compressOk (d : Nat) (n : Nat) : Bool :=
  let c : Int := (n : Int) - q
  match (compressRun d c).match with
  | .ok y => y.val == specCompress d (c % (q : Int)).toNat
  | _ => false

/-- No input of type i16 makes `compress_coeff` panic. -/
def compressTotal (d : Nat) (n : Nat) : Bool :=
  match (compressRun d ((n : Int) - 32768)).match with
  | .ok _ => true
  | _ => false

/-- `compress_coeff` with `d = 10` is `Compress_10` of `c mod q` for
every `c` in `[-q, q)`, the range of a reduced coefficient. -/
theorem compress_coeff_d10_correct :
    ∀ n, n < 2 * q → compressOk 10 n = true :=
  allBelow_spec (by native_decide : allBelow (2 * q) (compressOk 10) = true)

/-- As above, `d = 11`. -/
theorem compress_coeff_d11_correct :
    ∀ n, n < 2 * q → compressOk 11 n = true :=
  allBelow_spec (by native_decide : allBelow (2 * q) (compressOk 11) = true)

/-- `compress_coeff` cannot panic on any i16 input, for `d = 10` and `11`. -/
theorem compress_coeff_total :
    (∀ n, n < 65536 → compressTotal 10 n = true) ∧
    (∀ n, n < 65536 → compressTotal 11 n = true) :=
  ⟨allBelow_spec (by native_decide : allBelow 65536 (compressTotal 10) = true),
   allBelow_spec (by native_decide : allBelow 65536 (compressTotal 11) = true)⟩

/-! ## Compress_4 and Compress_5 (d_v), multiply by 315 / 2^20 -/

def compressSmallOk (d : Nat) (n : Nat) : Bool :=
  let c : Int := (n : Int) - q
  let r := match d with
    | 4 => kyberlib.reference.compress.compress_d4 (i16 c)
    | _ => kyberlib.reference.compress.compress_d5 (i16 c)
  match r.match with
  | .ok y => y.val == specCompress d (c % (q : Int)).toNat
  | _ => false

/-- `compress_d4` is `Compress_4` of `c mod q` for every `c` in `[-q, q)`,
although `315 / 2^20` is not `1 / q`. -/
theorem compress_d4_correct :
    ∀ n, n < 2 * q → compressSmallOk 4 n = true :=
  allBelow_spec (by native_decide : allBelow (2 * q) (compressSmallOk 4) = true)

/-- As above, `compress_d5` and `Compress_5` (ML-KEM-1024). -/
theorem compress_d5_correct :
    ∀ n, n < 2 * q → compressSmallOk 5 n = true :=
  allBelow_spec (by native_decide : allBelow (2 * q) (compressSmallOk 5) = true)

/-! ## Barrett reduction -/

def barrettOk (n : Nat) : Bool :=
  let a : Int := (n : Int) - 32768
  match (kyberlib.reference.reduce.barrett_reduce (i16 a)).match with
  | .ok r => (r.val - a) % (q : Int) == 0 && -1664 ≤ r.val && r.val ≤ 1664
  | _ => false

/-- For every i16 input `a`, `barrett_reduce` returns `r` with
`r ≡ a (mod q)` and `|r| ≤ (q - 1) / 2`: the centred representative. -/
theorem barrett_reduce_correct :
    ∀ n, n < 65536 → barrettOk n = true :=
  allBelow_spec (by native_decide : allBelow 65536 barrettOk = true)

/-! ## Compress_1: the message bit of decryption -/

/-- Inputs indexed from `-(q-1)/2`: `n < q` stands for `c = n - 1664`. -/
def d1Ok (n : Nat) : Bool :=
  let c : Int := (n : Int) - 1664
  match (kyberlib.reference.compress.compress_d1 (i16 c)).match with
  | .ok y => y.val == specCompress 1 (c % (q : Int)).toNat
  | _ => false

/-- `compress_d1` is `Compress_1` on the centred range, the output of
`barrett_reduce`. (It is wrong at `c = -2497`, outside that range.) -/
theorem compress_d1_correct : ∀ n, n < q → d1Ok n = true :=
  allBelow_spec (by native_decide : allBelow q d1Ok = true)

/-- `poly_tomsg` reduces then compresses: for every i16 `a`,
`compress_d1 (barrett_reduce a)` is `Compress_1 (a mod q)`. -/
def tomsgOk (n : Nat) : Bool :=
  let a : Int := (n : Int) - 32768
  let r := kyberlib.reference.reduce.barrett_reduce (i16 a) >>=
    kyberlib.reference.compress.compress_d1
  match r.match with
  | .ok y => y.val == specCompress 1 (a % (q : Int)).toNat
  | _ => false

theorem barrett_then_compress_d1_correct :
    ∀ n, n < 65536 → tomsgOk n = true :=
  allBelow_spec (by native_decide : allBelow 65536 tomsgOk = true)

end KyberlibProofs.Arith

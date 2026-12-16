#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Extract crates/kyberlib to Lean 4 with Charon and Aeneas (plan P3.1).
#
# Downloads the Aeneas release pinned in proofs/lean/toolchain.env,
# checks its SHA-256, runs Charon over the crate and Aeneas over the
# resulting LLBC, and writes the Lean model to proofs/lean/Kyberlib/.
# A function Aeneas cannot translate is reported, not fatal: the log
# lands in proofs/lean/extract.log for the P3.1 blocker list.
#
# Usage: scripts/lean-extract.sh [TOOLS_DIR]   (default: target/aeneas)
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=/dev/null
source "$root/proofs/lean/toolchain.env"
tools=${1:-$root/target/aeneas}
out=$root/proofs/lean
mkdir -p "$tools"

if [[ ! -x $tools/aeneas ]]; then
  archive=$tools/$AENEAS_ASSET
  curl -fsSL -o "$archive" \
    "https://github.com/AeneasVerif/aeneas/releases/download/$AENEAS_RELEASE/$AENEAS_ASSET"
  echo "$AENEAS_SHA256  $archive" | sha256sum -c -
  tar -xzf "$archive" -C "$tools"
fi

rustup toolchain install "$CHARON_RUST_TOOLCHAIN" --profile minimal \
  --component rustc-dev,llvm-tools,rust-src

# Formatting code is not part of the model: keep Debug impls opaque.
opaque=()
for module in api symmetric ml_kem ml_kem::sized; do
  opaque+=(--opaque "kyberlib::$module::{impl core::fmt::Debug for _}")
done
# The Kyber-90s AES-CTR is outside FIPS 203 and the proof scope.
opaque+=(--opaque "kyberlib::reference::aes256ctr")

# Without the `simd` feature: the proofs are about the scalar code, and
# kyberlib-simd's `unsafe` kernels are outside their scope.
cd "$root/crates/kyberlib"
rm -f ./*.llbc
PATH=$tools:$PATH RUSTUP_TOOLCHAIN=$CHARON_RUST_TOOLCHAIN \
  "$tools/charon" cargo --preset=aeneas "${opaque[@]}" \
  -- --no-default-features --features std 2>&1 \
  | tee "$out/extract.log"
llbc=$(ls ./*.llbc)

# Aeneas exits non-zero when it skips a function body; the P3.1 spike
# records those as blockers instead of stopping.
rm -rf "$out/Kyberlib"
status=0
"$tools/aeneas" -backend lean -split-files -dest "$out/Kyberlib" "$llbc" \
  2>&1 | tee -a "$out/extract.log" || status=$?
mv "$llbc" "$tools/"
# Aeneas issue #1245: duplicate parent-clause field names. Remove with it.
python3 "$root/scripts/lean_dedup_fields.py" \
  "$out/Kyberlib/Types.lean" "$out/Kyberlib/Funs.lean" | tee -a "$out/extract.log"

# Aeneas leaves the std, zeroize and rand_core items it does not model
# as axioms in *_Template.lean. Use the templates; the axioms left after
# lean_externals.py are the trusted boundary (proofs/lean/README.md).
for kind in Types Funs; do
  cp "$out/Kyberlib/${kind}External_Template.lean" \
    "$out/Kyberlib/${kind}External.lean"
done
# P3.2: black_box and wrapping_neg get their Rust semantics.
python3 "$root/scripts/lean_externals.py" "$out/Kyberlib/FunsExternal.lean" \
  | tee -a "$out/extract.log"

# The axioms left are the trusted boundary; the workflow fails if this
# committed list changes without being committed.
{
  sed -n '1,4p' "$out/axioms.txt"
  cat "$out/Kyberlib/TypesExternal.lean" "$out/Kyberlib/FunsExternal.lean" \
    | awk '/^axiom /{print $2}' | LC_ALL=C sort -u
} > "$out/axioms.txt.new"
mv "$out/axioms.txt.new" "$out/axioms.txt"
errors=$(sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g; s/\r/\n/g' "$out/extract.log" \
  | grep -c '\[Error\]' || true)
echo "aeneas exit $status, $errors error(s); model in $out/Kyberlib"

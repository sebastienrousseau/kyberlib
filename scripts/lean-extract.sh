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

cd "$root/crates/kyberlib"
rm -f ./*.llbc
PATH=$tools:$PATH RUSTUP_TOOLCHAIN=$CHARON_RUST_TOOLCHAIN \
  "$tools/charon" cargo --preset=aeneas 2>&1 | tee "$out/extract.log"
llbc=$(ls ./*.llbc)

rm -rf "$out/Kyberlib"
"$tools/aeneas" -backend lean -split-files -dest "$out" "$llbc" 2>&1 \
  | tee -a "$out/extract.log"
mv "$llbc" "$tools/"
echo "Lean model in $out; log in $out/extract.log"

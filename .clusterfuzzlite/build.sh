#!/bin/bash -eu
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT

cd "$SRC/kyberlib/fuzz"
cargo fuzz build -O
FUZZ_TARGET_OUTPUT_DIR="target/x86_64-unknown-linux-gnu/release"
for target in fuzz_ct_parse fuzz_decap fuzz_pk_parse fuzz_roundtrip fuzz_pkcs8_parse fuzz_hybrid_decap; do
  if [ -f "${FUZZ_TARGET_OUTPUT_DIR}/${target}" ]; then
    cp "${FUZZ_TARGET_OUTPUT_DIR}/${target}" "$OUT/"
  fi
done

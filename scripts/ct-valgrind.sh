#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Constant-time check under Valgrind memcheck, at every optimisation level
# (GHSA-h7mh-pvcw-w44r). Builds `examples/ct_valgrind.rs`, which marks all
# RNG output secret, at opt-level 0, 1, 2, 3, s and z, and fails if memcheck
# sees a branch or memory address that depends on it. `ct-asm-check.sh`
# counts branches at the default level only; LLVM can turn a mask into a
# branch at other levels (Clangover, CVE-2024-37880).
#
# Static musl build: Valgrind cannot run a glibc built for x86-64-v3 or
# later, and musl keeps the check independent of the host libc.
#
# Usage: scripts/ct-valgrind.sh [opt-level ...]   (default: 0 1 2 3 s z)

set -euo pipefail

cd "$(dirname "$0")/.."
TARGET=x86_64-unknown-linux-musl
LEVELS=("$@")
[[ ${#LEVELS[@]} -gt 0 ]] || LEVELS=(0 1 2 3 s z)
command -v valgrind >/dev/null || { echo "ERROR: valgrind is not installed" >&2; exit 2; }
# Building the example compiles dev-dependencies; criterion 0.8's
# `alloca` builds C for the musl target, so cc-rs needs a musl compiler.
export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-musl-gcc}"
command -v "${CC_x86_64_unknown_linux_musl}" >/dev/null || { echo "ERROR: ${CC_x86_64_unknown_linux_musl} not found (install musl-tools)" >&2; exit 2; }

failed=()
for level in "${LEVELS[@]}"; do
  dir="target/ct-valgrind/opt-${level}"
  echo "== opt-level ${level}"
  CARGO_PROFILE_RELEASE_OPT_LEVEL="${level}" \
  CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
  CARGO_PROFILE_RELEASE_STRIP=none \
  CARGO_TARGET_DIR="${dir}" \
    cargo build --locked --quiet --release -p kyberlib --example ct_valgrind --target "${TARGET}"
  log="${dir}/valgrind.log"
  if valgrind --error-exitcode=1 --error-limit=no --num-callers=8 \
      --suppressions=scripts/ct-valgrind.supp \
      "${dir}/${TARGET}/release/examples/ct_valgrind" >"${log}" 2>&1 \
    && [[ $(grep -c ' ok$' "${log}") -eq 3 ]]; then
    echo "   clean"
  else
    grep -A3 -E 'Conditional jump|Use of uninitialised value' "${log}" | sed 's/^==[0-9]*== /   /' | head -40
    grep -E 'ERROR SUMMARY' "${log}" | sed 's/^==[0-9]*== /   /'
    failed+=("${level}")
  fi
done

if [[ ${#failed[@]} -gt 0 ]]; then
  echo "FAIL: secret-dependent branch or address at opt-level ${failed[*]}" >&2
  exit 1
fi
echo "ok  no secret-dependent branch or address at opt-level ${LEVELS[*]}"

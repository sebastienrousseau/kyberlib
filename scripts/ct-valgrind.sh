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
#        scripts/ct-valgrind.sh --canary [opt-level ...]   (default: 0 3)
#
# --canary builds with `--cfg kyberlib_ct_canary`, which adds a
# secret-indexed load and a secret branch to the noise sampler
# (reference/cbd.rs), and passes only if memcheck reports them there:
# a check that the suppressions and the harness still catch a leak.

set -euo pipefail

cd "$(dirname "$0")/.."
TARGET=x86_64-unknown-linux-musl
CANARY=0
if [[ ${1:-} == --canary ]]; then
  CANARY=1
  shift
fi
LEVELS=("$@")
if [[ ${#LEVELS[@]} -eq 0 ]]; then
  if [[ ${CANARY} -eq 1 ]]; then LEVELS=(0 3); else LEVELS=(0 1 2 3 s z); fi
fi
command -v valgrind >/dev/null || { echo "ERROR: valgrind is not installed" >&2; exit 2; }
# Building the example compiles dev-dependencies; criterion 0.8's
# `alloca` builds C for the musl target, so cc-rs needs a musl compiler.
export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-musl-gcc}"
command -v "${CC_x86_64_unknown_linux_musl}" >/dev/null || { echo "ERROR: ${CC_x86_64_unknown_linux_musl} not found (install musl-tools)" >&2; exit 2; }

# Builds the example at opt-level $1 into $2.
build() {
  local rustflags=${RUSTFLAGS:-}
  [[ ${CANARY} -eq 0 ]] || rustflags="${rustflags} --cfg kyberlib_ct_canary"
  RUSTFLAGS="${rustflags}" \
  CARGO_PROFILE_RELEASE_OPT_LEVEL="$1" \
  CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
  CARGO_PROFILE_RELEASE_STRIP=none \
  CARGO_TARGET_DIR="$2" \
    cargo build --locked --quiet --release -p kyberlib --example ct_valgrind --target "${TARGET}"
}

# Runs the example in $1 under memcheck, its log in $1/valgrind.log.
run() {
  valgrind --error-exitcode=1 --error-limit=no --num-callers=8 \
    --gen-suppressions=all --suppressions=scripts/ct-valgrind.supp \
    "$1/${TARGET}/release/examples/ct_valgrind" >"$1/valgrind.log" 2>&1
}

if [[ ${CANARY} -eq 1 ]]; then
  failed=()
  for level in "${LEVELS[@]}"; do
    dir="target/ct-valgrind/canary-opt-${level}"
    echo "== canary, opt-level ${level}"
    build "${level}" "${dir}"
    if run "${dir}"; then
      echo "   NOT detected: memcheck reported nothing"
      failed+=("${level}")
    # grep -c, not -q: -q exits at the first match, the first grep
    # then dies of SIGPIPE, and pipefail fails the whole test.
    elif grep -A8 -E 'Conditional jump|Use of uninitialised value' "${dir}/valgrind.log" \
        | grep -c 'ct_canary\|cbd2' >/dev/null; then
      echo "   detected in the noise sampler"
    else
      echo "   memcheck failed, but not at the canary:"
      head -40 "${dir}/valgrind.log" | sed 's/^==[0-9]*== /   /'
      failed+=("${level}")
    fi
  done
  if [[ ${#failed[@]} -gt 0 ]]; then
    echo "FAIL: the canary leak was not reported at opt-level ${failed[*]}" >&2
    exit 1
  fi
  echo "ok  the canary leak was reported at opt-level ${LEVELS[*]}"
  exit 0
fi

failed=()
for level in "${LEVELS[@]}"; do
  dir="target/ct-valgrind/opt-${level}"
  echo "== opt-level ${level}"
  build "${level}" "${dir}"
  log="${dir}/valgrind.log"
  if run "${dir}" && [[ $(grep -c ' ok$' "${log}") -eq 3 ]]; then
    echo "   clean"
  else
    grep -A3 -E 'Conditional jump|Use of uninitialised value' "${log}" | sed 's/^==[0-9]*== /   /' | head -40
    grep -E 'ERROR SUMMARY' "${log}" | sed 's/^==[0-9]*== /   /'
    # The frames as Valgrind matches them (mangled; inlined frames by
    # short name), to check a suppression against.
    echo "   first suggested suppression:"
    awk '/^\{/ { s = 1 } s { print "   " $0 } /^\}/ && s { exit }' "${log}"
    failed+=("${level}")
  fi
done

if [[ ${#failed[@]} -gt 0 ]]; then
  echo "FAIL: secret-dependent branch or address at opt-level ${failed[*]}" >&2
  exit 1
fi
echo "ok  no secret-dependent branch or address at opt-level ${LEVELS[*]}"

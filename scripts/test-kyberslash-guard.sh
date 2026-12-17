#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Self-test for scripts/kyberslash-guard.sh: it must flag each division
# KyberSlash exploited (the C reference code's lines, in Rust) and allow
# annotated constant expressions and test-only code. Until 0.0.26 the
# guard's awk patterns ended in `\b`, a backspace in awk, and matched
# nothing; this test fails on that version.
#
# Usage: bash scripts/test-kyberslash-guard.sh [path/to/guard.sh]

set -euo pipefail

GUARD="${1:-$(dirname "${BASH_SOURCE[0]}")/kyberslash-guard.sh}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bad" "$TMP/ok"

# KyberSlash1 (poly_tomsg) and KyberSlash2 (poly_compress,
# polyvec_compress), one file each, plus parenthesised and `%` forms.
cat > "$TMP/bad/tomsg.rs" <<'RS'
fn tomsg(t: i32) -> i32 { (((t << 1) + KYBER_Q as i32 / 2) / KYBER_Q as i32) & 1 }
RS
cat > "$TMP/bad/compress4.rs" <<'RS'
fn c4(u: u16) -> u16 { (((u << 4) + KYBER_Q / 2) / KYBER_Q) & 15 }
RS
cat > "$TMP/bad/compress10.rs" <<'RS'
fn c10(t: u32) -> u32 { (((t << 10) + KYBER_Q / 2) / (KYBER_Q)) & 0x3ff }
RS
cat > "$TMP/bad/modq.rs" <<'RS'
fn r(a: i32) -> i32 { a % KYBER_Q }
RS

cat > "$TMP/ok/ok.rs" <<'RS'
fn half() -> u32 { KYBER_Q / 2 }
fn sized() {
    // kyberslash-guard: safe — compile-time constant. ADR 0003.
    const N: usize =
        (12 * 256 / 8 * (1 << 12) / KYBER_Q + 168)
            / 168;
}
#[cfg(test)]
mod tests {
    fn spec(x: u32) -> u32 { x % KYBER_Q }
}
RS

for f in "$TMP"/bad/*.rs; do
    d="$TMP/one"; rm -rf "$d"; mkdir -p "$d"; cp "$f" "$d/"
    if bash "$GUARD" "$d" >/dev/null 2>&1; then
        echo "FAIL: guard missed $(basename "$f"): $(cat "$f")" >&2
        exit 1
    fi
done
if ! bash "$GUARD" "$TMP/ok" >/dev/null 2>&1; then
    echo "FAIL: guard rejected annotated or test-only code:" >&2
    bash "$GUARD" "$TMP/ok" >&2 || true
    exit 1
fi
echo "kyberslash-guard self-test: OK (4 vulnerable forms caught, safe forms allowed)"

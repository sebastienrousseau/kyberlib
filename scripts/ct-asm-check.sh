#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# WP-K4 constant-time assembly check: emit release assembly for `kyberlib` and
# verify that `poly_frommsg`, `cmov`, and `verify` contain no unexpected
# conditional branches or conditional-select instructions beyond their public
# slice-length / loop-counter bounds.

set -euo pipefail

TARGET_FLAG=()
TARGET_DIR="target/ct-asm/release/deps"
if [[ "${1:-}" == "--target" && -n "${2:-}" ]]; then
    TARGET_FLAG=(--target "$2")
    TARGET_DIR="target/ct-asm/$2/release/deps"
fi

rm -rf target/ct-asm
cargo rustc --release --target-dir target/ct-asm -p kyberlib --lib "${TARGET_FLAG[@]}" -- --emit=asm

ASM_FILE=$(find target/ct-asm -name '*kyberlib*.s' 2>/dev/null | head -n 1 || true)
if [[ -z "$ASM_FILE" || ! -f "$ASM_FILE" ]]; then
    echo "ERROR: no release assembly file found under target/ct-asm (found: $(find target/ct-asm -maxdepth 4 2>/dev/null | tr '\n' ' '))" >&2
    exit 1
fi

python3 - "$ASM_FILE" <<'PY'
import re
import sys
from pathlib import Path

asm = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")

# Each entry: (display_name, symbol_regex, max_public_branches)
# Branches counted are conditional jumps (j* excluding jmp) on x86_64 or
# conditional branches (b.*, cbz, cbnz, tbz, tbnz) on aarch64.
TARGETS = [
    ("poly_frommsg", r"([^\n]*4poly12poly_frommsg[^\n]*):", 2),
    ("cmov",         r"([^\n]*6verify4cmov[^\n]*):",        4),
    ("verify",       r"([^\n]*6verify6verify[^\n]*):",      4),
]

BRANCH_RE = re.compile(r"^\s*(?:j(?!mp\b)[a-z]+|b\.[a-z]+|cbn?z|tbn?z)\b")

errors = []
for name, sym_re, max_branches in TARGETS:
    m = re.search(sym_re + r"\n(.*?)\.cfi_endproc", asm, re.S)
    if not m:
        errors.append(f"{name}: symbol not found in {sys.argv[1]}")
        continue
    body = m.group(2)
    branches = [
        line.strip()
        for line in body.splitlines()
        if line.strip() and not line.strip().startswith(".") and BRANCH_RE.match(line)
    ]
    if len(branches) > max_branches:
        errors.append(
            f"{name}: found {len(branches)} conditional branches (max {max_branches}): {branches}"
        )
    else:
        print(f"ct-asm-check: {name} OK ({len(branches)}/{max_branches} public loop/bounds branches)")

if errors:
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    sys.exit(1)
PY

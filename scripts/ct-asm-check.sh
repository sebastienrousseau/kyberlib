#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# WP-K4 constant-time assembly check: emit release assembly for `kyberlib` and
# verify that `poly_frommsg`, `cmov`, `verify` and `ct_eq` contain no more conditional
# branches than their public slice-length / loop-counter bounds need.
# Conditional moves (cmov/csel) are not counted: their timing is data-independent.

set -euo pipefail

# WP-K14 source guard: a type holding secret bytes must not derive
# PartialEq (a derived `==` may stop at the first differing byte); it
# uses `ct_partial_eq!`, which compares through `verify`.
python3 - <<'PY'
import re
import sys
from pathlib import Path

SECRET = re.compile(r"(DecapKey|SharedSecret|Secret|Keypair|Uake|Ake)\b|\$dk\b|\$secret\b")
DERIVE = re.compile(r"#\[derive\([^)]*\bPartialEq\b[^)]*\)\]")
ITEM = re.compile(r"^\s*pub(?:\([^)]*\))?\s+(?:struct|enum)\s+(\$?\w+)")

IMPL = re.compile(r"^\s*impl\s+PartialEq\s+for\s+(\$?\w+)")

bad = []
for path in sorted(Path("crates").glob("*/src/**/*.rs")):
    lines = path.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(lines):
        m = IMPL.match(line)
        if m and SECRET.search(m.group(1)):
            bad.append(f"{path}:{i + 1}: {m.group(1)} has a hand-written PartialEq")
        if not DERIVE.search(line):
            continue
        for nxt in lines[i + 1 : i + 6]:
            m = ITEM.match(nxt)
            if m:
                if SECRET.search(m.group(1)):
                    bad.append(f"{path}:{i + 1}: {m.group(1)} derives PartialEq")
                break
if bad:
    print("\n".join(f"ERROR: {b}" for b in bad), file=sys.stderr)
    sys.exit(1)
print("ct-asm-check: no secret type derives PartialEq")
PY

TARGET_FLAG=()
if [[ "${1:-}" == "--target" && -n "${2:-}" ]]; then
    TARGET_FLAG=(--target "$2")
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
    # One public branch: unequal lengths return early. The bytes are
    # compared by `verify`, called, not inlined.
    ("ct_eq",        r"([^\n]*2ct5ct_eq[^\n]*):",           1),
]

BRANCH_RE = re.compile(r"^\s*(?:j(?!mp\b)[a-z]+|b\.[a-z]+|cbn?z|tbn?z)\b")

# A body ends at `.cfi_endproc` or at the next non-local label. Mach-O
# (aarch64-apple-darwin) emits compact unwind and omits most CFI
# directives, so `.cfi_endproc` alone would run into the next functions.
# Local labels start with `.L` on ELF and with `L` or `l` on Mach-O.
END = r"(?=^\s*\.cfi_endproc|^[^\s.Ll;][^\s:]*:\s*$|\Z)"

errors = []
for name, sym_re, max_branches in TARGETS:
    m = re.search(sym_re + r"\n(.*?)" + END, asm, re.S | re.M)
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

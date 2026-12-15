#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Work around Aeneas issue #1245 in the extracted Lean model (plan P3.1).

Aeneas names a trait's parent-clause fields after the bound trait only,
so a trait whose associated types share a bound (MlKemParams: `Copy` and
`Debug` on Self and on each byte-buffer type) gets duplicate fields, and
Lean rejects the structure. Within each declaration (a paragraph of the
generated file), this renames the second and later uses of a field name
to `name_2`, `name_3`, ... in the structure, in every instance that
fills it, and in the `parentClauses` list. Aeneas writes instance fields
in declaration order, so the k-th use matches the k-th field; `lake
build` checks it, since a mismatch is a type error.

Remove this script once Aeneas fixes #1245.

Usage: lean_dedup_fields.py FILE...   (rewrites in place, prints counts)
"""
import re
import sys
from collections import Counter

FIELD = re.compile(r"^(  )(\w+)( :=? |\s*:=?$| :=?$)", re.MULTILINE)
CLAUSES = re.compile(r'parentClauses := \[([^\]]*)\]')


def dedup_paragraph(par: str) -> tuple[str, int]:
    names = Counter(m.group(2) for m in FIELD.finditer(par))
    dup = {n for n, c in names.items() if c > 1}
    if not dup:
        return par, 0
    seen: Counter = Counter()
    renamed = 0

    def field(m: re.Match) -> str:
        nonlocal renamed
        name = m.group(2)
        if name not in dup:
            return m.group(0)
        seen[name] += 1
        if seen[name] == 1:
            return m.group(0)
        renamed += 1
        return f"{m.group(1)}{name}_{seen[name]}{m.group(3)}"

    out = FIELD.sub(field, par)

    def clauses(m: re.Match) -> str:
        count: Counter = Counter()
        items = []
        for item in re.findall(r'"(\w+)"', m.group(1)):
            count[item] += 1
            items.append(item if count[item] == 1 else f"{item}_{count[item]}")
        return "parentClauses := [" + ", ".join(f'"{i}"' for i in items) + "]"

    return CLAUSES.sub(clauses, out), renamed


def main(paths: list[str]) -> int:
    for path in paths:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        pars = text.split("\n\n")
        total = 0
        for i, par in enumerate(pars):
            pars[i], n = dedup_paragraph(par)
            total += n
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n\n".join(pars))
        print(f"{path}: renamed {total} duplicate field(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

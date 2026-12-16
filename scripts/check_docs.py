#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Verify README structure, PR template sync, and version carriers."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "kyberlib"
HEADING = re.compile(r"^## (.+?)\s*$", re.MULTILINE)
TOKEN = re.compile(r"\{\{[A-Z0-9_]+\}\}")
GH_TITLE_FIELD = re.compile(r"gh release view[^`\n]*--json[^`\n]*\btitle\b")

EXPECTED_HEADINGS = [
    "Contents",
    "Install",
    "Requirements",
    "Quick Start",
    f"The {PROJECT} ecosystem",
    "Capabilities at a glance",
    "Ecosystem comparison",
    "Benchmarks",
    "Features",
    "Configuration",
    "Examples",
    f"When not to use {PROJECT}",
    "Development",
    "Security",
    "Documentation",
    "Stability guarantees",
    "License",
]


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def readme_errors() -> list[str]:
    """Verify README level-2 headings order and absence of template tokens."""
    readme = _read("README.md")
    actual = HEADING.findall(readme)
    errors = []
    if actual != EXPECTED_HEADINGS:
        errors.append(f"README.md headings {actual} differ from expected {EXPECTED_HEADINGS}")
    errors += [f"README.md: unresolved template token {t}" for t in sorted(set(TOKEN.findall(readme)))]
    return errors


def template_errors() -> list[str]:
    """Verify .github/pull_request_template.md matches PR-TEMPLATE.md."""
    if _read(".github/pull_request_template.md") != _read("PR-TEMPLATE.md"):
        return [".github/pull_request_template.md differs from PR-TEMPLATE.md"]
    return []


def version_errors() -> list[str]:
    """Verify Cargo.toml, CITATION.cff, CHANGELOG.md, and README.md agree."""
    cargo_m = re.search(r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', _read("Cargo.toml"))
    citation_m = re.search(r"(?m)^version:\s*(\S+)", _read("CITATION.cff"))
    changelog_m = re.search(r"(?m)^## \[(\d[^\]]*)\]", _read("CHANGELOG.md"))
    readme_m = re.search(r'(?m)^kyberlib = "([^"]+)"', _read("README.md"))
    found = {
        "Cargo.toml": cargo_m.group(1) if cargo_m else None,
        "CITATION.cff": citation_m.group(1) if citation_m else None,
        "CHANGELOG.md": changelog_m.group(1) if changelog_m else None,
        "README.md": readme_m.group(1) if readme_m else None,
    }
    if len(set(found.values())) != 1 or None in found.values():
        return [f"version carriers disagree: {found}"]

    expected = found["Cargo.toml"]
    errors: list[str] = []
    snippet_re = re.compile(r'kyberlib\s*=\s*(?:"([^"]+)"|\{\s*version\s*=\s*"([^"]+)")')
    for md in [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]:
        rel = md.relative_to(ROOT)
        if rel.as_posix() == "docs/kyberlib/migration-from-0.0.6.md":
            continue
        for lineno, line in enumerate(md.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("-kyberlib"):
                continue
            for m in snippet_re.finditer(line):
                ver = m.group(1) or m.group(2)
                if ver != expected:
                    errors.append(f"{rel}:{lineno}: snippet pins kyberlib {ver}, expected {expected}")
    return errors + path_dep_errors(expected)


def path_dep_errors(expected: str) -> list[str]:
    """Each workspace crate's path dependency on another (kyberlib on
    kyberlib-simd, kyberlib-wasm on kyberlib, ...) must name the release
    version: a stale one publishes a crate that resolves the previous
    release from crates.io."""
    dep_re = re.compile(r'(?m)^(kyberlib[\w-]*)\s*=\s*\{\s*path\s*=\s*"[^"]+",\s*version\s*=\s*"([^"]+)"')
    errors = []
    for toml in sorted((ROOT / "crates").glob("*/Cargo.toml")):
        for m in dep_re.finditer(toml.read_text(encoding="utf-8")):
            if m.group(2) != expected:
                rel = toml.relative_to(ROOT)
                errors.append(f"{rel}: {m.group(1)} = {m.group(2)}, expected {expected}")
    return errors


def gh_field_errors() -> list[str]:
    """Reject `gh release view --json ... title` (field is `name`)."""
    errors = []
    for path in sorted(ROOT.glob("*.md")) + sorted((ROOT / "docs").rglob("*.md")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if GH_TITLE_FIELD.search(line):
                errors.append(f"{path.relative_to(ROOT)}:{number}: gh has no `title` field; use `name`")
    return errors


def security_evidence_errors() -> list[str]:
    """Verify every row in SECURITY.md Constant-time Guarantees has an evidence link and label."""
    errors = []
    in_ct = False
    in_table = False
    valid_labels = {"`measured`", "`reviewed`", "`inferred`"}
    for lineno, line in enumerate(_read("SECURITY.md").splitlines(), 1):
        if line.startswith("## Constant-time Guarantees"):
            in_ct = True
            continue
        if in_ct and line.startswith("## "):
            break
        if not in_ct:
            continue
        if line.startswith("| Claim |"):
            in_table = True
            continue
        if in_table and line.startswith("|---"):
            continue
        if in_table and line.startswith("|"):
            cols = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]
            if len(cols) != 3:
                errors.append(f"SECURITY.md:{lineno}: expected 3 columns in CT table, got {len(cols)}")
                continue
            if "](" not in cols[1]:
                errors.append(f"SECURITY.md:{lineno}: CT row missing evidence link: {cols[0]}")
            if cols[2] not in valid_labels:
                errors.append(f"SECURITY.md:{lineno}: CT row label {cols[2]!r} not in {sorted(valid_labels)}")
        elif in_table and not line.strip():
            in_table = False
    return errors


def main() -> int:
    errors = (
        readme_errors()
        + template_errors()
        + version_errors()
        + gh_field_errors()
        + security_evidence_errors()
    )
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("docs-check: OK (README, PR template, version carriers, and gh fields verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

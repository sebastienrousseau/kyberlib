#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Generate GitHub release notes matching AGENTS.md section 3."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _prev_tag(curr_tag: str) -> str:
    out = subprocess.run(
        ["git", "tag", "--sort=-v:refname"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    ).stdout.splitlines()
    for tag in out:
        if tag != curr_tag and tag.startswith("v"):
            return tag
    return ""


def _changelog_bullets(version: str) -> list[str]:
    lines = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    bullets: list[str] = []
    in_section = False
    for line in lines:
        if line.startswith(f"## [{version}]"):
            in_section = True
            continue
        if in_section and line.startswith("## ["):
            break
        if not in_section:
            continue
        if line.startswith("- "):
            bullets.append(line[2:].strip())
        elif bullets and line.startswith("  ") and line.strip():
            # Wrapped continuation of the previous bullet.
            bullets[-1] += " " + line.strip()
    bullets = [f"* {b.replace(chr(0x2014), '-')}" for b in bullets]
    return bullets[:4]


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: release_notes.py <version> <sha256sums_path>", file=sys.stderr)
        return 1
    version = sys.argv[1]
    sums_path = Path(sys.argv[2])
    curr_tag = f"v{version}"
    prev_tag = _prev_tag(curr_tag)

    bullets = _changelog_bullets(version)
    if not bullets:
        print(f"::error::CHANGELOG.md has no bullets under ## [{version}]", file=sys.stderr)
        return 1
    sums = sums_path.read_text(encoding="utf-8").strip() if sums_path.is_file() else ""

    parts = [
        "## Highlights \u2b50\ufe0f",
        "",
        *bullets,
        "",
        "## What's Changed",
        "",
        f"* See full commit history between `{prev_tag or 'initial'}` and `{curr_tag}`.",
        "",
        "## Checksums",
        "",
        "SHA-256 of every asset attached to this release:",
        "",
        "```text",
        sums,
        "```",
        "",
    ]
    if prev_tag:
        parts.append(
            f"**Full Changelog**: https://github.com/sebastienrousseau/kyberlib/compare/{prev_tag}...{curr_tag}"
        )
    print("\n".join(parts).replace("\u2014", "-"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

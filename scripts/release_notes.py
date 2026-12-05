#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Compose a GitHub release's notes in the standard layout.

The layout is the Key Release Invariants of the standards repository
(AGENTS.md): Highlights, What's Changed, New Contributors (when there
are any), Checksums, then the Full Changelog link.

Only the Highlights are written by hand, in .github/releases/<tag>.md:
2 to 4 bullets of the form `* **<Headline>**: <plain sentences>`. The
rest comes from the GitHub API and the release's assets:

    release_notes.py v0.0.21 --assets dist/
    release_notes.py v0.0.21 --check     # validate highlights and version step

--check also enforces the versioning rule (standards AGENTS.md section 3):
the tag is exactly 0.0.1 above the latest earlier `v` tag, or 0.1.0 after
0.0.999. Every file in --assets is hashed, so the checksums cover every asset
attached to the release. No em dash may appear anywhere in the notes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "sebastienrousseau/kyberlib"
BULLET = re.compile(r"^\* \*\*[^*]+\*\*: \S")
EM_DASH = "—"


class NotesError(Exception):
    """A release-blocking problem with the notes or their inputs."""


def run(*argv: str) -> str:
    """Run a fixed git or gh command in ROOT and return its stdout."""
    proc = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise NotesError(f"{' '.join(argv[:3])} failed: {proc.stderr.strip()}")
    return proc.stdout


def highlights(path: Path) -> list[str]:
    """The hand-written bullets, checked against the standard's shape."""
    if not path.is_file():
        raise NotesError(
            f"missing {path.relative_to(ROOT)}: write 2 to 4 highlights first"
        )
    bullets = [
        line
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.startswith("* ")
    ]
    if not 2 <= len(bullets) <= 4:
        raise NotesError(
            f"{path.name}: {len(bullets)} highlights; the standard asks for 2 to 4"
        )
    bad = [b for b in bullets if not BULLET.match(b)]
    if bad:
        raise NotesError(f"{path.name}: not `* **<Headline>**: <text>`: {bad[0][:60]}")
    return bullets


def previous_tag(tag: str) -> str | None:
    """The release tag before `tag` in version order, if any."""
    try:
        curr = parse(tag)
    except NotesError:
        return None
    earlier = [
        t
        for t in run("git", "tag", "--list", "v*").split()
        if re.fullmatch(r"v\d+\.\d+\.\d+", t) and parse(t) < curr
    ]
    return max(earlier, key=parse) if earlier else None


def parse(tag: str) -> tuple[int, int, int]:
    """(major, minor, patch) of a `v<MAJOR>.<MINOR>.<PATCH>` tag."""
    match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", tag)
    if not match:
        raise NotesError(f"{tag}: tags are named v<MAJOR>.<MINOR>.<PATCH>")
    major, minor, patch = (int(g) for g in match.groups())
    return major, minor, patch


def check_increment(tag: str) -> str:
    """The tag before `tag`; fail unless `tag` is the next version after it."""
    curr = parse(tag)
    earlier = [
        t
        for t in run("git", "tag", "--list", "v*").split()
        if re.fullmatch(r"v\d+\.\d+\.\d+", t) and parse(t) < curr
    ]
    if not earlier:
        return "none"
    prev = max(earlier, key=parse)
    major, minor, patch = parse(prev)
    allowed = {(major, minor, patch + 1)}
    if patch == 999:
        allowed.add((major, minor + 1, 0))
    if curr not in allowed:
        raise NotesError(f"{tag} does not follow {prev} by 0.0.1")
    return prev


def plain(title: str) -> str:
    """A PR title or commit subject without em dashes (history cannot be edited)."""
    return title.replace(f" {EM_DASH} ", ", ").replace(EM_DASH, "-")


def entry_for(sha: str) -> tuple[str, dict[str, str]]:
    """The pull request that brought `sha` in or, without one, the commit."""
    pulls = json.loads(run("gh", "api", f"repos/{REPO}/commits/{sha}/pulls"))
    if pulls:
        pr = pulls[0]
        return pr["html_url"], {
            "title": plain(pr["title"]),
            "author": pr["user"]["login"],
            "url": pr["html_url"],
        }
    commit = json.loads(run("gh", "api", f"repos/{REPO}/commits/{sha}"))
    author = (commit.get("author") or {}).get("login", "unknown")
    subject = commit["commit"]["message"].splitlines()[0]
    return sha, {"title": plain(subject), "author": author, "url": commit["html_url"]}


def changes(tag: str, prev: str | None) -> list[dict[str, str]]:
    """Each pull request (or commit without one) on the first-parent range, oldest first."""
    span = f"{prev}..{tag}" if prev else tag
    seen: dict[str, dict[str, str]] = {}
    for sha in run("git", "rev-list", "--reverse", "--first-parent", span).split():
        key, entry = entry_for(sha)
        seen.setdefault(key, entry)
    return list(seen.values())


def new_contributors(entries: list[dict[str, str]]) -> list[dict[str, str]]:
    """Entries by an author, not the owner or a bot, with no merged PR before this release."""
    first: list[dict[str, str]] = []
    owner = REPO.split("/", maxsplit=1)[0]
    authors = {e["author"] for e in entries} - {owner, "unknown"}
    for author in sorted(a for a in authors if not a.endswith("[bot]")):
        query = f"repo:{REPO} is:pr is:merged author:{author}"
        total = json.loads(
            run("gh", "api", "-X", "GET", "search/issues", "-f", f"q={query}")
        )["total_count"]
        mine = [e for e in entries if e["author"] == author and "/pull/" in e["url"]]
        if mine and total <= len(mine):
            first.append(mine[0])
    return first


def checksums(assets: Path) -> list[str]:
    """`<sha256>  <name>` for every file in the assets directory."""
    files = sorted(p for p in assets.iterdir() if p.is_file())
    if not files:
        raise NotesError(f"no assets in {assets}")
    return [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in files]


def compose(
    tag: str,
    prev: str | None,
    bullets: list[str],
    entries: list[dict[str, str]],
    newcomers: list[dict[str, str]],
    sums: list[str],
) -> str:
    """The notes, in the standard's section order."""
    lines = ["## Highlights ⭐️", "", *bullets, "", "## What's Changed", ""]
    lines += [f"* {e['title']} by @{e['author']} in {e['url']}" for e in entries]
    if newcomers:
        lines += ["", "## New Contributors", ""]
        lines += [
            f"* @{e['author']} made their first contribution in {e['url']}"
            for e in newcomers
        ]
    lines += [
        "",
        "## Checksums",
        "",
        "SHA-256 of every asset attached to this release:",
        "",
        "```text",
        *sums,
        "```",
        "",
    ]
    full = f"compare/{prev}...{tag}" if prev else f"commits/{tag}"
    lines += [f"**Full Changelog**: https://github.com/{REPO}/{full}", ""]
    notes = "\n".join(lines)
    if EM_DASH in notes:
        raise NotesError(
            "the notes contain an em dash; use a comma, colon or parentheses"
        )
    return notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tag", help="release tag, e.g. v0.0.21")
    parser.add_argument(
        "--assets", type=Path, help="directory holding every asset of the release"
    )
    parser.add_argument(
        "--highlights", type=Path, help="default: .github/releases/<tag>.md"
    )
    parser.add_argument(
        "--prev", help="previous tag, when version order does not give it"
    )
    parser.add_argument(
        "--check", action="store_true", help="only validate the highlights"
    )
    args = parser.parse_args(argv)
    try:
        bullets = highlights(
            args.highlights or ROOT / ".github" / "releases" / f"{args.tag}.md"
        )
        if args.check:
            prev = check_increment(args.tag)
            print(
                f"release-notes: {args.tag} highlights OK ({len(bullets)}), follows {prev}"
            )
            return 0
        if args.assets is None:
            raise NotesError("--assets is required to compose the notes")
        prev = args.prev or previous_tag(args.tag)
        entries = changes(args.tag, prev)
        notes = compose(
            args.tag,
            prev,
            bullets,
            entries,
            new_contributors(entries),
            checksums(args.assets),
        )
    except NotesError as error:
        print(f"::error::release-notes: {error}", file=sys.stderr)
        return 1
    print(notes, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())

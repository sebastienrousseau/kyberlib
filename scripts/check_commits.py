#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check commit messages against the standards (AGENTS.md section 4).

- Subject: `<type>(<scope>)?: <subject>`, at most 50 characters, with a
  type from the standard list and no trailing period.
- Body: wrapped at 72 characters (URLs and trailers may run longer).
- Trailers: a `Signed-off-by:` line; `Assisted-by:` when present must
  name `<agent>:<model>`.

Usage:
  check_commits.py RANGE          check every commit in a git range
  check_commits.py --file PATH    check one message (commit-msg hook)
"""
import re
import subprocess
import sys

TYPES = "feat|fix|docs|style|refactor|perf|test|build|ci|chore"
SUBJECT = re.compile(rf"^({TYPES})(\([a-z0-9._/-]+\))?!?: \S.*[^.]$")
MAX_SUBJECT = 50
MAX_BODY = 72
TRAILER = re.compile(r"^[A-Za-z-]+: ")
ASSISTED = re.compile(r"^Assisted-by: [^:\s]+[^:]*:\S+")


def problems(message: str) -> list[str]:
    lines = [line for line in message.splitlines() if not line.startswith("#")]
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines:
        return ["empty message"]
    found = []
    subject = lines[0]
    if len(subject) > MAX_SUBJECT:
        found.append(f"subject is {len(subject)} characters (max {MAX_SUBJECT})")
    if not SUBJECT.match(subject):
        found.append(f"subject must be `<type>(<scope>): <subject>`, type one of {TYPES}")
    if len(lines) > 1 and lines[1].strip():
        found.append("line 2 must be blank")
    for n, line in enumerate(lines[2:], start=3):
        if len(line) > MAX_BODY and not TRAILER.match(line) and "://" not in line:
            found.append(f"line {n} is {len(line)} characters (max {MAX_BODY})")
    if not any(line.startswith("Signed-off-by: ") for line in lines):
        found.append("missing Signed-off-by trailer (git commit -s)")
    for line in lines:
        if line.startswith("Assisted-by: ") and not ASSISTED.match(line):
            found.append("Assisted-by must read `Assisted-by: <agent>:<model> [tools]`")
    return found


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "--file":
        with open(argv[1], encoding="utf-8") as f:
            found = problems(f.read())
        for p in found:
            print(f"commit message: {p}", file=sys.stderr)
        return 1 if found else 0
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    shas = subprocess.run(
        ["git", "rev-list", "--no-merges", argv[0]],
        check=True, capture_output=True, text=True,
    ).stdout.split()
    bad = 0
    for sha in shas:
        message = subprocess.run(
            ["git", "log", "-1", "--format=%B", sha],
            check=True, capture_output=True, text=True,
        ).stdout
        for p in problems(message):
            print(f"{sha[:7]} {message.splitlines()[0]!r}: {p}", file=sys.stderr)
            bad += 1
    print(f"commit-check: {len(shas)} commit(s), {bad} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

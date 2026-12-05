<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Governance

Sebastien Rousseau maintains `kyberlib` and decides what ships. Anyone may propose a change by opening an issue or pull request.

- **Decisions** are made in pull requests. Architectural decisions that may be questioned later are recorded as ADRs in [`docs/adr/`](docs/adr/).
- **Merging** into `main` and tagging releases are the maintainer's alone. AI assistants prepare branches, commits, and pull requests under [`AGENTS.md`](AGENTS.md) and never merge or tag on their own.
- **Releases** follow `0.0.x` incremental SemVer, signed annotated tags (`v<VERSION>`), and [`docs/kyberlib/release-process.md`](docs/kyberlib/release-process.md).
- **Conduct** is governed by [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## Roles and responsibilities

| Role | Who | Responsibilities |
| :--- | :--- | :--- |
| Maintainer | Sebastien Rousseau ([@sebastienrousseau](https://github.com/sebastienrousseau)) | Reviews and merges pull requests; signs and tags releases; responds to issues and security reports ([`SECURITY.md`](SECURITY.md)); keeps Dependabot alerts at zero. |
| Contributor | Anyone | Proposes changes by issue or pull request following [`CONTRIBUTING.md`](CONTRIBUTING.md). |
| Agent | AI assistants working for the maintainer | Prepare branches, commits, and pull requests under [`AGENTS.md`](AGENTS.md), attributed with `Assisted-by:`; never merge, tag, or publish on their own. |

## Continuity

The project currently has one maintainer (bus factor = 1). When a second maintainer joins, they will be added to `.github/CODEOWNERS`, `KEYS.asc`, crates.io crate ownership, and `SECURITY.md` in a single recorded change.

## Review with one maintainer

`main` is protected: every change lands through a pull request, the
rule applies to administrators too, commits must be signed, all required
CI checks must pass on an up-to-date branch, review conversations must be
resolved, and force pushes and deletion are blocked.

What one maintainer cannot provide is an independent approving review,
so the protection requires zero approvals. Requiring one would either
block every merge or invite a rubber-stamp account, which is worse than
saying plainly that there is no second reviewer. The OpenSSF Scorecard
`Code-Review` and `Branch-Protection` checks score this setup low; their
alerts are dismissed as "won't fix" with a link to this section, not
hidden. In place of a second human reviewer, each change carries:

- the full required CI gate above, including the NIST ACVP vectors,
  Wycheproof, Miri, the KyberSlash guard and the constant-time assembly
  check;
- a signed commit with the maintainer's `Signed-off-by:`, and an
  `Assisted-by:` trailer where an agent prepared it;
- for cryptographic changes, an ADR in [`docs/adr/`](docs/adr/).

When a second maintainer joins (see [Continuity](#continuity)), the
protection will require one approving review from a code owner, and the
dismissed alerts will be reopened.

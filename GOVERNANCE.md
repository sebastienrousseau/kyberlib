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

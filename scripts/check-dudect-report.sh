#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Release gate (WP-K3): docs/audits/dudect/<version>.md must exist and
# record a full run that passed. Used by .github/workflows/release.yml.
#
# Usage: scripts/check-dudect-report.sh <version>
set -euo pipefail

version="${1:?usage: $0 <version>}"
report="docs/audits/dudect/${version}.md"

if [[ ! -f "$report" ]]; then
  echo "::error::missing $report: run 'bash scripts/dudect.sh full' on a pinned host and commit the report before tagging"
  exit 1
fi
if ! grep -qxF -- '- **Mode:** full' "$report"; then
  echo "::error::$report does not record a full run ('- **Mode:** full')"
  exit 1
fi
if ! grep -qE -- '^- \*\*Result:\*\* PASS( |$)' "$report"; then
  echo "::error::$report does not record a PASS ('- **Result:** PASS')"
  exit 1
fi
echo "dudect report OK: $report"

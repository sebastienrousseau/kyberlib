#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Generate and validate a CycloneDX 1.6 CBOM (Cryptographic Bill of Materials)
# for kyberlib.
#
# Scope: this CBOM describes the *available source-package capabilities* of
# the kyberlib core crate (ML-KEM-512, ML-KEM-768, and ML-KEM-1024), not a
# specific compiled feature configuration. When a `kyberlib-wasm` component
# is present, it is linked only to ML-KEM-768 (the parameter set it exposes).
#
# Workflow:
#   1. `cargo cyclonedx` produces a CycloneDX 1.5 JSON SBOM.
#   2. This script bumps `specVersion` to 1.6, adds `cryptographic-asset`
#      components for ML-KEM-512/768/1024 with valid CycloneDX 1.6 enums,
#      links implemented capabilities via `provides` (leaving `dependsOn`
#      for package dependencies), and records current workspace metadata.
#   3. `scripts/check_cbom.py` validates the generated file before exit.
#
# Output: `target/cbom.cdx.json`
#
# Requires:
#   - cargo install cargo-cyclonedx --locked
#   - jq
#   - python3

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

OUT_DIR="target"
SBOM_PATH="$OUT_DIR/bom.json"
CBOM_PATH="$OUT_DIR/cbom.cdx.json"

if ! command -v jq >/dev/null 2>&1; then
    echo "ERROR: jq is required (brew install jq / apt install jq)" >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 is required" >&2
    exit 1
fi

if ! cargo cyclonedx --version >/dev/null 2>&1; then
    echo "ERROR: cargo-cyclonedx not installed." >&2
    echo "Run: cargo install cargo-cyclonedx --locked" >&2
    exit 1
fi

VERSION="$(python3 -c '
import re
from pathlib import Path
text = Path("Cargo.toml").read_text(encoding="utf-8")
m = re.search(r"(?ms)^\[workspace\.package\].*?^version\s*=\s*\"([^\"]+)\"", text)
if not m:
    raise SystemExit("ERROR: workspace.package version not found in Cargo.toml")
print(m.group(1))
')"

mkdir -p "$OUT_DIR"

echo ":: generating CycloneDX 1.5 SBOM via cargo-cyclonedx"
cargo cyclonedx \
    --format json \
    --spec-version 1.5 \
    --override-filename bom \
    --all \
    > /dev/null

if [[ -f "bom.json" ]]; then
    mv bom.json "$SBOM_PATH"
elif [[ -f "crates/kyberlib/bom.json" ]]; then
    cp crates/kyberlib/bom.json "$SBOM_PATH"
fi
rm -f crates/*/bom.json

echo ":: bumping specVersion 1.5 -> 1.6 and adding ML-KEM-512/768/1024 assets (v${VERSION})"
jq --arg version "$VERSION" '
  def mlkem_asset($name; $oid; $classical; $quantum):
    {
      "type": "cryptographic-asset",
      "bom-ref": ("crypto:" + $name),
      "name": $name,
      "version": "FIPS 203",
      "description": ($name + " key encapsulation mechanism (pure-Rust source-package capability; optional aws-lc-rs backend behind the fips feature)"),
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "kem",
          "parameterSetIdentifier": $name,
          "executionEnvironment": "software-plain-ram",
          "implementationPlatform": "generic",
          "certificationLevel": ["none"],
          "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"],
          "classicalSecurityLevel": $classical,
          "nistQuantumSecurityLevel": $quantum
        },
        "oid": $oid
      }
    };

  def mlkem_refs: ["crypto:ML-KEM-512", "crypto:ML-KEM-768", "crypto:ML-KEM-1024"];

  def ensure_provides($from; $targets):
    if $from == null then .
    else
      if any(.[]; .ref == $from) then
        map(if .ref == $from then .provides = ((.provides // []) + $targets | unique) else . end)
      else
        . + [{"ref": $from, "provides": $targets}]
      end
    end;

  (.metadata.component["bom-ref"] // null) as $root_ref
  | ([.components[]? | select(.name == "kyberlib") | .["bom-ref"]][0] // $root_ref) as $core_ref
  | ([.components[]? | select(.name == "kyberlib-wasm") | .["bom-ref"]][0] // null) as $wasm_ref

  | .specVersion = "1.6"
  | .components = ((.components // []) + [
      mlkem_asset("ML-KEM-512";  "2.16.840.1.101.3.4.4.1"; 128; 1),
      mlkem_asset("ML-KEM-768";  "2.16.840.1.101.3.4.4.2"; 192; 3),
      mlkem_asset("ML-KEM-1024"; "2.16.840.1.101.3.4.4.3"; 256; 5)
    ])
  | .dependencies = ((.dependencies // [])
      | ensure_provides($core_ref; mlkem_refs)
      | if $wasm_ref != null then ensure_provides($wasm_ref; ["crypto:ML-KEM-768"]) else . end
    )
  | .metadata.properties = (.metadata.properties // []) + [
      { "name": "kyberlib:version",              "value": $version },
      { "name": "kyberlib:cbom-scope",           "value": "source-package-capabilities" },
      { "name": "kyberlib:fips203-conformance",  "value": "ACVP 240/240 (ML-KEM-512, -768, -1024; key checks included)" },
      { "name": "kyberlib:kyberslash-audit",     "value": "clean (ADR 0003)" },
      { "name": "kyberlib:optional-backends",    "value": "pure-rust (default, forbid(unsafe_code)); aws-lc-rs (feature: fips)" },
      { "name": "kyberlib:non-fips-features",    "value": "90s, 90s-fixslice (legacy AES/SHA-2, outside FIPS 203); verified (placeholder no-op)" }
    ]
' "$SBOM_PATH" > "$CBOM_PATH"

echo ":: validating CBOM schema and semantics"
python3 scripts/check_cbom.py "$CBOM_PATH"

echo ":: CBOM written to $CBOM_PATH ($(wc -c < "$CBOM_PATH") bytes)"

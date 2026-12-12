#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Validate a generated CycloneDX 1.6 CBOM against schema enums and kyberlib semantics."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Official CycloneDX 1.6 bom-1.6.schema.json enums for cryptoProperties.algorithmProperties.
ALLOWED_ASSET_TYPES = {"algorithm", "certificate", "protocol", "related-crypto-material"}
ALLOWED_ALGO_KEYS = {
    "primitive",
    "parameterSetIdentifier",
    "curve",
    "executionEnvironment",
    "implementationPlatform",
    "certificationLevel",
    "mode",
    "padding",
    "cryptoFunctions",
    "classicalSecurityLevel",
    "nistQuantumSecurityLevel",
}
ALLOWED_PRIMITIVES = {
    "drbg",
    "mac",
    "block-cipher",
    "stream-cipher",
    "signature",
    "hash",
    "pke",
    "xof",
    "kdf",
    "key-agree",
    "kem",
    "ae",
    "combiner",
    "other",
    "unknown",
}
ALLOWED_EXEC_ENVS = {
    "software-plain-ram",
    "software-encrypted-ram",
    "software-tee",
    "hardware",
    "other",
    "unknown",
}
ALLOWED_PLATFORMS = {
    "generic",
    "x86_32",
    "x86_64",
    "armv7-a",
    "armv7-m",
    "armv8-a",
    "armv8-m",
    "armv9-a",
    "armv9-m",
    "s390x",
    "ppc64",
    "ppc64le",
    "other",
    "unknown",
}
ALLOWED_MODES = {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown"}
ALLOWED_PADDINGS = {"pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw", "other", "unknown"}
ALLOWED_CERT_LEVELS = {
    "none",
    "fips140-1-l1",
    "fips140-1-l2",
    "fips140-1-l3",
    "fips140-1-l4",
    "fips140-2-l1",
    "fips140-2-l2",
    "fips140-2-l3",
    "fips140-2-l4",
    "fips140-3-l1",
    "fips140-3-l2",
    "fips140-3-l3",
    "fips140-3-l4",
    "cc-eal1",
    "cc-eal1+",
    "cc-eal2",
    "cc-eal2+",
    "cc-eal3",
    "cc-eal3+",
    "cc-eal4",
    "cc-eal4+",
    "cc-eal5",
    "cc-eal5+",
    "cc-eal6",
    "cc-eal6+",
    "cc-eal7",
    "cc-eal7+",
    "other",
    "unknown",
}
ALLOWED_CRYPTO_FUNCTIONS = {
    "generate",
    "keygen",
    "encrypt",
    "decrypt",
    "digest",
    "tag",
    "keyderive",
    "sign",
    "verify",
    "encapsulate",
    "decapsulate",
    "other",
    "unknown",
}

EXPECTED_MLKEM = {
    "ML-KEM-512": ("2.16.840.1.101.3.4.4.1", 128, 1),
    "ML-KEM-768": ("2.16.840.1.101.3.4.4.2", 192, 3),
    "ML-KEM-1024": ("2.16.840.1.101.3.4.4.3", 256, 5),
}


def workspace_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', text)
    if not m:
        raise ValueError("workspace.package version not found in Cargo.toml")
    return m.group(1)


def check_algo_props(label: str, cp: dict) -> list[str]:
    errors: list[str] = []
    asset_type = cp.get("assetType")
    if asset_type not in ALLOWED_ASSET_TYPES:
        errors.append(f"{label}: invalid assetType {asset_type!r}")
    ap = cp.get("algorithmProperties")
    if not isinstance(ap, dict):
        return errors
    unknown = set(ap.keys()) - ALLOWED_ALGO_KEYS
    if unknown:
        errors.append(f"{label}: unexpected algorithmProperties keys {sorted(unknown)}")
    enum_checks = [
        ("primitive", ALLOWED_PRIMITIVES),
        ("executionEnvironment", ALLOWED_EXEC_ENVS),
        ("implementationPlatform", ALLOWED_PLATFORMS),
        ("mode", ALLOWED_MODES),
        ("padding", ALLOWED_PADDINGS),
    ]
    for key, allowed in enum_checks:
        if key in ap and ap[key] not in allowed:
            errors.append(f"{label}: invalid {key} {ap[key]!r} (allowed: {sorted(allowed)})")
    for key, allowed in [
        ("certificationLevel", ALLOWED_CERT_LEVELS),
        ("cryptoFunctions", ALLOWED_CRYPTO_FUNCTIONS),
    ]:
        if key in ap:
            vals = ap[key]
            if not isinstance(vals, list):
                errors.append(f"{label}: {key} must be a list")
            else:
                for v in vals:
                    if v not in allowed:
                        errors.append(f"{label}: invalid {key} entry {v!r}")
    return errors


def validate_cbom(path: Path) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    errors: list[str] = []

    if data.get("specVersion") != "1.6":
        errors.append(f"specVersion must be '1.6', got {data.get('specVersion')!r}")

    components = data.get("components") or []
    meta_comp = (data.get("metadata") or {}).get("component") or {}

    if "cryptoProperties" in meta_comp:
        errors.extend(check_algo_props("metadata.component", meta_comp["cryptoProperties"]))

    found_mlkem: dict[str, dict] = {}
    for comp in components:
        name = comp.get("name", "<unnamed>")
        if "cryptoProperties" in comp:
            cp = comp["cryptoProperties"]
            errors.extend(check_algo_props(f"component:{name}", cp))
            ap = cp.get("algorithmProperties") or {}
            ps = ap.get("parameterSetIdentifier")
            if ps in EXPECTED_MLKEM:
                found_mlkem[ps] = comp

    for ps, (oid, classical, quantum) in EXPECTED_MLKEM.items():
        if ps not in found_mlkem:
            errors.append(f"missing cryptographic-asset component for {ps}")
            continue
        comp = found_mlkem[ps]
        cp = comp["cryptoProperties"]
        ap = cp["algorithmProperties"]
        if cp.get("oid") != oid:
            errors.append(f"{ps}: expected oid {oid!r}, got {cp.get('oid')!r}")
        if ap.get("classicalSecurityLevel") != classical:
            errors.append(
                f"{ps}: expected classicalSecurityLevel {classical}, got {ap.get('classicalSecurityLevel')!r}"
            )
        if ap.get("nistQuantumSecurityLevel") != quantum:
            errors.append(
                f"{ps}: expected nistQuantumSecurityLevel {quantum}, got {ap.get('nistQuantumSecurityLevel')!r}"
            )
        if "mode" in ap:
            errors.append(f"{ps}: must not set block-cipher mode ({ap['mode']!r})")
        if "padding" in ap:
            errors.append(f"{ps}: must not set padding ({ap['padding']!r})")

    # Verify dependency links from kyberlib to all three ML-KEM assets.
    deps = data.get("dependencies") or []
    expected_refs = {f"crypto:{ps}" for ps in EXPECTED_MLKEM}
    core_refs = [
        c.get("bom-ref") for c in components if c.get("name") == "kyberlib" and c.get("bom-ref")
    ]
    if meta_comp.get("name") == "kyberlib" and meta_comp.get("bom-ref"):
        core_refs.append(meta_comp["bom-ref"])
    linked = False
    for dep in deps:
        if dep.get("ref") in core_refs and expected_refs.issubset(set(dep.get("dependsOn") or [])):
            linked = True
            break
    if not linked:
        errors.append("dependencies missing links from kyberlib to all 3 ML-KEM assets")

    # Verify metadata properties.
    props = {p.get("name"): p.get("value") for p in ((data.get("metadata") or {}).get("properties") or [])}
    expected_ver = workspace_version()
    if props.get("kyberlib:version") != expected_ver:
        errors.append(
            f"metadata property kyberlib:version={props.get('kyberlib:version')!r}, expected {expected_ver!r}"
        )
    if props.get("kyberlib:cbom-scope") != "source-package-capabilities":
        errors.append(
            f"metadata property kyberlib:cbom-scope={props.get('kyberlib:cbom-scope')!r}, "
            "expected 'source-package-capabilities'"
        )
    return errors


def main() -> int:
    cbom_path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "target" / "cbom.cdx.json"
    if not cbom_path.is_file():
        print(f"ERROR: CBOM file not found: {cbom_path}", file=sys.stderr)
        return 1
    errors = validate_cbom(cbom_path)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"cbom-check: OK ({cbom_path} passes CycloneDX 1.6 enum and semantic checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

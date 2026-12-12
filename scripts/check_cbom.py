#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Validate a generated CycloneDX 1.6 CBOM against schema constraints and kyberlib semantics."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Official CycloneDX 1.6 bom-1.6.schema.json structural & enum constraints.
ALLOWED_COMPONENT_TYPES = {
    "application",
    "framework",
    "library",
    "container",
    "platform",
    "operating-system",
    "device",
    "device-driver",
    "firmware",
    "file",
    "machine-learning-model",
    "data",
    "cryptographic-asset",
}
ALLOWED_CRYPTO_KEYS = {
    "assetType",
    "algorithmProperties",
    "certificateProperties",
    "relatedCryptoMaterialProperties",
    "protocolProperties",
    "oid",
}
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


def check_crypto_props(label: str, cp: dict) -> list[str]:
    errors: list[str] = []
    if not isinstance(cp, dict):
        return [f"{label}: cryptoProperties must be an object"]
    unknown_cp = set(cp.keys()) - ALLOWED_CRYPTO_KEYS
    if unknown_cp:
        errors.append(f"{label}: unexpected cryptoProperties keys {sorted(unknown_cp)}")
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
            errors.append(f"{label}: invalid {key} {ap[key]!r}")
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

    if data.get("bomFormat") != "CycloneDX":
        errors.append(f"required field bomFormat must be 'CycloneDX', got {data.get('bomFormat')!r}")
    if data.get("specVersion") != "1.6":
        errors.append(f"specVersion must be '1.6', got {data.get('specVersion')!r}")
    if not isinstance(data.get("metadata"), dict):
        errors.append("missing or invalid required metadata object")
    if not isinstance(data.get("components"), list):
        errors.append("missing or invalid components list")
        return errors
    if not isinstance(data.get("dependencies"), list):
        errors.append("missing or invalid dependencies list")
        return errors

    expected_ver = workspace_version()
    meta_comp = data["metadata"].get("component") or {}
    if meta_comp.get("type") and meta_comp.get("type") not in ALLOWED_COMPONENT_TYPES:
        errors.append(f"metadata.component: invalid type {meta_comp.get('type')!r}")
    if meta_comp.get("name") == "kyberlib" and meta_comp.get("version") != expected_ver:
        errors.append(
            f"metadata.component version={meta_comp.get('version')!r}, expected {expected_ver!r}"
        )
    if "cryptoProperties" in meta_comp:
        errors.extend(check_crypto_props("metadata.component", meta_comp["cryptoProperties"]))

    seen_refs: set[str] = set()
    if meta_comp.get("bom-ref"):
        seen_refs.add(meta_comp["bom-ref"])

    found_mlkem: dict[str, list[dict]] = {}
    all_refs = set(seen_refs)

    for comp in data["components"]:
        name = comp.get("name", "<unnamed>")
        ctype = comp.get("type")
        if ctype not in ALLOWED_COMPONENT_TYPES:
            errors.append(f"component:{name}: invalid type {ctype!r}")
        ref = comp.get("bom-ref")
        if ref:
            if ref in seen_refs:
                errors.append(f"duplicate bom-ref {ref!r}")
            seen_refs.add(ref)
            all_refs.add(ref)
        if name == "kyberlib" and comp.get("version") != expected_ver:
            errors.append(f"component:kyberlib version={comp.get('version')!r}, expected {expected_ver!r}")
        if "cryptoProperties" in comp:
            cp = comp["cryptoProperties"]
            errors.extend(check_crypto_props(f"component:{name}", cp))
            if ctype != "cryptographic-asset":
                errors.append(f"component:{name}: cryptoProperties requires type 'cryptographic-asset', got {ctype!r}")
            ap = cp.get("algorithmProperties") or {} if isinstance(cp, dict) else {}
            ps = ap.get("parameterSetIdentifier")
            if ps in EXPECTED_MLKEM:
                found_mlkem.setdefault(ps, []).append(comp)

    for ps, (oid, classical, quantum) in EXPECTED_MLKEM.items():
        matches = found_mlkem.get(ps, [])
        if len(matches) == 0:
            errors.append(f"missing cryptographic-asset component for {ps}")
            continue
        if len(matches) > 1:
            errors.append(f"duplicate cryptographic-asset components for {ps} (count={len(matches)})")
            continue
        comp = matches[0]
        cp = comp["cryptoProperties"]
        ap = cp["algorithmProperties"]
        if ap.get("primitive") != "kem":
            errors.append(f"{ps}: expected primitive 'kem', got {ap.get('primitive')!r}")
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

    # Verify dependency graph uses `provides` for implemented ML-KEM capabilities
    # and all referenced bom-refs exist.
    deps = data["dependencies"]
    expected_refs = {f"crypto:{ps}" for ps in EXPECTED_MLKEM}
    core_refs = {
        c.get("bom-ref") for c in data["components"] if c.get("name") == "kyberlib" and c.get("bom-ref")
    }
    if meta_comp.get("name") == "kyberlib" and meta_comp.get("bom-ref"):
        core_refs.add(meta_comp["bom-ref"])
    wasm_refs = {
        c.get("bom-ref") for c in data["components"] if c.get("name") == "kyberlib-wasm" and c.get("bom-ref")
    }

    core_provides_ok = False
    for dep in deps:
        if not isinstance(dep, dict):
            errors.append("dependency entry must be an object")
            continue
        ref = dep.get("ref")
        if ref not in all_refs:
            errors.append(f"dependency ref {ref!r} does not resolve to any component")
        for target in dep.get("dependsOn") or []:
            if target not in all_refs:
                errors.append(f"dependsOn target {target!r} does not resolve to any component")
            if target in expected_refs:
                errors.append(f"ML-KEM capability {target!r} must use 'provides', not 'dependsOn'")
        provides = dep.get("provides") or []
        for target in provides:
            if target not in all_refs:
                errors.append(f"provides target {target!r} does not resolve to any component")
        if ref in core_refs and expected_refs.issubset(set(provides)):
            core_provides_ok = True
        if ref in wasm_refs:
            extra = set(provides) - {"crypto:ML-KEM-768"}
            if extra:
                errors.append(f"kyberlib-wasm must only provide ML-KEM-768, found extra {sorted(extra)}")

    if not core_provides_ok:
        errors.append("dependencies missing 'provides' links from kyberlib to all 3 ML-KEM assets")

    props = {p.get("name"): p.get("value") for p in (data["metadata"].get("properties") or [])}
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
    print(f"cbom-check: OK ({cbom_path} passes CycloneDX 1.6 structural and semantic checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

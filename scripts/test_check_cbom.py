#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Regression tests for scripts/check_cbom.py (positive + negative mutations)."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_cbom  # noqa: E402


def make_valid_cbom() -> dict:
    ver = check_cbom.workspace_version()

    def asset(name: str, oid: str, classical: int, quantum: int) -> dict:
        return {
            "type": "cryptographic-asset",
            "bom-ref": f"crypto:{name}",
            "name": name,
            "version": "FIPS 203",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": "kem",
                    "parameterSetIdentifier": name,
                    "executionEnvironment": "software-plain-ram",
                    "implementationPlatform": "generic",
                    "certificationLevel": ["none"],
                    "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"],
                    "classicalSecurityLevel": classical,
                    "nistQuantumSecurityLevel": quantum,
                },
                "oid": oid,
            },
        }

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "component": {
                "type": "library",
                "bom-ref": "pkg:cargo/kyberlib",
                "name": "kyberlib",
                "version": ver,
            },
            "properties": [
                {"name": "kyberlib:version", "value": ver},
                {"name": "kyberlib:cbom-scope", "value": "source-package-capabilities"},
            ],
        },
        "components": [
            asset("ML-KEM-512", "2.16.840.1.101.3.4.4.1", 128, 1),
            asset("ML-KEM-768", "2.16.840.1.101.3.4.4.2", 192, 3),
            asset("ML-KEM-1024", "2.16.840.1.101.3.4.4.3", 256, 5),
        ],
        "dependencies": [
            {
                "ref": "pkg:cargo/kyberlib",
                "provides": ["crypto:ML-KEM-512", "crypto:ML-KEM-768", "crypto:ML-KEM-1024"],
            }
        ],
    }


def check_doc(doc: dict) -> list[str]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump(doc, f)
        tmp = Path(f.name)
    try:
        return check_cbom.validate_cbom(tmp)
    finally:
        tmp.unlink(missing_ok=True)


def expect_fail(label: str, mutator, needle: str) -> None:
    doc = make_valid_cbom()
    mutator(doc)
    errs = check_doc(doc)
    assert any(needle in e for e in errs), f"{label}: expected error containing {needle!r}, got {errs}"


def main() -> int:
    # Positive baseline
    errs = check_doc(make_valid_cbom())
    assert errs == [], f"valid CBOM failed: {errs}"

    # Positive with kyberlib-wasm providing only ML-KEM-768
    wasm_doc = make_valid_cbom()
    wasm_doc["components"].append(
        {"type": "library", "bom-ref": "pkg:cargo/kyberlib-wasm", "name": "kyberlib-wasm", "version": check_cbom.workspace_version()}
    )
    wasm_doc["dependencies"].append({"ref": "pkg:cargo/kyberlib-wasm", "provides": ["crypto:ML-KEM-768"]})
    assert check_doc(wasm_doc) == []

    # Negative mutations
    expect_fail("missing bomFormat", lambda d: d.pop("bomFormat"), "bomFormat")
    expect_fail("bad component type", lambda d: d["components"][0].__setitem__("type", "crypto-asset"), "invalid type")
    expect_fail("unknown cryptoProperties key", lambda d: d["components"][0]["cryptoProperties"].__setitem__("extra", 1), "unexpected cryptoProperties keys")
    expect_fail("duplicate algorithm component", lambda d: d["components"].append(copy.deepcopy(d["components"][0])), "duplicate")
    expect_fail("invalid mode", lambda d: d["components"][1]["cryptoProperties"]["algorithmProperties"].__setitem__("mode", "cca"), "invalid mode")
    expect_fail("invalid padding", lambda d: d["components"][1]["cryptoProperties"]["algorithmProperties"].__setitem__("padding", "implicit-rejection"), "invalid padding")
    expect_fail("dangling provides ref", lambda d: d["dependencies"][0]["provides"].append("crypto:MISSING"), "does not resolve")
    expect_fail("ML-KEM as signature", lambda d: d["components"][0]["cryptoProperties"]["algorithmProperties"].__setitem__("primitive", "signature"), "expected primitive 'kem'")
    expect_fail("wrong root version", lambda d: d["metadata"]["component"].__setitem__("version", "0.0.7"), "version='0.0.7'")
    expect_fail("dependsOn instead of provides", lambda d: d["dependencies"][0].__setitem__("dependsOn", d["dependencies"][0].pop("provides")), "must use 'provides'")

    def wasm_all_three(d: dict) -> None:
        d["components"].append(
            {"type": "library", "bom-ref": "pkg:cargo/kyberlib-wasm", "name": "kyberlib-wasm", "version": check_cbom.workspace_version()}
        )
        d["dependencies"].append(
            {"ref": "pkg:cargo/kyberlib-wasm", "provides": ["crypto:ML-KEM-512", "crypto:ML-KEM-768"]}
        )

    expect_fail("wasm provides extra sets", wasm_all_three, "kyberlib-wasm must only provide ML-KEM-768")

    print("check_cbom tests: OK (2 positive + 11 negative cases passed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

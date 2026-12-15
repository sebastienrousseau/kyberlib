// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! NIST ACVP `encapsulationKeyCheck` and `decapsulationKeyCheck`: the 60
//! cases of `tests/acvp/encapDecap-*.json` that `test_acvp.rs` does not
//! run, through the public API only (FIPS 203 §7.2 and §7.3).
//!
//! In this vector set every invalid encapsulation key has the wrong
//! length, so these cases reach the type check, not the modulus check;
//! `input_check.rs` tests that one at the q - 1 / q boundary.

// FIPS 203 vectors and implementations: Kyber-90s (SHA-2, AES) differs.
#![cfg(not(feature = "90s"))]

use kyberlib::{
    MlKem1024DecapKey, MlKem1024EncapKey, MlKem512DecapKey,
    MlKem512EncapKey, MlKem768DecapKey, MlKem768EncapKey,
};
use serde_json::Value;

fn load(name: &str) -> Value {
    let path =
        format!("{}/tests/acvp/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect("read vectors");
    serde_json::from_str(&text).expect("parse vectors")
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// FIPS 203 §7.2: import, then `validate` (the modulus check).
fn ek_passes(set: &str, ek: &[u8]) -> bool {
    match set {
        "ML-KEM-512" => MlKem512EncapKey::try_from_slice(ek)
            .is_ok_and(|k| k.validate().is_ok()),
        "ML-KEM-768" => MlKem768EncapKey::try_from_slice(ek)
            .is_ok_and(|k| k.validate().is_ok()),
        "ML-KEM-1024" => MlKem1024EncapKey::try_from_slice(ek)
            .is_ok_and(|k| k.validate().is_ok()),
        _ => panic!("unknown parameter set {set}"),
    }
}

/// FIPS 203 §7.3: `try_from_slice` checks the length and stored `H(ek)`.
fn dk_passes(set: &str, dk: &[u8]) -> bool {
    match set {
        "ML-KEM-512" => MlKem512DecapKey::try_from_slice(dk).is_ok(),
        "ML-KEM-768" => MlKem768DecapKey::try_from_slice(dk).is_ok(),
        "ML-KEM-1024" => MlKem1024DecapKey::try_from_slice(dk).is_ok(),
        _ => panic!("unknown parameter set {set}"),
    }
}

/// The verdict the vectors expect for `(tgId, tcId)`.
fn expected(groups: &[Value], tg: &Value, tc: &Value) -> bool {
    let group = groups.iter().find(|g| &g["tgId"] == tg).expect("tgId");
    let tests = group["tests"].as_array().expect("tests");
    let case = tests.iter().find(|t| &t["tcId"] == tc).expect("tcId");
    case["testPassed"].as_bool().expect("testPassed")
}

#[test]
fn acvp_ml_kem_key_checks() {
    let prompt = load("encapDecap-prompt.json");
    let answers = load("encapDecap-expected.json");
    let answers = answers["testGroups"].as_array().expect("groups");
    let (mut total, mut failures) = (0, Vec::new());
    for group in prompt["testGroups"].as_array().expect("groups") {
        let function = group["function"].as_str().expect("function");
        let set = group["parameterSet"].as_str().expect("parameterSet");
        for case in group["tests"].as_array().expect("tests") {
            let got = match function {
                "encapsulationKeyCheck" => ek_passes(
                    set,
                    &hex(case["ek"].as_str().expect("ek")),
                ),
                "decapsulationKeyCheck" => dk_passes(
                    set,
                    &hex(case["dk"].as_str().expect("dk")),
                ),
                _ => continue,
            };
            total += 1;
            if got != expected(answers, &group["tgId"], &case["tcId"]) {
                failures.push(format!(
                    "{set} {function} tcId {}",
                    case["tcId"]
                ));
            }
        }
    }
    assert_eq!(total, 60, "60 key-check cases");
    assert!(failures.is_empty(), "key checks wrong: {failures:?}");
}

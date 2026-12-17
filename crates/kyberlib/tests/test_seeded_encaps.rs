// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `encapsulate_from_seed` is FIPS 203 `ML-KEM.Encaps_internal(ek, m)`:
//! on all 75 NIST ACVP encapsulation vectors it must return exactly the
//! expected ciphertext and shared secret, through the public API. It is
//! what lets a caller on any `rand` version encapsulate: draw 32 bytes
//! from their own RNG and pass them in.

// FIPS 203 vectors and implementations: Kyber-90s (SHA-2, AES) differs.
#![cfg(not(feature = "90s"))]

use kyberlib::{MlKem1024EncapKey, MlKem512EncapKey, MlKem768EncapKey};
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

/// `(ciphertext, shared secret)` for `ek` and `m` under `set`.
fn encaps(set: &str, ek: &[u8], m: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    macro_rules! run {
        ($ek:ty) => {{
            let key = <$ek>::try_from_slice(ek).expect("ek");
            let (ct, ss) =
                key.encapsulate_from_seed(m).expect("encaps");
            (ct.as_bytes().to_vec(), ss.as_bytes().to_vec())
        }};
    }
    match set {
        "ML-KEM-512" => run!(MlKem512EncapKey),
        "ML-KEM-768" => run!(MlKem768EncapKey),
        "ML-KEM-1024" => run!(MlKem1024EncapKey),
        other => panic!("unknown parameter set {other}"),
    }
}

#[test]
fn encapsulate_from_seed_matches_acvp() {
    let prompt = load("encapDecap-prompt.json");
    let expected = load("encapDecap-expected.json");
    let mut run = 0;
    for (g, ge) in prompt["testGroups"]
        .as_array()
        .expect("groups")
        .iter()
        .zip(expected["testGroups"].as_array().expect("groups"))
    {
        if g["function"] != "encapsulation" {
            continue;
        }
        let set = g["parameterSet"].as_str().expect("set");
        for (t, te) in g["tests"]
            .as_array()
            .expect("tests")
            .iter()
            .zip(ge["tests"].as_array().expect("tests"))
        {
            let m: [u8; 32] =
                hex(t["m"].as_str().expect("m")).try_into().expect("m");
            let (ct, ss) =
                encaps(set, &hex(t["ek"].as_str().expect("ek")), &m);
            let id = &t["tcId"];
            assert_eq!(
                ct,
                hex(te["c"].as_str().expect("c")),
                "{set} {id}: c"
            );
            assert_eq!(
                ss,
                hex(te["k"].as_str().expect("k")),
                "{set} {id}: k"
            );
            run += 1;
        }
    }
    assert_eq!(run, 75, "encapsulation vectors run");
}

#[test]
fn encapsulate_from_seed_rejects_an_unreduced_key() {
    // FIPS 203 §7.2: the modulus check still applies on the seeded path.
    let mut ek = [0u8; 1184];
    ek[0] = 0x01;
    ek[1] = 0x0d; // first coefficient = 0xd01 = 3329 = q
    let key = MlKem768EncapKey::from_bytes(ek);
    assert!(key.encapsulate_from_seed(&[7u8; 32]).is_err());
}

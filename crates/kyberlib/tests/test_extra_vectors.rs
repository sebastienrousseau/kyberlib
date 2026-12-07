// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Wycheproof ML-KEM extra conformance vectors (WP-K8). C2SP CCTV
//! vectors are not vendored yet.
//!
//! Runs the encapsulation-key modulus and length checks in normal `cargo test`,
//! and full deterministic keygen + decapsulation checks when compiled with
//! `RUSTFLAGS='--cfg KYBER_SECURITY_PARAMETERat'`.

use kyberlib::{
    MlKem1024Ciphertext, MlKem1024EncapKey, MlKem512Ciphertext,
    MlKem512EncapKey, MlKem768Ciphertext, MlKem768EncapKey,
};
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorFile {
    test_groups: Vec<TestGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestGroup {
    parameter_set: String,
    tests: Vec<TestCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestCase {
    tc_id: u64,
    result: String,
    #[serde(default)]
    ek: String,
    #[serde(default)]
    c: String,
    #[serde(default)]
    seed: String,
    #[serde(default, rename = "K")]
    k: String,
}

/// Miri interprets every instruction, so running each Wycheproof case
/// does not fit the weekly sweep's time limit (F32). Under Miri keep
/// every 16th case of each group; the full set runs natively.
fn under_miri_keep(n: usize) -> bool {
    !cfg!(miri) || n.is_multiple_of(16)
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert!(s.len() & 1 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex")
        })
        .collect()
}

fn load_vectors(filename: &str) -> VectorFile {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/wycheproof")
        .join(filename);
    let data = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("failed to read {}: {e}", path.display())
    });
    serde_json::from_str(&data).expect("valid wycheproof JSON")
}

fn check_ek(param: &str, ek: &[u8]) -> bool {
    let mut rng = rand::thread_rng();
    match param {
        "ML-KEM-512" => MlKem512EncapKey::try_from_slice(ek)
            .and_then(|k| k.encapsulate(&mut rng))
            .is_ok(),
        "ML-KEM-768" => MlKem768EncapKey::try_from_slice(ek)
            .and_then(|k| k.encapsulate(&mut rng))
            .is_ok(),
        "ML-KEM-1024" => MlKem1024EncapKey::try_from_slice(ek)
            .and_then(|k| k.encapsulate(&mut rng))
            .is_ok(),
        other => panic!("unexpected parameterSet: {other}"),
    }
}

#[test]
fn wycheproof_encaps_modulus_and_key_validation() {
    for file in [
        "mlkem_512_encaps_test.json",
        "mlkem_768_encaps_test.json",
        "mlkem_1024_encaps_test.json",
    ] {
        let vf = load_vectors(file);
        let mut count = 0usize;
        for group in &vf.test_groups {
            let cases = group.tests.iter().enumerate();
            for (_, tc) in cases.filter(|&(n, _)| under_miri_keep(n)) {
                let ek = decode_hex(&tc.ek);
                let ok = check_ek(&group.parameter_set, &ek);
                match tc.result.as_str() {
                    "valid" => assert!(
                        ok,
                        "{file} tcId={} ({}) expected valid ek",
                        tc.tc_id, group.parameter_set
                    ),
                    "invalid" => assert!(
                        !ok,
                        "{file} tcId={} ({}) expected invalid ek to be rejected",
                        tc.tc_id, group.parameter_set
                    ),
                    other => panic!("unexpected result {other}"),
                }
                count += 1;
            }
        }
        assert!(count > 0, "{file} had no test cases");
    }
}

#[cfg(KYBER_SECURITY_PARAMETERat)]
fn check_decap_512(d: &[u8], z: &[u8], ek: &[u8], ct: &[u8], k: &[u8]) {
    let mut rng = rand::thread_rng();
    let (mut pk, mut sk) = ([0u8; 800], [0u8; 1632]);
    kyberlib::__testing__::kem_keypair_generic::<kyberlib::MlKem512, _>(
        &mut pk,
        &mut sk,
        &mut rng,
        Some((d, z)),
    )
    .unwrap();
    assert_eq!(&pk[..], ek);
    let dk = kyberlib::MlKem512DecapKey::try_from_slice(&sk).unwrap();
    let c = MlKem512Ciphertext::try_from_slice(ct).unwrap();
    assert_eq!(dk.decapsulate(&c).as_bytes(), k);
}

#[cfg(KYBER_SECURITY_PARAMETERat)]
fn check_decap_768(d: &[u8], z: &[u8], ek: &[u8], ct: &[u8], k: &[u8]) {
    let mut rng = rand::thread_rng();
    let (mut pk, mut sk) = ([0u8; 1184], [0u8; 2400]);
    kyberlib::__testing__::kem_keypair_generic::<kyberlib::MlKem768, _>(
        &mut pk,
        &mut sk,
        &mut rng,
        Some((d, z)),
    )
    .unwrap();
    assert_eq!(&pk[..], ek);
    let dk = kyberlib::MlKem768DecapKey::try_from_slice(&sk).unwrap();
    let c = MlKem768Ciphertext::try_from_slice(ct).unwrap();
    assert_eq!(dk.decapsulate(&c).as_bytes(), k);
}

#[cfg(KYBER_SECURITY_PARAMETERat)]
fn check_decap_1024(
    d: &[u8],
    z: &[u8],
    ek: &[u8],
    ct: &[u8],
    k: &[u8],
) {
    let mut rng = rand::thread_rng();
    let (mut pk, mut sk) = ([0u8; 1568], [0u8; 3168]);
    kyberlib::__testing__::kem_keypair_generic::<kyberlib::MlKem1024, _>(
        &mut pk,
        &mut sk,
        &mut rng,
        Some((d, z)),
    )
    .unwrap();
    assert_eq!(&pk[..], ek);
    let dk = kyberlib::MlKem1024DecapKey::try_from_slice(&sk).unwrap();
    let c = MlKem1024Ciphertext::try_from_slice(ct).unwrap();
    assert_eq!(dk.decapsulate(&c).as_bytes(), k);
}

#[cfg(KYBER_SECURITY_PARAMETERat)]
fn check_decap_case(
    param: &str,
    seed: &[u8],
    ek: &[u8],
    ct: &[u8],
    k: &[u8],
) {
    let (d, z) = seed.split_at(32);
    match param {
        "ML-KEM-512" => check_decap_512(d, z, ek, ct, k),
        "ML-KEM-768" => check_decap_768(d, z, ek, ct, k),
        "ML-KEM-1024" => check_decap_1024(d, z, ek, ct, k),
        other => panic!("unexpected parameterSet: {other}"),
    }
}

fn check_mlkem_test_case(file: &str, param: &str, tc: &TestCase) {
    let (seed, ek, ct, k) = (
        decode_hex(&tc.seed),
        decode_hex(&tc.ek),
        decode_hex(&tc.c),
        decode_hex(&tc.k),
    );
    if tc.result == "valid" {
        assert!(
            check_ek(param, &ek),
            "{file} tcId={} valid ek",
            tc.tc_id
        );
        #[cfg(KYBER_SECURITY_PARAMETERat)]
        if seed.len() == 64 && !ct.is_empty() && k.len() == 32 {
            check_decap_case(param, &seed, &ek, &ct, &k);
        }
        let _ = (&seed, &ct, &k);
        return;
    }
    let ct_ok = match param {
        "ML-KEM-512" => MlKem512Ciphertext::try_from_slice(&ct).is_ok(),
        "ML-KEM-768" => MlKem768Ciphertext::try_from_slice(&ct).is_ok(),
        "ML-KEM-1024" => {
            MlKem1024Ciphertext::try_from_slice(&ct).is_ok()
        }
        _ => false,
    };
    assert!(
        !(ct_ok && seed.len() == 64 && check_ek(param, &ek)),
        "{file} tcId={} invalid vector accepted",
        tc.tc_id
    );
}

#[test]
fn wycheproof_mlkem_key_and_ciphertext_vectors() {
    for file in [
        "mlkem_512_test.json",
        "mlkem_768_test.json",
        "mlkem_1024_test.json",
    ] {
        let vf = load_vectors(file);
        for group in &vf.test_groups {
            let cases = group.tests.iter().enumerate();
            for (_, tc) in cases.filter(|&(n, _)| under_miri_keep(n)) {
                check_mlkem_test_case(file, &group.parameter_set, tc);
            }
        }
    }
}

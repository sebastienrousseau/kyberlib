// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Tests of `indcpa.rs`: the generic K-PKE functions against the
//! cfg-selected ones.

mod indcpa_generic_tests {
    #![allow(unused_imports)]
    use super::super::*;
    use crate::paramsets::MlKemParams;

    /// gen_matrix_generic must produce the same matrix as the existing
    /// gen_matrix under the active feature.
    #[test]
    fn gen_matrix_matches_existing_kyber768() {
        use crate::MlKem768;
        let seed = [0xA5u8; KYBER_SYM_BYTES];

        // Existing path: [Polyvec; KYBER_SECURITY_PARAMETER]
        let mut a_existing = [Polyvec::new(); KYBER_SECURITY_PARAMETER];
        gen_matrix(&mut a_existing, &seed, false);

        // Generic path: flat [Poly; K*K] = 9 for K=3
        let mut a_generic = [Poly::new(); 9];
        gen_matrix_generic::<MlKem768>(&mut a_generic, &seed, false);

        // Compare row-major: a_existing[i].vec[j] vs a_generic[i*K + j]
        for i in 0..3 {
            for j in 0..3 {
                assert_eq!(
                    a_existing[i].vec[j].coeffs,
                    a_generic[i * 3 + j].coeffs,
                    "matrix entry ({i},{j}) diverges"
                );
            }
        }
    }

    #[test]
    fn gen_matrix_transposed_matches_existing_kyber768() {
        use crate::MlKem768;
        let seed = [0xC3u8; KYBER_SYM_BYTES];

        let mut a_existing = [Polyvec::new(); KYBER_SECURITY_PARAMETER];
        gen_matrix(&mut a_existing, &seed, true);

        let mut a_generic = [Poly::new(); 9];
        gen_matrix_generic::<MlKem768>(&mut a_generic, &seed, true);

        for i in 0..3 {
            for j in 0..3 {
                assert_eq!(
                    a_existing[i].vec[j].coeffs,
                    a_generic[i * 3 + j].coeffs
                );
            }
        }
    }
}

mod indcpa_integration_tests {
    #![allow(unused_imports)]
    use super::super::*;
    use crate::paramsets::MlKemParams;

    /// indcpa_enc_generic must produce byte-identical ciphertext to
    /// the existing indcpa_enc under the active feature.
    #[test]
    fn indcpa_enc_generic_matches_existing_kyber768() {
        use crate::MlKem768;
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        // Setup: generate a keypair, get a real pk.
        let mut rng = StdRng::from_seed([1u8; 32]);
        let mut pk = [0u8; KYBER_INDCPA_PUBLIC_KEY_BYTES];
        let mut sk = [0u8; KYBER_INDCPA_SECRET_KEY_BYTES];
        let kp_seed = [0x42u8; 64];
        indcpa_keypair(
            &mut pk,
            &mut sk,
            Some((&kp_seed[..32], &kp_seed[32..])),
            &mut rng,
        )
        .unwrap();

        let msg = [0xCDu8; KYBER_SYM_BYTES];
        let coins = [0x66u8; KYBER_SYM_BYTES];

        let mut c_existing = [0u8; KYBER_INDCPA_BYTES];
        indcpa_enc(&mut c_existing, &msg, &pk, &coins);

        let mut c_generic = [0u8; KYBER_INDCPA_BYTES];
        indcpa_enc_generic::<MlKem768>(
            &mut c_generic,
            &msg,
            &pk,
            &coins,
        );

        assert_eq!(
            c_existing.as_slice(),
            c_generic.as_slice(),
            "indcpa_enc_generic ciphertext diverges from existing"
        );
    }

    /// indcpa_dec_generic must produce byte-identical message to
    /// indcpa_dec, including under the IND-CPA security property
    /// (round-trip from indcpa_enc).
    #[test]
    fn indcpa_dec_generic_matches_existing_kyber768() {
        use crate::MlKem768;
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        // Setup
        let mut rng = StdRng::from_seed([7u8; 32]);
        let mut pk = [0u8; KYBER_INDCPA_PUBLIC_KEY_BYTES];
        let mut sk = [0u8; KYBER_INDCPA_SECRET_KEY_BYTES];
        let kp_seed = [0x88u8; 64];
        indcpa_keypair(
            &mut pk,
            &mut sk,
            Some((&kp_seed[..32], &kp_seed[32..])),
            &mut rng,
        )
        .unwrap();

        let msg = [0xEFu8; KYBER_SYM_BYTES];
        let coins = [0x99u8; KYBER_SYM_BYTES];

        let mut c = [0u8; KYBER_INDCPA_BYTES];
        indcpa_enc(&mut c, &msg, &pk, &coins);

        // Two decryptions; must produce identical messages, both equal
        // to the original (IND-CPA correctness).
        let mut m_existing = [0u8; KYBER_SYM_BYTES];
        indcpa_dec(&mut m_existing, &c, &sk);

        let mut m_generic = [0u8; KYBER_SYM_BYTES];
        indcpa_dec_generic::<MlKem768>(&mut m_generic, &c, &sk);

        assert_eq!(m_existing, m_generic, "decrypted messages differ");
        assert_eq!(m_generic, msg, "IND-CPA correctness violated");
    }

    /// **End-to-end IND-CPA round-trip** via the all-generic path.
    #[test]
    fn indcpa_round_trip_all_generic_kyber768() {
        use crate::MlKem768;
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        let mut rng = StdRng::from_seed([0u8; 32]);
        let kp_seed = [0xAAu8; 64];

        let mut pk = [0u8; KYBER_INDCPA_PUBLIC_KEY_BYTES];
        let mut sk = [0u8; KYBER_INDCPA_SECRET_KEY_BYTES];
        indcpa_keypair_generic::<MlKem768, _>(
            &mut pk,
            &mut sk,
            Some((&kp_seed[..32], &kp_seed[32..])),
            &mut rng,
            &mut [],
        )
        .unwrap();

        let msg = [0x55u8; KYBER_SYM_BYTES];
        let coins = [0xBBu8; KYBER_SYM_BYTES];

        let mut c = [0u8; KYBER_INDCPA_BYTES];
        indcpa_enc_generic::<MlKem768>(&mut c, &msg, &pk, &coins);

        let mut m_recovered = [0u8; KYBER_SYM_BYTES];
        indcpa_dec_generic::<MlKem768>(&mut m_recovered, &c, &sk);

        assert_eq!(
            m_recovered, msg,
            "all-generic IND-CPA round-trip failed"
        );
    }

    /// **The headline integration test**: indcpa_keypair_generic
    /// driven from a fixed seed must produce byte-identical (pk, sk)
    /// to the existing cfg-gated indcpa_keypair.
    #[test]
    fn indcpa_keypair_generic_matches_existing_kyber768() {
        use crate::MlKem768;
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        let seed = [0x77u8; 64];

        let mut rng = StdRng::from_seed([0u8; 32]);
        let mut pk_existing = [0u8; KYBER_INDCPA_PUBLIC_KEY_BYTES];
        let mut sk_existing = [0u8; KYBER_INDCPA_SECRET_KEY_BYTES];
        indcpa_keypair(
            &mut pk_existing,
            &mut sk_existing,
            Some((&seed[..32], &seed[32..])),
            &mut rng,
        )
        .unwrap();

        let mut rng2 = StdRng::from_seed([0u8; 32]);
        let mut pk_generic = [0u8; KYBER_INDCPA_PUBLIC_KEY_BYTES];
        let mut sk_generic = [0u8; KYBER_INDCPA_SECRET_KEY_BYTES];
        indcpa_keypair_generic::<MlKem768, _>(
            &mut pk_generic,
            &mut sk_generic,
            Some((&seed[..32], &seed[32..])),
            &mut rng2,
            &mut [],
        )
        .unwrap();

        assert_eq!(
            pk_existing.as_slice(),
            pk_generic.as_slice(),
            "indcpa_keypair_generic pk diverges from existing — \
             FIPS 203 compliance regression in the generic port"
        );
        assert_eq!(
            sk_existing.as_slice(),
            sk_generic.as_slice(),
            "indcpa_keypair_generic sk diverges from existing"
        );
    }
}

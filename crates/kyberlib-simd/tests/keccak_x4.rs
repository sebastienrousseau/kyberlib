// Copyright © 2026 kyberlib. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The 4-way Keccak-f[1600]. kyberlib's own tests compare it with its
//! scalar permutation on random states; these check it on its own.

/// Keccak-f[1600] of the all-zero state: lanes 0, 1, 2 and 24, as in
/// the Keccak team's intermediate values (and kyberlib's scalar code).
const ZERO_PERMUTED: [(usize, u64); 4] = [
    (0, 0xf125_8f79_40e1_dde7),
    (1, 0x84d5_ccf9_33c0_478a),
    (2, 0xd598_261e_a65a_a9ee),
    (24, 0xeaf1_ff7b_5cec_a249),
];

/// Four states, interleaved: `l[i][j]` is lane `i` of state `j`.
type Lanes = [[u64; 4]; 25];

/// State `j` of four.
fn state(l: &Lanes, j: usize) -> [u64; 25] {
    let mut s = [0u64; 25];
    for (v, lane) in s.iter_mut().zip(l) {
        *v = lane[j];
    }
    s
}

/// Put `s` in slot `j`.
fn set_state(l: &mut Lanes, j: usize, s: &[u64; 25]) {
    for (lane, v) in l.iter_mut().zip(s) {
        lane[j] = *v;
    }
}

fn random_state(x: &mut u64) -> [u64; 25] {
    let mut s = [0u64; 25];
    for v in &mut s {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        *v = *x;
    }
    s
}

#[test]
fn zero_state_matches_the_known_answer() {
    let mut l = [[0u64; 4]; 25];
    if !kyberlib_simd::keccak_f1600_x4(&mut l) {
        assert_eq!(
            l, [[0u64; 4]; 25],
            "declined but changed the state"
        );
        return;
    }
    for j in 0..4 {
        for (i, v) in ZERO_PERMUTED {
            assert_eq!(state(&l, j)[i], v, "state {j} lane {i}");
        }
    }
}

/// Each of the four states is permuted on its own: neighbours do not
/// leak into it, and its slot does not matter.
#[test]
fn the_four_states_are_independent() {
    let mut x = 0x0123_4567_89ab_cdefu64;
    let input = random_state(&mut x);
    let mut alone = [[0u64; 4]; 25];
    set_state(&mut alone, 0, &input);
    if !kyberlib_simd::keccak_f1600_x4(&mut alone) {
        return;
    }
    let expected = state(&alone, 0);
    for j in 0..4 {
        let mut busy = [[0u64; 4]; 25];
        for k in 0..4 {
            set_state(&mut busy, k, &random_state(&mut x));
        }
        set_state(&mut busy, j, &input);
        assert!(kyberlib_simd::keccak_f1600_x4(&mut busy));
        assert_eq!(state(&busy, j), expected, "slot {j}");
    }
    // The empty slots of `alone` hold the permuted zero state.
    for (i, v) in ZERO_PERMUTED {
        assert_eq!(state(&alone, 1)[i], v);
    }
}

#[test]
fn detection_runs() {
    // On the x86_64 machines CI and development use, AVX2 is present;
    // elsewhere this only checks the call does not fault.
    let _ = kyberlib_simd::has_keccak_x4();
}

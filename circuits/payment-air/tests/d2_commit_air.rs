//! Poseidon2-24 commitment AIR + d2 binding hash: the AIR's commitments equal the native
//! `poseidon2_commit` (hence `D2Key::binding`), the committed coefficients reach the POLY
//! consumer, and cheating on either side is refused.

use std::panic::{catch_unwind, AssertUnwindSafe};

use openvm_stark_backend::p3_field::{PrimeCharacteristicRing, PrimeField32};
use payment_air::{
    d2air::{build_d2_binding, honest_consumer},
    engine,
    mldsa::{D2Key, Q},
    p2commit::{build_p2commit, CommitSpec, BYTES},
    prove_raw, F,
};
use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use z0_crypto::AuthorizationKey;

fn accepted(
    airs: Vec<openvm_stark_backend::AirRef<payment_air::SC>>,
    traces: Vec<(openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<F>, Vec<F>)>,
) -> bool {
    let eng = engine(20);
    match catch_unwind(AssertUnwindSafe(|| prove_raw(&eng, airs, traces))) {
        Ok(Ok(_)) => true,
        Ok(Err(e)) => {
            eprintln!("refused: {e}");
            false
        }
        Err(_) => {
            eprintln!("refused: prover panicked");
            false
        }
    }
}

fn key() -> (D2Key, [u8; 64]) {
    let pk = AuthorizationKey::generate().unwrap().public_key();
    let k = D2Key::from_pk(&pk);
    let tr = k.tr;
    (k, tr)
}

#[test]
fn trace_commitments_match_native_poseidon2() {
    let (k, _) = key();
    let rc = VariableRangeCheckerChip::new(payment_air::ntt::range_bus());
    let vals: Vec<u64> = k.t1_2d_hat.iter().flat_map(|p| p.iter().copied()).collect();
    let spec = CommitSpec { tag: 2, values: vals, coord: Box::new(|j| (5, j as u32)), stage: 0, obj: 1 };
    let (_air, trace, commits) = build_p2commit(&[spec], &|_, _| 0, &rc);
    assert_eq!(commits[0], k.commit_t());
    // the bytes in the trace (computed from the AIR's generic linear layers) equal the native
    // permutation's output
    let w = trace.width;
    let n = 2048 / 8; // last absorb row index
    let row = &trace.values[(n - 1) * w..n * w];
    let bytes: Vec<u8> = (0..32).map(|i| row[BYTES + i].as_canonical_u32() as u8).collect();
    assert_eq!(&bytes[..], &k.commit_t()[..32]);
    let row = &trace.values[n * w..(n + 1) * w];
    let bytes: Vec<u8> = (0..32).map(|i| row[BYTES + i].as_canonical_u32() as u8).collect();
    assert_eq!(&bytes[..], &k.commit_t()[32..]);
}

#[test]
fn d2_binding_with_commitments_proves() {
    let (k, tr) = key();
    let (airs, traces) = build_d2_binding(&k, tr, k.binding(), &honest_consumer(&k));
    assert!(accepted(airs, traces));
}

#[test]
fn wrong_committed_matrix_rejected_even_if_consistent() {
    // The prover commits to (and forwards) a modified A^ consistently; the binding no longer
    // matches the note's owner binding.
    let (k, tr) = key();
    let mut bad = k.clone();
    bad.a_hat[4][1][9] = (bad.a_hat[4][1][9] + 5) % Q;
    let (airs, traces) = build_d2_binding(&bad, tr, k.binding(), &honest_consumer(&bad));
    assert!(!accepted(airs, traces));
}

#[test]
fn consumer_using_other_values_rejected() {
    // Honest commitment, but the downstream arithmetic receives a different coefficient.
    let (k, tr) = key();
    let mut c = honest_consumer(&k);
    c.t1[3][200] = (c.t1[3][200] + 1) % Q;
    let (airs, traces) = build_d2_binding(&k, tr, k.binding(), &c);
    assert!(!accepted(airs, traces));
}

#[test]
fn wrong_tr_rejected() {
    let (k, mut tr) = key();
    tr[10] ^= 1;
    let (airs, traces) = build_d2_binding(&k, tr, k.binding(), &honest_consumer(&k));
    assert!(!accepted(airs, traces));
}

#[test]
fn tampered_poseidon2_cell_rejected() {
    let (k, tr) = key();
    let (airs, mut traces) = build_d2_binding(&k, tr, k.binding(), &honest_consumer(&k));
    let i = traces.len() - 3; // p2commit trace (then io, range)
    let w = traces[i].0.width;
    traces[i].0.values[7 * w + 100] += F::ONE;
    assert!(!accepted(airs, traces));
}

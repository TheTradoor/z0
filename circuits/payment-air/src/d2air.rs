//! d2 key-binding component: Poseidon2-24 commitments `C_A`, `C_T` of the committed ML-DSA-87
//! values (P2CommitAir, producing the coefficients on POLY), and the binding hash
//! `hash_fields(d2 domain, [tr, C_A, C_T])` through the program/byte layer, bound to an expected
//! binding (in the payment: the note's owner binding).
//!
//! Coefficient coordinates on POLY: `A^[r][s]` is poly `D2_POLY_A + 7 r + s`, `t^1'[r]` is poly
//! `D2_POLY_T + r`, both at stage [`D2_STAGE`]; the ML-DSA pointwise AIR consumes them there.

use std::sync::Arc;

use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use openvm_stark_backend::{p3_field::PrimeCharacteristicRing, p3_matrix::dense::RowMajorMatrix, AirRef};

use crate::{
    bytes::Prep,
    mldsa::{D2Key, D2_BINDING_DOMAIN, D2_TAG_A, D2_TAG_T},
    ntt::{range_bus, ModParams, PolyIoAir, Q_DSA},
    p2commit::{build_p2commit, CommitSpec},
    program::{build, evaluate, Program, Witness},
    sponge::{RATE_SHA3_512, SHA3_DOMAIN},
    F, SC,
};

pub const D2_POLY_A: u32 = 1000;
pub const D2_POLY_T: u32 = 2000;
pub const D2_STAGE: u32 = 0;

/// What the POLY consumer side receives (tests replace it to model a cheating consumer).
pub struct Consumer {
    pub a_hat: Vec<Vec<[u64; 256]>>,
    pub t1: Vec<[u64; 256]>,
}

/// Build all AIRs and traces of the d2 binding check for `key` against `expected` binding.
/// `committed` is what the prover commits to (normally `key`); `consumer` is what the downstream
/// arithmetic receives on POLY (normally the same values).
pub fn build_d2_binding(
    committed: &D2Key,
    tr: [u8; 64],
    expected: [u8; 64],
    consumer: &Consumer,
) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    // byte program: binding = hash_fields(domain, [tr, C_A, C_T]) == expected
    let mut p = Program::new();
    let o_tr = p.blob(64);
    let o_ca = p.external(64);
    let o_ct = p.external(64);
    let o_exp = p.public(64);
    let segs = p.framed(D2_BINDING_DOMAIN, &[p.whole(o_tr), p.whole(o_ca), p.whole(o_ct)]);
    let d = p.hash(RATE_SHA3_512, SHA3_DOMAIN, segs, 1);
    p.assert_eq(d, 0, o_exp, 0, 64);
    let (ca, ct) = (committed.commit_a(), committed.commit_t());
    let mut w = Witness::default();
    w.bytes.insert(o_tr, tr.to_vec());
    w.bytes.insert(o_ca, ca.to_vec());
    w.bytes.insert(o_ct, ct.to_vec());
    w.bytes.insert(o_exp, expected.to_vec());
    let built = build(&p, &evaluate(&p, &w));

    // commitments
    let rc = VariableRangeCheckerChip::new(range_bus());
    let a_vals: Vec<u64> = committed.a_hat.iter().flatten().flat_map(|p| p.iter().copied()).collect();
    let t_vals: Vec<u64> = committed.t1_2d_hat.iter().flat_map(|p| p.iter().copied()).collect();
    let specs = vec![
        CommitSpec {
            tag: D2_TAG_A,
            values: a_vals,
            coord: Box::new(|j| (D2_POLY_A + (j / 256) as u32, (j % 256) as u32)),
            stage: D2_STAGE,
            obj: o_ca,
        },
        CommitSpec {
            tag: D2_TAG_T,
            values: t_vals,
            coord: Box::new(|j| (D2_POLY_T + (j / 256) as u32, (j % 256) as u32)),
            stage: D2_STAGE,
            obj: o_ct,
        },
    ];
    let tally = built.byte_tally.clone();
    let mult = move |o: u32, off: usize| *tally.get(&(o, off)).unwrap_or(&0);
    let (p2air, p2trace, commits) = build_p2commit(&specs, &mult, &rc);
    debug_assert_eq!(commits[0], ca);

    // POLY consumer stand-in (the ML-DSA pointwise AIR in the full payment)
    let mp = ModParams { q: Q_DSA };
    let mut io = Prep::new(5);
    let mut io_main = vec![];
    let mut push = |poly: u32, idx: usize, v: u64| {
        io.push(&[0, 1, poly, D2_STAGE, idx as u32]);
        io_main.push(F::from_u64(v));
        let l = [v & 4095, v >> 12, (v + 8191) & 4095, (v + 8191) >> 12];
        io_main.extend(l.iter().map(|&x| F::from_u64(x)));
    };
    for (r, row) in consumer.a_hat.iter().enumerate() {
        for (s, poly) in row.iter().enumerate() {
            for (i, &v) in poly.iter().enumerate() {
                push(D2_POLY_A + (7 * r + s) as u32, i, v);
            }
        }
    }
    for (r, poly) in consumer.t1.iter().enumerate() {
        for (i, &v) in poly.iter().enumerate() {
            push(D2_POLY_T + r as u32, i, v);
        }
    }
    let io = io.padded();
    while io_main.len() < io.height() * 5 {
        // value 0 with its canonical group [0, 0, 8191 & 4095, 8191 >> 12]
        io_main.extend([0u64, 0, 0, 4095, 1].iter().map(|&x| F::from_u64(x)));
    }

    let mut airs = built.airs;
    let mut traces = built.traces;
    airs.push(Arc::new(p2air));
    traces.push((p2trace, vec![]));
    airs.push(Arc::new(PolyIoAir { mp, prep: io }));
    traces.push((RowMajorMatrix::new(io_main, 5), vec![]));
    traces.push((rc.generate_trace::<F>(), vec![]));
    airs.push(Arc::new(rc.air));
    (airs, traces)
}

/// The honest consumer for `key`.
pub fn honest_consumer(key: &D2Key) -> Consumer {
    Consumer { a_hat: key.a_hat.clone(), t1: key.t1_2d_hat.clone() }
}

/// Bench workload: a random 2,592-byte public key (any bytes decode in FIPS 204).
pub fn bench_d2(seed: u64) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    let mut rng = StdRng::seed_from_u64(seed);
    let pk: Vec<u8> = (0..crate::mldsa::PK_BYTES).map(|_| rng.random()).collect();
    let k = D2Key::from_pk(&pk);
    build_d2_binding(&k, k.tr, k.binding(), &honest_consumer(&k))
}

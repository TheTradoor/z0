//! NTT / inverse-NTT AIR for ML-DSA (q = 8,380,417) and ML-KEM (q = 3,329).
//!
//! Native schedules are validated independently (against `mldsa::ntt` / `ntt_inverse`, which
//! `verify_d2` ties to ml-dsa 0.1.1, and against schoolbook negacyclic multiplication); the AIR
//! is then checked to reproduce them and to refuse malicious rows.

use std::panic::{catch_unwind, AssertUnwindSafe};

use payment_air::{
    engine, mldsa,
    ntt::{
        apply, build_ntt, build_ntt_from_rows, dsa_intt, dsa_ntt, kem_intt, kem_ntt, ntt_rows, ModParams,
        Transform, NTT_WIDTH, Q_DSA, Q_KEM,
    },
    prove_raw,
};
use rand::{rngs::StdRng, Rng, SeedableRng};

fn rand_poly(rng: &mut StdRng, q: u64) -> Vec<u64> {
    (0..256).map(|_| rng.random_range(0..q)).collect()
}

fn negacyclic(a: &[u64], b: &[u64], q: u64) -> Vec<u64> {
    let mut c = vec![0u64; 256];
    for i in 0..256 {
        for j in 0..256 {
            let p = a[i] * b[j] % q;
            let k = i + j;
            if k < 256 {
                c[k] = (c[k] + p) % q;
            } else {
                c[k - 256] = (c[k - 256] + q - p) % q;
            }
        }
    }
    c
}

#[test]
fn dsa_schedule_matches_reference_and_multiplies() {
    let mut rng = StdRng::seed_from_u64(1);
    let a = rand_poly(&mut rng, Q_DSA);
    let b = rand_poly(&mut rng, Q_DSA);
    let na = apply(Q_DSA, &dsa_ntt(), &a).pop().unwrap();
    let nb = apply(Q_DSA, &dsa_ntt(), &b).pop().unwrap();
    let mut r: mldsa::Poly = a.clone().try_into().unwrap();
    mldsa::ntt(&mut r);
    assert_eq!(na, r.to_vec(), "schedule = mldsa::ntt");
    let prod: Vec<u64> = na.iter().zip(&nb).map(|(x, y)| x * y % Q_DSA).collect();
    let back = apply(Q_DSA, &dsa_intt(), &prod).pop().unwrap();
    assert_eq!(back, negacyclic(&a, &b, Q_DSA));
    assert_eq!(apply(Q_DSA, &dsa_intt(), &na).pop().unwrap(), a);
}

#[test]
fn kem_schedule_multiplies() {
    let mut rng = StdRng::seed_from_u64(2);
    let q = Q_KEM;
    let a = rand_poly(&mut rng, q);
    let b = rand_poly(&mut rng, q);
    let na = apply(q, &kem_ntt(), &a).pop().unwrap();
    let nb = apply(q, &kem_ntt(), &b).pop().unwrap();
    // FIPS 203 Alg. 11/12: base-case multiplication mod X^2 - zeta^(2 BitRev7(i) + 1)
    let mut c = vec![0u64; 256];
    for i in 0..128 {
        let e = 2 * (((i as u8).reverse_bits() >> 1) as u64) + 1;
        let mut g = 1u64;
        for _ in 0..e {
            g = g * 17 % q;
        }
        let (a0, a1, b0, b1) = (na[2 * i], na[2 * i + 1], nb[2 * i], nb[2 * i + 1]);
        c[2 * i] = (a0 * b0 + a1 * b1 % q * g) % q;
        c[2 * i + 1] = (a0 * b1 + a1 * b0) % q;
    }
    let back = apply(q, &kem_intt(), &c).pop().unwrap();
    assert_eq!(back, negacyclic(&a, &b, q));
    assert_eq!(apply(q, &kem_intt(), &na).pop().unwrap(), a);
}

fn transforms(q: u64, seed: u64) -> Vec<Transform> {
    let mut rng = StdRng::seed_from_u64(seed);
    let (f, i) = if q == Q_DSA { (dsa_ntt(), dsa_intt()) } else { (kem_ntt(), kem_intt()) };
    vec![
        Transform { poly: 1, stage0: 0, layers: f.clone(), input: rand_poly(&mut rng, q) },
        Transform { poly: 2, stage0: 0, layers: f, input: rand_poly(&mut rng, q) },
        Transform { poly: 3, stage0: 0, layers: i, input: rand_poly(&mut rng, q) },
    ]
}

fn accepted(
    airs: Vec<openvm_stark_backend::AirRef<payment_air::SC>>,
    traces: Vec<(openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<payment_air::F>, Vec<payment_air::F>)>,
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

#[test]
fn ntt_air_accepts_both_moduli() {
    for q in [Q_DSA, Q_KEM] {
        let mp = ModParams { q };
        let tr = transforms(q, q);
        let (airs, traces) = build_ntt(mp, &tr);
        assert!(accepted(airs, traces), "q = {q}");
    }
}

const T: usize = 8;
const K0: usize = 6;
const C0: usize = 12;
const O1: usize = 14;
const W1: usize = 15;
const O1_L: usize = 22;

#[test]
fn non_canonical_product_rejected_even_if_consistent() {
    // t' = t + q, k' = k - 1 keeps z*m = k'*q + t' exact (limbs and carries recomputed), and the
    // butterfly outputs are recomputed from t'; only the canonical check of t can refuse it.
    let mp = ModParams { q: Q_DSA };
    let tr = transforms(Q_DSA, 7);
    let (prep, mut rows) = ntt_rows(mp, &tr);
    let i = rows.iter().position(|r| r[K0] > 0 && r[T] + (r[T + 1] << 12) + Q_DSA < (1 << 23)).unwrap();
    let r = &mut rows[i];
    let t = r[T] + (r[T + 1] << 12) + Q_DSA;
    let k = r[K0] + (r[K0 + 1] << 12) - 1;
    r[T] = t & 4095;
    r[T + 1] = t >> 12;
    let e = t + ((1 << 23) - Q_DSA);
    r[T + 2] = e & 4095;
    r[T + 3] = e >> 12; // = 2048 or more: not an 11-bit value
    r[K0] = k & 4095;
    r[K0 + 1] = k >> 12;
    assert_eq!(r.len(), NTT_WIDTH);
    let (airs, traces) = build_ntt_from_rows(mp, &tr, prep, rows);
    assert!(!accepted(airs, traces));
}

#[test]
fn non_canonical_output_rejected() {
    // o1' = o1 + q with w1' = w1 - 1 (only possible where w1 = 1): consistent equation,
    // non-canonical value.
    let mp = ModParams { q: Q_KEM };
    let tr = transforms(Q_KEM, 9);
    let (prep, mut rows) = ntt_rows(mp, &tr);
    let i = rows.iter().position(|r| r[W1] == 1).unwrap();
    rows[i][W1] = 0;
    rows[i][O1] += Q_KEM;
    rows[i][O1_L] = rows[i][O1];
    rows[i][O1_L + 2] = rows[i][O1] + (4096 - Q_KEM);
    let (airs, traces) = build_ntt_from_rows(mp, &tr, prep, rows);
    assert!(!accepted(airs, traces));
}

#[test]
fn tampered_carry_rejected() {
    let mp = ModParams { q: Q_DSA };
    let tr = transforms(Q_DSA, 11);
    let (prep, mut rows) = ntt_rows(mp, &tr);
    rows[5][C0] += 1;
    let (airs, traces) = build_ntt_from_rows(mp, &tr, prep, rows);
    assert!(!accepted(airs, traces));
}

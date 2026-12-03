//! Public synthetic two-word PCS binding only; no hiding, product, payment or cash claim.
//! The claim oracle below independently interpolates D16 and Boolean assignments.
#![cfg(all(feature = "pq128", feature = "test-utils", not(feature = "hiding-merkle")))]

use openvm_stark_backend::{
    p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField},
    proof::WhirProof,
    prover::{
        basis_word_pcs::{
            prove_basis_word_pcs, verify_basis_word_pcs, BasisWordPcsError,
            BasisWordPcsStatement,
        },
        stacked_pcs::stacked_commit,
        ColMajorMatrix, MatrixDimensions,
    },
    FiatShamirTranscript, StarkEngine, StarkProtocolConfig,
};
use openvm_stark_sdk::config::pq::{
    pq_app_params, Ef10 as E, P24DuplexSponge, Pq128InnerConfig as SC, PqRefEngine, F,
};

type Engine = PqRefEngine<SC>;
const HEIGHT: usize = 2048;
const COORDINATES: usize = 10;

fn unit(coordinate: usize) -> E {
    E::from_basis_coefficients_fn(|j| if j == coordinate { F::ONE } else { F::ZERO })
}

fn point() -> [E; 8] {
    [E::from_u32(2) + unit(1), E::from_u32(3) + unit(2), E::from_u32(4),
        E::from_u32(5) + unit(3), E::from_u32(6), E::from_u32(7),
        E::from_u32(8), E::from_u32(9)]
}

fn fixtures() -> (Vec<E>, Vec<F>) {
    let omega = F::two_adic_generator(4);
    let mut extension = Vec::with_capacity(HEIGHT);
    let mut singleton = Vec::with_capacity(HEIGHT);
    for row in 0..HEIGHT {
        let z = omega.exp_u64((row & 15) as u64);
        let h = row >> 4;
        let bit = |j: usize| F::from_usize((h >> j) & 1);
        extension.push(E::from_basis_coefficients_fn(|j| {
            F::from_usize(j + 1) + match j {
                0 => F::from_u32(3) * bit(0) + F::from_u32(5) * bit(1),
                1 => z,
                2 => z.square(),
                3 => bit(0),
                4 => bit(1),
                5 => bit(2) * bit(3),
                9 => z.square() * z * bit(6),
                _ => F::ZERO,
            }
        }));
        singleton.push(F::from_u32(2) + F::from_u32(3) * z + F::from_u32(5) * z.square()
            + F::from_u32(7) * bit(0) + F::from_u32(11) * bit(2) * bit(5)
            + F::from_u32(13) * z.square() * z * bit(6));
    }
    (extension, singleton)
}

// No native PLE, IDFT, zeta, producer or transcript helper is used for these claims.
fn independent_claims(extension: &[E], singleton: &[F], at: &[E; 8]) -> [E; 2] {
    assert_eq!((extension.len(), singleton.len()), (HEIGHT, HEIGHT));
    let omega = F::two_adic_generator(4);
    let nodes: [F; 16] = core::array::from_fn(|j| omega.exp_u64(j as u64));
    let lagrange: [E; 16] = core::array::from_fn(|j| {
        let mut numerator = E::ONE;
        let mut denominator = F::ONE;
        for i in 0..16 {
            if i != j {
                numerator *= at[0] - E::from(nodes[i]);
                denominator *= nodes[j] - nodes[i];
            }
        }
        numerator * E::from(denominator.inverse())
    });
    let boolean: [E; 128] = core::array::from_fn(|mask| {
        let mut weight = E::ONE;
        for j in 0..7 {
            weight *= if mask & (1 << j) == 0 { E::ONE - at[j + 1] } else { at[j + 1] };
        }
        weight
    });
    let mut claims = [E::ZERO; 2];
    for row in 0..HEIGHT {
        let weight = lagrange[row & 15] * boolean[row >> 4];
        claims[0] += weight * extension[row];
        claims[1] += weight * E::from(singleton[row]);
    }
    claims
}

fn polynomial_claims(at: &[E; 8]) -> [E; 2] {
    let z = at[0];
    let x = &at[1..];
    let constant = E::from_basis_coefficients_fn(|j| F::from_usize(j + 1));
    [constant + unit(1) * z + unit(2) * z.square()
        + (E::from_u32(3) + unit(3)) * x[0]
        + (E::from_u32(5) + unit(4)) * x[1]
        + unit(5) * x[2] * x[3] + unit(9) * z.square() * z * x[6],
        E::from_u32(2) + E::from_u32(3) * z + E::from_u32(5) * z.square()
        + E::from_u32(7) * x[0] + E::from_u32(11) * x[2] * x[5]
        + E::from_u32(13) * z.square() * z * x[6]]
}

#[test]
fn independent_lagrange_boolean_claims_cover_extension_coordinates() {
    let (extension, singleton) = fixtures();
    assert_eq!(<E as BasedVectorSpace<F>>::DIMENSION, COORDINATES);
    let at = point();
    let claims = independent_claims(&extension, &singleton, &at);
    assert_eq!(claims, polynomial_claims(&at));
    assert_ne!(claims[0], E::from(<E as BasedVectorSpace<F>>::as_basis_coefficients_slice(&claims[0])[0]));
    let zero = [E::ZERO; 8];
    let constant = E::from_basis_coefficients_fn(|j| F::from_usize(j + 1));
    assert_eq!(independent_claims(&extension, &singleton, &zero), [constant, E::from_u32(2)]);
    let mut node = zero;
    node[0] = E::ONE;
    assert_eq!(independent_claims(&extension, &singleton, &node),
        [constant + unit(1) + unit(2), E::from_u32(10)]);
}

#[test]
fn genuine_two_word_binding_and_same_proof_adversarial_controls() {
    let engine = Engine::new(pq_app_params(11).unwrap());
    assert_eq!((engine.params().l_skip, engine.params().n_stack, engine.params().log_blowup), (4, 7, 2));
    let (extension, singleton) = fixtures();
    let at = point();
    let claims = independent_claims(&extension, &singleton, &at);
    assert_eq!(claims, polynomial_claims(&at));
    let mut coordinates = Vec::with_capacity(HEIGHT * COORDINATES);
    for j in 0..COORDINATES {
        for value in &extension {
            coordinates.push(<E as BasedVectorSpace<F>>::as_basis_coefficients_slice(value)[j]);
        }
    }
    drop(extension);
    let extension_matrix = ColMajorMatrix::new(coordinates, COORDINATES);
    let singleton_matrix = ColMajorMatrix::new(singleton, 1);
    let params = engine.params();
    let (root_e, mut data_e) = stacked_commit(engine.config().hasher(), params.l_skip,
        params.n_stack, params.log_blowup, params.k_whir(), &[&extension_matrix]).unwrap();
    let (root_f, data_f) = stacked_commit(engine.config().hasher(), params.l_skip,
        params.n_stack, params.log_blowup, params.k_whir(), &[&singleton_matrix]).unwrap();
    drop(extension_matrix);
    drop(singleton_matrix);
    assert_eq!((data_e.matrix.height(), data_e.matrix.width()), (HEIGHT, 10));
    assert_eq!((data_f.matrix.height(), data_f.matrix.width()), (HEIGHT, 1));
    assert_eq!((data_e.tree.backing_matrix().height(), data_e.tree.backing_matrix().width()), (8192, 10));
    assert_eq!((data_f.tree.backing_matrix().height(), data_f.tree.backing_matrix().width()), (8192, 1));
    assert_ne!(root_e, root_f);
    let statement = BasisWordPcsStatement::<SC>::new(engine.config(), [root_e, root_f], &at, claims).unwrap();
    assert_eq!(statement.roots(), [root_e, root_f]);
    assert_eq!(statement.point(), &at);
    assert_eq!(statement.claims(), claims);
    assert_eq!(statement.params(), engine.params());
    assert!(matches!(BasisWordPcsStatement::<SC>::new(engine.config(), [root_e, root_f], &at[..7], claims),
        Err(BasisWordPcsError::PointLength { expected: 8, actual: 7 })));
    let mut long = at.to_vec();
    long.push(E::ZERO);
    assert!(matches!(BasisWordPcsStatement::<SC>::new(engine.config(), [root_e, root_f], &long, claims),
        Err(BasisWordPcsError::PointLength { expected: 8, actual: 9 })));
    drop(long);

    // Three refused preflight calls: no second successful producer or retained-data clone.
    let tail = data_e.matrix.values.pop().unwrap();
    let mut ts = engine.initial_transcript();
    assert!(matches!(prove_basis_word_pcs(engine.config(), &mut ts, &statement, [&data_e, &data_f]),
        Err(BasisWordPcsError::DataShape { word: 0, .. })));
    data_e.matrix.values.push(tail);
    let mut ts = engine.initial_transcript();
    assert!(matches!(prove_basis_word_pcs(engine.config(), &mut ts, &statement, [&data_f, &data_e]),
        Err(BasisWordPcsError::DataShape { word: 0, .. })));
    let wrong_roots = BasisWordPcsStatement::<SC>::new(engine.config(), [root_f, root_e], &at, claims).unwrap();
    let mut ts = engine.initial_transcript();
    assert!(matches!(prove_basis_word_pcs(engine.config(), &mut ts, &wrong_roots, [&data_e, &data_f]),
        Err(BasisWordPcsError::RootMismatch { word: 0 })));

    let mut producer = engine.initial_transcript();
    let mut proof = prove_basis_word_pcs(engine.config(), &mut producer, &statement, [&data_e, &data_f]).unwrap();
    assert_eq!(proof.whir_sumcheck_polys.len(), 4);
    assert_eq!(proof.final_poly.len(), 128);
    assert_eq!(proof.initial_round_opened_rows.len(), 2);
    assert_eq!(proof.initial_round_opened_rows[0].len(), 384);
    assert_eq!(proof.initial_round_opened_rows[1].len(), 384);
    assert_eq!(proof.initial_round_opened_rows[0][0].len(), 16);
    assert_eq!(proof.initial_round_opened_rows[0][0][0].len(), 10);
    assert_eq!(proof.initial_round_opened_rows[1][0][0].len(), 1);
    let mut verifier = engine.initial_transcript();
    verify_basis_word_pcs(engine.config(), &mut verifier, &statement, &proof).unwrap();
    assert_eq!(<P24DuplexSponge as FiatShamirTranscript<SC>>::sample_ext(&mut producer),
        <P24DuplexSponge as FiatShamirTranscript<SC>>::sample_ext(&mut verifier));
    let rejects = |expected: &BasisWordPcsStatement<SC>, candidate: &WhirProof<SC>| {
        let mut verifier = engine.initial_transcript();
        verify_basis_word_pcs(engine.config(), &mut verifier, expected, candidate).is_err()
    };
    // Eight genuine algebra/authentication controls, each preserving proof shape.
    proof.initial_round_opened_rows[0][0][0][1] += F::ONE;
    assert!(rejects(&statement, &proof));
    proof.initial_round_opened_rows[0][0][0][1] -= F::ONE;
    proof.initial_round_opened_rows[1][0][0][0] += F::ONE;
    assert!(rejects(&statement, &proof));
    proof.initial_round_opened_rows[1][0][0][0] -= F::ONE;
    assert!(rejects(&wrong_roots, &proof));
    let wrong_e = BasisWordPcsStatement::<SC>::new(engine.config(), [root_e, root_f], &at,
        [claims[0] + unit(1), claims[1]]).unwrap();
    assert!(rejects(&wrong_e, &proof));
    let wrong_f = BasisWordPcsStatement::<SC>::new(engine.config(), [root_e, root_f], &at,
        [claims[0], claims[1] + E::ONE]).unwrap();
    assert!(rejects(&wrong_f, &proof));
    let mut wrong_point = at;
    wrong_point[2] += E::ONE;
    let wrong_point = BasisWordPcsStatement::<SC>::new(engine.config(), [root_e, root_f], &wrong_point, claims).unwrap();
    assert!(rejects(&wrong_point, &proof));
    proof.whir_sumcheck_polys[0][0] += E::ONE;
    assert!(rejects(&statement, &proof));
    proof.whir_sumcheck_polys[0][0] -= E::ONE;
    proof.final_poly[0] += E::ONE;
    assert!(rejects(&statement, &proof));
    proof.final_poly[0] -= E::ONE;
    // Six malformed shapes: no extra proof, commit, transcript clone or PCS clone.
    let tail = proof.initial_round_opened_rows.pop().unwrap();
    assert!(rejects(&statement, &proof));
    proof.initial_round_opened_rows.push(tail);
    let tail = proof.initial_round_opened_rows[0][0][0].pop().unwrap();
    assert!(rejects(&statement, &proof));
    proof.initial_round_opened_rows[0][0][0].push(tail);
    proof.initial_round_opened_rows[1][0][0].push(F::ZERO);
    assert!(rejects(&statement, &proof));
    proof.initial_round_opened_rows[1][0][0].pop();
    let tail = proof.initial_round_merkle_proofs[0].pop().unwrap();
    assert!(rejects(&statement, &proof));
    proof.initial_round_merkle_proofs[0].push(tail);
    let tail = proof.final_poly.pop().unwrap();
    assert!(rejects(&statement, &proof));
    proof.final_poly.push(tail);
    let tail = proof.whir_sumcheck_polys.pop().unwrap();
    assert!(rejects(&statement, &proof));
    proof.whir_sumcheck_polys.push(tail);
}

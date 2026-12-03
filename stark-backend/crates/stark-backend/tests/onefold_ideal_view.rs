//! Chronological deterministic-coin ideal-view checks against actual native calculations.
//! This EF10 one-fold paired oracle is not the current baseF/k4 commitment interface.
//! Public source scalar only; no RNG, proof, Engine, PCS or transcript objects.
//! These tests do not establish commitment/Fiat-Shamir/source-interface privacy or ZK.
#![cfg(all(feature = "pq128", feature = "test-utils"))]

use openvm_stark_backend::{
    p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField},
    poly_common::horner_eval,
    prover::{
        onefold_ideal_view::{begin_onefold_ideal, OneFoldIdealError, OneFoldIdealOracle},
        poly::{evals_eq_hypercube, evals_mobius_eq_hypercube, Mle},
        sumcheck::{fold_mle_evals, sumcheck_round_poly_evals},
        ColMajorMatrix,
    },
};
use openvm_stark_sdk::config::pq::{Ef10 as E, Pq128InnerConfig as SC, F};
use p3_dft::{Radix2Bowers, TwoAdicSubgroupDft};

const N: usize = 4096;
const FINAL: usize = 2048;
const RS: usize = 16384;

fn gamma() -> E {
    E::from_basis_coefficients_fn(|j| if j == 1 { F::ONE } else { F::ZERO })
}

fn eta() -> [E; 6] { [2, 3, 4, 5, 6, 7].map(E::from_u32) }

fn cell(index: usize) -> E {
    if index / 16 < 64 {
        if index % 16 == 15 { return E::from_usize(index / 16 + 1); }
        if index % 16 == 14 { return E::from_usize(2 * (index / 16) + 3) + E::from_u32(7) * gamma(); }
    }
    E::from_basis_coefficients_fn(|j| F::from_usize(1 + (13 * index + 7 * j) % 103))
}

fn native_view(mut word: Vec<E>, point: &[E], alpha: E) -> ([E; 2], Vec<E>) {
    Mle::coeffs_to_evals_inplace(&mut word);
    let u: Vec<_> = [E::ONE; 4].into_iter().chain(point.iter().copied()).chain([E::ZERO; 2]).collect();
    word.extend(evals_mobius_eq_hypercube(&u));
    let matrix = ColMajorMatrix::new(word, 2);
    let [messages] = sumcheck_round_poly_evals(12, 2, &[matrix.as_view()], |_, _, rows| {
        [rows[0][0] * rows[0][1]]
    });
    let mut values = matrix.values;
    values.truncate(N);
    let mut folded = fold_mle_evals(ColMajorMatrix::new(values, 1), alpha).values;
    Mle::evals_to_coeffs_inplace(&mut folded);
    ([messages[0], messages[1]], folded)
}

#[test]
fn chronological_actual_native_view_adaptive_pairs_and_full_draw_boundary() {
    let point = eta();
    let weights = evals_eq_hypercube(&point);
    let v: E = weights.iter().enumerate().map(|(i, &w)| w * cell(16 * i + 15)).sum();
    let a_coin: E = weights.iter().enumerate().map(|(i, &w)| w * cell(16 * i + 14)).sum();
    assert_eq!(v, E::from_u32(385));
    assert_eq!(a_coin, E::from_u32(771) + E::from_u32(7) * gamma());
    let prefix = begin_onefold_ideal::<SC>(v, &point, a_coin).unwrap();
    assert_eq!(prefix.messages(), [
        E::from_u32(1156) + E::from_u32(7) * gamma(),
        E::from_u32(4623) + E::from_u32(21) * gamma(),
    ]);
    let alpha = E::from_u32(3) + gamma();
    let (native_messages, native_final) = native_view((0..N).map(cell).collect(), &point, alpha);
    assert_eq!(prefix.messages(), native_messages);
    let pivot = prefix.pivot_coordinate();
    assert_ne!(prefix.pivot_weight(), E::ZERO);
    let free_g = native_final.iter().enumerate().filter_map(|(i, &g)| (i != pivot).then_some(g)).collect();
    let mut oracle = prefix.respond_to_fold(alpha, free_g).unwrap();
    assert_eq!(oracle.final_coefficients(), native_final.as_slice());
    let final_source: E = weights.iter().enumerate().map(|(i, &w)| w * native_final[8 * i + 7]).sum();
    assert_eq!(final_source, E::from_u32(1926) + E::from_u32(392) * gamma());

    // One actual native DFT of the legal original word; no old coupling test is replayed.
    let coefficients = (0..RS).map(|i| if i < N { cell(i) } else { E::ZERO }).collect();
    let actual_rows = Radix2Bowers.dft(coefficients);
    let odd: Vec<E> = (0..FINAL).map(|j| cell(2 * j + 1)).collect();
    let omega = F::two_adic_generator(14);
    let mut seen = Vec::with_capacity(384);
    let mut adaptive_index = 0usize;
    for draw in 0..384 {
        let index = match draw {
            0 | 2 => 0,
            1 => RS / 2,
            3 => adaptive_index,
            _ => draw - 3,
        };
        let theta = omega.exp_u64(index as u64);
        let y = theta.square();
        let is_new = !seen.contains(&y);
        let coin = is_new.then(|| horner_eval::<E, F, E>(&odd, y));
        let answer = oracle.query_pair(theta, coin).unwrap();
        assert_eq!(answer.representative(), theta);
        assert_eq!(answer.squared_node(), y);
        assert_eq!(answer.is_new_pair(), is_new);
        assert_eq!(answer.rows(), [actual_rows[index], actual_rows[(index + RS / 2) % RS]]);
        if draw == 0 {
            // The fourth query depends on the first RETURNED answer, with no lookahead coins.
            adaptive_index = <E as BasedVectorSpace<F>>::as_basis_coefficients_slice(&answer.rows()[0])[0].as_canonical_u32() as usize % RS;
        }
        if is_new { seen.push(y); }
        assert_eq!(oracle.successful_draws(), draw + 1);
        assert_eq!(oracle.distinct_pairs(), seen.len());
    }
    let distinct = oracle.distinct_pairs();
    assert!(matches!(oracle.query_pair(F::ONE, None),
        Err(OneFoldIdealError::DrawLimit { successful: 384, maximum: 384 })));
    assert_eq!(oracle.successful_draws(), 384);
    assert_eq!(oracle.distinct_pairs(), distinct);
    assert_eq!(oracle.final_coefficients(), native_final.as_slice());
}

fn assert_sparse_state(oracle: &OneFoldIdealOracle<SC>, draws: usize, distinct: usize) {
    assert_eq!(oracle.successful_draws(), draws);
    assert_eq!(oracle.distinct_pairs(), distinct);
    for (i, &g) in oracle.final_coefficients().iter().enumerate() {
        assert_eq!(g, if i == 503 { E::from_u32(7) } else { E::ZERO });
    }
}

#[test]
fn zero_alpha_high_pivot_and_typed_errors_are_atomic() {
    assert!(matches!(begin_onefold_ideal::<SC>(E::ONE, &eta()[..5], E::ONE),
        Err(OneFoldIdealError::Shape { expected: 6, actual: 5, .. })));
    let malformed = begin_onefold_ideal::<SC>(E::ONE, &eta(), E::ONE).unwrap();
    assert!(matches!(malformed.respond_to_fold(E::ZERO, vec![E::ZERO; 2046]),
        Err(OneFoldIdealError::Shape { expected: 2047, actual: 2046, .. })));

    // First63 source weights include zeros; only source coordinate62 has weight1.
    let point = [E::ZERO, E::ONE, E::ONE, E::ONE, E::ONE, E::ONE];
    let prefix = begin_onefold_ideal::<SC>(E::from_u32(5), &point, E::from_u32(7)).unwrap();
    assert_eq!(prefix.pivot_coordinate(), 503);
    assert_eq!(prefix.pivot_weight(), E::ONE);
    assert_eq!(prefix.messages(), [E::from_u32(12), E::from_u32(51)]);
    let sparse_word = (0..N).map(|i| match i {
        1006 => E::from_u32(7), 1007 => E::from_u32(5), _ => E::ZERO,
    }).collect();
    let (native_messages, native_final) = native_view(sparse_word, &point, E::ZERO);
    assert_eq!(prefix.messages(), native_messages);
    let mut oracle = prefix.respond_to_fold(E::ZERO, vec![E::ZERO; 2047]).unwrap();
    assert_eq!(oracle.final_coefficients(), native_final.as_slice());
    assert_sparse_state(&oracle, 0, 0);

    assert!(matches!(oracle.query_pair(F::ZERO, Some(E::from_u32(5))), Err(OneFoldIdealError::InvalidQuery { .. })));
    assert_sparse_state(&oracle, 0, 0);
    assert!(matches!(oracle.query_pair(F::GENERATOR, Some(E::from_u32(5))), Err(OneFoldIdealError::InvalidQuery { .. })));
    assert_sparse_state(&oracle, 0, 0);
    assert!(matches!(oracle.query_pair(F::ONE, None), Err(OneFoldIdealError::MissingFreshCoin)));
    assert_sparse_state(&oracle, 0, 0);
    let first = oracle.query_pair(F::ONE, Some(E::from_u32(5))).unwrap();
    assert!(first.is_new_pair());
    assert_eq!(first.rows(), [E::from_u32(12), E::from_u32(2)]);
    assert_sparse_state(&oracle, 1, 1);
    assert!(matches!(oracle.query_pair(-F::ONE, Some(E::from_u32(999))), Err(OneFoldIdealError::UnexpectedFreshCoin)));
    assert_sparse_state(&oracle, 1, 1);
    let sign = oracle.query_pair(-F::ONE, None).unwrap();
    assert!(!sign.is_new_pair());
    assert_eq!(sign.rows(), [E::from_u32(2), E::from_u32(12)]);
    assert_sparse_state(&oracle, 2, 1);
    let duplicate = oracle.query_pair(F::ONE, None).unwrap();
    assert!(!duplicate.is_new_pair());
    assert_eq!(duplicate.rows(), first.rows());
    assert_sparse_state(&oracle, 3, 1);
}

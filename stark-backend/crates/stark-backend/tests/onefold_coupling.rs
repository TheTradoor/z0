//! Fixed-challenge extension-word oracle coupling, not a native committed proof or ZK result.
//! Existing native k4 leaves expose16 rows, not the paired-row view examined here.
//! Eta/alpha/query representatives are fixed; roots, hashes, Fiat-Shamir chronology and
//! other exposed messages are excluded. Deterministic fixtures supply no entropy evidence.
#![cfg(all(feature = "pq128", feature = "test-utils"))]

use openvm_stark_backend::{
    p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField},
    prover::{
        onefold_coupling::{couple_onefold_oracle, OneFoldCouplingError},
        poly::{eval_to_coeff_rs_message, evals_mobius_eq_hypercube, Mle},
        sumcheck::{fold_mle_evals, sumcheck_round_poly_evals},
        ColMajorMatrix,
    },
};
use openvm_stark_sdk::config::pq::{Ef10 as E, Pq128InnerConfig as SC, F};
use p3_dft::{Radix2Bowers, TwoAdicSubgroupDft};

const N: usize = 4096;
const RS: usize = 16384;

fn eta() -> [E; 6] { [2, 3, 4, 5, 6, 7].map(E::from_u32) }

fn full_point() -> Vec<E> {
    [E::ONE; 4].into_iter().chain(eta()).chain([E::ZERO; 2]).collect()
}

fn original_active() -> Vec<E> { (1..=64).map(E::from_usize).collect() }

fn gamma() -> E {
    E::from_basis_coefficients_fn(|j| if j == 1 { F::ONE } else { F::ZERO })
}

fn target_active() -> Vec<E> {
    let mut values = original_active();
    values[0] += E::from_u32(2) * gamma();
    values[1] += gamma();
    values
}

fn original_cell(index: usize) -> E {
    if index % 16 == 15 && index / 16 < 64 {
        E::from_usize(index / 16 + 1)
    } else {
        E::from_basis_coefficients_fn(|j| F::from_usize(1 + (index * 11 + j * 7) % 101))
    }
}

fn original_word() -> Vec<E> { (0..N).map(original_cell).collect() }

fn alpha() -> E {
    E::from_basis_coefficients_fn(|j| F::from_usize(j + 2))
}

fn shifted_cell(index: usize, odd: &[E], alpha: E) -> E {
    original_cell(index) + if index & 1 == 0 { -alpha * odd[index / 2] } else { odd[index / 2] }
}

// Use actual native coefficient->Boolean evaluations, Mobius weights, quadratic-round
// helper, low-bit evaluation fold and inverse-zeta conversion. The word is consumed.
fn native_view(mut word: Vec<E>, alpha: E) -> ([E; 2], Vec<E>) {
    Mle::coeffs_to_evals_inplace(&mut word);
    word.extend(evals_mobius_eq_hypercube(&full_point()));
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
fn native_encoding_mobius_and_invalid_source_literal_controls() {
    let physical: Vec<E> = (0..N).map(|i| {
        if i % 16 == 0 && i / 16 < 64 { E::from_usize(i / 16 + 1) }
        else { E::from_basis_coefficients_fn(|j| F::from_usize(3 + (i + j) % 19)) }
    }).collect();
    let mut coefficients = eval_to_coeff_rs_message(4, &physical);
    for i in 0..64 { assert_eq!(coefficients[16 * i + 15], physical[16 * i]); }
    drop(physical);
    Mle::coeffs_to_evals_inplace(&mut coefficients);
    let weights = evals_mobius_eq_hypercube(&full_point());
    let claim: E = coefficients.iter().zip(&weights).map(|(&f, &w)| f * w).sum();
    // Saved literal: MLE(i+1,eta)=1+sum_k2^k eta_k=385.
    assert_eq!(claim, E::from_u32(385));
    drop(coefficients);
    drop(weights);

    // At alpha1 a wrong source can preserve the first message, but never both.
    let (honest_messages, _) = native_view(original_word(), E::ONE);
    let mut invalid = original_word();
    invalid[14] -= E::ONE;
    invalid[15] += E::ONE;
    let (invalid_messages, _) = native_view(invalid, E::ONE);
    // Delta source is eq_eta(0)=720, giving differences0 and3*720.
    assert_eq!(invalid_messages[0] - honest_messages[0], E::ZERO);
    assert_eq!(invalid_messages[1] - honest_messages[1], E::from_u32(2160));
}

#[test]
fn full384_fixed_pair_view_inverse_and_bounded_refusals() {
    let omega = F::two_adic_generator(14);
    let representatives: Vec<F> = omega.powers().take(384).collect();
    let a = alpha();
    let target = target_active();
    let coupled = couple_onefold_oracle::<SC>(original_word(), &target, &eta(), a, &representatives).unwrap();
    assert_eq!(coupled.distinct_pairs(), 384);
    assert_eq!(coupled.shifted_word().len(), N);
    assert_eq!(coupled.odd_delta().len(), N / 2);
    // Reconstruct each deterministic fixture coordinate; do not clone the owned full word.
    for i in 0..N {
        assert_eq!(coupled.shifted_word()[i], shifted_cell(i, coupled.odd_delta(), a));
    }
    for i in 0..64 { assert_eq!(coupled.shifted_word()[16 * i + 15], target[i]); }
    assert!(coupled.odd_delta()[896..].iter().all(|&v| v == E::ZERO));

    // Exactly two actual native DFTs, comparing all768 signed queried raw rows.
    let before: Vec<E> = (0..RS).map(|i| if i < N { original_cell(i) } else { E::ZERO }).collect();
    let after: Vec<E> = (0..RS).map(|i| if i < N {
        shifted_cell(i, coupled.odd_delta(), a)
    } else { E::ZERO }).collect();
    let before_rows = Radix2Bowers.dft(before);
    let after_rows = Radix2Bowers.dft(after);
    for i in 0..384 {
        assert_eq!(before_rows[i], after_rows[i]);
        assert_eq!(before_rows[i + RS / 2], after_rows[i + RS / 2]);
    }
    drop(before_rows);
    drop(after_rows);

    let (before_messages, before_final) = native_view(original_word(), a);
    let (after_messages, after_final) = native_view(
        (0..N).map(|i| shifted_cell(i, coupled.odd_delta(), a)).collect(), a,
    );
    assert_eq!(before_messages, after_messages);
    assert_eq!(before_final, after_final);
    for j in 0..N / 2 {
        assert_eq!(before_final[j], original_cell(2 * j) + a * original_cell(2 * j + 1));
    }
    let inverse = couple_onefold_oracle::<SC>(coupled.into_word(), &original_active(), &eta(), a, &representatives).unwrap();
    for (i, &value) in inverse.shifted_word().iter().enumerate() { assert_eq!(value, original_cell(i)); }
    drop(inverse);

    let empty_zero_alpha = couple_onefold_oracle::<SC>(original_word(), &target, &eta(), E::ZERO, &[]).unwrap();
    assert_eq!(empty_zero_alpha.distinct_pairs(), 0);
    assert_eq!(empty_zero_alpha.odd_delta()[7], E::from_u32(2) * gamma());
    assert_eq!(empty_zero_alpha.odd_delta()[15], gamma());
    for j in 0..N / 2 { assert_eq!(empty_zero_alpha.shifted_word()[2 * j], original_cell(2 * j)); }
    drop(empty_zero_alpha);
    let duplicates = [F::ONE, -F::ONE, F::ONE, omega, -omega];
    let repeated = couple_onefold_oracle::<SC>(original_word(), &target, &eta(), a, &duplicates).unwrap();
    assert_eq!(repeated.distinct_pairs(), 2);
    drop(repeated);

    for length in [N - 1, N + 1] {
        assert!(matches!(couple_onefold_oracle::<SC>((0..length).map(original_cell).collect(), &target, &eta(), a, &[]),
            Err(OneFoldCouplingError::Shape { .. })));
    }
    for length in [63, 65] {
        assert!(matches!(couple_onefold_oracle::<SC>(original_word(), &vec![E::ZERO; length], &eta(), a, &[]),
            Err(OneFoldCouplingError::Shape { .. })));
    }
    assert!(matches!(couple_onefold_oracle::<SC>(original_word(), &target, &eta()[..5], a, &[]),
        Err(OneFoldCouplingError::Shape { .. })));
    let too_many: Vec<F> = omega.powers().take(385).collect();
    assert!(matches!(couple_onefold_oracle::<SC>(original_word(), &target, &eta(), a, &too_many),
        Err(OneFoldCouplingError::QueryLimit { actual: 385, maximum: 384 })));
    assert!(matches!(couple_onefold_oracle::<SC>(original_word(), &target, &eta(), a, &[F::ZERO]),
        Err(OneFoldCouplingError::InvalidQuery { .. })));
    assert!(matches!(couple_onefold_oracle::<SC>(original_word(), &target, &eta(), a, &[F::GENERATOR]),
        Err(OneFoldCouplingError::InvalidQuery { .. })));
    let mut invalid_source = target_active();
    invalid_source[0] += E::ONE;
    assert!(matches!(couple_onefold_oracle::<SC>(original_word(), &invalid_source, &eta(), E::ONE, &[]),
        Err(OneFoldCouplingError::SourceMismatch { .. })));
}

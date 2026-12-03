//! Deterministic construction and coupling tests for one fraction-tree component view.
//!
//! Fixtures use the actual Frac type and supported BabyBear extensions of degrees 6 and 10.
//! All masks are fixed literals or constructive algebraic couplings. No RNG, sampling-law,
//! whole-protocol privacy, payment-proof or security-strength claim follows from these tests.
//! Terminal binding and other messages remain outside this isolated component.
//!
//! Bounds: two tests, leaf counts 2/4/8 only, at most 14 real fractional_sumcheck calls
//! overall, and at most 16 Frac entries in any component segment tree.
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing},
    prover::{
        error::LogupZerocheckError,
        fractional_sumcheck_gkr::{fractional_sumcheck, Frac},
        masked_fraction::{mask_fractions, MaskedFractionError},
    },
    FiatShamirTranscript, StarkProtocolConfig,
};
use openvm_stark_sdk::config::pq::{
    p24_duplex_sponge, P24DuplexSponge, Pq128InnerConfig, Rom128InnerConfig, F,
};

const MAX_LEAVES: usize = 8;

// Literal root denominators of the four masked leaves:
// 25200*(X+X^2)^4, reduced by X^6=22 or X^10=11 respectively.
const ROOT_EF6: [i64; 6] = [3_326_400, 2_217_600, 554_400, 0, 25_200, 100_800];
const ROOT_EF10: [i64; 10] = [0, 0, 0, 0, 25_200, 100_800, 151_200, 100_800, 25_200, 0];

fn scalar<EF: PrimeCharacteristicRing>(value: i64) -> EF {
    if value < 0 {
        -EF::from_u64(value.unsigned_abs())
    } else {
        EF::from_u64(value as u64)
    }
}

fn coefficients<EF: Field + BasedVectorSpace<F>>(values: &[i64]) -> EF {
    assert_eq!(<EF as BasedVectorSpace<F>>::DIMENSION, values.len());
    EF::from_basis_coefficients_fn(|i| scalar::<F>(values[i]))
}

fn assert_same_leaves<EF: Field>(left: &[Frac<EF>], right: &[Frac<EF>]) {
    assert_eq!(left.len(), right.len());
    for (a, b) in left.iter().zip(right) {
        assert_eq!(a.p, b.p);
        assert_eq!(a.q, b.q);
    }
}

fn root<EF: Field>(leaves: &[Frac<EF>]) -> Frac<EF> {
    assert!(leaves.len() >= 2 && leaves.len().is_power_of_two());
    let mut layer = leaves.to_vec();
    while layer.len() > 1 {
        layer = layer.chunks_exact(2).map(|pair| pair[0] + pair[1]).collect();
    }
    layer[0]
}

// Construct a coupling for these fixed valid fixtures. This test helper is neither a
// production mask sampler nor an authority to transform an accepting proof input.
fn couple<EF: Field>(
    source: &[Frac<EF>],
    target: &[Frac<EF>],
    source_scales: &[EF],
    source_prefix: &[EF],
) -> (Vec<EF>, Vec<EF>) {
    assert_eq!(source.len(), target.len());
    let mut scales = Vec::with_capacity(source.len());
    let mut prefix = vec![source_prefix[0]];
    for i in 0..source.len() {
        scales.push(source_scales[i] * source[i].q * target[i].q.inverse());
        let delta = source_prefix[i + 1] - source_prefix[i]
            + source[i].p * source[i].q.inverse()
            - target[i].p * target[i].q.inverse();
        prefix.push(prefix[i] + delta);
    }
    (scales, prefix)
}

fn transcript<SC>() -> P24DuplexSponge
where
    SC: StarkProtocolConfig<F = F>,
    P24DuplexSponge: FiatShamirTranscript<SC>,
{
    let mut transcript = p24_duplex_sponge();
    <P24DuplexSponge as FiatShamirTranscript<SC>>::observe(&mut transcript, F::from_u32(0x4652));
    <P24DuplexSponge as FiatShamirTranscript<SC>>::observe(&mut transcript, F::from_u32(0x4d41));
    transcript
}

fn check_field<SC>(binomial_constant: u32, expected_root: &[i64])
where
    SC: StarkProtocolConfig<F = F>,
    SC::EF: BasedVectorSpace<F>,
    P24DuplexSponge: FiatShamirTranscript<SC>,
{
    let degree = <SC::EF as BasedVectorSpace<F>>::DIMENSION;
    let x = SC::EF::from_basis_coefficients_fn(|i| if i == 1 { F::ONE } else { F::ZERO });
    assert_eq!(x.exp_u64(degree as u64), SC::EF::from_u32(binomial_constant));
    let inverse_x_literal = SC::EF::from_basis_coefficients_fn(|i| {
        if i == degree - 1 { F::from_u32(binomial_constant).inverse() } else { F::ZERO }
    });
    assert_eq!(x.inverse(), inverse_x_literal);

    let a: Vec<Frac<SC::EF>> = [1, 2, -1, -2].into_iter().zip([2, 3, 5, 7])
        .map(|(value, denominator)| {
            let q = scalar::<SC::EF>(denominator) * x;
            Frac { p: scalar::<SC::EF>(value) * q, q }
        }).collect();
    let b: Vec<Frac<SC::EF>> = [3, -4, 2, -1].into_iter().zip([11, 13, 17, 19])
        .map(|(value, denominator)| {
            let q = scalar::<SC::EF>(denominator) * x * x;
            Frac { p: scalar::<SC::EF>(value) * q, q }
        }).collect();
    assert!(a.iter().zip(&b).all(|(a, b)| a.p != b.p && a.q != b.q));
    assert_eq!(root(&a).p, SC::EF::ZERO);
    assert_eq!(root(&b).p, SC::EF::ZERO);
    assert_ne!(root(&a).q, root(&b).q);
    let scales_a = [2, 3, 4, 5].map(|r| scalar::<SC::EF>(r) * (SC::EF::ONE + x));
    let prefix_a = [7, 10, 6, 9, 7].map(scalar::<SC::EF>);
    let masked_a = mask_fractions(&a, &scales_a, &prefix_a, MAX_LEAVES).unwrap();
    let u = x + x * x;
    let literal: Vec<Frac<SC::EF>> = [(16, 4), (-18, 9), (40, 20), (-140, 35)]
        .into_iter().map(|(p, q)| Frac {
            p: scalar::<SC::EF>(p) * u,
            q: scalar::<SC::EF>(q) * u,
        }).collect();
    assert_same_leaves(&masked_a, &literal);
    let left = masked_a[0] + masked_a[1];
    let right = masked_a[2] + masked_a[3];
    assert_eq!((left.p, left.q), (scalar::<SC::EF>(72) * u * u, scalar::<SC::EF>(36) * u * u));
    assert_eq!((right.p, right.q), (scalar::<SC::EF>(-1400) * u * u, scalar::<SC::EF>(700) * u * u));
    assert_eq!(root(&masked_a).p, SC::EF::ZERO);
    assert_eq!(root(&masked_a).q, coefficients::<SC::EF>(expected_root));

    let (scales_b, prefix_b) = couple(&a, &b, &scales_a, &prefix_a);
    assert_eq!(prefix_b, [7, 8, 10, 10, 7].map(scalar::<SC::EF>));
    let literal_b_scales = [(4, 11), (9, 13), (20, 17), (35, 19)].map(|(n, d)| {
        scalar::<SC::EF>(n) * scalar::<SC::EF>(d).inverse() * (SC::EF::ONE + inverse_x_literal)
    });
    assert_eq!(scales_b, literal_b_scales);
    let masked_b = mask_fractions(&b, &scales_b, &prefix_b, MAX_LEAVES).unwrap();
    assert_same_leaves(&masked_a, &masked_b);
    let (recovered_scales, recovered_prefix) = couple(&b, &a, &scales_b, &prefix_b);
    assert_eq!(recovered_scales, scales_a);
    assert_eq!(recovered_prefix, prefix_a);
    let recovered = mask_fractions(&a, &recovered_scales, &recovered_prefix, MAX_LEAVES).unwrap();
    assert_same_leaves(&recovered, &literal);
    let shifted_prefix = prefix_a.map(|c| c + scalar::<SC::EF>(23));
    assert_same_leaves(
        &mask_fractions(&a, &scales_a, &shifted_prefix, MAX_LEAVES).unwrap(), &literal,
    );

    // Compare every actual component output field, final evaluation vector, and a
    // subsequent actual transcript challenge from exactly the same starting transcript.
    let start = transcript::<SC>();
    let mut ta = start.clone();
    let mut tb = start.clone();
    let (proof_a, xi_a) = fractional_sumcheck::<SC, _>(&mut ta, &masked_a, true).unwrap();
    let (proof_b, xi_b) = fractional_sumcheck::<SC, _>(&mut tb, &masked_b, true).unwrap();
    assert_eq!(proof_a.fractional_sum, proof_b.fractional_sum);
    assert_eq!(proof_a.claims_per_layer, proof_b.claims_per_layer);
    assert_eq!(proof_a.sumcheck_polys, proof_b.sumcheck_polys);
    assert_eq!(xi_a, xi_b);
    assert_eq!(proof_a.claims_per_layer.len(), 2);
    assert_eq!(proof_a.sumcheck_polys.iter().map(Vec::len).collect::<Vec<_>>(), [1]);
    assert_eq!(proof_a.fractional_sum, (SC::EF::ZERO, coefficients::<SC::EF>(expected_root)));
    assert_eq!(
        <P24DuplexSponge as FiatShamirTranscript<SC>>::sample_ext(&mut ta),
        <P24DuplexSponge as FiatShamirTranscript<SC>>::sample_ext(&mut tb),
    );
    let mut original_ta = start.clone();
    let mut original_tb = start.clone();
    let (original_a, _) = fractional_sumcheck::<SC, _>(&mut original_ta, &a, true).unwrap();
    let (original_b, _) = fractional_sumcheck::<SC, _>(&mut original_tb, &b, true).unwrap();
    assert_ne!(original_a.fractional_sum, original_b.fractional_sum);

    // A nonzero rational sum remains nonzero. The pure mask constructor does not
    // certify a zero sum, and the existing real component refuses assert_zero mode.
    let mut invalid_sum = a.clone();
    let first_denominator = invalid_sum[0].q;
    invalid_sum[0].p += first_denominator;
    let invalid_masked = mask_fractions(&invalid_sum, &scales_a, &prefix_a, MAX_LEAVES).unwrap();
    assert_eq!(root(&invalid_masked).p, root(&invalid_masked).q);
    let mut invalid_transcript = start.clone();
    assert!(matches!(
        fractional_sumcheck::<SC, _>(&mut invalid_transcript, &invalid_masked, true),
        Err(LogupZerocheckError::NonZeroRootSum)
    ));
    let mut unequal_b = b.clone();
    let first_denominator = unequal_b[0].q;
    unequal_b[0].p += first_denominator;
    let (unequal_scales, unequal_prefix) = couple(&a, &unequal_b, &scales_a, &prefix_a);
    assert_ne!(unequal_prefix[0], unequal_prefix[4]);
    assert!(matches!(
        mask_fractions(&unequal_b, &unequal_scales, &unequal_prefix, MAX_LEAVES),
        Err(MaskedFractionError::PrefixNotCyclic)
    ));

    let mut zero_q = a.clone();
    zero_q[1].q = SC::EF::ZERO;
    assert!(matches!(
        mask_fractions(&zero_q, &scales_a, &prefix_a, MAX_LEAVES),
        Err(MaskedFractionError::ZeroDenominator { index: 1 })
    ));
    let mut zero_r = scales_a;
    zero_r[2] = SC::EF::ZERO;
    assert!(matches!(
        mask_fractions(&a, &zero_r, &prefix_a, MAX_LEAVES),
        Err(MaskedFractionError::ZeroScale { index: 2 })
    ));
    let mut broken_prefix = prefix_a;
    broken_prefix[4] += SC::EF::ONE;
    assert!(matches!(
        mask_fractions(&a, &scales_a, &broken_prefix, MAX_LEAVES),
        Err(MaskedFractionError::PrefixNotCyclic)
    ));
    for count in [0, 1, 3] {
        assert!(matches!(
            mask_fractions(&a[..count], &scales_a[..count], &prefix_a[..=count], MAX_LEAVES),
            Err(MaskedFractionError::LeafCount { actual }) if actual == count
        ));
    }
    assert!(matches!(
        mask_fractions(&a, &scales_a, &prefix_a, 3),
        Err(MaskedFractionError::LeafLimit { actual: 4, maximum: 3 })
    ));
    assert!(matches!(
        mask_fractions(&a, &scales_a[..3], &prefix_a, MAX_LEAVES),
        Err(MaskedFractionError::ScaleCount { expected: 4, actual: 3 })
    ));
    assert!(matches!(
        mask_fractions(&a, &scales_a, &prefix_a[..4], MAX_LEAVES),
        Err(MaskedFractionError::PrefixCount { expected: 5, actual: 4 })
    ));

    // Future-binding negative control only. If zero scales were allowed, a nonzero
    // original sum could become native root (0,0), satisfying numerator-zero alone.
    // This is not an attack on the existing unmasked protocol.
    let nonzero_original = [
        Frac { p: SC::EF::ONE, q: SC::EF::ONE },
        Frac { p: SC::EF::ZERO, q: SC::EF::ONE },
    ];
    let manually_degenerate = [
        Frac { p: SC::EF::ZERO, q: SC::EF::ZERO },
        Frac { p: SC::EF::ZERO, q: SC::EF::ONE },
    ];
    assert_eq!((root(&nonzero_original).p, root(&nonzero_original).q),
        (SC::EF::ONE, SC::EF::ONE));
    assert_eq!((root(&manually_degenerate).p, root(&manually_degenerate).q),
        (SC::EF::ZERO, SC::EF::ZERO));
    assert!(matches!(
        mask_fractions(
            &nonzero_original, &[SC::EF::ZERO, SC::EF::ONE],
            &[SC::EF::ZERO; 3], MAX_LEAVES,
        ),
        Err(MaskedFractionError::ZeroScale { index: 0 })
    ));

    // Literal terminal-binding counterexample: MLE of a pointwise product is not
    // the product of the separate MLEs. Original+mask evaluations cannot replace it.
    let two = [
        Frac { p: SC::EF::ZERO, q: SC::EF::ONE },
        Frac { p: SC::EF::ZERO, q: scalar::<SC::EF>(2) },
    ];
    let two_scales = [SC::EF::ONE, scalar::<SC::EF>(2)];
    let two_masked = mask_fractions(&two, &two_scales, &[SC::EF::ZERO; 3], MAX_LEAVES).unwrap();
    assert_eq!((two_masked[0].q, two_masked[1].q), (SC::EF::ONE, scalar::<SC::EF>(4)));
    let at_two = |a: SC::EF, b: SC::EF| a + scalar::<SC::EF>(2) * (b - a);
    let masked_mle = at_two(two_masked[0].q, two_masked[1].q);
    let product_of_mles = at_two(two_scales[0], two_scales[1]) * at_two(two[0].q, two[1].q);
    assert_eq!(masked_mle, scalar::<SC::EF>(7));
    assert_eq!(product_of_mles, scalar::<SC::EF>(9));
    assert_ne!(masked_mle, product_of_mles);
    let mut two_transcript = start.clone();
    let (two_output, two_xi) = fractional_sumcheck::<SC, _>(&mut two_transcript, &two_masked, true).unwrap();
    assert_eq!(two_output.fractional_sum, (SC::EF::ZERO, scalar::<SC::EF>(4)));
    assert_eq!(two_output.claims_per_layer.len(), 1);
    assert!(two_output.sumcheck_polys.is_empty());
    assert_eq!(two_xi.len(), 1);

    let eight: Vec<Frac<SC::EF>> = [1, -1, 2, -2, 3, -3, 4, -4].into_iter()
        .map(|p| Frac { p: scalar::<SC::EF>(p), q: SC::EF::ONE }).collect();
    let eight_masked = mask_fractions(
        &eight, &[scalar::<SC::EF>(2); 8], &[scalar::<SC::EF>(17); 9], MAX_LEAVES,
    ).unwrap();
    let eight_literal: Vec<Frac<SC::EF>> = [2, -2, 4, -4, 6, -6, 8, -8].into_iter()
        .map(|p| Frac { p: scalar::<SC::EF>(p), q: scalar::<SC::EF>(2) }).collect();
    assert_same_leaves(&eight_masked, &eight_literal);
    let mut eight_transcript = start;
    let (eight_output, eight_xi) = fractional_sumcheck::<SC, _>(&mut eight_transcript, &eight_masked, true).unwrap();
    assert_eq!(eight_output.fractional_sum, (SC::EF::ZERO, scalar::<SC::EF>(256)));
    assert_eq!(eight_output.claims_per_layer.len(), 3);
    assert_eq!(eight_output.sumcheck_polys.iter().map(Vec::len).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(eight_xi.len(), 3);
}

#[test]
fn ef6_component_coupling_literals_and_controls() {
    check_field::<Rom128InnerConfig>(22, &ROOT_EF6);
}

#[test]
fn ef10_component_coupling_literals_and_controls() {
    check_field::<Pq128InnerConfig>(11, &ROOT_EF10);
}

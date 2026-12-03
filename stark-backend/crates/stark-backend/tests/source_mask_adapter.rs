//! Actual-native mask-kernel data relations and one genuine original-source regression.
//! Pending arithmetic data is not source authentication, privacy, ZK or acceptance authority.
#![cfg(all(feature = "pq128", feature = "test-utils", not(feature = "zk")))]
// z0 fork, feature `zk` (M3.4): these experimental components drive the plain native
// protocol through the coordinator / verifier, which only produce and accept ZK proofs under
// `zk`; they stay covered by the non-ZK suites.

use openvm_stark_backend::{
    any_air_arc_vec,
    keygen::types::MultiStarkVerifyingKey,
    p3_field::{Field, PrimeCharacteristicRing, TwoAdicField},
    poly_common::eval_eq_sharp_uni,
    prover::{
        poly::evals_eq_hypercube,
        source_mask_adapter::{prepare_source_masks, SourceMaskAdapterError, SourceMaskAirTerms, SourceMaskLimits},
        AirProvingContext, ColMajorMatrix, DeviceDataTransporter, ProvingContext,
    },
    test_utils::dummy_airs::{
        fib_air::air::FibonacciAir,
        interaction::{
            dummy_interaction_air::DummyInteractionAir,
            self_interaction_air::{SelfInteractionAir, SelfInteractionChip},
        },
    },
    verifier::masked_source::ExpectedSourceAir,
    AirRef, StarkEngine, StarkProtocolConfig,
};
use openvm_stark_sdk::config::pq::{pq_app_params, Ef10 as E, Pq128InnerConfig as SC, PqRefEngine, F};

type Engine = PqRefEngine<SC>;

fn mixed_airs() -> Vec<AirRef<SC>> {
    any_air_arc_vec!(DummyInteractionAir::new(1, true, 0), SelfInteractionAir { width: 1, bus_index: 1 })
}

fn expected() -> [ExpectedSourceAir<'static, F>; 2] {
    [ExpectedSourceAir::present(0, 2, &[]), ExpectedSourceAir::present(1, 5, &[])]
}

fn limits(airs: usize) -> SourceMaskLimits {
    SourceMaskLimits { max_airs: airs, max_interactions: 9, max_raw_cells_per_family: 260, max_lifted_leaves: 512 }
}

// Native present-trace order is [Self(id1,H32,8interactions), Dummy(id0,H4,1interaction)].
fn raw_masks(vary_short: bool) -> [Vec<E>; 2] {
    let mut u = Vec::with_capacity(260);
    let mut v = Vec::with_capacity(260);
    for interaction in 0..8 {
        u.extend((0..32).map(|_| E::from_usize(interaction + 1)));
        v.extend((0..32).map(|_| E::from_usize(interaction + 10)));
    }
    for row in 0..4 {
        u.push(E::from_usize(17 + if vary_short { row } else { 0 }));
        v.push(E::from_usize(29 + if vary_short { 2 * row } else { 0 }));
    }
    [u, v]
}

fn check_terms(actual: &[SourceMaskAirTerms<E>], expected: &[(usize, E, E)]) {
    assert_eq!(actual.len(), expected.len());
    for (actual, &(id, u, v)) in actual.iter().zip(expected) {
        assert_eq!(actual.air_id, id);
        assert_eq!(actual.numerator, u);
        assert_eq!(actual.denominator, v);
    }
}

fn prepare(engine: &Engine, vk: &MultiStarkVerifyingKey<SC>, expected: &[ExpectedSourceAir<'_, F>], masks: [Vec<E>; 2], caps: SourceMaskLimits)
    -> Result<openvm_stark_backend::prover::source_mask_adapter::OwnedSourceMasks<SC>, SourceMaskAdapterError>
{
    prepare_source_masks(engine.config(), vk, expected, masks, caps)
}

#[test]
fn mixed_native_masks_layout_domain_terminal_and_boundaries() {
    let engine = Engine::new(pq_app_params(12).unwrap());
    let (_, vk) = engine.keygen(&mixed_airs());
    let expected = expected();
    let owned = prepare(&engine, &vk, &expected, raw_masks(false), limits(2)).unwrap();
    assert_eq!(owned.trace_air_ids(), &[1, 0]);
    assert_eq!(owned.n_per_trace(), &[1, -2]);
    assert_eq!(owned.n_logup(), 5);
    assert_eq!(owned.n_max(), 1);
    assert_eq!(owned.leaf_count(), 512);
    assert_eq!(owned.raw_cells_per_family(), 260);
    let tables = owned.materialize_lifted_tables().unwrap();
    let quarter = E::from_u32(4).inverse();
    for k in 0..8 {
        for row in 0..32 {
            assert_eq!(tables[0][32 * k + row], E::from_usize(k + 1));
            assert_eq!(tables[1][32 * k + row], E::from_usize(k + 10));
        }
    }
    for row in 256..272 {
        assert_eq!(tables[0][row], E::from_u32(17) * quarter);
        assert_eq!(tables[1][row], E::from_u32(29));
    }
    for row in 272..512 { assert_eq!([tables[0][row], tables[1][row]], [E::ZERO; 2]); }
    let eta = [2, 3, 4, 5, 6, 7, 8, 9, 10].map(E::from_u32);
    let weights = evals_eq_hypercube(&eta);
    let direct: [E; 2] = std::array::from_fn(|family| tables[family].iter().zip(&weights).map(|(&m, &w)| m * w).sum());
    assert_eq!(direct, [E::from_u32(70860), E::from_u32(486579)]);
    let terms = owned.at_eta(&eta).unwrap();
    assert_eq!(terms.source_point(), eta.as_slice());
    assert_eq!(terms.original_eta(), eta.as_slice());
    check_terms(terms.per_air_terms(), &[
        (1, -E::from_u32(540), -E::from_u32(621)),
        (0, E::from_u32(71400), E::from_u32(487200)),
    ]);
    assert_eq!(terms.aggregate(), direct);
    let mu = E::from_u32(2);
    let source_mu = terms.per_air_terms().iter().enumerate().map(|(i, t)|
        mu.exp_u64((2 * i) as u64) * t.numerator + mu.exp_u64((2 * i + 1) as u64) * t.denominator).sum::<E>();
    assert_eq!(source_mu, E::from_u32(4181418));
    let omega = F::two_adic_generator(4);
    let nodes: Vec<F> = omega.powers().take(16).collect();
    assert_eq!(eval_eq_sharp_uni(&nodes, &eta[..4], E::ONE), E::from_u32(24));
    let mut domain_sum = E::ZERO;
    for &z in &nodes {
        for x in [E::ZERO, E::ONE] {
            let r = [E::from(z), x];
            let terminal = terms.terminal_relation(mu, &r).unwrap();
            // Independently saved exact polynomial, including short-trace frontloading.
            let literal = eval_eq_sharp_uni(&nodes, &eta[..4], r[0])
                * (E::from_u32(8910) + E::from_u32(4163598) * x);
            assert_eq!(terminal.value(), literal);
            domain_sum += terminal.value();
        }
    }
    assert_eq!(domain_sum, source_mu);
    let r = [E::ONE, E::from_u32(2)];
    let terminal = terms.terminal_relation(mu, &r).unwrap();
    assert_eq!(terminal.batch_point(), r.as_slice());
    assert_eq!(terminal.mu(), mu);
    check_terms(terminal.per_air_terms(), &[
        (1, -E::from_u32(220320), -E::from_u32(253368)),
        (0, E::from_u32(3427200), E::from_u32(23385600)),
    ]);
    assert_eq!(terminal.value(), E::from_u32(200066544));

    // Cyclic short-row masks vary: every native D16 node checks the mapped r0^4 PLE.
    let varying = prepare(&engine, &vk, &expected, raw_masks(true), limits(2)).unwrap();
    let varying_tables = varying.materialize_lifted_tables().unwrap();
    for row in 0..16 {
        assert_eq!(varying_tables[0][256 + row], E::from_usize(17 + row % 4) * quarter);
        assert_eq!(varying_tables[1][256 + row], E::from_usize(29 + 2 * (row % 4)));
    }
    let varying_terms = varying.at_eta(&eta).unwrap();
    check_terms(varying_terms.per_air_terms(), &[
        (1, -E::from_u32(540), -E::from_u32(621)),
        (0, E::from_u32(105000), E::from_u32(756000)),
    ]);
    assert_eq!(varying_terms.aggregate(), [E::from_u32(104460), E::from_u32(755379)]);
    for (i, &z) in nodes.iter().enumerate() {
        let rr = [E::from(z), E::from_u32(2)];
        let checked = varying_terms.terminal_relation(mu, &rr).unwrap();
        let short = &checked.per_air_terms()[1];
        let k = eval_eq_sharp_uni(&nodes, &eta[..4], rr[0]) * E::from_u32(2) * E::from_u32(16800);
        assert_eq!(short.numerator, k * quarter * E::from_usize(17 + i % 4));
        assert_eq!(short.denominator, k * E::from_usize(29 + 2 * (i % 4)));
    }

    // Same actual key order plus a present zero-interaction AIR must contribute to n_max
    // and consume its two interleaved mu slots, without adding primitive mask cells.
    let mut three_airs = mixed_airs();
    three_airs.push(std::sync::Arc::new(FibonacciAir));
    let (_, three_vk) = engine.keygen(&three_airs);
    let zero_pv = [F::ZERO; 3];
    let with_zero = [expected[0], expected[1], ExpectedSourceAir::present(2, 6, &zero_pv)];
    let zero_owned = prepare(&engine, &three_vk, &with_zero, raw_masks(false), limits(3)).unwrap();
    assert_eq!(zero_owned.trace_air_ids(), &[2, 1, 0]);
    assert_eq!(zero_owned.n_per_trace(), &[2, 1, -2]);
    assert_eq!(zero_owned.n_max(), 2);
    assert_eq!(zero_owned.leaf_count(), 512);
    assert_eq!(zero_owned.raw_cells_per_family(), 260);
    let zero_terms = zero_owned.at_eta(&eta).unwrap();
    check_terms(zero_terms.per_air_terms(), &[
        (2, E::ZERO, E::ZERO), (1, -E::from_u32(540), -E::from_u32(621)),
        (0, E::from_u32(71400), E::from_u32(487200)),
    ]);
    let zero_source_mu: E = zero_terms.per_air_terms().iter().enumerate().map(|(i, t)|
        mu.exp_u64((2 * i) as u64) * t.numerator + mu.exp_u64((2 * i + 1) as u64) * t.denominator).sum();
    assert_eq!(zero_source_mu, E::from_u32(16725672));
    let zero_terminal = zero_terms.terminal_relation(mu, &[E::ONE, E::from_u32(2), E::from_u32(3)]).unwrap();
    assert_eq!(zero_terminal.value(), E::from_u64(2400798528));
    assert_eq!(zero_terminal.value(), E::from_u32(12) * terminal.value());
    let absent = [expected[0], expected[1], ExpectedSourceAir::absent(2)];
    let absent_owned = prepare(&engine, &three_vk, &absent, raw_masks(false), limits(3)).unwrap();
    assert_eq!(absent_owned.trace_air_ids(), &[1, 0]);
    assert_eq!(absent_owned.n_max(), 1);
    assert_eq!(absent_owned.at_eta(&eta).unwrap().terminal_relation(mu, &r).unwrap().value(), terminal.value());

    // Exact boundaries are rejected before they can become a pending arithmetic relation.
    for len in [259, 261] {
        let mut masks = raw_masks(false);
        masks[0].resize(len, E::ZERO);
        assert!(matches!(prepare(&engine, &vk, &expected, masks, limits(2)), Err(SourceMaskAdapterError::Shape { .. })));
    }
    assert!(matches!(prepare(&engine, &vk, &expected[..1], raw_masks(false), limits(2)), Err(SourceMaskAdapterError::Shape { .. })));
    let bad_id = [ExpectedSourceAir::present(1, 2, &[]), expected[1]];
    assert!(matches!(prepare(&engine, &vk, &bad_id, raw_masks(false), limits(2)), Err(SourceMaskAdapterError::InvalidExpectedAir { .. })));
    let bad_pv = [F::ONE];
    let wrong_arity = [ExpectedSourceAir::present(0, 2, &bad_pv), expected[1]];
    assert!(matches!(prepare(&engine, &vk, &wrong_arity, raw_masks(false), limits(2)), Err(SourceMaskAdapterError::InvalidExpectedAir { .. })));
    for caps in [
        SourceMaskLimits { max_airs: 1, ..limits(2) },
        SourceMaskLimits { max_interactions: 8, ..limits(2) },
        SourceMaskLimits { max_raw_cells_per_family: 259, ..limits(2) },
        SourceMaskLimits { max_lifted_leaves: 511, ..limits(2) },
    ] {
        assert!(matches!(prepare(&engine, &vk, &expected, raw_masks(false), caps), Err(SourceMaskAdapterError::LocalLimit { .. })));
    }
    let wrong_zero_arity = [expected[0], expected[1], ExpectedSourceAir::present(2, 6, &zero_pv[..2])];
    assert!(matches!(prepare(&engine, &three_vk, &wrong_zero_arity, raw_masks(false), limits(3)), Err(SourceMaskAdapterError::InvalidExpectedAir { .. })));
    assert!(matches!(owned.at_eta(&eta[..8]), Err(SourceMaskAdapterError::Shape { .. })));
    let eta_long: Vec<E> = eta.into_iter().chain([E::ONE]).collect();
    assert!(matches!(owned.at_eta(&eta_long), Err(SourceMaskAdapterError::Shape { .. })));
    assert!(matches!(terms.terminal_relation(mu, &[E::ONE]), Err(SourceMaskAdapterError::Shape { .. })));
    assert!(matches!(terms.terminal_relation(mu, &[E::ONE; 3]), Err(SourceMaskAdapterError::Shape { .. })));
}

#[test]
fn native_original_source_regression_after_kernel_factoring() {
    let engine = Engine::new(pq_app_params(12).unwrap());
    let (pk, vk) = engine.keygen(&mixed_airs());
    // Actual existing AIRs and a valid context: zero multiplicity sender plus internally
    // balanced SelfInteractionAir rows. This exercises native n1 and n-2, not a fake verdict.
    let dummy = ColMajorMatrix::new([0, 0, 0, 0, 1, 2, 3, 4].map(F::from_u32).to_vec(), 2);
    let ctx = ProvingContext::new(vec![
        (0, AirProvingContext::simple_no_pis(dummy)),
        (1, SelfInteractionChip { width: 1, log_height: 5 }.generate_proving_ctx::<SC>()),
    ]);
    let device_pk = engine.device().transport_pk_to_device(&pk);
    let mut proof = engine.prove(&device_pk, ctx).unwrap();
    assert_eq!(proof.trace_vdata.len(), 2);
    assert_eq!(proof.public_values, vec![vec![], vec![]]);
    assert_eq!(proof.trace_vdata[0].as_ref().unwrap().log_height, 2);
    assert_eq!(proof.trace_vdata[1].as_ref().unwrap().log_height, 5);
    assert_eq!(proof.gkr_proof.claims_per_layer.len(), 9);
    engine.verify(&vk, &proof).unwrap();
    // Guaranteed D16 domain-sum change16, using the SAME owned proof and genuine verifier.
    proof.batch_constraint_proof.univariate_round_coeffs[0] += E::ONE;
    assert!(engine.verify(&vk, &proof).is_err());
}

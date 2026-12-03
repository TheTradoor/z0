//! Ordinary component authentication, not ZK or full-program/private-payment acceptance.
//! Each new adversarial case genuinely rechecks the source with a fresh transcript.
#![cfg(all(feature = "pq128", not(feature = "zk")))]
// z0 fork, feature `zk` (M3.4): these experimental components drive the plain native
// protocol through the coordinator / verifier, which only produce and accept ZK proofs under
// `zk`; they stay covered by the non-ZK suites.

use openvm_stark_backend::{
    p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField},
    poly_common::{eval_eq_sharp_uni, horner_eval},
    prover::{
        mask_pcs::{prove_mask_pcs_opening, MaskPcsOpeningProof},
        masked_source::prove_masked_source_with_mask_requests,
        poly::{eq_sharp_uni_poly, evals_eq_hypercube, Ple},
        stacked_pcs::{stacked_commit, StackedPcsData},
        sumcheck::sumcheck_uni_round0_poly,
        ColMajorMatrix, DeviceDataTransporter, MatrixDimensions,
    },
    test_utils::{InteractionsFixture11, TestFixture},
    verifier::{
        mask_pcs::{verify_mask_pcs_opening, MaskPcsVerificationError},
        masked_source::{verify_masked_source, ExpectedSourceAir},
    },
    FiatShamirTranscript, StarkEngine, StarkProtocolConfig,
};
use openvm_stark_sdk::config::pq::{pq_app_params, Ef10, P24DuplexSponge, Pq128InnerConfig, PqRefEngine, F};

type SC = Pq128InnerConfig;
type Engine = PqRefEngine<SC>;
const LEAVES: usize = 64;

#[test]
fn literal_d16_boolean_functional_is_not_a_curve_opening() {
    let low = [2, 3, 4, 5].map(Ef10::from_u32);
    let high = [6, 7].map(Ef10::from_u32);
    let table: Vec<F> = (0..LEAVES).map(|i| F::from_usize(1 + 3 * (i % 16))).collect();
    let matrix = ColMajorMatrix::new(table.to_vec(), 1);
    let weight = eq_sharp_uni_poly(&low);
    let high_weights = evals_eq_hypercube(&high);
    let [h] = sumcheck_uni_round0_poly(4, 2, 2, &[(matrix.as_view().into(), false)],
        |z, i, rows| [high_weights[i] * weight.eval_at_point(Ef10::from(z)) * rows[0][0]]);
    let coefficients = h.into_coeffs();
    assert_eq!(coefficients.len(), 32);
    assert_eq!(coefficients[31], Ef10::ZERO);
    let inv32 = Ef10::from_u32(32).inverse();
    assert_eq!(coefficients[0], Ef10::from_u32(47) * inv32);
    assert_eq!(coefficients[16], Ef10::from_u32(339) * inv32);
    assert_eq!(Ef10::from_u32(16) * (coefficients[0] + coefficients[16]), Ef10::from_u32(193));
    let ple = Ple::from_evaluations(4, &table);
    // z=0 and native subgroup nodes work without division by z-omega or equality weights.
    let curve_zero = ple.eval_at_point(4, Ef10::ZERO, &high);
    assert_eq!(curve_zero, Ef10::from_u32(47) / Ef10::from_u32(2));
    assert_ne!(curve_zero, Ef10::from_u32(193));
    let omega = F::two_adic_generator(4);
    let powers: Vec<_> = omega.powers().take(16).collect();
    assert_eq!(eval_eq_sharp_uni(&powers, &low, Ef10::ZERO), Ef10::ONE / Ef10::from_u32(16));
    assert_eq!(horner_eval::<Ef10, Ef10, Ef10>(&coefficients, Ef10::ZERO),
        eval_eq_sharp_uni(&powers, &low, Ef10::ZERO) * curve_zero);
    let weights = evals_eq_hypercube(&low);
    for (i, &z) in powers.iter().enumerate() {
        let z = Ef10::from(z);
        assert_eq!(ple.eval_at_point(4, z, &high), Ef10::from_usize(1 + 3 * i));
        assert_eq!(eval_eq_sharp_uni(&powers, &low, z), weights[i]);
    }
    let boolean_claim = |point: &[Ef10; 4]| {
        Ef10::ONE + Ef10::from_u32(3) * (point[0] + Ef10::from_u32(2) * point[1]
            + Ef10::from_u32(4) * point[2] + Ef10::from_u32(8) * point[3])
    };
    assert_eq!(boolean_claim(&low), Ef10::from_u32(193));
    assert_eq!(boolean_claim(&[low[1], low[0], low[2], low[3]]), Ef10::from_u32(190));
}

fn commit_mask(config: &SC, values: &[Ef10])
    -> (<SC as StarkProtocolConfig>::Digest, StackedPcsData<F, <SC as StarkProtocolConfig>::Digest>)
{
    assert_eq!(values.len(), LEAVES);
    assert_eq!(<Ef10 as BasedVectorSpace<F>>::DIMENSION, 10);
    let mut columns = Vec::with_capacity(LEAVES * 10);
    for j in 0..10 {
        for value in values { columns.push(value.as_basis_coefficients_slice()[j]); }
    }
    let matrix = ColMajorMatrix::new(columns, 10);
    let params = config.params();
    let (root, data) = stacked_commit(config.hasher(), params.l_skip, params.n_stack,
        params.log_blowup, params.k_whir(), &[&matrix]).unwrap();
    assert_eq!((data.layout.height(), data.layout.width()), (4096, 1));
    assert_eq!(data.tree.backing_matrix().height(), 16384);
    (root, data)
}

#[test]
fn genuine_source_mask_pcs_and_legacy_shapes() {
    let engine = Engine::new(pq_app_params(12).unwrap());
    assert_eq!((engine.params().l_skip, engine.params().n_stack, engine.params().log_blowup), (4, 8, 2));
    let fixture = InteractionsFixture11;
    let (pk, vk) = fixture.keygen(&engine);
    let device_pk = engine.device().transport_pk_to_device(&pk);
    let expected = [ExpectedSourceAir::present(0, 2, &[]), ExpectedSourceAir::present(1, 3, &[])];
    // All ten actual basis coefficients are active; generator powers are not a basis.
    let scale = Ef10::from_basis_coefficients_fn(|j| F::from_usize(j + 1));
    let offset = Ef10::from_basis_coefficients_fn(|j| F::from_usize(j + 2));
    let r = vec![scale; LEAVES];
    let s: Vec<_> = (0..LEAVES).map(|i| if i & 1 == 0 { offset } else { -offset }).collect();
    let (root_r, data_r) = commit_mask(engine.config(), &r);
    let (root_s, data_s) = commit_mask(engine.config(), &s);
    assert_ne!(root_r, root_s);
    let mut producer = engine.initial_transcript();
    let (source_proof, requests) = prove_masked_source_with_mask_requests(
        engine.device(), &mut producer, &device_pk, fixture.generate_proving_ctx(),
        &r, &s, [root_r, root_s], LEAVES,
    ).unwrap();
    assert_eq!(requests.point().len(), 6);
    let mut proof = prove_mask_pcs_opening(engine.device(), &mut producer, requests, [data_r, data_s]).unwrap();
    assert_eq!(proof.bridge_coefficients.len(), 31);
    assert_eq!(proof.coefficient_claims.each_ref().map(|claims| claims.len()), [10, 10]);
    let mut verifier = engine.initial_transcript();
    let source = verify_masked_source(engine.config(), &vk, &expected, &source_proof, &mut verifier, LEAVES).unwrap();
    let checked = verify_mask_pcs_opening(engine.config(), &mut verifier, &source, &proof).unwrap();
    assert_eq!(checked.roots(), [root_r, root_s]);
    assert_eq!(checked.point(), source.point());
    assert_eq!(checked.values()[0], scale);
    assert_eq!(
        <P24DuplexSponge as FiatShamirTranscript<SC>>::sample_ext(&mut producer),
        <P24DuplexSponge as FiatShamirTranscript<SC>>::sample_ext(&mut verifier),
    );

    // Only genuine source verification then genuine mask verification, each on a fresh transcript.
    let rejects = |candidate: &MaskPcsOpeningProof<SC>| {
        let mut ts = engine.initial_transcript();
        let source = verify_masked_source(engine.config(), &vk, &expected, &source_proof, &mut ts, LEAVES).unwrap();
        verify_mask_pcs_opening(engine.config(), &mut ts, &source, candidate).is_err()
    };
    proof.bridge_coefficients[0] += Ef10::ONE;
    assert!(rejects(&proof));
    proof.bridge_coefficients[0] -= Ef10::ONE;
    let tail = proof.bridge_coefficients.pop().unwrap();
    assert!(rejects(&proof));
    proof.bridge_coefficients.push(tail);
    proof.bridge_coefficients.push(Ef10::ZERO);
    assert!(rejects(&proof));
    proof.bridge_coefficients.pop();
    let tail = proof.coefficient_claims[0].pop().unwrap();
    assert!(rejects(&proof));
    proof.coefficient_claims[0].push(tail);
    proof.coefficient_claims[1].push(Ef10::ZERO);
    assert!(rejects(&proof));
    proof.coefficient_claims[1].pop();
    proof.coefficient_claims[0][0] += Ef10::ONE;
    assert!(rejects(&proof));
    proof.coefficient_claims[0][0] -= Ef10::ONE;
    proof.coefficient_claims[0].swap(0, 1);
    assert!(rejects(&proof));
    proof.coefficient_claims[0].swap(0, 1);
    proof.coefficient_claims[1][0] += Ef10::ONE;
    assert!(rejects(&proof));
    proof.coefficient_claims[1][0] -= Ef10::ONE;
    let tail = proof.stacking.univariate_round_coeffs.pop().unwrap();
    assert!(rejects(&proof));
    proof.stacking.univariate_round_coeffs.push(tail);
    let tail = proof.stacking.sumcheck_round_polys.pop().unwrap();
    assert!(rejects(&proof));
    proof.stacking.sumcheck_round_polys.push(tail);
    let tail = proof.stacking.stacking_openings.pop().unwrap();
    assert!(rejects(&proof));
    proof.stacking.stacking_openings.push(tail);
    let tail = proof.stacking.stacking_openings[0].pop().unwrap();
    assert!(rejects(&proof));
    proof.stacking.stacking_openings[0].push(tail);
    let tail = proof.whir.initial_round_opened_rows.pop().unwrap();
    assert!(rejects(&proof));
    proof.whir.initial_round_opened_rows.push(tail);
    let tail = proof.whir.initial_round_merkle_proofs.pop().unwrap();
    assert!(rejects(&proof));
    proof.whir.initial_round_merkle_proofs.push(tail);
    let tail = proof.whir.initial_round_opened_rows[0][0].pop().unwrap();
    assert!(rejects(&proof));
    proof.whir.initial_round_opened_rows[0][0].push(tail);
    proof.whir.initial_round_opened_rows[0][0][0][0] += F::ONE;
    assert!(rejects(&proof));
    proof.whir.initial_round_opened_rows[0][0][0][0] -= F::ONE;
    proof.whir.final_poly[0] += Ef10::ONE;
    assert!(rejects(&proof));
    proof.whir.final_poly[0] -= Ef10::ONE;
    let tail = proof.whir.final_poly.pop().unwrap();
    assert!(rejects(&proof));
    proof.whir.final_poly.push(tail);
    proof.whir.initial_round_opened_rows.swap(0, 1);
    proof.whir.initial_round_merkle_proofs.swap(0, 1);
    #[cfg(feature = "hiding-merkle")]
    proof.whir.initial_round_salts.swap(0, 1);
    assert!(rejects(&proof));
    proof.whir.initial_round_opened_rows.swap(0, 1);
    proof.whir.initial_round_merkle_proofs.swap(0, 1);
    #[cfg(feature = "hiding-merkle")]
    proof.whir.initial_round_salts.swap(0, 1);
    #[cfg(feature = "hiding-merkle")]
    {
        proof.whir.initial_round_salts[0][0].push(F::ONE);
        assert!(rejects(&proof));
        proof.whir.initial_round_salts[0][0].pop();
    }
    // Parameters are checked against the private successful-source snapshot FIRST.
    let mut ts = engine.initial_transcript();
    let source = verify_masked_source(engine.config(), &vk, &expected, &source_proof, &mut ts, LEAVES).unwrap();
    let mut wrong_params = engine.params().clone();
    wrong_params.log_blowup += 1;
    let wrong_engine = Engine::new(wrong_params);
    assert!(matches!(verify_mask_pcs_opening(wrong_engine.config(), &mut ts, &source, &proof),
        Err(MaskPcsVerificationError::ParametersMismatch)));

    // One legacy regression covers shared native shape factoring under both feature selections.
    let mut legacy = engine.prove(&device_pk, fixture.generate_proving_ctx()).unwrap();
    engine.verify(&vk, &legacy).unwrap();
    #[cfg(feature = "hiding-merkle")]
    {
        assert_eq!(legacy.whir_proof.initial_round_salts[0][0].len(), 16);
        let salt = core::mem::take(&mut legacy.whir_proof.initial_round_salts[0][0]);
        assert!(engine.verify(&vk, &legacy).is_err());
        legacy.whir_proof.initial_round_salts[0][0] = salt;
        // This preset has no noninitial codeword commitments: no positive width2 salt path.
        assert!(legacy.whir_proof.codeword_commits.is_empty());
    }
}

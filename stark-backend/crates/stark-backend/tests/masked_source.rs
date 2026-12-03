//! Genuine original-source/PCS integration under the unchanged checked EF10 app preset.
//!
//! Exactly one real experimental source proof and one narrow legacy regression proof use the
//! original InteractionsFixture11: sender 4 rows, receiver 8 rows, one interaction each.
//! l_skip=4 lifts both to 16 rows: 32 interactions require N=64 and six GKR/terminal rounds.
//! R/S receive two actual native commitments of 64-by-10 coefficient matrices, but their
//! openings remain pending. No P/Q table commitment, fake verifier or supplied verdict exists.
//!
//! Mutations are restored in place. No Proof/GKR/PCS clone or accepting mask callback is used.
//! Ordinary proving is not ZK. Successful source authentication alone is neither full LogUp
//! nor whole-program/private-payment acceptance. Authors execute no native test/proof/RNG code.
#![cfg(all(feature = "pq128", not(feature = "zk")))]
// z0 fork, feature `zk` (M3.4): these experimental components drive the plain native
// protocol through the coordinator / verifier, which only produce and accept ZK proofs under
// `zk`; they stay covered by the non-ZK suites.

use openvm_stark_backend::{
    any_air_arc_vec,
    p3_field::{BasedVectorSpace, PrimeCharacteristicRing},
    prover::{
        masked_source::prove_masked_source,
        masked_terminal::{MaskOracleRole, MaskedTerminalError},
        stacked_pcs::stacked_commit,
        ColMajorMatrix, DeviceDataTransporter, MatrixDimensions,
    },
    test_utils::{
        dummy_airs::interaction::dummy_interaction_air::DummyInteractionAir,
        InteractionsFixture11, TestFixture,
    },
    verifier::{
        batch_constraints::BatchConstraintError,
        masked_source::{
            verify_masked_source, ExpectedSourceAir, ExpectedSourceError,
            MaskedSourceVerificationError,
        },
        VerifierError,
    },
    AirRef, FiatShamirTranscript, StarkEngine, StarkProtocolConfig,
};
use openvm_stark_sdk::config::pq::{
    pq_app_params, Ef10, P24DuplexSponge, Pq128InnerConfig, PqRefEngine, F,
};

type SC = Pq128InnerConfig;
type Engine = PqRefEngine<SC>;
const LEAVES: usize = 64;

// Test-only MLE evaluation of the actually committed mask coefficient tables.
// This comparison is not a production PCS opening or a mask-authentication verdict.
fn mask_fixture_mle(values: &[Ef10], point: &[Ef10]) -> Ef10 {
    assert_eq!(values.len(), LEAVES);
    assert_eq!(point.len(), 6);
    values.iter().enumerate().map(|(index, &value)| {
        point.iter().enumerate().fold(value, |term, (bit, &x)| {
            term * if (index >> bit) & 1 == 1 { x } else { Ef10::ONE - x }
        })
    }).sum()
}

fn commit_mask(config: &SC, values: &[Ef10]) -> <SC as StarkProtocolConfig>::Digest {
    let degree = <Ef10 as BasedVectorSpace<F>>::DIMENSION;
    assert_eq!(degree, 10);
    assert_eq!(values.len(), LEAVES);
    let mut coefficients = Vec::with_capacity(LEAVES * degree);
    for coefficient in 0..degree {
        for value in values {
            coefficients.push(value.as_basis_coefficients_slice()[coefficient]);
        }
    }
    let matrix = ColMajorMatrix::new(coefficients, degree);
    let params = config.params();
    let (root, data) = stacked_commit(
        config.hasher(), params.l_skip, params.n_stack, params.log_blowup,
        params.k_whir(), &[&matrix],
    ).unwrap();
    assert_eq!((data.layout.height(), data.layout.width()), (4096, 1));
    assert_eq!((data.matrix.height(), data.matrix.width()), (4096, 1));
    assert_eq!(data.tree.backing_matrix().height(), 16_384);
    // The native commitment data is dropped, not copied or presented as an opening proof.
    root
}

#[test]
fn native_original_source_pcs_retains_only_pending_mask_openings() {
    // This is the existing estimator-checked preset, with no edited profile fields.
    let params = pq_app_params(12).unwrap();
    let engine = Engine::new(params);
    assert_eq!(engine.params().l_skip, 4);
    assert_eq!(engine.params().n_stack, 8);
    assert_eq!(engine.params().w_stack, 2048);
    assert_eq!(engine.params().log_blowup, 2);
    assert_eq!(engine.params().logup.pow_bits, 0);
    let fixture = InteractionsFixture11;
    let (pk, vk) = fixture.keygen(&engine);
    let device_pk = engine.device().transport_pk_to_device(&pk);
    let expected = [
        ExpectedSourceAir::present(0, 2, &[]),
        ExpectedSourceAir::present(1, 3, &[]),
    ];
    let scales = vec![Ef10::from_u32(3); LEAVES];
    let offsets: Vec<Ef10> = (0..LEAVES)
        .map(|i| if i & 1 == 0 { Ef10::ONE } else { -Ef10::ONE }).collect();
    let mask_roots = [commit_mask(engine.config(), &scales), commit_mask(engine.config(), &offsets)];
    let mut prover_transcript = engine.initial_transcript();
    let mut proof = prove_masked_source(
        engine.device(), &mut prover_transcript, &device_pk, fixture.generate_proving_ctx(),
        &scales, &offsets, mask_roots, LEAVES,
    ).unwrap();
    assert_eq!(proof.base.trace_vdata[0].as_ref().unwrap().log_height, 2);
    assert_eq!(proof.base.trace_vdata[1].as_ref().unwrap().log_height, 3);
    assert_eq!(proof.base.gkr_proof.logup_pow_witness, F::ZERO);
    assert_eq!(proof.base.gkr_proof.claims_per_layer.len(), 6);
    assert_eq!(proof.terminal_round_evals.len(), 6);

    let mut verifier_transcript = engine.initial_transcript();
    let still_pending = verify_masked_source(
        engine.config(), &vk, &expected, &proof, &mut verifier_transcript, LEAVES,
    ).unwrap();
    assert_eq!(still_pending.context().leaf_count(), LEAVES);
    assert_eq!(still_pending.point().len(), 6);
    assert_eq!(still_pending.source_evaluations(), [proof.terminal_evals[0], proof.terminal_evals[1]]);
    let requests = still_pending.mask_openings();
    assert_eq!(requests[0].role(), MaskOracleRole::Scale);
    assert_eq!(requests[1].role(), MaskOracleRole::Offset);
    for i in 0..2 {
        assert_eq!(requests[i].commitment(), mask_roots[i]);
        assert_eq!(requests[i].point(), still_pending.point());
        let table = if i == 0 { scales.as_slice() } else { offsets.as_slice() };
        assert_eq!(requests[i].value(), mask_fixture_mle(table, requests[i].point()));
    }
    assert_eq!(
        <P24DuplexSponge as FiatShamirTranscript<SC>>::sample_ext(&mut prover_transcript),
        <P24DuplexSponge as FiatShamirTranscript<SC>>::sample_ext(&mut verifier_transcript),
    );
    drop(requests);
    drop(still_pending);

    // A forged original-source terminal P claim must fail the stage equation or the
    // genuine original per-AIR source continuation, including when a scalar weight is zero.
    let original = proof.terminal_evals[0];
    proof.terminal_evals[0] += Ef10::ONE;
    assert!(verify_masked_source(
        engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
    ).is_err());
    proof.terminal_evals[0] = original;

    // The stage remains untouched, so this reaches the original source numerator check.
    let original = proof.base.batch_constraint_proof.numerator_term_per_air[0];
    proof.base.batch_constraint_proof.numerator_term_per_air[0] += Ef10::ONE;
    assert!(matches!(
        verify_masked_source(
            engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
        ),
        Err(MaskedSourceVerificationError::Native(VerifierError::BatchConstraintError(
            BatchConstraintError::GkrNumeratorMismatch { .. }
        )))
    ));
    proof.base.batch_constraint_proof.numerator_term_per_air[0] = original;

    let original = proof.base.batch_constraint_proof.column_openings[0][0][0];
    proof.base.batch_constraint_proof.column_openings[0][0][0] += Ef10::ONE;
    assert!(verify_masked_source(
        engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
    ).is_err());
    proof.base.batch_constraint_proof.column_openings[0][0][0] = original;

    // Both controls leave the source stage and batch proof unchanged and reach actual PCS.
    let original = proof.base.whir_proof.initial_round_opened_rows[0][0][0][0];
    proof.base.whir_proof.initial_round_opened_rows[0][0][0][0] += F::ONE;
    assert!(matches!(
        verify_masked_source(
            engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
        ),
        Err(MaskedSourceVerificationError::Native(VerifierError::WhirError(_)))
    ));
    proof.base.whir_proof.initial_round_opened_rows[0][0][0][0] = original;
    let original = proof.base.whir_proof.final_poly[0];
    proof.base.whir_proof.final_poly[0] += Ef10::ONE;
    assert!(matches!(
        verify_masked_source(
            engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
        ),
        Err(MaskedSourceVerificationError::Native(VerifierError::WhirError(_)))
    ));
    proof.base.whir_proof.final_poly[0] = original;

    let original = proof.base.common_main_commit;
    proof.base.common_main_commit[0] += F::ONE;
    assert!(verify_masked_source(
        engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
    ).is_err());
    proof.base.common_main_commit = original;
    let original = proof.mask_roots;
    proof.mask_roots[0][0] += F::ONE;
    assert!(verify_masked_source(
        engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
    ).is_err());
    proof.mask_roots = original;
    proof.base.gkr_proof.logup_pow_witness = F::ONE;
    assert!(matches!(
        verify_masked_source(
            engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
        ),
        Err(MaskedSourceVerificationError::Terminal(MaskedTerminalError::ReservedPowWitness))
    ));
    proof.base.gkr_proof.logup_pow_witness = F::ZERO;

    // A genuinely generated different key has the same widths, PV arity and parameters.
    // Its bus differs. The received proof cannot choose that expected key.
    let other_airs: Vec<AirRef<SC>> = any_air_arc_vec!(
        DummyInteractionAir::new(1, true, 1),
        DummyInteractionAir::new(1, false, 1),
    );
    let (_, other_vk) = engine.keygen(&other_airs);
    assert_eq!(vk.inner.params, other_vk.inner.params);
    assert_ne!(vk.pre_hash, other_vk.pre_hash);
    assert!(verify_masked_source(
        engine.config(), &other_vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
    ).is_err());

    // Full independent statement and shape boundaries are checked before the preamble.
    assert!(matches!(
        verify_masked_source(
            engine.config(), &vk, &expected[..1], &proof, &mut engine.initial_transcript(), LEAVES,
        ),
        Err(MaskedSourceVerificationError::Expected(ExpectedSourceError::AirCount { .. }))
    ));
    let reversed = [expected[1], expected[0]];
    assert!(matches!(
        verify_masked_source(
            engine.config(), &vk, &reversed, &proof, &mut engine.initial_transcript(), LEAVES,
        ),
        Err(MaskedSourceVerificationError::Expected(ExpectedSourceError::AirId { .. }))
    ));
    let absent = [ExpectedSourceAir::absent(0), expected[1]];
    assert!(verify_masked_source(
        engine.config(), &vk, &absent, &proof, &mut engine.initial_transcript(), LEAVES,
    ).is_err());
    let wrong_public = [F::ONE];
    let expected_wrong_public = [ExpectedSourceAir::present(0, 2, &wrong_public), expected[1]];
    assert!(matches!(
        verify_masked_source(
            engine.config(), &vk, &expected_wrong_public, &proof, &mut engine.initial_transcript(), LEAVES,
        ),
        Err(MaskedSourceVerificationError::Expected(ExpectedSourceError::ValueCount { .. }))
    ));
    let expected_wrong_height = [ExpectedSourceAir::present(0, 3, &[]), expected[1]];
    assert!(matches!(
        verify_masked_source(
            engine.config(), &vk, &expected_wrong_height, &proof, &mut engine.initial_transcript(), LEAVES,
        ),
        Err(MaskedSourceVerificationError::Expected(ExpectedSourceError::HeightMismatch { .. }))
    ));

    proof.base.public_values[0].push(F::ONE);
    assert!(matches!(
        verify_masked_source(
            engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
        ),
        Err(MaskedSourceVerificationError::Expected(ExpectedSourceError::ValueCount { .. }))
    ));
    proof.base.public_values[0].pop();
    proof.base.trace_vdata[0].as_mut().unwrap().log_height += 1;
    assert!(matches!(
        verify_masked_source(
            engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
        ),
        Err(MaskedSourceVerificationError::Expected(ExpectedSourceError::HeightMismatch { .. }))
    ));
    proof.base.trace_vdata[0].as_mut().unwrap().log_height -= 1;
    let metadata_tail = proof.base.trace_vdata.pop().unwrap();
    assert!(matches!(
        verify_masked_source(
            engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
        ),
        Err(MaskedSourceVerificationError::Expected(ExpectedSourceError::AirCount { .. }))
    ));
    proof.base.trace_vdata.push(metadata_tail);
    let public_tail = proof.base.public_values.pop().unwrap();
    assert!(matches!(
        verify_masked_source(
            engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES,
        ),
        Err(MaskedSourceVerificationError::Expected(ExpectedSourceError::AirCount { .. }))
    ));
    proof.base.public_values.push(public_tail);
    assert!(verify_masked_source(
        engine.config(), &vk, &expected, &proof, &mut engine.initial_transcript(), LEAVES / 2,
    ).is_err());

    // One new native legacy regression is justified by factoring its original source stages.
    let legacy = engine.prove(&device_pk, fixture.generate_proving_ctx()).unwrap();
    engine.verify(&vk, &legacy).unwrap();
}

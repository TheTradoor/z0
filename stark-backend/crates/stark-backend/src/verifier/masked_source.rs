//! Genuine original-source authentication for the isolated masked-terminal experiment.
//!
//! This consumer uses the expected native key, independent complete application statement,
//! original preamble, original LogUp challenges, original per-AIR constraints and genuine
//! stacking/WHIR continuation. The terminal P(eta),Q(eta) are checked against those original
//! derived interactions, not new P/Q table commitments or a supplied verdict.
//!
//! Success returns ONLY still-pending R/S mask-oracle openings. Their identities are public
//! commitments in the experimental transcript, not authenticated openings. Original LogUp
//! validity and whole-program acceptance remain incomplete until those obligations and any
//! remaining protocol gates are discharged. There is no accepting finish or callback API.
//!
//! This ordinary component is not ZK. The quartic messages, native batch messages and terminal
//! evaluations may expose source values. No privacy, PQ128, or whole-resource claim is made.

use p3_field::Field;

use crate::{
    keygen::types::MultiStarkVerifyingKey,
    proof::Proof,
    prover::{
        masked_source::{
            derive_masked_source_context, masked_source_geometry, MaskedSourceContextError,
            MaskedSourceProof,
        },
        masked_terminal::{
            verify_masked_terminal_view, MaskedTerminalContext, MaskedTerminalError,
            MaskedTerminalProofView, PendingMaskOpening, PendingMaskedTerminal,
        },
    },
    verifier::{
        batch_constraints::{begin_logup_source, verify_source_batch_at_point},
        prepare_verification, verify_pcs_continuation, VerifierError,
    },
    FiatShamirTranscript, StarkProtocolConfig, SystemParams,
};

/// Independently expected statement for one present trace. Heights are log2 row counts.
#[derive(Clone, Copy)]
pub struct ExpectedSourceTrace<'a, F> {
    pub log_height: usize,
    pub public_values: &'a [F],
}

/// Supply exactly one independently expected entry per AIR in key order. These values must
/// come from the application statement, not be copied from the received experimental proof.
#[derive(Clone, Copy)]
pub struct ExpectedSourceAir<'a, F> {
    pub air_id: usize,
    pub trace: Option<ExpectedSourceTrace<'a, F>>,
}

impl<'a, F> ExpectedSourceAir<'a, F> {
    pub fn present(air_id: usize, log_height: usize, public_values: &'a [F]) -> Self {
        Self { air_id, trace: Some(ExpectedSourceTrace { log_height, public_values }) }
    }

    pub fn absent(air_id: usize) -> Self {
        Self { air_id, trace: None }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ExpectedSourceError {
    #[error("{list} has {actual} AIR entries, expected exactly {expected}")]
    AirCount { list: &'static str, expected: usize, actual: usize },
    #[error("expected statement at key index {index} has AIR id {actual}")]
    AirId { index: usize, actual: usize },
    #[error("required AIR {air_id} cannot be absent from the expected statement")]
    RequiredAirAbsent { air_id: usize },
    #[error("AIR {air_id} trace presence differs from the independently expected statement")]
    PresenceMismatch { air_id: usize },
    #[error("AIR {air_id} {list} has {actual} public values, expected exactly {expected}")]
    ValueCount { air_id: usize, list: &'static str, expected: usize, actual: usize },
    #[error("AIR {air_id} public values differ from the independently expected statement")]
    PublicValuesMismatch { air_id: usize },
    #[error("AIR {air_id} trace height differs from the independently expected statement")]
    HeightMismatch { air_id: usize },
}

#[derive(Debug, thiserror::Error)]
pub enum MaskedSourceVerificationError<EF: Field> {
    #[error("independently expected source statement mismatch: {0}")]
    Expected(ExpectedSourceError),
    #[error("original native verification failed: {0}")]
    Native(VerifierError<EF>),
    #[error("original source context construction failed: {0}")]
    Context(MaskedSourceContextError<EF>),
    #[error("masked-terminal reduction failed: {0}")]
    Terminal(MaskedTerminalError<EF>),
    #[error("original interaction geometry and masked-terminal point dimensions differ")]
    GeometryMismatch,
}

/// Original source constraints and native PCS checked, but R/S openings remain missing.
/// No method on this type reports full LogUp, program, private-proof or protocol acceptance.
#[must_use = "The R/S mask openings are still unauthenticated; original LogUp acceptance is pending."]
pub struct SourceCheckedMasksPending<SC: StarkProtocolConfig> {
    pending: PendingMaskedTerminal<SC>,
    original_params: SystemParams,
}

impl<SC: StarkProtocolConfig> SourceCheckedMasksPending<SC> {
    /// Exact native parameters retained only after successful original-source PCS checks.
    pub fn params(&self) -> &SystemParams {
        &self.original_params
    }

    pub fn context(&self) -> &MaskedTerminalContext<SC> {
        self.pending.context()
    }

    /// Original mask-oracle point eta, without native batch-only extension coordinates.
    pub fn point(&self) -> &[SC::EF] {
        self.pending.point()
    }

    pub fn source_evaluations(&self) -> [SC::EF; 2] {
        let values = self.pending.evaluations();
        [values[0], values[1]]
    }

    pub fn mask_openings(&self) -> [PendingMaskOpening<'_, SC>; 2] {
        self.pending.mask_openings()
    }
}

fn verify_expected_statement<SC: StarkProtocolConfig>(
    expected_vk: &MultiStarkVerifyingKey<SC>,
    proof: &Proof<SC>,
    expected: &[ExpectedSourceAir<'_, SC::F>],
) -> Result<(), ExpectedSourceError> {
    let count = expected_vk.inner.per_air.len();
    for (list, actual) in [
        ("expected statement", expected.len()),
        ("proof trace metadata", proof.trace_vdata.len()),
        ("proof public values", proof.public_values.len()),
    ] {
        if actual != count {
            return Err(ExpectedSourceError::AirCount { list, expected: count, actual });
        }
    }
    for index in 0..count {
        let claim = &expected[index];
        if claim.air_id != index {
            return Err(ExpectedSourceError::AirId { index, actual: claim.air_id });
        }
        let vk = &expected_vk.inner.per_air[index];
        if vk.is_required && claim.trace.is_none() {
            return Err(ExpectedSourceError::RequiredAirAbsent { air_id: index });
        }
        match (&claim.trace, &proof.trace_vdata[index]) {
            (None, None) => {
                if !proof.public_values[index].is_empty() {
                    return Err(ExpectedSourceError::ValueCount {
                        air_id: index, list: "absent proof", expected: 0,
                        actual: proof.public_values[index].len(),
                    });
                }
            }
            (Some(expected), Some(actual)) => {
                let arity = vk.params.num_public_values;
                for (list, actual) in [
                    ("expected statement", expected.public_values.len()),
                    ("proof", proof.public_values[index].len()),
                ] {
                    if actual != arity {
                        return Err(ExpectedSourceError::ValueCount {
                            air_id: index, list, expected: arity, actual,
                        });
                    }
                }
                if expected.public_values != proof.public_values[index].as_slice() {
                    return Err(ExpectedSourceError::PublicValuesMismatch { air_id: index });
                }
                if expected.log_height != actual.log_height {
                    return Err(ExpectedSourceError::HeightMismatch { air_id: index });
                }
            }
            _ => return Err(ExpectedSourceError::PresenceMismatch { air_id: index }),
        }
    }
    Ok(())
}

/// Check the genuine original source/PCS under the independently expected key and full
/// application statement. Public mask roots are bound before the masked GKR point and
/// remain pending openings after this function returns. No detached P/Q root is accepted.
#[allow(clippy::too_many_arguments)]
pub fn verify_masked_source<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    config: &SC,
    expected_vk: &MultiStarkVerifyingKey<SC>,
    expected: &[ExpectedSourceAir<'_, SC::F>],
    proof: &MaskedSourceProof<SC>,
    transcript: &mut TS,
    max_leaves: usize,
) -> Result<SourceCheckedMasksPending<SC>, MaskedSourceVerificationError<SC::EF>> {
    verify_expected_statement(expected_vk, &proof.base, expected)
        .map_err(MaskedSourceVerificationError::Expected)?;
    let prepared = prepare_verification(config, expected_vk, &proof.base, transcript)
        .map_err(MaskedSourceVerificationError::Native)?;
    let per_air = expected_vk.inner.per_air.iter().collect::<Vec<_>>();
    let geometry = masked_source_geometry::<SC>(
        &expected_vk.inner.params, &per_air, &proof.base.trace_vdata, max_leaves,
    ).map_err(MaskedSourceVerificationError::Context)?;
    let source = begin_logup_source::<SC, TS>(
        transcript, &expected_vk.inner, proof.source_logup_pow_witness,
        &prepared.trace_id_to_air_id, &prepared.n_per_trace,
    ).map_err(|error| MaskedSourceVerificationError::Native(
        VerifierError::BatchConstraintError(error),
    ))?;
    if geometry.total_interactions != source.total_interactions
        || geometry.n_logup != source.n_logup
    {
        return Err(MaskedSourceVerificationError::GeometryMismatch);
    }
    let context = derive_masked_source_context::<SC>(
        config, expected_vk.pre_hash, &per_air, proof.base.common_main_commit,
        &proof.base.trace_vdata, &proof.base.public_values,
        source.alpha_logup, source.beta_logup, proof.mask_roots, max_leaves,
    ).map_err(MaskedSourceVerificationError::Context)?;
    let pending = verify_masked_terminal_view::<SC, TS>(
        transcript,
        &context,
        MaskedTerminalProofView {
            gkr: &proof.base.gkr_proof,
            round_evals: &proof.terminal_round_evals,
            terminal_evals: &proof.terminal_evals,
        },
    ).map_err(MaskedSourceVerificationError::Terminal)?;
    if pending.point().len() != geometry.rounds {
        return Err(MaskedSourceVerificationError::GeometryMismatch);
    }
    let r = verify_source_batch_at_point::<SC, TS>(
        transcript, &expected_vk.inner, &proof.base.public_values,
        &proof.base.batch_constraint_proof, &prepared.trace_id_to_air_id,
        &prepared.n_per_trace, &prepared.omega_skip_pows, &source,
        pending.point().to_vec(), pending.original_interaction_derivation().claims(), None, None,
    ).map_err(|error| MaskedSourceVerificationError::Native(
        VerifierError::BatchConstraintError(error),
    ))?;
    verify_pcs_continuation(config, expected_vk, &proof.base, transcript, &prepared, &r, None, None, None, None)
        .map_err(MaskedSourceVerificationError::Native)?;
    Ok(SourceCheckedMasksPending { pending, original_params: config.params().clone() })
}

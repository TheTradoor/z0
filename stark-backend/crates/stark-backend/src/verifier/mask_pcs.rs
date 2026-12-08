//! Genuine native PCS authentication of the source-bound R/S mask evaluations.
//!
//! Only an opaque successful original-source check supplies the expected parameters, roots,
//! point eta and claimed R/S values. No peer root, point, source verdict or opening callback
//! is accepted. The same committed coefficient tables enter native stacking and WHIR.
//!
//! The bridge authenticates a Boolean MLE linear functional over native D16 prism columns.
//! A single univariate-curve opening is insufficient. Equality weights and sampled values
//! are never inverted; subgroup and zero z values are valid bridge points.
//!
//! Success is a component-only record. Ordinary source, bridge, stacking and WHIR messages
//! are not ZK and this API grants no default program, private-payment or whole-protocol
//! security acceptance.

use p3_field::{Field, PrimeCharacteristicRing, TwoAdicField};

use crate::{
    poly_common::{eval_eq_sharp_uni, horner_eval, Squarable},
    prover::mask_pcs::{
        begin_mask_pcs, combine_mask_coefficients, observe_mask_bridge_coefficients,
        observe_mask_coefficient_claims, MaskPcsContextError, MaskPcsOpeningProof,
    },
    verifier::{
        masked_source::SourceCheckedMasksPending,
        proof_shape::{
            verify_pcs_shape_head, verify_pcs_shape_tail, NativePcsInitialSaltPolicy,
            ProofShapeError,
        },
        stacked_reduction::{verify_stacked_reduction, StackedReductionError},
        whir::{verify_whir, VerifyWhirError},
    },
    FiatShamirTranscript, StarkProtocolConfig,
};

#[derive(Debug, thiserror::Error)]
pub enum MaskPcsVerificationError<EF: Field> {
    #[error("mask PCS parameters differ from the successfully checked original source")]
    ParametersMismatch,
    #[error("mask PCS context rejected: {0}")]
    Context(MaskPcsContextError),
    #[error("{section} has {actual} values, expected exactly {expected}")]
    Shape { section: &'static str, expected: usize, actual: usize },
    #[error("native PCS proof shape rejected: {0}")]
    NativeShape(ProofShapeError),
    #[error("mask bridge subgroup sum mismatch: expected {expected}, got {actual}")]
    BridgeSumMismatch { expected: EF, actual: EF },
    #[error("mask bridge random-point equation mismatch: expected {expected}, got {actual}")]
    BridgeEvaluationMismatch { expected: EF, actual: EF },
    #[error("native mask stacking reduction rejected: {0}")]
    Stacking(StackedReductionError<EF>),
    #[error("native mask WHIR rejected: {0}")]
    Whir(VerifyWhirError),
}

/// Both mask openings checked against the original roots, for this component only.
/// This is neither a full program/private proof nor a whole-protocol security certificate.
#[must_use = "Only the isolated mask-opening component was checked; full protocol gates remain."]
pub struct MaskPcsOpeningsChecked<'a, SC: StarkProtocolConfig> {
    source: &'a SourceCheckedMasksPending<SC>,
}

impl<SC: StarkProtocolConfig> MaskPcsOpeningsChecked<'_, SC> {
    pub fn point(&self) -> &[SC::EF] {
        self.source.point()
    }

    pub fn values(&self) -> [SC::EF; 2] {
        let requests = self.source.mask_openings();
        [requests[0].value(), requests[1].value()]
    }

    pub fn roots(&self) -> [SC::Digest; 2] {
        self.source.context().mask_roots()
    }
}

/// Verify the exact source-bound mask component. The authenticated source context is borrowed,
/// not regenerated, and the verifier never reads expected roots or eta from the peer proof.
pub fn verify_mask_pcs_opening<'a, SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    config: &SC,
    transcript: &mut TS,
    source: &'a SourceCheckedMasksPending<SC>,
    proof: &MaskPcsOpeningProof<SC>,
) -> Result<MaskPcsOpeningsChecked<'a, SC>, MaskPcsVerificationError<SC::EF>> {
    // Check independently retained source parameters before geometry, transcript or peer data.
    if config.params() != source.params() {
        return Err(MaskPcsVerificationError::ParametersMismatch);
    }
    let requests = source.mask_openings();
    let values = [requests[0].value(), requests[1].value()];
    let roots = source.context().mask_roots();
    let (geometry, beta) = begin_mask_pcs::<SC, TS>(
        transcript, source.params(), source.context(), source.point(), values,
    ).map_err(MaskPcsVerificationError::Context)?;
    if proof.bridge_coefficients.len() != geometry.bridge_coefficients {
        return Err(MaskPcsVerificationError::Shape {
            section: "bridge coefficients", expected: geometry.bridge_coefficients,
            actual: proof.bridge_coefficients.len(),
        });
    }
    // Two groups are fixed by the proof type; trusted field geometry fixes their arity.
    for claims in &proof.coefficient_claims {
        if claims.len() != geometry.field_degree {
            return Err(MaskPcsVerificationError::Shape {
                section: "coefficient claims", expected: geometry.field_degree, actual: claims.len(),
            });
        }
    }
    verify_pcs_shape_head::<SC>(source.params(), &proof.stacking)
        .map_err(MaskPcsVerificationError::NativeShape)?;
    verify_pcs_shape_tail::<SC>(
        source.params(), &geometry.layouts, &proof.stacking, &proof.whir,
        NativePcsInitialSaltPolicy::AllPublic,
    ).map_err(MaskPcsVerificationError::NativeShape)?;

    let expected_sum = values[0] + beta * values[1];
    let actual_sum = SC::EF::from_usize(geometry.subgroup_size)
        * (proof.bridge_coefficients[0] + proof.bridge_coefficients[geometry.subgroup_size]);
    if actual_sum != expected_sum {
        return Err(MaskPcsVerificationError::BridgeSumMismatch {
            expected: expected_sum, actual: actual_sum,
        });
    }
    let z = observe_mask_bridge_coefficients::<SC, TS>(
        transcript, &proof.bridge_coefficients, &geometry,
    ).map_err(MaskPcsVerificationError::Context)?;
    let omega = SC::F::two_adic_generator(geometry.l_skip);
    let omega_powers: Vec<_> = omega.powers().take(geometry.subgroup_size).collect();
    let weight = eval_eq_sharp_uni(
        &omega_powers, &source.point()[..geometry.l_skip], z,
    );
    let combined_r = combine_mask_coefficients::<SC>(&proof.coefficient_claims[0])
        .map_err(MaskPcsVerificationError::Context)?;
    let combined_s = combine_mask_coefficients::<SC>(&proof.coefficient_claims[1])
        .map_err(MaskPcsVerificationError::Context)?;
    let expected_at_z = weight * (combined_r + beta * combined_s);
    let actual_at_z = horner_eval::<SC::EF, SC::EF, SC::EF>(&proof.bridge_coefficients, z);
    if actual_at_z != expected_at_z {
        return Err(MaskPcsVerificationError::BridgeEvaluationMismatch {
            expected: expected_at_z, actual: actual_at_z,
        });
    }
    observe_mask_coefficient_claims::<SC, TS>(transcript, &proof.coefficient_claims)
        .map_err(MaskPcsVerificationError::Context)?;

    // This is only the native PCS claim-arrangement adapter: R is the first matrix and
    // S the second. Twenty scalar claims are copied; no Proof, GKR or PCS data is cloned.
    let column_openings = vec![vec![
        proof.coefficient_claims[0].to_vec(), proof.coefficient_claims[1].to_vec(),
    ]];
    let need_rot = column_openings[0].iter().map(|c| vec![vec![false; c.len()]]).collect::<Vec<_>>();
    let mut prism_point = Vec::with_capacity(1 + geometry.n_high);
    prism_point.push(z);
    prism_point.extend_from_slice(&source.point()[geometry.l_skip..]);
    let u = verify_stacked_reduction::<SC, TS>(
        transcript, &proof.stacking, &geometry.layouts, &need_rot,
        geometry.l_skip, geometry.n_stack, &column_openings, &prism_point, &omega_powers,
    ).map_err(MaskPcsVerificationError::Stacking)?;
    if u.len() != geometry.n_stack + 1 {
        return Err(MaskPcsVerificationError::Shape {
            section: "native stacked point", expected: geometry.n_stack + 1, actual: u.len(),
        });
    }
    let u_cube: Vec<_> = u[0].exp_powers_of_2().take(geometry.l_skip)
        .chain(u[1..].iter().copied()).collect();
    verify_whir::<SC, TS>(
        transcript, config, &proof.whir, &proof.stacking.stacking_openings, &roots, &u_cube,
    ).map_err(MaskPcsVerificationError::Whir)?;
    Ok(MaskPcsOpeningsChecked { source })
}

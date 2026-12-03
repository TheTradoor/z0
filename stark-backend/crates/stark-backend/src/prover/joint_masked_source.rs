//! Isolated actual-native joint producer, stopping at pending hidden arithmetic/openings.
//!
//! Ordinary primitive commitments are not hiding. No raw source column openings or PCS
//! proof are emitted; raw E and Cb remain private. This is not a verifier, acceptance token,
//! privacy/ZK/PQ128 theorem or a default protocol path. Available only with test-utils.

use p3_field::{Field, PrimeCharacteristicRing};

use crate::{
    proof::{GkrProof, TraceVData},
    prover::{
        joint_source_corrections::{
            JointCorrectionError, JointMaskEtaPhase, JointSourceTerminalWitness,
            PreparedJointMaskInputs, observe_joint_mask_frame,
        },
        logup_zerocheck::{
            continue_joint_source_masked_batch, prepare_original_logup_source,
            LogupZerocheckCpu,
        },
        masked_source::{derive_masked_source_context, masked_source_geometry},
        masked_terminal::{
            prove_joint_terminal_with_point, MaskedTerminalContext, MaskedTerminalError,
        },
        stacked_pcs::StackedPcsData,
        CpuColMajorBackend, DeviceMultiStarkProvingKey, MatrixDimensions, ProvingContext,
        ReferenceDevice, TraceCommitter,
    },
    FiatShamirTranscript, StarkProtocolConfig,
};

#[derive(Debug, thiserror::Error)]
pub enum JointSourceProverError {
    #[error("invalid experimental joint source context: {0}")]
    InvalidContext(&'static str),
    #[error("experimental joint mode refuses native eta[4]=1; no resampling is performed")]
    SingularSourcePoint,
    #[error("experimental joint mode refuses native source r0 in D16; no resampling is performed")]
    NativePrismNode,
    #[error("experimental joint source allocation failed")]
    AllocationFailed,
    #[error("joint primitive mask construction failed: {0}")]
    Masks(#[from] JointCorrectionError),
    #[error("native source geometry failed")]
    Context,
    #[error("native source preparation failed")]
    Source,
    #[error("native masked terminal failed")]
    Terminal,
    #[error("native trace commitment failed")]
    Native,
    #[error("joint arithmetic recurrence mismatch: {0}")]
    Recurrence(&'static str),
}

// New-path errors deliberately discard raw scalar-bearing native error payloads.
impl<EF: Field> From<MaskedTerminalError<EF>> for JointSourceProverError {
    fn from(_: MaskedTerminalError<EF>) -> Self { Self::Terminal }
}
impl From<crate::prover::LogupZerocheckError> for JointSourceProverError {
    fn from(_: crate::prover::LogupZerocheckError) -> Self { Self::Source }
}

/// Pure selected-domain data precheck, not source/proof authentication. The real driver
/// calls this before its existing native head-zero inverse. This explicit experimental
/// completeness limitation leaves the old producer and challenge sampling unchanged.
pub fn validate_joint_source_point<EF: Field>(eta: &[EF]) -> Result<(), JointSourceProverError> {
    if eta.len() != 9 {
        return Err(JointSourceProverError::InvalidContext("joint native eta must have nine coordinates"));
    }
    if eta[4] == EF::ONE { return Err(JointSourceProverError::SingularSourcePoint); }
    Ok(())
}

/// Pure data precheck for the existing native PLE fold's public divisors. Zero is allowed.
/// Called immediately after the actual joint source r0 sample; no resampling or proof claim.
pub fn validate_joint_prism_point<EF: Field>(r0: EF) -> Result<(), JointSourceProverError> {
    if r0.exp_u64(16) == EF::ONE { return Err(JointSourceProverError::NativePrismNode); }
    Ok(())
}

#[derive(Debug)]
pub struct JointTerminalReductionProof<SC: StarkProtocolConfig> {
    pub gkr: GkrProof<SC>,
    pub round_evals: Vec<[SC::EF; 4]>,
    /// Pbar,Qbar,R,S,Cq. No raw P/Q, U/V or Zq opening fields.
    pub terminal_values: [SC::EF; 5],
}

#[derive(Debug)]
pub struct JointNativeBatchMessages<SC: StarkProtocolConfig> {
    pub numerator_term_per_air: Vec<SC::EF>,
    pub denominator_term_per_air: Vec<SC::EF>,
    pub univariate_round_coeffs: Vec<SC::EF>,
    pub boolean_round_evals: [SC::EF; 4],
}

#[derive(Debug)]
pub struct JointSourceMessages<SC: StarkProtocolConfig> {
    pub common_main_commit: SC::Digest,
    pub trace_vdata: Vec<Option<TraceVData<SC>>>,
    pub public_values: Vec<Vec<SC::F>>,
    pub primitive_roots: [SC::Digest; 6],
    pub source_logup_pow_witness: SC::F,
    pub terminal: JointTerminalReductionProof<SC>,
    pub native_batch: JointNativeBatchMessages<SC>,
}

/// Required joint equations only. No finish, supplied verdict or proof acceptance method.
#[must_use = "Joint source/mask/zero-sum and primitive opening authentication remain pending."]
pub struct PendingJointCorrectionRelation<SC: StarkProtocolConfig> {
    context: MaskedTerminalContext<SC>,
    roots: [SC::Digest; 6],
    xi: Vec<SC::EF>,
    eta: Vec<SC::EF>,
    alpha: SC::EF,
    lambda: SC::EF,
    mu: SC::EF,
    batch_point: Vec<SC::EF>,
    quartic_claim: SC::EF,
    native_claim: SC::EF,
}

impl<SC: StarkProtocolConfig> PendingJointCorrectionRelation<SC> {
    pub fn context(&self) -> &MaskedTerminalContext<SC> { &self.context }
    pub fn primitive_roots(&self) -> [SC::Digest; 6] { self.roots }
    pub fn xi(&self) -> &[SC::EF] { &self.xi }
    pub fn eta(&self) -> &[SC::EF] { &self.eta }
    pub fn alpha(&self) -> SC::EF { self.alpha }
    pub fn lambda(&self) -> SC::EF { self.lambda }
    pub fn mu(&self) -> SC::EF { self.mu }
    pub fn batch_point(&self) -> &[SC::EF] { &self.batch_point }
    /// Already-public combined recurrence values, never raw E or private Cb.
    pub fn quartic_claim(&self) -> SC::EF { self.quartic_claim }
    pub fn native_claim(&self) -> SC::EF { self.native_claim }
}

// No Debug/Clone/serialization/getters: all original traces, native state, Cb and PCS stay private.
#[allow(dead_code)]
struct JointCorrectionWitness<'a, SC: StarkProtocolConfig> {
    ctx: ProvingContext<CpuColMajorBackend<SC>>,
    common_main_pcs: StackedPcsData<SC::F, SC::Digest>,
    prover: LogupZerocheckCpu<'a, SC>,
    masks: JointMaskEtaPhase<SC>,
    source_terminal: JointSourceTerminalWitness<SC>,
}

#[must_use = "Only pending joint equations were produced; no proof has been accepted."]
pub struct JointMaskedSourceOutput<'a, SC: StarkProtocolConfig> {
    pub messages: JointSourceMessages<SC>,
    pub pending: PendingJointCorrectionRelation<SC>,
    _private_witness: JointCorrectionWitness<'a, SC>,
}

pub(crate) struct JointNativeBatchOutput<'a, SC: StarkProtocolConfig> {
    pub messages: JointNativeBatchMessages<SC>,
    pub point: Vec<SC::EF>,
    pub lambda: SC::EF,
    pub mu: SC::EF,
    pub combined_claim: SC::EF,
    pub prover: LogupZerocheckCpu<'a, SC>,
    pub masks: JointMaskEtaPhase<SC>,
    pub source_terminal: JointSourceTerminalWitness<SC>,
}

fn fields<EF: Field>(length: usize) -> Result<Vec<EF>, JointSourceProverError> {
    let mut values = Vec::new();
    values.try_reserve_exact(length).map_err(|_| JointSourceProverError::AllocationFailed)?;
    Ok(values)
}

/// Actual original trace preamble and native computations, followed ONLY by pending
/// joint messages. No original raw source-column observe loop or opening prover is called.
pub fn prove_joint_masked_source<'a, SC, TS>(
    device: &ReferenceDevice<SC>,
    transcript: &mut TS,
    mpk: &'a DeviceMultiStarkProvingKey<CpuColMajorBackend<SC>>,
    unsorted_ctx: ProvingContext<CpuColMajorBackend<SC>>,
    inputs: PreparedJointMaskInputs<SC>,
) -> Result<JointMaskedSourceOutput<'a, SC>, JointSourceProverError>
where
    SC: StarkProtocolConfig,
    SC::F: Ord,
    SC::EF: Ord,
    TS: FiatShamirTranscript<SC>,
{
    if cfg!(feature = "hiding-merkle") {
        return Err(JointSourceProverError::InvalidContext("joint source selects ordinary unsalted mode only"));
    }
    inputs.validate_native_backings(mpk, &unsorted_ctx).map_err(JointSourceProverError::Masks)?;
    let ctx = unsorted_ctx.into_sorted();
    inputs.validate_native_context(mpk, &ctx).map_err(JointSourceProverError::Masks)?;
    if ctx.per_trace.is_empty() || device.params() != &mpk.params {
        return Err(JointSourceProverError::InvalidContext("empty source or config/key mismatch"));
    }
    let mut trace_vdata = vec![None; mpk.per_air.len()];
    let mut public_values = vec![Vec::new(); mpk.per_air.len()];
    for (air_id, trace) in &ctx.per_trace {
        let pk = mpk.per_air.get(*air_id).ok_or(JointSourceProverError::InvalidContext("AIR id outside key"))?;
        let h = trace.common_main.height();
        if trace_vdata[*air_id].is_some() || !h.is_power_of_two()
            || trace.common_main.width() != pk.vk.params.width.common_main
            || trace.public_values.len() != pk.vk.params.num_public_values
            || trace.cached_mains.len() != pk.vk.num_cached_mains()
        { return Err(JointSourceProverError::InvalidContext("source trace/public/cache shape")); }
        for (cached, &width) in trace.cached_mains.iter().zip(&pk.vk.params.width.cached_mains) {
            if cached.trace.height() != h || cached.trace.width() != width {
                return Err(JointSourceProverError::InvalidContext("cached trace shape"));
            }
        }
        trace_vdata[*air_id] = Some(TraceVData {
            log_height: h.trailing_zeros() as usize,
            cached_commitments: trace.cached_mains.iter().map(|c| c.commitment).collect(),
        });
        public_values[*air_id] = trace.public_values.clone();
    }
    let per_air: Vec<_> = mpk.per_air.iter().map(|pk| &pk.vk).collect();
    let geometry = masked_source_geometry::<SC>(&mpk.params, &per_air, &trace_vdata, 512)
        .map_err(|_| JointSourceProverError::Context)?;
    if geometry.leaf_count != 512 || geometry.n_logup != 5 {
        return Err(JointSourceProverError::InvalidContext("joint source selects N512/n_logup5"));
    }
    let roots = inputs.roots();
    // Original trace preamble, then the NEW role frame before genuine LogUp alpha/beta.
    transcript.observe_commit(mpk.vk_pre_hash);
    let traces: Vec<_> = ctx.common_main_traces().map(|(_, t)| t).collect();
    let (common_main_commit, common_main_pcs) = device.commit(&traces).map_err(|_| JointSourceProverError::Native)?;
    drop(traces);
    transcript.observe_commit(common_main_commit);
    for (air_id, pk) in mpk.per_air.iter().enumerate() {
        if !pk.vk.is_required { transcript.observe(SC::F::from_bool(trace_vdata[air_id].is_some())); }
        if let Some(data) = &trace_vdata[air_id] {
            if let Some(pre) = &pk.preprocessed_data { transcript.observe_commit(pre.commitment); }
            else { transcript.observe(SC::F::from_usize(data.log_height)); }
            for &root in &data.cached_commitments { transcript.observe_commit(root); }
        }
        for &value in &public_values[air_id] { transcript.observe(value); }
    }
    observe_joint_mask_frame::<SC, TS>(transcript, &inputs);
    let mut source = prepare_original_logup_source::<SC, TS>(transcript, mpk, &ctx)
        .map_err(|_| JointSourceProverError::Source)?;
    if source.input_evals.len() != 512 || source.prover.n_logup != 5 {
        return Err(JointSourceProverError::InvalidContext("actual native source geometry"));
    }
    let source_logup_pow_witness = source.logup_pow_witness;
    let context = derive_masked_source_context::<SC>(device.config(), mpk.vk_pre_hash, &per_air,
        common_main_commit, &trace_vdata, &public_values, source.alpha_logup, source.beta_logup,
        [roots[0], roots[1]], 512).map_err(|_| JointSourceProverError::Context)?;
    let mut p = fields::<SC::EF>(512)?;
    let mut q = fields::<SC::EF>(512)?;
    for f in &source.input_evals { p.push(f.p); q.push(f.q); }
    source.input_evals = Vec::new();
    let (terminal, phase, quartic_claim) = prove_joint_terminal_with_point::<SC, TS>(
        transcript, &context, [&p, &q], inputs,
    )?;
    drop(p);
    drop(q);
    let xi = phase.xi().to_vec();
    let eta = phase.eta().to_vec();
    let alpha = phase.alpha();
    let batch = continue_joint_source_masked_batch::<SC, TS>(transcript, &ctx, source, phase)?;
    let pending = PendingJointCorrectionRelation {
        context, roots, xi, eta, alpha, lambda: batch.lambda, mu: batch.mu,
        batch_point: batch.point, quartic_claim, native_claim: batch.combined_claim,
    };
    Ok(JointMaskedSourceOutput {
        messages: JointSourceMessages { common_main_commit, trace_vdata, public_values,
            primitive_roots: roots, source_logup_pow_witness, terminal, native_batch: batch.messages },
        pending,
        _private_witness: JointCorrectionWitness { ctx, common_main_pcs, prover: batch.prover,
            masks: batch.masks, source_terminal: batch.source_terminal },
    })
}

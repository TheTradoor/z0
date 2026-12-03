//! Experimental native authentication of the ORIGINAL P/Q source behind masked-terminal data.
//!
//! This producer derives the fractions from the actual original CS/context and its once-sampled
//! LogUp alpha/beta, runs the real masked GKR/quartic stage, then the ORIGINAL batch continuation
//! at eta and genuine original stacking/WHIR proving. It accepts no supplied P/Q table or source
//! verdict. R/S roots are public commitment messages, not authenticated masks or private mode.
//!
//! The separate verifier must compare the independently expected key/public statement/trace
//! shape, derive the same source identities, consume original batch/PCS, and return ONLY pending
//! R/S openings. Native source authentication alone does not establish the whole LogUp relation,
//! same-private-witness/joint hiding, ordinary-sumcheck ZK, PQ128, or payment acceptance.
//!
//! New Rust-only proof type: no legacy codec or production acceptance path is changed. Legacy
//! proving still uses its original source preparation/GKR/continuation ordering. Reference CPU
//! only; caller leaf limits and checked geometry do not certify full prover RAM/time admission.

use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};

use crate::{
    calculate_n_logup,
    hasher::MerkleHasher,
    keygen::types::StarkVerifyingKey,
    proof::{Proof, TraceVData},
    prover::{
        logup_zerocheck::{
            continue_original_logup_source, prepare_original_logup_source,
        },
        masked_terminal::{
            prove_masked_terminal_with_point, MaskedTerminalContext, MaskedTerminalError,
            MaskedTerminalReductionProof, MaskedTerminalTables,
        },
        CpuColMajorBackend, DeviceMultiStarkProvingKey, MatrixDimensions, OpeningProver,
        ReferenceDevice, RefProverError, ProvingContext, TraceCommitter,
    },
    FiatShamirTranscript, StarkProtocolConfig, SystemParams,
};

/// Only one owned GKR/proof body. Its GKR reserved witness is zero for the isolated stage;
/// the genuine original-source PoW witness is carried separately and consumed before alpha/beta.
#[derive(Debug)]
pub struct MaskedSourceProof<SC: StarkProtocolConfig> {
    pub base: Proof<SC>,
    pub source_logup_pow_witness: SC::F,
    pub terminal_round_evals: Vec<[SC::EF; 4]>,
    pub terminal_evals: [SC::EF; 4],
    /// Public Scale(R), Offset(S) commitment messages; authenticating their openings is pending.
    pub mask_roots: [SC::Digest; 2],
}

/// Already-computed original mask-opening requests from the actual source producer.
/// This is prover metadata, not verifier authority. No public constructor, replay, or new eta.
#[must_use = "Retain the original mask requests together with the same pre-GKR PCS data."]
#[derive(Debug)]
pub struct MaskOpeningProverRequests<SC: StarkProtocolConfig> {
    params: SystemParams,
    context: MaskedTerminalContext<SC>,
    point: Vec<SC::EF>,
    values: [SC::EF; 2],
}

impl<SC: StarkProtocolConfig> MaskOpeningProverRequests<SC> {
    pub fn params(&self) -> &SystemParams { &self.params }
    pub fn context(&self) -> &MaskedTerminalContext<SC> { &self.context }
    pub fn point(&self) -> &[SC::EF] { &self.point }
    pub fn values(&self) -> [SC::EF; 2] { self.values }
}

#[derive(Debug, thiserror::Error)]
pub enum MaskedSourceContextError<EF: Field> {
    #[error("invalid native source context: {0}")]
    InvalidShape(&'static str),
    #[error("native source geometry/metadata dimensions overflow")]
    DimensionOverflow,
    #[error("experimental masked-source mode requires actual nonempty interactions")]
    NoInteractions,
    #[error("native source metadata storage reservation failed")]
    AllocationFailed,
    #[error("masked terminal profile rejected: {0}")]
    Terminal(MaskedTerminalError<EF>),
}

#[derive(Debug, thiserror::Error)]
pub enum MaskedSourceProverError<EF: Field> {
    #[error("invalid native proving context: {0}")]
    InvalidContext(&'static str),
    #[error("native source context rejected: {0}")]
    Context(MaskedSourceContextError<EF>),
    #[error("original native source/batch proving rejected: {0}")]
    Source(crate::prover::LogupZerocheckError),
    #[error("masked GKR/quartic proving rejected: {0}")]
    Terminal(MaskedTerminalError<EF>),
    #[error("original native commitment/PCS proving rejected: {0}")]
    Native(RefProverError),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct MaskedSourceGeometry {
    pub total_interactions: u64,
    pub n_logup: usize,
    pub rounds: usize,
    pub leaf_count: usize,
}

fn usize_u64<EF: Field>(value: usize) -> Result<u64, MaskedSourceContextError<EF>> {
    u64::try_from(value).map_err(|_| MaskedSourceContextError::DimensionOverflow)
}

fn u64_pow2<EF: Field>(height: usize) -> Result<u64, MaskedSourceContextError<EF>> {
    u32::try_from(height).ok().and_then(|height| 1u64.checked_shl(height))
        .ok_or(MaskedSourceContextError::DimensionOverflow)
}

/// Geometry follows the original lifted-interaction count and strict bit-length convention.
/// Per-AIR references borrow either device PK verifying data or the independently expected VK.
pub(crate) fn masked_source_geometry<SC: StarkProtocolConfig>(
    params: &SystemParams,
    per_air: &[&StarkVerifyingKey<SC::F, SC::Digest>],
    trace_vdata: &[Option<TraceVData<SC>>],
    max_leaves: usize,
) -> Result<MaskedSourceGeometry, MaskedSourceContextError<SC::EF>> {
    if per_air.len() != trace_vdata.len() || per_air.is_empty() {
        return Err(MaskedSourceContextError::InvalidShape("per-AIR metadata length"));
    }
    let max_height = params.l_skip.checked_add(params.n_stack)
        .ok_or(MaskedSourceContextError::DimensionOverflow)?;
    let mut total_interactions = 0u64;
    for (air_id, avk) in per_air.iter().enumerate() {
        if let Some(trace) = &trace_vdata[air_id] {
            if trace.log_height > max_height
                || trace.cached_commitments.len() != avk.num_cached_mains()
            {
                return Err(MaskedSourceContextError::InvalidShape("trace height/cache count"));
            }
            let lifted = u64_pow2::<SC::EF>(trace.log_height.max(params.l_skip))?;
            let count = usize_u64::<SC::EF>(avk.num_interactions())?
                .checked_mul(lifted).ok_or(MaskedSourceContextError::DimensionOverflow)?;
            total_interactions = total_interactions.checked_add(count)
                .ok_or(MaskedSourceContextError::DimensionOverflow)?;
        } else if avk.is_required {
            return Err(MaskedSourceContextError::InvalidShape("required AIR absent"));
        }
    }
    if total_interactions == 0 {
        return Err(MaskedSourceContextError::NoInteractions);
    }
    // Guard the actual original calculate_n_logup implementation, including its total+1 check.
    if total_interactions == u64::MAX
        || (u64::BITS - total_interactions.leading_zeros()) as usize <= params.l_skip
    {
        return Err(MaskedSourceContextError::DimensionOverflow);
    }
    let n_logup = calculate_n_logup(params.l_skip, total_interactions);
    let rounds = params.l_skip.checked_add(n_logup)
        .ok_or(MaskedSourceContextError::DimensionOverflow)?;
    let leaf_count = u32::try_from(rounds).ok().and_then(|rounds| 1usize.checked_shl(rounds))
        .ok_or(MaskedSourceContextError::DimensionOverflow)?;
    if leaf_count > max_leaves {
        return Err(MaskedSourceContextError::Terminal(
            MaskedTerminalError::LeafLimit { actual: leaf_count, maximum: max_leaves },
        ));
    }
    // Match isolated-stage allocation arithmetic before original source input construction.
    for count in [leaf_count.checked_mul(5), leaf_count.checked_mul(4)] {
        let bytes = count.and_then(|count| count.checked_mul(core::mem::size_of::<SC::EF>()))
            .ok_or(MaskedSourceContextError::DimensionOverflow)?;
        if bytes > isize::MAX as usize {
            return Err(MaskedSourceContextError::DimensionOverflow);
        }
    }
    Ok(MaskedSourceGeometry { total_interactions, n_logup, rounds, leaf_count })
}

fn reserve_fields<F: Field, EF: Field>(
    values: &mut Vec<F>,
    additional: usize,
) -> Result<(), MaskedSourceContextError<EF>> {
    values.try_reserve(additional).map_err(|_| MaskedSourceContextError::AllocationFailed)
}

fn metadata_word<F: Field, EF: Field>(
    values: &mut Vec<F>,
    value: usize,
) -> Result<(), MaskedSourceContextError<EF>> {
    let value = usize_u64::<EF>(value)?;
    reserve_fields::<F, EF>(values, 64)?;
    for bit in 0..64 {
        values.push(F::from_bool(value & (1u64 << bit) != 0));
    }
    Ok(())
}

fn metadata_u64<F: Field, EF: Field>(
    values: &mut Vec<F>,
    value: u64,
) -> Result<(), MaskedSourceContextError<EF>> {
    reserve_fields::<F, EF>(values, 64)?;
    for bit in 0..64 {
        values.push(F::from_bool(value & (1u64 << bit) != 0));
    }
    Ok(())
}

fn metadata_tag<F: Field, EF: Field>(
    tag: &[u8],
) -> Result<Vec<F>, MaskedSourceContextError<EF>> {
    let mut values = Vec::new();
    metadata_word::<F, EF>(&mut values, tag.len())?;
    let count = tag.len().checked_mul(8).ok_or(MaskedSourceContextError::DimensionOverflow)?;
    reserve_fields::<F, EF>(&mut values, count)?;
    for &byte in tag {
        for bit in 0..8 {
            values.push(F::from_bool(byte & (1 << bit) != 0));
        }
    }
    Ok(values)
}

fn finish_metadata<SC: StarkProtocolConfig>(
    config: &SC,
    mut values: Vec<SC::F>,
) -> Result<SC::Digest, MaskedSourceContextError<SC::EF>> {
    // Explicit ending marker, including for the existing padding-free native leaf hash.
    reserve_fields::<SC::F, SC::EF>(&mut values, 1)?;
    values.push(SC::F::ONE);
    Ok(config.hasher().hash_slice(&values))
}

/// Derive ALL source/outer/layout identities from the actual expected key and native source
/// messages/challenges. Mask roots are only public commitments; no P/Q roots or source verdict.
/// Complete key-order counts frame metadata; original expected preprocessed roots are used.
#[allow(clippy::too_many_arguments)]
pub(crate) fn derive_masked_source_context<SC: StarkProtocolConfig>(
    config: &SC,
    vk_pre_hash: SC::Digest,
    per_air: &[&StarkVerifyingKey<SC::F, SC::Digest>],
    common_main_commit: SC::Digest,
    trace_vdata: &[Option<TraceVData<SC>>],
    public_values: &[Vec<SC::F>],
    alpha_logup: SC::EF,
    beta_logup: SC::EF,
    mask_roots: [SC::Digest; 2],
    max_leaves: usize,
) -> Result<MaskedTerminalContext<SC>, MaskedSourceContextError<SC::EF>> {
    let params = config.params();
    let geometry = masked_source_geometry::<SC>(params, per_air, trace_vdata, max_leaves)?;
    if public_values.len() != per_air.len() {
        return Err(MaskedSourceContextError::InvalidShape("public-value AIR count"));
    }
    for (air_id, avk) in per_air.iter().enumerate() {
        let count = if trace_vdata[air_id].is_some() { avk.params.num_public_values } else { 0 };
        if public_values[air_id].len() != count {
            return Err(MaskedSourceContextError::InvalidShape("public-value arity"));
        }
    }
    let mut metadata = metadata_tag::<SC::F, SC::EF>(b"z0/native-masked-source/preamble/v1")?;
    metadata_word::<SC::F, SC::EF>(&mut metadata, per_air.len())?;
    for (air_id, avk) in per_air.iter().enumerate() {
        metadata_word::<SC::F, SC::EF>(&mut metadata, air_id)?;
        metadata_word::<SC::F, SC::EF>(&mut metadata, usize::from(avk.is_required))?;
        metadata_word::<SC::F, SC::EF>(&mut metadata, usize::from(avk.preprocessed_data.is_some()))?;
        metadata_word::<SC::F, SC::EF>(&mut metadata, usize::from(trace_vdata[air_id].is_some()))?;
        if let Some(trace) = &trace_vdata[air_id] {
            metadata_word::<SC::F, SC::EF>(&mut metadata, trace.log_height)?;
            metadata_word::<SC::F, SC::EF>(&mut metadata, trace.cached_commitments.len())?;
        }
        metadata_word::<SC::F, SC::EF>(&mut metadata, public_values[air_id].len())?;
        reserve_fields::<SC::F, SC::EF>(&mut metadata, public_values[air_id].len())?;
        metadata.extend_from_slice(&public_values[air_id]);
    }
    let mut outer_context = config.hasher().compress(
        vk_pre_hash, finish_metadata::<SC>(config, metadata)?,
    );
    outer_context = config.hasher().compress(outer_context, common_main_commit);
    for (air_id, avk) in per_air.iter().enumerate() {
        if let Some(trace) = &trace_vdata[air_id] {
            if let Some(preprocessed) = &avk.preprocessed_data {
                outer_context = config.hasher().compress(outer_context, preprocessed.commit);
            }
            for &commitment in &trace.cached_commitments {
                outer_context = config.hasher().compress(outer_context, commitment);
            }
        }
    }
    let mut source = metadata_tag::<SC::F, SC::EF>(b"z0/native-masked-source/interactions/v1")?;
    metadata_word::<SC::F, SC::EF>(
        &mut source, <SC::EF as BasedVectorSpace<SC::F>>::DIMENSION,
    )?;
    for value in [alpha_logup, beta_logup] {
        let coefficients = value.as_basis_coefficients_slice();
        metadata_word::<SC::F, SC::EF>(&mut source, coefficients.len())?;
        reserve_fields::<SC::F, SC::EF>(&mut source, coefficients.len())?;
        source.extend_from_slice(coefficients);
    }
    let source_binding_id = config.hasher().compress(
        outer_context, finish_metadata::<SC>(config, source)?,
    );
    let mut layout = metadata_tag::<SC::F, SC::EF>(b"z0/native-masked-source/layout/v1")?;
    for value in [
        params.l_skip, params.n_stack, params.w_stack, geometry.n_logup,
        geometry.rounds, geometry.leaf_count, per_air.len(),
        <SC::EF as BasedVectorSpace<SC::F>>::DIMENSION,
    ] {
        metadata_word::<SC::F, SC::EF>(&mut layout, value)?;
    }
    metadata_u64::<SC::F, SC::EF>(&mut layout, geometry.total_interactions)?;
    // Full key-order IDs/heights determine the original stable height-descending, AIR-ID tie
    // order. Interaction counts/lifts determine the exact original stacking and normalization.
    for (air_id, avk) in per_air.iter().enumerate() {
        metadata_word::<SC::F, SC::EF>(&mut layout, air_id)?;
        metadata_word::<SC::F, SC::EF>(&mut layout, avk.num_interactions())?;
        metadata_word::<SC::F, SC::EF>(&mut layout, usize::from(trace_vdata[air_id].is_some()))?;
        if let Some(trace) = &trace_vdata[air_id] {
            metadata_word::<SC::F, SC::EF>(&mut layout, trace.log_height)?;
            metadata_word::<SC::F, SC::EF>(&mut layout, trace.log_height.max(params.l_skip))?;
        }
    }
    let layout_id = config.hasher().compress(
        vk_pre_hash, finish_metadata::<SC>(config, layout)?,
    );
    MaskedTerminalContext::new(
        geometry.leaf_count, max_leaves, source_binding_id,
        outer_context, layout_id, mask_roots,
    ).map_err(MaskedSourceContextError::Terminal)
}

fn source_buffer<EF: Field>(count: usize) -> Result<Vec<EF>, MaskedSourceProverError<EF>> {
    let bytes = count.checked_mul(core::mem::size_of::<EF>())
        .ok_or(MaskedSourceProverError::InvalidContext("source buffer size overflow"))?;
    if bytes > isize::MAX as usize {
        return Err(MaskedSourceProverError::InvalidContext("source buffer allocation bounds"));
    }
    let mut values = Vec::new();
    values.try_reserve_exact(count).map_err(|_| {
        MaskedSourceProverError::Context(MaskedSourceContextError::AllocationFailed)
    })?;
    Ok(values)
}

/// Real reference-CPU source producer. R/S and their public commitments are supplied; original
/// P/Q can ONLY come from the native expected-CS/trace evaluation below. No source callback,
/// detached P/Q commitment, GKR/proof/PCS clone or transcript replay is used.
#[allow(clippy::too_many_arguments)]
pub fn prove_masked_source<SC, TS>(
    device: &ReferenceDevice<SC>,
    transcript: &mut TS,
    mpk: &DeviceMultiStarkProvingKey<CpuColMajorBackend<SC>>,
    unsorted_ctx: ProvingContext<CpuColMajorBackend<SC>>,
    r: &[SC::EF],
    s: &[SC::EF],
    mask_roots: [SC::Digest; 2],
    max_leaves: usize,
) -> Result<MaskedSourceProof<SC>, MaskedSourceProverError<SC::EF>>
where
    SC: StarkProtocolConfig,
    SC::F: Ord,
    SC::EF: Ord,
    TS: FiatShamirTranscript<SC>,
{
    prove_masked_source_with_mask_requests(
        device, transcript, mpk, unsorted_ctx, r, s, mask_roots, max_leaves,
    ).map(|(proof, _requests)| proof)
}

/// Same genuine source producer, returning its original eta/context/claims by move. Only the
/// bounded eta-coordinate copy feeds native batch continuation; no transcript/proof/PCS clone.
#[allow(clippy::too_many_arguments)]
pub fn prove_masked_source_with_mask_requests<SC, TS>(
    device: &ReferenceDevice<SC>,
    transcript: &mut TS,
    mpk: &DeviceMultiStarkProvingKey<CpuColMajorBackend<SC>>,
    unsorted_ctx: ProvingContext<CpuColMajorBackend<SC>>,
    r: &[SC::EF],
    s: &[SC::EF],
    mask_roots: [SC::Digest; 2],
    max_leaves: usize,
) -> Result<(MaskedSourceProof<SC>, MaskOpeningProverRequests<SC>), MaskedSourceProverError<SC::EF>>
where
    SC: StarkProtocolConfig,
    SC::F: Ord,
    SC::EF: Ord,
    TS: FiatShamirTranscript<SC>,
{
    if device.params() != &mpk.params {
        return Err(MaskedSourceProverError::InvalidContext("config/key parameters differ"));
    }
    let ctx = unsorted_ctx.into_sorted();
    if ctx.per_trace.is_empty() || mpk.per_air.is_empty() {
        return Err(MaskedSourceProverError::InvalidContext("empty source traces or key"));
    }
    let mut trace_vdata: Vec<Option<TraceVData<SC>>> = vec![None; mpk.per_air.len()];
    let mut public_values = vec![Vec::new(); mpk.per_air.len()];
    for (air_id, trace) in &ctx.per_trace {
        let Some(pk) = mpk.per_air.get(*air_id) else {
            return Err(MaskedSourceProverError::InvalidContext("AIR id outside expected key"));
        };
        if trace_vdata[*air_id].is_some() {
            return Err(MaskedSourceProverError::InvalidContext("duplicate AIR id"));
        }
        let height = trace.common_main.height();
        if !height.is_power_of_two()
            || trace.common_main.width() != pk.vk.params.width.common_main
            || trace.public_values.len() != pk.vk.params.num_public_values
            || trace.cached_mains.len() != pk.vk.num_cached_mains()
        {
            return Err(MaskedSourceProverError::InvalidContext("source trace/public/cache shape"));
        }
        for (cached, &width) in trace.cached_mains.iter().zip(&pk.vk.params.width.cached_mains) {
            if cached.trace.height() != height || cached.trace.width() != width {
                return Err(MaskedSourceProverError::InvalidContext("cached source trace shape"));
            }
        }
        trace_vdata[*air_id] = Some(TraceVData {
            log_height: height.trailing_zeros() as usize,
            cached_commitments: trace.cached_mains.iter().map(|cached| cached.commitment).collect(),
        });
        public_values[*air_id] = trace.public_values.clone();
    }
    let per_air: Vec<_> = mpk.per_air.iter().map(|pk| &pk.vk).collect();
    let geometry = masked_source_geometry::<SC>(
        &mpk.params, &per_air, &trace_vdata, max_leaves,
    ).map_err(MaskedSourceProverError::Context)?;
    if r.len() != geometry.leaf_count || s.len() != geometry.leaf_count {
        return Err(MaskedSourceProverError::InvalidContext("mask R/S leaf arity"));
    }
    let mut offset_sum = SC::EF::ZERO;
    for (index, &scale) in r.iter().enumerate() {
        if scale == SC::EF::ZERO {
            return Err(MaskedSourceProverError::Terminal(MaskedTerminalError::ZeroScale { index }));
        }
        offset_sum += s[index];
    }
    if offset_sum != SC::EF::ZERO {
        return Err(MaskedSourceProverError::Terminal(MaskedTerminalError::NonZeroOffsetSum));
    }

    // EXACT original preamble ordering, with genuine native trace commitment construction.
    transcript.observe_commit(mpk.vk_pre_hash);
    let traces: Vec<_> = ctx.common_main_traces().map(|(_, trace)| trace).collect();
    #[cfg(feature = "hiding-merkle")]
    let (common_main_commit, common_main_pcs_data) = device.commit_hiding(&traces)
        .map_err(MaskedSourceProverError::Native)?;
    #[cfg(not(feature = "hiding-merkle"))]
    let (common_main_commit, common_main_pcs_data) = device.commit(&traces)
        .map_err(MaskedSourceProverError::Native)?;
    drop(traces);
    transcript.observe_commit(common_main_commit);
    for (air_id, pk) in mpk.per_air.iter().enumerate() {
        let vdata = &trace_vdata[air_id];
        if !pk.vk.is_required {
            transcript.observe(SC::F::from_bool(vdata.is_some()));
        }
        if let Some(vdata) = vdata {
            if let Some(data) = &pk.preprocessed_data {
                transcript.observe_commit(data.commitment);
            } else {
                transcript.observe(SC::F::from_usize(vdata.log_height));
            }
            for &commitment in &vdata.cached_commitments {
                transcript.observe_commit(commitment);
            }
        }
        for &value in &public_values[air_id] {
            transcript.observe(value);
        }
    }
    let mut source = prepare_original_logup_source::<SC, TS>(transcript, mpk, &ctx)
        .map_err(MaskedSourceProverError::Source)?;
    if source.input_evals.len() != geometry.leaf_count
        || source.prover.n_logup != geometry.n_logup
    {
        return Err(MaskedSourceProverError::InvalidContext("original native input geometry mismatch"));
    }
    let source_logup_pow_witness = source.logup_pow_witness;
    let context = derive_masked_source_context::<SC>(
        device.config(), mpk.vk_pre_hash, &per_air, common_main_commit,
        &trace_vdata, &public_values, source.alpha_logup, source.beta_logup,
        mask_roots, max_leaves,
    ).map_err(MaskedSourceProverError::Context)?;
    // Adapter from the ACTUAL native AoS fractions to the reviewed terminal slice interface.
    // No caller-supplied P/Q is accepted. Drop the original 2N-field AoS before the masked GKR.
    let mut p = source_buffer::<SC::EF>(geometry.leaf_count)?;
    let mut q = source_buffer::<SC::EF>(geometry.leaf_count)?;
    for fraction in &source.input_evals {
        p.push(fraction.p);
        q.push(fraction.q);
    }
    source.input_evals = Vec::new();
    let (stage, eta) = prove_masked_terminal_with_point::<SC, TS>(
        transcript, &context, MaskedTerminalTables { p: &p, q: &q, r, s },
    ).map_err(MaskedSourceProverError::Terminal)?;
    drop(p);
    drop(q);
    let MaskedTerminalReductionProof { gkr, round_evals, terminal_evals } = stage;
    let (batch_constraint_proof, opening_point) = continue_original_logup_source::<SC, TS>(
        transcript, &ctx, source, eta.to_vec(), None,
    ).map_err(MaskedSourceProverError::Source)?;
    // Consume the real original ctx/common PCS in the existing native stacking/WHIR producer.
    let (stacking_proof, whir_proof) = device.prove_openings(
        transcript, mpk, ctx, common_main_pcs_data, opening_point,
    ).map_err(MaskedSourceProverError::Native)?;
    Ok((MaskedSourceProof {
        base: Proof {
            common_main_commit, trace_vdata, public_values,
            gkr_proof: gkr, batch_constraint_proof, stacking_proof, whir_proof,
            #[cfg(feature = "zk")]
            zk: crate::zk::protocol::ZkProofData::empty_for_experimental(),
        },
        source_logup_pow_witness,
        terminal_round_evals: round_evals,
        terminal_evals,
        mask_roots,
    }, MaskOpeningProverRequests {
        params: device.params().clone(),
        context,
        point: eta,
        values: [terminal_evals[2], terminal_evals[3]],
    }))
}

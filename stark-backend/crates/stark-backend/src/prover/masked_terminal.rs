//! Experimental native GKR plus quartic terminal reduction. ORDINARY SUMCHECK IS NOT ZK.
//!
//! This isolated module has no production caller, old-proof codec, or accepting payment path.
//! It returns only pending source-derivation and mask-opening obligations. A constructor storing
//! caller-supplied trusted identities does not authenticate those identities or their sources.
//!
//! P and Q are the ORIGINAL DERIVED INTERACTION MLEs. They are not new committed witness tables.
//! Their pending obligation must eventually enter a genuine factoring/extension of the native
//! `verifier::batch_constraints::verify_zerocheck_and_logup` per-AIR numerator/denominator
//! machinery at eta, retaining the original LogUp challenges, expected key/statement/trace
//! context, layout/lifting semantics, constraint reduction, and real PCS continuation. Merely
//! opening a newly introduced P/Q table would not establish this original-source relation.
//!
//! R and S are mask-oracle MLEs, with S the OFFSET TABLE, not prefix coordinates. Boolean masks
//! satisfy sum(S)=0. Prefix differences are only one honest construction aid. Their expected
//! oracle identities and the trusted source/outer/layout identities are bound before the SAME
//! actual GKR creates xi. GKR-derived Pstar,Qstar,xi are bound before sampling terminal alpha.
//!
//! The terminal polynomial is
//! `eq_xi(y)*(R(y)*(P(y)+S(y)*Q(y))+alpha*R(y)*Q(y))+alpha^2*S(y)`.
//! Individual degree is <=4. Four evaluations at 1..4 plus the inferred value at 0 are used.
//! No division by an equality value, sampled challenge, or terminal evaluation is performed.
//! Only the same bound GKR ROOT denominator is required nonzero; random-point denominators,
//! scales, equality values, and batching challenges may legitimately be zero.
//!
//! After the last eta challenge, both sides bind a fixed terminal-values tag and the claimed
//! P,Q,R,S values before any future opening batching. The final scalar equation is checked,
//! but those peer values remain UNAUTHENTICATED until the genuine original-source derivation
//! and R/S PCS openings are supplied. There is no finish/boolean/callback acceptance API.
//!
//! Ordinary GKR/sumcheck messages expose witness-dependent values. This component does not
//! establish joint hiding, same-private-witness authentication, ZK, PQ128, or a whole-protocol
//! security/resource bound. It reuses existing native helpers and their allocation behavior;
//! explicit local leaf limits and checked storage arithmetic are not a RAM/time certificate.

use p3_field::{Field, PrimeCharacteristicRing};

use crate::{
    poly_common::{eval_eq_mle, interpolate_cubic_at_0123, interpolate_linear_at_01},
    proof::GkrProof,
    prover::{
        error::LogupZerocheckError,
        fractional_sumcheck_gkr::{fractional_sumcheck, Frac},
        poly::evals_eq_hypercube,
        sumcheck::{fold_mle_evals, sumcheck_round_poly_evals},
        ColMajorMatrix,
    },
    verifier::fractional_sumcheck_gkr::{verify_gkr, GkrVerificationError},
    FiatShamirTranscript, StarkProtocolConfig,
};

const CONTEXT_TAG: &[u8] = b"z0/masked-terminal/context/v1";
const BATCH_TAG: &[u8] = b"z0/masked-terminal/quartic/v1";
const TERMINAL_VALUES_TAG: &[u8] = b"z0/masked-terminal/pending-values/v1";

#[derive(Debug, thiserror::Error)]
pub enum MaskedTerminalError<EF: Field> {
    #[error("leaf count must be a power of two >=2 (got {actual})")]
    LeafCount { actual: usize },
    #[error("leaf count {actual} exceeds local limit {maximum}")]
    LeafLimit { actual: usize, maximum: usize },
    #[error("{table} table has {actual} entries, expected {expected}")]
    TableLength { table: &'static str, expected: usize, actual: usize },
    #[error("original denominator is zero at Boolean leaf {index}")]
    ZeroDenominator { index: usize },
    #[error("mask scale is zero at Boolean leaf {index}")]
    ZeroScale { index: usize },
    #[error("offset table does not sum to zero")]
    NonZeroOffsetSum,
    #[error("terminal-reduction storage dimensions overflow")]
    SizeOverflow,
    #[error("terminal-reduction storage reservation failed")]
    AllocationFailed,
    #[error("the field does not have distinct interpolation points 0..4")]
    InterpolationDomain,
    #[error("isolated GKR mode requires reserved logup_pow_witness=0")]
    ReservedPowWitness,
    #[error("isolated GKR mode refuses the same bound root denominator zero")]
    ZeroRootDenominator,
    #[error("{section} has {actual} entries, expected {expected}")]
    ProofShape { section: &'static str, expected: usize, actual: usize },
    #[error("native fractional-sumcheck evaluation point has an unexpected dimension")]
    GkrPointMismatch,
    #[error("terminal scalar equation mismatch: expected {expected}, actual {actual}")]
    TerminalMismatch { expected: EF, actual: EF },
    #[error("native fractional sumcheck rejected: {0}")]
    NativeFractionalSumcheck(LogupZerocheckError),
    #[error("native GKR reduction rejected: {0}")]
    Gkr(GkrVerificationError<EF>),
}

/// Independently expected original context/layout and ONLY the R/S mask-oracle identities.
///
/// The caller must obtain these identities from its intended trusted source/session. This
/// constructor validates local dimensions; it does not authenticate sources or commitments.
/// No P/Q table commitment is required or treated as an original-interaction binding.
#[derive(Clone, Debug)]
pub struct MaskedTerminalContext<SC: StarkProtocolConfig> {
    leaf_count: usize,
    max_leaves: usize,
    rounds: usize,
    source_binding_id: SC::Digest,
    outer_context: SC::Digest,
    layout_id: SC::Digest,
    mask_roots: [SC::Digest; 2],
}

impl<SC: StarkProtocolConfig> MaskedTerminalContext<SC> {
    pub fn new(
        leaf_count: usize,
        max_leaves: usize,
        source_binding_id: SC::Digest,
        outer_context: SC::Digest,
        layout_id: SC::Digest,
        mask_roots: [SC::Digest; 2],
    ) -> Result<Self, MaskedTerminalError<SC::EF>> {
        if leaf_count < 2 || !leaf_count.is_power_of_two() {
            return Err(MaskedTerminalError::LeafCount { actual: leaf_count });
        }
        if leaf_count > max_leaves {
            return Err(MaskedTerminalError::LeafLimit {
                actual: leaf_count, maximum: max_leaves,
            });
        }
        let rounds = leaf_count.trailing_zeros() as usize;
        let tree_count = leaf_count.checked_mul(2).ok_or(MaskedTerminalError::SizeOverflow)?;
        let work_count = leaf_count.checked_mul(5).ok_or(MaskedTerminalError::SizeOverflow)?;
        check_storage::<SC::EF, Frac<SC::EF>>(tree_count)?;
        check_storage::<SC::EF, SC::EF>(work_count)?;
        check_storage::<SC::EF, [SC::EF; 4]>(rounds)?;
        u64::try_from(leaf_count).map_err(|_| MaskedTerminalError::SizeOverflow)?;
        interpolation_domain::<SC::EF>()?;
        Ok(Self {
            leaf_count, max_leaves, rounds, source_binding_id,
            outer_context, layout_id, mask_roots,
        })
    }

    pub fn leaf_count(&self) -> usize { self.leaf_count }
    pub fn max_leaves(&self) -> usize { self.max_leaves }
    pub fn rounds(&self) -> usize { self.rounds }
    pub fn source_binding_id(&self) -> SC::Digest { self.source_binding_id }
    pub fn outer_context(&self) -> SC::Digest { self.outer_context }
    pub fn layout_id(&self) -> SC::Digest { self.layout_id }
    /// Expected identities in Scale(R), Offset(S) order.
    pub fn mask_roots(&self) -> [SC::Digest; 2] { self.mask_roots }
}

/// Borrowed source-derived P/Q and mask R/S tables, in native low-bit Boolean order.
#[derive(Clone, Copy)]
pub struct MaskedTerminalTables<'a, EF: Field> {
    pub p: &'a [EF],
    pub q: &'a [EF],
    pub r: &'a [EF],
    pub s: &'a [EF],
}

/// New experimental reduction data only; not an old proof encoding or authenticated opening.
#[derive(Clone, Debug)]
pub struct MaskedTerminalReductionProof<SC: StarkProtocolConfig> {
    pub gkr: GkrProof<SC>,
    /// Four degree-four polynomial evaluations at 1,2,3,4 for each low-bit round.
    pub round_evals: Vec<[SC::EF; 4]>,
    /// Peer-claimed, still unauthenticated evaluations at eta in P,Q,R,S order.
    pub terminal_evals: [SC::EF; 4],
}

/// Borrowed, unverified reduction data for embedding in a larger native proof.
/// No GKR/proof buffers or transcript state are copied. A view carries no authentication.
pub struct MaskedTerminalProofView<'a, SC: StarkProtocolConfig> {
    pub gkr: &'a GkrProof<SC>,
    pub round_evals: &'a [[SC::EF; 4]],
    pub terminal_evals: &'a [SC::EF; 4],
}

impl<SC: StarkProtocolConfig> MaskedTerminalReductionProof<SC> {
    pub fn as_view(&self) -> MaskedTerminalProofView<'_, SC> {
        MaskedTerminalProofView {
            gkr: &self.gkr,
            round_evals: &self.round_evals,
            terminal_evals: &self.terminal_evals,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskOracleRole {
    Scale,
    Offset,
}

/// A request for a genuine mask-oracle PCS opening, not evidence that it was checked.
#[must_use = "The mask-oracle opening is still unauthenticated."]
pub struct PendingMaskOpening<'a, SC: StarkProtocolConfig> {
    role: MaskOracleRole,
    commitment: SC::Digest,
    point: &'a [SC::EF],
    value: SC::EF,
}

impl<SC: StarkProtocolConfig> PendingMaskOpening<'_, SC> {
    pub fn role(&self) -> MaskOracleRole { self.role }
    pub fn commitment(&self) -> SC::Digest { self.commitment }
    pub fn point(&self) -> &[SC::EF] { self.point }
    pub fn value(&self) -> SC::EF { self.value }
}

/// Unfinished binding of P(eta),Q(eta) to the original native interaction derivation.
///
/// Must preserve the original key, statement, trace commitments, LogUp alpha/beta, layout and
/// lifting semantics in the actual native per-AIR batch-constraint/PCS machinery. New P/Q table
/// roots or a supplied scalar equality cannot discharge this obligation.
#[must_use = "The original interaction derivation and PCS continuation are still missing."]
pub struct PendingOriginalInteractionDerivation<'a, SC: StarkProtocolConfig> {
    context: &'a MaskedTerminalContext<SC>,
    point: &'a [SC::EF],
    claims: [SC::EF; 2],
}

impl<SC: StarkProtocolConfig> PendingOriginalInteractionDerivation<'_, SC> {
    pub fn source_binding_id(&self) -> SC::Digest { self.context.source_binding_id }
    pub fn outer_context(&self) -> SC::Digest { self.context.outer_context }
    pub fn layout_id(&self) -> SC::Digest { self.context.layout_id }
    pub fn point(&self) -> &[SC::EF] { self.point }
    pub fn claims(&self) -> [SC::EF; 2] { self.claims }
}

/// Transcript/scalar reduction completed, but neither original derivation nor PCS authenticated.
///
/// The stored P/Q/R/S values are the SAME unauthenticated peer claims used in the terminal
/// equation. No method on this type turns supplied values, callbacks, or booleans into acceptance.
#[must_use = "This is only PENDING original-source and mask-opening work, never proof acceptance."]
#[derive(Clone, Debug)]
pub struct PendingMaskedTerminal<SC: StarkProtocolConfig> {
    context: MaskedTerminalContext<SC>,
    gkr_point: Vec<SC::EF>,
    gkr_claims: [SC::EF; 2],
    point: Vec<SC::EF>,
    evaluations: [SC::EF; 4],
    alpha: SC::EF,
    equality_weight: SC::EF,
    terminal_claim: SC::EF,
}

impl<SC: StarkProtocolConfig> PendingMaskedTerminal<SC> {
    pub fn context(&self) -> &MaskedTerminalContext<SC> { &self.context }
    pub fn gkr_point(&self) -> &[SC::EF] { &self.gkr_point }
    pub fn gkr_claims(&self) -> [SC::EF; 2] { self.gkr_claims }
    pub fn point(&self) -> &[SC::EF] { &self.point }
    pub fn evaluations(&self) -> [SC::EF; 4] { self.evaluations }
    pub fn alpha(&self) -> SC::EF { self.alpha }
    pub fn equality_weight(&self) -> SC::EF { self.equality_weight }
    pub fn terminal_claim(&self) -> SC::EF { self.terminal_claim }

    pub fn original_interaction_derivation(
        &self,
    ) -> PendingOriginalInteractionDerivation<'_, SC> {
        PendingOriginalInteractionDerivation {
            context: &self.context, point: &self.point,
            claims: [self.evaluations[0], self.evaluations[1]],
        }
    }

    #[must_use]
    pub fn mask_openings(&self) -> [PendingMaskOpening<'_, SC>; 2] {
        [
            PendingMaskOpening {
                role: MaskOracleRole::Scale, commitment: self.context.mask_roots[0],
                point: &self.point, value: self.evaluations[2],
            },
            PendingMaskOpening {
                role: MaskOracleRole::Offset, commitment: self.context.mask_roots[1],
                point: &self.point, value: self.evaluations[3],
            },
        ]
    }
}

fn check_storage<EF: Field, T>(count: usize) -> Result<(), MaskedTerminalError<EF>> {
    let bytes = count.checked_mul(core::mem::size_of::<T>())
        .ok_or(MaskedTerminalError::SizeOverflow)?;
    if bytes > isize::MAX as usize {
        return Err(MaskedTerminalError::SizeOverflow);
    }
    Ok(())
}

fn reserve<EF: Field, T>(count: usize) -> Result<Vec<T>, MaskedTerminalError<EF>> {
    check_storage::<EF, T>(count)?;
    let mut values = Vec::new();
    values.try_reserve_exact(count).map_err(|_| MaskedTerminalError::AllocationFailed)?;
    Ok(values)
}

fn interpolation_domain<EF: Field>() -> Result<[EF; 5], MaskedTerminalError<EF>> {
    let points = core::array::from_fn(EF::from_usize);
    for i in 0..5 {
        for j in 0..i {
            if points[i] == points[j] {
                return Err(MaskedTerminalError::InterpolationDomain);
            }
        }
    }
    Ok(points)
}

/// Pure scalar polynomial, NOT an authenticated opening or an acceptance check.
pub fn masked_terminal_expression<EF: Field>(
    equality: EF,
    alpha: EF,
    evaluations: [EF; 4],
) -> EF {
    let [p, q, r, s] = evaluations;
    equality * (r * (p + s * q) + alpha * r * q) + alpha.square() * s
}

/// Degree-four interpolation over fixed distinct nodes 0..4, using the original native cubic
/// helper and the Newton correction through node4. This pure helper has no transcript authority.
pub fn interpolate_terminal_quartic<EF: Field>(
    evaluations: &[EF; 5],
    point: EF,
) -> Result<EF, MaskedTerminalError<EF>> {
    let nodes = interpolation_domain::<EF>()?;
    let cubic_values = [evaluations[0], evaluations[1], evaluations[2], evaluations[3]];
    let cubic = interpolate_cubic_at_0123(&cubic_values, point);
    let delta = evaluations[4] - interpolate_cubic_at_0123(&cubic_values, nodes[4]);
    let product = (point - nodes[0]) * (point - nodes[1])
        * (point - nodes[2]) * (point - nodes[3]);
    Ok(cubic + delta * product * EF::from_u64(24).inverse())
}

// Fixed tags, dimensions and roles are encoded as bits, avoiding field reduction of byte/u64
// labels even over an admissible small characteristic. max_leaves is local policy, not observed.
fn observe_bytes<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    bytes: &[u8],
) {
    for &byte in bytes {
        for bit in 0..8 {
            transcript.observe(SC::F::from_bool(byte & (1 << bit) != 0));
        }
    }
}

fn observe_context<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    context: &MaskedTerminalContext<SC>,
) {
    observe_bytes::<SC, TS>(transcript, CONTEXT_TAG);
    observe_bytes::<SC, TS>(transcript, &(context.leaf_count as u64).to_le_bytes());
    observe_bytes::<SC, TS>(transcript, &(context.rounds as u64).to_le_bytes());
    for (role, identity) in [
        (1u8, context.source_binding_id), (2, context.outer_context), (3, context.layout_id),
        (4, context.mask_roots[0]), (5, context.mask_roots[1]),
    ] {
        observe_bytes::<SC, TS>(transcript, &[role]);
        transcript.observe_commit(identity);
    }
}

fn start_terminal<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    pstar: SC::EF,
    qstar: SC::EF,
    xi: &[SC::EF],
) -> SC::EF {
    observe_bytes::<SC, TS>(transcript, BATCH_TAG);
    transcript.observe_ext(pstar);
    transcript.observe_ext(qstar);
    for &coordinate in xi {
        transcript.observe_ext(coordinate);
    }
    transcript.sample_ext()
}

fn observe_terminal_values<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    values: [SC::EF; 4],
) {
    observe_bytes::<SC, TS>(transcript, TERMINAL_VALUES_TAG);
    for value in values {
        transcript.observe_ext(value);
    }
}

fn validate_tables<SC: StarkProtocolConfig>(
    context: &MaskedTerminalContext<SC>,
    tables: MaskedTerminalTables<'_, SC::EF>,
) -> Result<(), MaskedTerminalError<SC::EF>> {
    for (table, values) in [("P", tables.p), ("Q", tables.q), ("R", tables.r), ("S", tables.s)] {
        if values.len() != context.leaf_count {
            return Err(MaskedTerminalError::TableLength {
                table, expected: context.leaf_count, actual: values.len(),
            });
        }
    }
    let mut sum_s = SC::EF::ZERO;
    for index in 0..context.leaf_count {
        if tables.q[index] == SC::EF::ZERO {
            return Err(MaskedTerminalError::ZeroDenominator { index });
        }
        if tables.r[index] == SC::EF::ZERO {
            return Err(MaskedTerminalError::ZeroScale { index });
        }
        sum_s += tables.s[index];
    }
    if sum_s != SC::EF::ZERO {
        return Err(MaskedTerminalError::NonZeroOffsetSum);
    }
    Ok(())
}

fn validate_proof<SC: StarkProtocolConfig>(
    context: &MaskedTerminalContext<SC>,
    proof: &MaskedTerminalProofView<'_, SC>,
) -> Result<(), MaskedTerminalError<SC::EF>> {
    if proof.gkr.logup_pow_witness != SC::F::ZERO {
        return Err(MaskedTerminalError::ReservedPowWitness);
    }
    if proof.gkr.q0_claim == SC::EF::ZERO {
        return Err(MaskedTerminalError::ZeroRootDenominator);
    }
    for (section, actual, expected) in [
        ("GKR layers", proof.gkr.claims_per_layer.len(), context.rounds),
        ("GKR sumcheck rounds", proof.gkr.sumcheck_polys.len(), context.rounds - 1),
        ("terminal rounds", proof.round_evals.len(), context.rounds),
    ] {
        if actual != expected {
            return Err(MaskedTerminalError::ProofShape { section, expected, actual });
        }
    }
    for (index, round) in proof.gkr.sumcheck_polys.iter().enumerate() {
        if round.len() != index + 1 {
            return Err(MaskedTerminalError::ProofShape {
                section: "GKR subrounds", expected: index + 1, actual: round.len(),
            });
        }
    }
    Ok(())
}

/// Produces actual native GKR and ordinary quartic sumcheck reduction data, with no accepting
/// proof/PCS authority. Caller tables and context are fixed before GKR creates its point.
pub fn prove_masked_terminal<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    context: &MaskedTerminalContext<SC>,
    tables: MaskedTerminalTables<'_, SC::EF>,
) -> Result<MaskedTerminalReductionProof<SC>, MaskedTerminalError<SC::EF>> {
    prove_masked_terminal_with_point(transcript, context, tables).map(|(proof, _eta)| proof)
}

/// Same producer, moving out its already-computed terminal point for the genuine original
/// source continuation. This adds no transcript replay or authentication authority.
pub fn prove_masked_terminal_with_point<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    context: &MaskedTerminalContext<SC>,
    tables: MaskedTerminalTables<'_, SC::EF>,
) -> Result<(MaskedTerminalReductionProof<SC>, Vec<SC::EF>), MaskedTerminalError<SC::EF>> {
    validate_tables::<SC>(context, tables)?;
    let mut masked = reserve::<SC::EF, Frac<SC::EF>>(context.leaf_count)?;
    let mut root_q = SC::EF::ONE;
    for index in 0..context.leaf_count {
        let q = tables.r[index] * tables.q[index];
        root_q *= q;
        masked.push(Frac {
            p: tables.r[index] * (tables.p[index] + tables.s[index] * tables.q[index]),
            q,
        });
    }
    if root_q == SC::EF::ZERO {
        return Err(MaskedTerminalError::ZeroRootDenominator);
    }
    observe_context::<SC, TS>(transcript, context);
    let (native, native_xi) = fractional_sumcheck::<SC, TS>(transcript, &masked, true)
        .map_err(MaskedTerminalError::NativeFractionalSumcheck)?;
    let gkr = GkrProof {
        logup_pow_witness: SC::F::ZERO,
        q0_claim: native.fractional_sum.1,
        claims_per_layer: native.claims_per_layer,
        sumcheck_polys: native.sumcheck_polys,
    };
    if gkr.q0_claim == SC::EF::ZERO {
        return Err(MaskedTerminalError::ZeroRootDenominator);
    }
    if native_xi.len() != context.rounds {
        return Err(MaskedTerminalError::GkrPointMismatch);
    }
    if gkr.claims_per_layer.len() != context.rounds {
        return Err(MaskedTerminalError::ProofShape {
            section: "native GKR layers", expected: context.rounds,
            actual: gkr.claims_per_layer.len(),
        });
    }
    // The actual native prover returns xi=(mu_last,rho_last). Its final input-layer claims
    // reduce with exactly the original verifier's linear interpolation formula, without
    // cloning/replaying the transcript or verifying the producer's own computation.
    let last = &gkr.claims_per_layer[context.rounds - 1];
    let pstar = interpolate_linear_at_01(&[last.p_xi_0, last.p_xi_1], native_xi[0]);
    let qstar = interpolate_linear_at_01(&[last.q_xi_0, last.q_xi_1], native_xi[0]);
    let xi = native_xi;
    drop(masked);
    let alpha = start_terminal::<SC, TS>(transcript, pstar, qstar, &xi);
    let mut claim = pstar + alpha * qstar;
    let mut work = reserve::<SC::EF, SC::EF>(context.leaf_count * 5)?;
    work.extend(evals_eq_hypercube(&xi));
    for table in [tables.p, tables.q, tables.r, tables.s] {
        work.extend_from_slice(table);
    }
    let mut work = ColMajorMatrix::new(work, 5);
    let mut round_evals = reserve::<SC::EF, [SC::EF; 4]>(context.rounds)?;
    let mut eta = reserve::<SC::EF, SC::EF>(context.rounds)?;
    for round in 0..context.rounds {
        let [evaluations] = sumcheck_round_poly_evals(
            context.rounds - round, 4, &[work.as_view()], |_x, _y, rows| {
                let row = &rows[0];
                [masked_terminal_expression(row[0], alpha, [row[1], row[2], row[3], row[4]])]
            },
        );
        if evaluations.len() != 4 {
            return Err(MaskedTerminalError::ProofShape {
                section: "native quartic round", expected: 4, actual: evaluations.len(),
            });
        }
        let values = [evaluations[0], evaluations[1], evaluations[2], evaluations[3]];
        for &value in &values {
            transcript.observe_ext(value);
        }
        let challenge = transcript.sample_ext();
        claim = interpolate_terminal_quartic(
            &[claim - values[0], values[0], values[1], values[2], values[3]], challenge,
        )?;
        eta.push(challenge);
        round_evals.push(values);
        work = fold_mle_evals(work, challenge);
    }
    let terminal_evals = [work.column(1)[0], work.column(2)[0], work.column(3)[0], work.column(4)[0]];
    observe_terminal_values::<SC, TS>(transcript, terminal_evals);
    let equality_weight: SC::EF = eval_eq_mle(&xi, &eta);
    let expected = masked_terminal_expression(equality_weight, alpha, terminal_evals);
    if expected != claim {
        return Err(MaskedTerminalError::TerminalMismatch { expected, actual: claim });
    }
    Ok((MaskedTerminalReductionProof { gkr, round_evals, terminal_evals }, eta))
}

/// Checks SAME-GKR/quartic transcript algebra and returns ONLY pending original derivation and
/// R/S openings. No proof-supplied GKR point or initial scalar claim is accepted as authoritative.
pub fn verify_masked_terminal<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    context: &MaskedTerminalContext<SC>,
    proof: &MaskedTerminalReductionProof<SC>,
) -> Result<PendingMaskedTerminal<SC>, MaskedTerminalError<SC::EF>> {
    verify_masked_terminal_view(transcript, context, proof.as_view())
}

/// Same reduction checks over borrowed proof data. The result still contains ONLY pending
/// original-source derivation and mask-opening obligations; this authenticates no oracle.
pub fn verify_masked_terminal_view<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    context: &MaskedTerminalContext<SC>,
    proof: MaskedTerminalProofView<'_, SC>,
) -> Result<PendingMaskedTerminal<SC>, MaskedTerminalError<SC::EF>> {
    validate_proof::<SC>(context, &proof)?;
    observe_context::<SC, TS>(transcript, context);
    let (pstar, qstar, xi) = verify_gkr::<SC, TS>(
        proof.gkr, transcript, context.rounds,
    ).map_err(MaskedTerminalError::Gkr)?;
    let alpha = start_terminal::<SC, TS>(transcript, pstar, qstar, &xi);
    let mut claim = pstar + alpha * qstar;
    let mut eta = reserve::<SC::EF, SC::EF>(context.rounds)?;
    for values in proof.round_evals {
        for &value in values {
            transcript.observe_ext(value);
        }
        let challenge = transcript.sample_ext();
        claim = interpolate_terminal_quartic(
            &[claim - values[0], values[0], values[1], values[2], values[3]], challenge,
        )?;
        eta.push(challenge);
    }
    let terminal_evals = *proof.terminal_evals;
    observe_terminal_values::<SC, TS>(transcript, terminal_evals);
    let equality_weight: SC::EF = eval_eq_mle(&xi, &eta);
    let expected = masked_terminal_expression(equality_weight, alpha, terminal_evals);
    if expected != claim {
        return Err(MaskedTerminalError::TerminalMismatch { expected, actual: claim });
    }
    Ok(PendingMaskedTerminal {
        context: context.clone(), gkr_point: xi, gkr_claims: [pstar, qstar],
        point: eta, evaluations: terminal_evals, alpha,
        equality_weight, terminal_claim: claim,
    })
}

/// Sealed experimental producer: true degree-four Zq marginals over actual native work.
/// Existing ordinary producer/verifier bodies above remain byte-for-byte unchanged.
#[cfg(feature = "test-utils")]
pub(crate) fn prove_joint_terminal_with_point<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    context: &MaskedTerminalContext<SC>,
    raw: [&[SC::EF]; 2],
    inputs: crate::prover::joint_source_corrections::PreparedJointMaskInputs<SC>,
) -> Result<(
    crate::prover::joint_masked_source::JointTerminalReductionProof<SC>,
    crate::prover::joint_source_corrections::JointMaskEtaPhase<SC>,
    SC::EF,
), crate::prover::joint_masked_source::JointSourceProverError> {
    use crate::prover::joint_masked_source::{JointSourceProverError, JointTerminalReductionProof};
    let tables = MaskedTerminalTables { p: raw[0], q: raw[1], r: inputs.r(), s: inputs.s() };
    validate_tables::<SC>(context, tables)?;
    let mut masked = reserve::<SC::EF, Frac<SC::EF>>(context.leaf_count)?;
    let mut root_q = SC::EF::ONE;
    for index in 0..context.leaf_count {
        let q = tables.r[index] * tables.q[index];
        root_q *= q;
        masked.push(Frac {
            p: tables.r[index] * (tables.p[index] + tables.s[index] * tables.q[index]),
            q,
        });
    }
    if root_q == SC::EF::ZERO {
        return Err(MaskedTerminalError::<SC::EF>::ZeroRootDenominator.into());
    }
    observe_context::<SC, TS>(transcript, context);
    let (native, native_xi) = fractional_sumcheck::<SC, TS>(transcript, &masked, true)
        .map_err(MaskedTerminalError::<SC::EF>::NativeFractionalSumcheck)?;
    let gkr = GkrProof {
        logup_pow_witness: SC::F::ZERO,
        q0_claim: native.fractional_sum.1,
        claims_per_layer: native.claims_per_layer,
        sumcheck_polys: native.sumcheck_polys,
    };
    if gkr.q0_claim == SC::EF::ZERO {
        return Err(MaskedTerminalError::<SC::EF>::ZeroRootDenominator.into());
    }
    if native_xi.len() != context.rounds {
        return Err(MaskedTerminalError::<SC::EF>::GkrPointMismatch.into());
    }
    if gkr.claims_per_layer.len() != context.rounds {
        return Err(MaskedTerminalError::<SC::EF>::ProofShape {
            section: "native GKR layers", expected: context.rounds,
            actual: gkr.claims_per_layer.len(),
        }.into());
    }
    // The actual native prover returns xi=(mu_last,rho_last). Its final input-layer claims
    // reduce with exactly the original verifier's linear interpolation formula, without
    // cloning/replaying the transcript or verifying the producer's own computation.
    let last = &gkr.claims_per_layer[context.rounds - 1];
    let pstar = interpolate_linear_at_01(&[last.p_xi_0, last.p_xi_1], native_xi[0]);
    let qstar = interpolate_linear_at_01(&[last.q_xi_0, last.q_xi_1], native_xi[0]);
    let xi = native_xi;
    drop(masked);
    let alpha = start_terminal::<SC, TS>(transcript, pstar, qstar, &xi);
    let mut claim = pstar + alpha * qstar;
    let mut work = reserve::<SC::EF, SC::EF>(context.leaf_count * 5)?;
    work.extend(evals_eq_hypercube(&xi));
    for table in [tables.p, tables.q, tables.r, tables.s] {
        work.extend_from_slice(table);
    }
    let mut work = ColMajorMatrix::new(work, 5);
    let mut round_evals = reserve::<SC::EF, [SC::EF; 4]>(context.rounds)?;
    let mut eta = reserve::<SC::EF, SC::EF>(context.rounds)?;
    for round in 0..context.rounds {
        let [evaluations] = sumcheck_round_poly_evals(
            context.rounds - round, 4, &[work.as_view()], |_x, _y, rows| {
                let row = &rows[0];
                [masked_terminal_expression(row[0], alpha, [row[1], row[2], row[3], row[4]])]
            },
        );
        if evaluations.len() != 4 {
            return Err(MaskedTerminalError::<SC::EF>::ProofShape {
                section: "native quartic round", expected: 4, actual: evaluations.len(),
            }.into());
        }
        let mut values = [evaluations[0], evaluations[1], evaluations[2], evaluations[3]];
        for (i, value) in values.iter_mut().enumerate() {
            *value += inputs.quartic_round_mask(&eta, SC::EF::from_usize(i + 1))?;
        }
        for &value in &values {
            transcript.observe_ext(value);
        }
        let challenge = transcript.sample_ext();
        claim = interpolate_terminal_quartic(
            &[claim - values[0], values[0], values[1], values[2], values[3]], challenge,
        )?;
        eta.push(challenge);
        round_evals.push(values);
        work = fold_mle_evals(work, challenge);
    }
    crate::prover::joint_masked_source::validate_joint_source_point(&eta)?;
    let terminal_evals = [work.column(1)[0], work.column(2)[0], work.column(3)[0], work.column(4)[0]];
    let equality_weight: SC::EF = eval_eq_mle(&xi, &eta);
    let expected = masked_terminal_expression(equality_weight, alpha, terminal_evals)
        + inputs.quartic_value(&eta)?;
    if expected != claim {
        return Err(JointSourceProverError::Recurrence("joint quartic endpoint"));
    }
    let (blinded, phase) = inputs.finish_quartic(xi, alpha, eta, terminal_evals, claim)?;
    let terminal_values = blinded.values();
    observe_bytes::<SC, TS>(transcript, b"z0/joint-source/quartic-endpoint/v1");
    for value in terminal_values { transcript.observe_ext(value); }
    Ok((JointTerminalReductionProof { gkr, round_evals, terminal_values }, phase, claim))
}

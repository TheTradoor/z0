//! Bounded native input admission for the experimental PQ verifier.
//!
//! This module follows backend codec version 3 (`0x7a6b0003` under feature `zk`) and its VK-aware
//! decoder. The bounds must be
//! reviewed alongside any codec change, including loops over zero-width collections. These are
//! local input-policy limits, not global chain constants, memory/time guarantees, or a ZK claim.

use std::io::{self, Cursor};

use openvm_stark_backend::{
    codec::Decode,
    keygen::types::MultiStarkVerifyingKey0,
    p3_field::{BasedVectorSpace, TwoAdicField},
    proof::Proof,
    soundness::pq::PqEstimate,
};

use super::{PqConfig, PqExpectedAirPublicValues, PqPublicValuesError, PqVerifier, PqVerifyError};

#[cfg(not(feature = "zk"))]
const REVIEWED_BASE_VERSION: u32 = 3;
/// z0 fork, feature `zk` (M3.4): the ZK proof format (backend `CODEC_VERSION` under `zk`), with
/// the appended ZK section bounded below.
#[cfg(feature = "zk")]
const REVIEWED_BASE_VERSION: u32 = 0x7a6b_0003;
/// z0 fork, feature `compact-proof` (M5): bit 24 marks the de-duplicated Merkle path encoding
/// (never more decoded digests than the plain encoding, so the bounds below still hold).
const REVIEWED_CODEC_VERSION: u32 =
    REVIEWED_BASE_VERSION | if cfg!(feature = "compact-proof") { 0x0100_0000 } else { 0 };

/// Independently fixed trace shape for an AIR in trusted verifying-key order.
///
/// Height and presence must come from the local application profile, never a received proof.
/// Cached-commitment counts are already fixed by the owned verifying key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqExpectedAirTrace {
    pub air_id: usize,
    pub log_height: Option<usize>,
}

impl PqExpectedAirTrace {
    pub fn present(air_id: usize, log_height: usize) -> Self {
        Self {
            air_id,
            log_height: Some(log_height),
        }
    }

    pub fn absent(air_id: usize) -> Self {
        Self {
            air_id,
            log_height: None,
        }
    }
}

/// Explicit application-selected input admission limits. No default policy is supplied.
///
/// `max_decode_items` admits the conservative VK-wide bound returned by
/// [`PqVerifier::proof_decode_item_bound`]. It counts collection entries, including empty inner
/// vectors, and scalar/digest decoder work units. It is not a byte allocation or wall-time limit;
/// the locally trusted configuration's fixed field/digest codec costs are part of the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqProofInputLimits {
    pub max_proof_bytes: usize,
    pub max_decode_items: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum PqProofInputError {
    #[error("proof has {actual} bytes, exceeding local limit {maximum}")]
    ByteLimit { maximum: usize, actual: usize },
    #[error("VK-wide decoder bound {required} exceeds local item limit {maximum}")]
    DecodeItemLimit { maximum: usize, required: usize },
    #[error("trusted input profile dimensions overflow or exceed decoder arithmetic bounds")]
    DimensionOverflow,
    #[error("invalid independently expected input profile: {0}")]
    InvalidProfile(&'static str),
    #[error("codec version {actual} is not the reviewed input-boundary version {expected}")]
    CodecVersion { expected: u32, actual: u32 },
    #[error("{field} has {actual} entries, expected exactly {expected}")]
    Shape {
        field: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("AIR {air_id} {field} is {actual}, expected exactly {expected}")]
    TraceShape {
        air_id: usize,
        field: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error(transparent)]
    PublicValues(#[from] PqPublicValuesError),
    #[error("native proof decoding failed: {0}")]
    Decode(#[from] io::Error),
}

type InputResult<T> = Result<T, PqProofInputError>;

fn add(a: usize, b: usize) -> InputResult<usize> {
    a.checked_add(b).ok_or(PqProofInputError::DimensionOverflow)
}

fn mul(a: usize, b: usize) -> InputResult<usize> {
    a.checked_mul(b).ok_or(PqProofInputError::DimensionOverflow)
}

fn sub(a: usize, b: usize) -> InputResult<usize> {
    a.checked_sub(b).ok_or(PqProofInputError::DimensionOverflow)
}

fn pow2(bits: usize) -> InputResult<usize> {
    u32::try_from(bits)
        .ok()
        .and_then(|bits| 1usize.checked_shl(bits))
        .ok_or(PqProofInputError::DimensionOverflow)
}

#[derive(Default)]
struct Bound(usize);

impl Bound {
    fn include(&mut self, factors: &[usize]) -> InputResult<()> {
        let term = factors
            .iter()
            .try_fold(1, |product, &factor| mul(product, factor))?;
        self.0 = add(self.0, term)?;
        Ok(())
    }
}

/// Bound all variable decoder loops, including loops whose bodies consume zero encoded bytes.
/// Uses the SAME conservative per-dimension maxima as backend `ProofLimits::from_vk`, rather
/// than a proof-selected width, count, or log-height. A fixed profile may use fewer items.
fn decode_item_bound<SC: PqConfig>(vk: &MultiStarkVerifyingKey0<SC>) -> InputResult<usize> {
    let p = &vk.params;
    let a = vk.per_air.len();
    let height = add(p.l_skip, p.n_stack)?;
    let domain = add(height, p.log_blowup)?;
    pow2(height)?;
    pow2(domain)?;
    if domain > SC::F::TWO_ADICITY {
        return Err(PqProofInputError::InvalidProfile(
            "trace domain exceeds base-field two-adicity",
        ));
    }
    let skipped = sub(pow2(p.l_skip)?, 1)?;
    let r = p.whir.rounds.len();
    if a == 0 || r == 0 || p.whir.k == 0 {
        return Err(PqProofInputError::InvalidProfile(
            "empty AIR set or WHIR schedule",
        ));
    }
    let s = mul(r, p.whir.k)?;
    sub(height, s)?;
    let initial_depth = sub(domain, p.whir.k)?;
    sub(initial_depth, r - 1)?;
    let final_poly = pow2(sub(height, s)?)?;
    let rows = pow2(p.whir.k)?;
    let d = add(vk.max_constraint_degree(), 1)?;
    let univariate = add(mul(d, skipped)?, 1)?;
    let stacking_univariate = add(mul(2, skipped)?, 1)?;

    let mut commits = 1;
    let mut parts = 0;
    let mut part_width = 0;
    let mut interactions = 0;
    let mut cached = 0;
    let mut public_values = 0;
    for avk in &vk.per_air {
        let count = add(
            add(1, avk.params.width.cached_mains.len())?,
            usize::from(avk.preprocessed_data.is_some()),
        )?;
        commits = add(commits, sub(count, 1)?)?;
        parts = parts.max(count);
        cached = add(cached, avk.params.width.cached_mains.len())?;
        interactions = add(interactions, avk.num_interactions())?;
        public_values = add(public_values, avk.params.num_public_values)?;
        for &width in std::iter::once(&avk.params.width.common_main)
            .chain(&avk.params.width.preprocessed)
            .chain(&avk.params.width.cached_mains)
        {
            part_width = part_width.max(mul(width, if avk.params.need_rot { 2 } else { 1 })?);
        }
    }
    let g = if interactions == 0 {
        0
    } else {
        add(
            height,
            (usize::BITS - interactions.leading_zeros()) as usize,
        )?
    };
    let triangular = mul(g, g.saturating_sub(1))? / 2;
    let ext = add(<SC::EF as BasedVectorSpace<SC::F>>::DIMENSION, 1)?;
    // The supported native PQ codecs have fixed-size digests and prime-field coefficients.
    // Weight by digest storage bytes as a conservative fixed decoder-cost unit, not allocated RAM.
    let digest = add(core::mem::size_of::<SC::Digest>(), 1)?;
    let q0 = p.whir.rounds[0].num_queries;
    let mut other_queries = 0;
    for round in p.whir.rounds.iter().skip(1) {
        other_queries = add(other_queries, round.num_queries)?;
    }
    let mut b = Bound::default();
    // Count BOTH the independent preamble scan and the decoder's repeated preamble work.
    b.include(&[a.div_ceil(8), 18])?;
    b.include(&[a, 4])?;
    b.include(&[cached, digest, 2])?;
    b.include(&[public_values, 2])?;
    b.include(&[2, digest])?; // common-main commitment decoded twice
    b.include(&[ext])?; // fixed GKR root claim
    b.include(&[2])?; // fixed GKR/WHIR grinding witnesses

    // GKR: claims and triangular arrays of 3 extension elements.
    b.include(&[g, add(1, mul(4, ext)?)?])?;
    b.include(&[g.saturating_sub(1)])?;
    b.include(&[triangular, add(1, mul(3, ext)?)?])?;
    // Batch constraints, including parts/rounds even if their encoded widths are zero.
    b.include(&[a, 2, ext])?;
    b.include(&[univariate, ext])?;
    b.include(&[p.n_stack, add(1, mul(d, ext)?)?])?;
    b.include(&[a])?;
    b.include(&[a, parts, add(1, mul(part_width, ext)?)?])?;
    // Stacking: sumcheck arrays and commit openings whose aggregate width is <= w_stack.
    b.include(&[stacking_univariate, ext])?;
    b.include(&[p.n_stack, add(1, mul(2, ext)?)?])?;
    b.include(&[commits])?;
    b.include(&[p.w_stack, ext])?;
    // WHIR fixed-round vectors and work from each variable nested collection.
    b.include(&[s, add(2, mul(2, ext)?)?])?;
    b.include(&[r])?;
    b.include(&[r - 1, add(digest, ext)?])?;
    b.include(&[commits, 2])?; // widths plus outer row vectors
    b.include(&[commits, q0, add(1, rows)?])?; // empty row vectors still count
    b.include(&[q0, rows, p.w_stack])?; // aggregate encoded row width
    b.include(&[commits])?;
    b.include(&[commits, q0, add(1, mul(initial_depth, digest)?)?])?;
    b.include(&[r - 1, 2])?; // opened-value and Merkle-proof outer vectors
    b.include(&[other_queries, add(2, mul(rows, ext)?)?])?;
    b.include(&[other_queries, initial_depth, digest])?;
    b.include(&[final_poly, ext])?;
    #[cfg(feature = "hiding-merkle")]
    {
        // This is the EXISTING decoder's local salt-width ceiling, not a new protocol policy.
        // Post-decode proof-shape validation separately pins the exact configuration widths.
        const CODEC_MAX_SALT_WIDTH: usize = 64;
        b.include(&[commits])?;
        b.include(&[commits, q0, add(1, CODEC_MAX_SALT_WIDTH)?])?;
        b.include(&[r - 1])?;
        b.include(&[other_queries, add(1, mul(CODEC_MAX_SALT_WIDTH, ext)?)?])?;
    }
    #[cfg(feature = "zk")]
    {
        // ZK section (backend decode_zk_section): per ZK-GKR step (at most g) the mask sum, at
        // most max(idx, 1) rounds of at most 5 values, at most 4 claims and the mask value; then
        // three extension elements. The mask table and R columns are columns of the common-main
        // commitment, already bounded by w_stack above.
        use openvm_stark_backend::zk::gkr::LAYER_DEGREE;
        b.include(&[g, add(4, mul(6, ext)?)?])?;
        b.include(&[add(triangular, g)?, add(1, mul(LAYER_DEGREE, ext)?)?])?;
        b.include(&[3, ext])?;
    }
    Ok(b.0)
}

fn exact(actual: usize, expected: usize, field: &'static str) -> InputResult<()> {
    if actual != expected {
        return Err(PqProofInputError::Shape {
            field,
            expected,
            actual,
        });
    }
    Ok(())
}

fn validate_profile<SC: PqConfig>(
    vk: &MultiStarkVerifyingKey0<SC>,
    expected: &[PqExpectedAirPublicValues],
    traces: &[PqExpectedAirTrace],
) -> InputResult<()> {
    exact(
        expected.len(),
        vk.per_air.len(),
        "expected public-value AIR count",
    )?;
    exact(traces.len(), vk.per_air.len(), "expected trace AIR count")?;
    let max_height = add(vk.params.l_skip, vk.params.n_stack)?;
    let mut present = false;
    let mut interactions = 0u64;
    for (air_id, avk) in vk.per_air.iter().enumerate() {
        let trace = &traces[air_id];
        let claim = &expected[air_id];
        exact(trace.air_id, air_id, "expected trace AIR id")?;
        exact(claim.air_id, air_id, "expected public-value AIR id")?;
        if trace.log_height.is_some() != claim.public_values.is_some() {
            return Err(PqProofInputError::InvalidProfile(
                "trace and public-value presence differ",
            ));
        }
        let count = if let Some(height) = trace.log_height {
            present = true;
            if height > max_height {
                return Err(PqProofInputError::InvalidProfile(
                    "trace height exceeds pinned parameters",
                ));
            }
            if let Some(preprocessed) = &avk.preprocessed_data {
                let height =
                    isize::try_from(height).map_err(|_| PqProofInputError::DimensionOverflow)?;
                let skip = isize::try_from(vk.params.l_skip)
                    .map_err(|_| PqProofInputError::DimensionOverflow)?;
                if height.checked_sub(skip) != Some(preprocessed.hypercube_dim) {
                    return Err(PqProofInputError::InvalidProfile(
                        "preprocessed trace height mismatch",
                    ));
                }
            }
            let lifted = u64::try_from(pow2(height.max(vk.params.l_skip))?)
                .map_err(|_| PqProofInputError::DimensionOverflow)?;
            let count = u64::try_from(avk.num_interactions())
                .ok()
                .and_then(|count| count.checked_mul(lifted))
                .ok_or(PqProofInputError::DimensionOverflow)?;
            interactions = interactions
                .checked_add(count)
                .ok_or(PqProofInputError::DimensionOverflow)?;
            avk.params.num_public_values
        } else {
            if avk.is_required {
                return Err(PqProofInputError::InvalidProfile(
                    "required AIR cannot be absent",
                ));
            }
            0
        };
        exact(
            claim.public_values.as_deref().unwrap_or(&[]).len(),
            count,
            "expected public-value count",
        )?;
    }
    if !present || interactions == u64::MAX {
        return Err(PqProofInputError::InvalidProfile(
            "empty traces or overflowing interaction total",
        ));
    }
    for constraint in &vk.trace_height_constraints {
        exact(
            constraint.coefficients.len(),
            traces.len(),
            "trace-height constraint coefficient count",
        )?;
        let mut total = 0u64;
        for (air_id, trace) in traces.iter().enumerate() {
            if let Some(height) = trace.log_height {
                let height = u64::try_from(pow2(height.max(vk.params.l_skip))?)
                    .map_err(|_| PqProofInputError::DimensionOverflow)?;
                total = height
                    .checked_mul(u64::from(constraint.coefficients[air_id]))
                    .and_then(|term| total.checked_add(term))
                    .ok_or(PqProofInputError::DimensionOverflow)?;
            }
        }
        if total >= u64::from(constraint.threshold) {
            return Err(PqProofInputError::InvalidProfile(
                "trace heights violate pinned key constraint",
            ));
        }
    }
    Ok(())
}

/// Read only the bounded preamble before entering any proof-body collection loops.
fn check_preamble<SC: PqConfig>(
    bytes: &[u8],
    vk: &MultiStarkVerifyingKey0<SC>,
    expected: &[PqExpectedAirPublicValues],
    traces: &[PqExpectedAirTrace],
) -> InputResult<()> {
    let mut reader = Cursor::new(bytes);
    let version = u32::decode(&mut reader)?;
    if version != REVIEWED_CODEC_VERSION {
        return Err(PqProofInputError::CodecVersion {
            expected: REVIEWED_CODEC_VERSION,
            actual: version,
        });
    }
    SC::decode_digest(&mut reader)?;
    exact(
        usize::decode(&mut reader)?,
        traces.len(),
        "proof trace AIR count",
    )?;
    for chunk in traces.chunks(8) {
        let actual = u8::decode(&mut reader)?;
        let expected = chunk.iter().enumerate().fold(0u8, |bitmap, (bit, trace)| {
            bitmap | (u8::from(trace.log_height.is_some()) << bit)
        });
        exact(
            usize::from(actual),
            usize::from(expected),
            "proof presence bitmap",
        )?;
    }
    for (air_id, trace) in traces.iter().enumerate() {
        if let Some(expected_height) = trace.log_height {
            let actual = usize::decode(&mut reader)?;
            if actual != expected_height {
                return Err(PqProofInputError::TraceShape {
                    air_id,
                    field: "log_height",
                    expected: expected_height,
                    actual,
                });
            }
            let count = usize::decode(&mut reader)?;
            let expected_count = vk.per_air[air_id].num_cached_mains();
            if count != expected_count {
                return Err(PqProofInputError::TraceShape {
                    air_id,
                    field: "cached commitment count",
                    expected: expected_count,
                    actual: count,
                });
            }
            for _ in 0..count {
                SC::decode_digest(&mut reader)?;
            }
        }
    }
    exact(
        usize::decode(&mut reader)?,
        expected.len(),
        "proof public-value AIR count",
    )?;
    for (air_id, claim) in expected.iter().enumerate() {
        let values = claim.public_values.as_deref().unwrap_or(&[]);
        let count = usize::decode(&mut reader)?;
        if count != values.len() {
            return Err(PqPublicValuesError::ValueCount {
                air_id,
                list: "proof",
                expected: values.len(),
                actual: count,
            }
            .into());
        }
        for value in values {
            if SC::decode_base_field(&mut reader)? != *value {
                return Err(PqPublicValuesError::ValuesMismatch { air_id }.into());
            }
        }
    }
    Ok(())
}

impl<SC: PqConfig> PqVerifier<SC> {
    /// Conservative item/loop-work bound for the backend VK-aware codec, including empty nested
    /// collection entries. Callers must independently choose whether this fits their local policy.
    /// This is not an exact memory footprint, verifier-time bound, or whole-proof privacy result.
    pub fn proof_decode_item_bound(&self) -> Result<usize, PqProofInputError> {
        decode_item_bound::<SC>(&self.expected_vk.inner)
    }

    /// Admits and verifies one complete native proof encoding against locally trusted inputs.
    ///
    /// `traces` must pin exact per-AIR heights/absence independently of the proof. Public values
    /// must likewise come from the intended statement. The byte and item limits are explicit
    /// caller policy, with no automatic expansion. Decoder loops are bounded by the trusted VK,
    /// not by peer-provided lengths, even when row/salt widths are zero. The preamble is checked
    /// before body decoding, EOF is mandatory, and actual cryptographic verification follows.
    ///
    /// The profile fixes observable trace shape, but does not establish joint hiding, state
    /// freshness, payment authorization, ZK, or the estimator's unresolved quantum assumptions.
    pub fn verify_bytes_with_public_values(
        &self,
        bytes: &[u8],
        expected: &[PqExpectedAirPublicValues],
        traces: &[PqExpectedAirTrace],
        limits: PqProofInputLimits,
    ) -> Result<PqEstimate, PqVerifyError<SC::EF>> {
        if bytes.len() > limits.max_proof_bytes {
            return Err(PqProofInputError::ByteLimit {
                maximum: limits.max_proof_bytes,
                actual: bytes.len(),
            }
            .into());
        }
        let required = self.proof_decode_item_bound()?;
        if required > limits.max_decode_items {
            return Err(PqProofInputError::DecodeItemLimit {
                maximum: limits.max_decode_items,
                required,
            }
            .into());
        }
        validate_profile::<SC>(&self.expected_vk.inner, expected, traces)?;
        check_preamble::<SC>(bytes, &self.expected_vk.inner, expected, traces)?;
        let proof = Proof::<SC>::decode_from_bytes_using_vk(&self.expected_vk.inner, bytes)
            .map_err(PqProofInputError::Decode)?;
        self.verify_with_public_values(&proof, expected)
    }
}

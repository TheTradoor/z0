//! Pending source-mask adapter using the ORIGINAL native interaction geometry/kernels.
//!
//! Own raw U/V tables on original interaction rows, before eta/r. The native interaction
//! layout cyclically repeats short rows; only U receives the native numerator norm.
//! V has no normalization or alpha_logup baseline. Outside registered blocks U=V=0.
//! Per-AIR terms and terminal M_mu are derived from these SAME owned tables. No scalar
//! pad callback, detached P/Q root, proof verdict, accepting finish or RNG is provided.
//!
//! This test-utils component is NOT an authenticated masking protocol. Primitive mask
//! commitments before dependent challenges, genuine original source/PCS relations,
//! Cq/Cb+Zq/Zb authentication and joint-view privacy remain OPEN. Diagnostic mask values
//! are not public proof fields in a future hiding protocol. No default path consumes them.

use std::cmp::Reverse;

use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField};

use crate::{
    calculate_n_logup,
    keygen::types::MultiStarkVerifyingKey,
    prover::{
        poly::{eq_sharp_uni_poly, evals_eq_hypercube, Ple},
        stacked_pcs::StackedLayout,
        sumcheck::sumcheck_uni_round0_poly,
        ColMajorMatrixView, StackedPcsError,
    },
    verifier::{
        batch_constraints::{
            native_logup_block_weights, native_logup_trace_kernel, native_source_eq_kernels,
        },
        masked_source::ExpectedSourceAir,
    },
    StarkProtocolConfig, SystemParams,
};

/// Caller-owned fixed admission limits, never read or increased from peer proof data.
/// max_airs bounds the FULL expected key, including absent/zero-interaction AIRs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceMaskLimits {
    pub max_airs: usize,
    pub max_interactions: usize,
    pub max_raw_cells_per_family: usize,
    pub max_lifted_leaves: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum SourceMaskAdapterError {
    #[error("config and independently expected key parameters differ")]
    ParametersMismatch,
    #[error("unsupported source-mask analysis profile: {0}")]
    UnsupportedProfile(&'static str),
    #[error("{section} has {actual} values, expected exactly {expected}")]
    Shape { section: &'static str, expected: usize, actual: usize },
    #[error("{section} count {actual} exceeds local maximum {maximum}")]
    LocalLimit { section: &'static str, actual: usize, maximum: usize },
    #[error("invalid independently expected AIR {air_id}: {reason}")]
    InvalidExpectedAir { air_id: usize, reason: &'static str },
    #[error("no independently expected present traces")]
    EmptyTraces,
    #[error("all interaction counts are zero; width-one source layout is unsupported")]
    NoInteractions,
    #[error("native trace-height constraint is not satisfied")]
    TraceHeightConstraint,
    #[error("source-mask dimensions/storage overflow")]
    DimensionOverflow,
    #[error("source-mask reservation failed")]
    AllocationFailed,
    #[error("native source layout rejected: {0}")]
    NativeLayout(StackedPcsError),
    #[error("native source geometry mismatch: {0}")]
    Geometry(&'static str),
    #[error("native mask interpolation has a nonzero excessive polynomial tail")]
    PolynomialTailNonZero,
}

/// A derived pair in PRESENT-TRACE order. These scalars are diagnostic pending data.
#[derive(Clone, Copy, Debug)]
pub struct SourceMaskAirTerms<EF: Field> {
    pub air_id: usize,
    pub numerator: EF,
    pub denominator: EF,
}

/// Shared owned primitive masks and expected-key-derived layout, not proof authority.
pub struct OwnedSourceMasks<SC: StarkProtocolConfig> {
    l_skip: usize,
    params: SystemParams,
    key_air_count: usize,
    key_pre_hash: SC::Digest,
    trace_air_ids: Vec<usize>,
    n_per_trace: Vec<isize>,
    interaction_counts: Vec<usize>,
    heights: Vec<usize>,
    raw_starts: Vec<usize>,
    masks: [Vec<SC::EF>; 2],
    layout: StackedLayout,
    n_logup: usize,
    n_max: usize,
    leaves: usize,
    raw_cells: usize,
    omega: Vec<SC::F>,
}


struct SourceMaskEtaData<SC: StarkProtocolConfig> {
    block_weights: Vec<Vec<SC::EF>>,
    per_air: Vec<SourceMaskAirTerms<SC::EF>>,
    aggregate: [SC::EF; 2],
    polynomials: Option<Vec<[Vec<SC::EF>; 2]>>,
}

/// Crate-private owned phase: SAME primitive owner plus retained native polynomials.
/// No replaceable owner identity, self-reference or raw correction authority.
pub(crate) struct OwnedSourceMaskPhase<SC: StarkProtocolConfig> {
    owner: OwnedSourceMasks<SC>,
    source_point: Vec<SC::EF>,
    block_weights: Vec<Vec<SC::EF>>,
    per_air: Vec<SourceMaskAirTerms<SC::EF>>,
    aggregate: [SC::EF; 2],
    polynomials: Vec<[Vec<SC::EF>; 2]>,
}

#[must_use = "These source-mask terms remain unauthenticated pending data."]
pub struct PendingSourceMaskTerms<'m, SC: StarkProtocolConfig> {
    owner: &'m OwnedSourceMasks<SC>,
    source_point: Vec<SC::EF>,
    block_weights: Vec<Vec<SC::EF>>,
    per_air: Vec<SourceMaskAirTerms<SC::EF>>,
    aggregate: [SC::EF; 2],
}

#[must_use = "M_mu still requires genuine joint Cb/Zb/source authentication; no acceptance."]
pub struct PendingSourceMaskTerminal<'v, 'm, SC: StarkProtocolConfig> {
    source_terms: &'v PendingSourceMaskTerms<'m, SC>,
    mu: SC::EF,
    point: Vec<SC::EF>,
    per_air: Vec<SourceMaskAirTerms<SC::EF>>,
    value: SC::EF,
}

fn cap(section: &'static str, actual: usize, maximum: usize) -> Result<(), SourceMaskAdapterError> {
    if actual > maximum {
        return Err(SourceMaskAdapterError::LocalLimit { section, actual, maximum });
    }
    Ok(())
}

fn pow2(bits: usize) -> Result<usize, SourceMaskAdapterError> {
    u32::try_from(bits).ok().and_then(|bits| 1usize.checked_shl(bits))
        .ok_or(SourceMaskAdapterError::DimensionOverflow)
}

fn storage<T>(count: usize) -> Result<(), SourceMaskAdapterError> {
    count.checked_mul(core::mem::size_of::<T>())
        .filter(|bytes| *bytes <= isize::MAX as usize)
        .ok_or(SourceMaskAdapterError::DimensionOverflow)?;
    Ok(())
}

fn reserve<T>(count: usize) -> Result<Vec<T>, SourceMaskAdapterError> {
    storage::<T>(count)?;
    let mut values = Vec::new();
    values.try_reserve_exact(count).map_err(|_| SourceMaskAdapterError::AllocationFailed)?;
    Ok(values)
}

fn zeros<EF: Field>(count: usize) -> Result<Vec<EF>, SourceMaskAdapterError> {
    let mut values = reserve(count)?;
    values.resize(count, EF::ZERO);
    Ok(values)
}

/// Admit trusted counts/logs FIRST, then checked products/sums/exact primitive lengths.
/// No native layout or metadata allocation occurs during these two scalar scans.
pub fn prepare_source_masks<SC: StarkProtocolConfig>(
    config: &SC,
    expected_vk: &MultiStarkVerifyingKey<SC>,
    expected: &[ExpectedSourceAir<'_, SC::F>],
    masks: [Vec<SC::EF>; 2],
    limits: SourceMaskLimits,
) -> Result<OwnedSourceMasks<SC>, SourceMaskAdapterError> {
    let vk = &expected_vk.inner;
    cap("key AIRs", vk.per_air.len(), limits.max_airs)?;
    if expected.len() != vk.per_air.len() {
        return Err(SourceMaskAdapterError::Shape {
            section: "expected AIRs", expected: vk.per_air.len(), actual: expected.len(),
        });
    }
    if config.params() != &vk.params {
        return Err(SourceMaskAdapterError::ParametersMismatch);
    }
    if limits.max_lifted_leaves < 16 || limits.max_raw_cells_per_family == 0 {
        return Err(SourceMaskAdapterError::UnsupportedProfile("positive fixed local cell limits"));
    }
    if <SC::EF as BasedVectorSpace<SC::F>>::DIMENSION != 10 || vk.params.l_skip != 4
        || vk.params.max_constraint_degree < 1
        || SC::F::TWO_ADICITY < 4 || SC::EF::TWO_ADICITY < 4
    {
        return Err(SourceMaskAdapterError::UnsupportedProfile("EF10/l_skip4/degree admission"));
    }
    let l_skip = vk.params.l_skip;
    let profile_log_height = l_skip.checked_add(vk.params.n_stack)
        .ok_or(SourceMaskAdapterError::DimensionOverflow)?;
    let local_log_height = limits.max_lifted_leaves.ilog2() as usize;
    let raw_log_height = limits.max_raw_cells_per_family.ilog2() as usize;
    let mut present = 0usize;
    let mut interactions = 0usize;
    let mut n_max = 0usize;
    for (air_id, (air, avk)) in expected.iter().zip(&vk.per_air).enumerate() {
        if air.air_id != air_id {
            return Err(SourceMaskAdapterError::InvalidExpectedAir { air_id, reason: "key-order AIR id" });
        }
        let Some(trace) = air.trace else {
            if avk.is_required {
                return Err(SourceMaskAdapterError::InvalidExpectedAir { air_id, reason: "required AIR absent" });
            }
            continue;
        };
        present = present.checked_add(1).ok_or(SourceMaskAdapterError::DimensionOverflow)?;
        if trace.public_values.len() != avk.params.num_public_values {
            return Err(SourceMaskAdapterError::InvalidExpectedAir { air_id, reason: "public-value arity" });
        }
        if trace.log_height > profile_log_height || trace.log_height.max(l_skip) > local_log_height {
            return Err(SourceMaskAdapterError::InvalidExpectedAir { air_id, reason: "height exceeds fixed admission" });
        }
        if avk.max_constraint_degree as usize > vk.params.max_constraint_degree {
            return Err(SourceMaskAdapterError::InvalidExpectedAir { air_id, reason: "native degree budget" });
        }
        if let Some(data) = &avk.preprocessed_data {
            let native_log = isize::try_from(l_skip).ok()
                .and_then(|l| l.checked_add(data.hypercube_dim))
                .and_then(|value| usize::try_from(value).ok());
            if native_log != Some(trace.log_height) {
                return Err(SourceMaskAdapterError::InvalidExpectedAir { air_id, reason: "preprocessed height" });
            }
        }
        let k = avk.symbolic_constraints.interactions.len();
        cap("AIR interactions", k, limits.max_interactions)?;
        interactions = interactions.checked_add(k).ok_or(SourceMaskAdapterError::DimensionOverflow)?;
        cap("total interactions", interactions, limits.max_interactions)?;
        if k != 0 && trace.log_height > raw_log_height {
            return Err(SourceMaskAdapterError::InvalidExpectedAir { air_id, reason: "raw height exceeds fixed admission" });
        }
        n_max = n_max.max(trace.log_height.saturating_sub(l_skip));
    }
    if present == 0 { return Err(SourceMaskAdapterError::EmptyTraces); }
    if interactions == 0 { return Err(SourceMaskAdapterError::NoInteractions); }
    // Counts/logs are admitted. Now form checked products, still without allocation.
    let mut raw_cells = 0usize;
    let mut lifted_cells = 0usize;
    for (air, avk) in expected.iter().zip(&vk.per_air) {
        if let Some(trace) = air.trace {
            let k = avk.symbolic_constraints.interactions.len();
            let h = pow2(trace.log_height)?;
            let lifted = pow2(trace.log_height.max(l_skip))?;
            let raw = k.checked_mul(h).ok_or(SourceMaskAdapterError::DimensionOverflow)?;
            let block = k.checked_mul(lifted).ok_or(SourceMaskAdapterError::DimensionOverflow)?;
            raw_cells = raw_cells.checked_add(raw).ok_or(SourceMaskAdapterError::DimensionOverflow)?;
            lifted_cells = lifted_cells.checked_add(block).ok_or(SourceMaskAdapterError::DimensionOverflow)?;
            cap("raw mask cells", raw_cells, limits.max_raw_cells_per_family)?;
            cap("lifted interaction cells", lifted_cells, limits.max_lifted_leaves)?;
        }
    }
    let total_u64 = u64::try_from(lifted_cells).map_err(|_| SourceMaskAdapterError::DimensionOverflow)?;
    total_u64.checked_add(1).ok_or(SourceMaskAdapterError::DimensionOverflow)?;
    let strict_log = (u64::BITS - total_u64.leading_zeros()) as usize;
    if strict_log < l_skip {
        return Err(SourceMaskAdapterError::Geometry("strict source cube below skip dimension"));
    }
    if strict_log > local_log_height {
        return Err(SourceMaskAdapterError::LocalLimit {
            section: "strict padded source log-height", actual: strict_log, maximum: local_log_height,
        });
    }
    let leaves = pow2(strict_log)?;
    cap("padded source leaves", leaves, limits.max_lifted_leaves)?;
    let n_logup = calculate_n_logup(l_skip, total_u64);
    if n_logup.checked_add(l_skip) != Some(strict_log) {
        return Err(SourceMaskAdapterError::Geometry("native strict bit-length"));
    }
    for (section, family) in [("numerator masks", &masks[0]), ("denominator masks", &masks[1])] {
        if family.len() != raw_cells {
            return Err(SourceMaskAdapterError::Shape { section, expected: raw_cells, actual: family.len() });
        }
    }
    storage::<SC::EF>(raw_cells)?;
    storage::<SC::EF>(leaves)?;
    storage::<usize>(vk.per_air.len())?;
    storage::<(usize, usize, crate::prover::stacked_pcs::StackedSlice)>(interactions)?;
    let source_dimensions = l_skip.checked_add(n_max.max(n_logup))
        .ok_or(SourceMaskAdapterError::DimensionOverflow)?;
    storage::<SC::EF>(source_dimensions)?;
    // Native expected-key trace-height constraints, with checked original integer arithmetic.
    for constraint in &vk.trace_height_constraints {
        if constraint.coefficients.len() != vk.per_air.len() {
            return Err(SourceMaskAdapterError::Geometry("trace-height constraint arity"));
        }
        let mut sum = 0u64;
        for (air_id, air) in expected.iter().enumerate() {
            if let Some(trace) = air.trace {
                let height = u64::try_from(pow2(trace.log_height.max(l_skip))?)
                    .map_err(|_| SourceMaskAdapterError::DimensionOverflow)?;
                let term = height.checked_mul(constraint.coefficients[air_id] as u64)
                    .ok_or(SourceMaskAdapterError::DimensionOverflow)?;
                sum = sum.checked_add(term).ok_or(SourceMaskAdapterError::DimensionOverflow)?;
            }
        }
        if sum >= constraint.threshold as u64 { return Err(SourceMaskAdapterError::TraceHeightConstraint); }
    }
    // All scalar/cell admission passed. Check the SAME base/EF D16 ordering before native helpers.
    for bits in 0..=l_skip {
        if SC::EF::two_adic_generator(bits) != SC::EF::from(SC::F::two_adic_generator(bits)) {
            return Err(SourceMaskAdapterError::UnsupportedProfile("base/EF subgroup ordering"));
        }
    }
    let mut trace_air_ids = reserve(present)?;
    for (air_id, air) in expected.iter().enumerate() {
        if air.trace.is_some() { trace_air_ids.push(air_id); }
    }
    trace_air_ids.sort_by_key(|&air_id| (Reverse(expected[air_id].trace.unwrap().log_height), air_id));
    let mut n_per_trace = reserve(present)?;
    let mut interaction_counts = reserve(present)?;
    let mut heights = reserve(present)?;
    let mut raw_starts = reserve(present)?;
    let mut meta = reserve(present)?;
    let mut raw_cursor = 0usize;
    for &air_id in &trace_air_ids {
        let log_h = expected[air_id].trace.unwrap().log_height;
        let h = pow2(log_h)?;
        let k = vk.per_air[air_id].symbolic_constraints.interactions.len();
        n_per_trace.push(isize::try_from(log_h).ok()
            .and_then(|log_h| isize::try_from(l_skip).ok().and_then(|l| log_h.checked_sub(l)))
            .ok_or(SourceMaskAdapterError::DimensionOverflow)?);
        interaction_counts.push(k);
        heights.push(h);
        raw_starts.push(raw_cursor);
        raw_cursor = raw_cursor.checked_add(k.checked_mul(h)
            .ok_or(SourceMaskAdapterError::DimensionOverflow)?)
            .ok_or(SourceMaskAdapterError::DimensionOverflow)?;
        meta.push((k, log_h.max(l_skip)));
    }
    let layout = StackedLayout::new(0, strict_log, meta).map_err(SourceMaskAdapterError::NativeLayout)?;
    if layout.width() != 1 || layout.height() != leaves || layout.sorted_cols.len() != interactions
        || raw_cursor != raw_cells || layout.mat_starts.len() != present
    {
        return Err(SourceMaskAdapterError::Geometry("native interaction layout dimensions"));
    }
    let mut cursor = 0usize;
    let mut column = 0usize;
    for j in 0..present {
        if layout.mat_starts[j] != column {
            return Err(SourceMaskAdapterError::Geometry("native interaction matrix order"));
        }
        let lifted = heights[j].max(16);
        for k in 0..interaction_counts[j] {
            let &(mat, col, slice) = layout.sorted_cols.get(column)
                .ok_or(SourceMaskAdapterError::Geometry("missing native interaction block"))?;
            if mat != j || col != k || slice.col_idx != 0 || slice.row_idx != cursor
                || slice.log_height() != (heights[j].trailing_zeros() as usize).max(l_skip)
            {
                return Err(SourceMaskAdapterError::Geometry("native interaction block order/span"));
            }
            cursor = cursor.checked_add(lifted).ok_or(SourceMaskAdapterError::DimensionOverflow)?;
            column += 1;
        }
    }
    if cursor != lifted_cells || cursor >= leaves {
        return Err(SourceMaskAdapterError::Geometry("strict native padding boundary"));
    }
    let mut omega = reserve(16)?;
    omega.extend(SC::F::two_adic_generator(l_skip).powers().take(16));
    Ok(OwnedSourceMasks {
        l_skip, params: vk.params.clone(), key_air_count: vk.per_air.len(),
        key_pre_hash: expected_vk.pre_hash, trace_air_ids,
        n_per_trace, interaction_counts, heights, raw_starts, masks, layout,
        n_logup, n_max, leaves, raw_cells, omega,
    })
}

/// Full native W convolution and subgroup-sum identity. The d1 native helper returns
/// exactly D coefficients; W has D coefficients and product degree<=2(D-1).
fn sharp_product<EF: Field>(raw: &[EF], weight: &[EF], d: usize) -> Result<Vec<EF>, SourceMaskAdapterError> {
    if raw.len() != d || weight.len() != d {
        return Err(SourceMaskAdapterError::Geometry("native d1/W polynomial shape"));
    }
    let length = d.checked_mul(2).and_then(|n| n.checked_sub(1))
        .ok_or(SourceMaskAdapterError::DimensionOverflow)?;
    let mut coefficients = zeros::<EF>(length)?;
    for (i, &a) in raw.iter().enumerate() {
        for (j, &b) in weight.iter().enumerate() { coefficients[i + j] += a * b; }
    }
    Ok(coefficients)
}

fn sharp_sum<EF: Field>(raw: &[EF], weight: &[EF], d: usize) -> Result<EF, SourceMaskAdapterError> {
    let coefficients = sharp_product(raw, weight, d)?;
    Ok(coefficients.iter().step_by(d).copied().sum::<EF>() * EF::from_usize(d))
}

impl<SC: StarkProtocolConfig> OwnedSourceMasks<SC> {
    pub fn trace_air_ids(&self) -> &[usize] { &self.trace_air_ids }
    pub fn n_per_trace(&self) -> &[isize] { &self.n_per_trace }
    pub fn n_logup(&self) -> usize { self.n_logup }
    pub fn n_max(&self) -> usize { self.n_max }
    pub fn leaf_count(&self) -> usize { self.leaves }
    pub fn raw_cells_per_family(&self) -> usize { self.raw_cells }
    pub fn layout(&self) -> &StackedLayout { &self.layout }
    pub fn key_pre_hash(&self) -> SC::Digest { self.key_pre_hash }

    /// Diagnostic/quartic input tables from the same owned primitives. Never publish raw
    /// mask values as if this authenticated a hiding relation. No alpha baseline is added.
    pub fn materialize_lifted_tables(&self) -> Result<[Vec<SC::EF>; 2], SourceMaskAdapterError> {
        let mut u = zeros::<SC::EF>(self.leaves)?;
        let mut v = zeros::<SC::EF>(self.leaves)?;
        for &(j, k, slice) in &self.layout.sorted_cols {
            let h = self.heights[j];
            let raw = self.raw_starts[j] + k * h;
            let kernel = native_logup_trace_kernel::<SC::F>(self.l_skip, self.n_per_trace[j]);
            for row in 0..h.max(16) {
                u[slice.row_idx + row] = self.masks[0][raw + row % h] * kernel.numerator_norm;
                v[slice.row_idx + row] = self.masks[1][raw + row % h];
            }
        }
        Ok([u, v])
    }

    /// Derive initial per-AIR terms BEFORE mu/r from the same prechosen primitive tables.
    /// Point length is l_skip+max(n_max,n_logup); its original eta prefix is explicit.
    fn eta_data(&self, eta: &[SC::EF], retain: bool) -> Result<SourceMaskEtaData<SC>, SourceMaskAdapterError> {
        let expected = self.l_skip + self.n_max.max(self.n_logup);
        if eta.len() != expected {
            return Err(SourceMaskAdapterError::Shape { section: "native source point", expected, actual: eta.len() });
        }
        let block_weights = native_logup_block_weights::<SC>(
            self.l_skip, self.n_logup, &self.n_per_trace, &self.interaction_counts, eta,
        );
        let weight = eq_sharp_uni_poly(&eta[..self.l_skip]).into_coeffs();
        let mut per_air = reserve(self.trace_air_ids.len())?;
        let mut retained = if retain { Some(reserve(self.trace_air_ids.len())?) } else { None };
        let mut aggregate = [SC::EF::ZERO; 2];
        for j in 0..self.trace_air_ids.len() {
            let k = self.interaction_counts[j];
            let mut terms = [SC::EF::ZERO; 2];
            let mut pair_polys = None;
            if k != 0 {
                let h = self.heights[j];
                let start = self.raw_starts[j];
                let end = start + h * k;
                let kernel = native_logup_trace_kernel::<SC::F>(self.l_skip, self.n_per_trace[j]);
                let equality = evals_eq_hypercube(&eta[self.l_skip..self.l_skip + kernel.n_lift]);
                let mats = [
                    (ColMajorMatrixView::new(&self.masks[0][start..end], k).into(), false),
                    (ColMajorMatrixView::new(&self.masks[1][start..end], k).into(), false),
                ];
                // n=0 admits H<D and the actual helper wraps row indices moduloH,
                // so ORIGINAL H4 masks are cyclically lifted, never strided/materialized.
                let [numer, denom] = sumcheck_uni_round0_poly(
                    self.l_skip, kernel.n_lift, 1, &mats, |_z, x, rows| {
                        let mut u = SC::EF::ZERO;
                        let mut v = SC::EF::ZERO;
                        for interaction in 0..k {
                            u += block_weights[j][interaction] * rows[0][interaction];
                            v += block_weights[j][interaction] * rows[1][interaction];
                        }
                        [equality[x] * u, equality[x] * v]
                    },
                );
                let mut numerator = numer.into_coeffs();
                for coefficient in &mut numerator { *coefficient *= kernel.numerator_norm; }
                if retain {
                    let u = sharp_product(&numerator, &weight, 16)?;
                    let v = sharp_product(&denom.into_coeffs(), &weight, 16)?;
                    terms = [
                        u.iter().step_by(16).copied().sum::<SC::EF>() * SC::EF::from_u32(16),
                        v.iter().step_by(16).copied().sum::<SC::EF>() * SC::EF::from_u32(16),
                    ];
                    pair_polys = Some([u, v]);
                } else {
                    terms = [
                        sharp_sum(&numerator, &weight, 16)?,
                        sharp_sum(&denom.into_coeffs(), &weight, 16)?,
                    ];
                }
            }
            aggregate[0] += terms[0];
            aggregate[1] += terms[1];
            per_air.push(SourceMaskAirTerms {
                air_id: self.trace_air_ids[j], numerator: terms[0], denominator: terms[1],
            });
            if let Some(polynomials) = &mut retained {
                polynomials.push(if let Some(pair) = pair_polys {
                    pair
                } else {
                    [zeros::<SC::EF>(31)?, zeros::<SC::EF>(31)?]
                });
            }
        }
        Ok(SourceMaskEtaData { block_weights, per_air, aggregate, polynomials: retained })
    }
    pub fn at_eta(&self, eta: &[SC::EF]) -> Result<PendingSourceMaskTerms<'_, SC>, SourceMaskAdapterError> {
        let data = self.eta_data(eta, false)?;
        let mut source_point = reserve(eta.len())?;
        source_point.extend_from_slice(eta);
        Ok(PendingSourceMaskTerms {
            owner: self, source_point, block_weights: data.block_weights,
            per_air: data.per_air, aggregate: data.aggregate,
        })
    }

    pub(crate) fn into_at_eta(self, eta: Vec<SC::EF>) -> Result<OwnedSourceMaskPhase<SC>, SourceMaskAdapterError> {
        let data = self.eta_data(&eta, true)?;
        let polynomials = data.polynomials
            .ok_or(SourceMaskAdapterError::Geometry("missing retained native polynomials"))?;
        Ok(OwnedSourceMaskPhase {
            owner: self, source_point: eta, block_weights: data.block_weights,
            per_air: data.per_air, aggregate: data.aggregate, polynomials,
        })
    }

    pub(crate) fn params(&self) -> &SystemParams { &self.params }
    pub(crate) fn key_air_count(&self) -> usize { self.key_air_count }
    pub(crate) fn heights(&self) -> &[usize] { &self.heights }
    pub(crate) fn interaction_counts(&self) -> &[usize] { &self.interaction_counts }
    pub(crate) fn raw_mask(&self, family: usize) -> &[SC::EF] { &self.masks[family] }
    pub(crate) fn raw_starts(&self) -> &[usize] { &self.raw_starts }

    fn terminal_components(
        &self, source_point: &[SC::EF], block_weights: &[Vec<SC::EF>],
        mu: SC::EF, r: &[SC::EF],
    ) -> Result<(Vec<SourceMaskAirTerms<SC::EF>>, SC::EF), SourceMaskAdapterError> {
        let owner = self;
        let expected = owner.n_max + 1;
        if r.len() != expected {
            return Err(SourceMaskAdapterError::Shape { section: "native batch point", expected, actual: r.len() });
        }
        let (_, sharp) = native_source_eq_kernels::<SC>(
            owner.l_skip, owner.n_max, source_point, r, &owner.omega,
        );
        let mut per_air = reserve(owner.trace_air_ids.len())?;
        let mut value = SC::EF::ZERO;
        let mut mu_power = SC::EF::ONE;
        for j in 0..owner.trace_air_ids.len() {
            let mut pair = [SC::EF::ZERO; 2];
            let kernel = native_logup_trace_kernel::<SC::F>(owner.l_skip, owner.n_per_trace[j]);
            let z = r[0].exp_power_of_2(kernel.point_power);
            let high = &r[1..1 + kernel.n_lift];
            for k in 0..owner.interaction_counts[j] {
                let start = owner.raw_starts[j] + k * owner.heights[j];
                let end = start + owner.heights[j];
                let u = Ple::from_evaluations(kernel.l, &owner.masks[0][start..end])
                    .eval_at_point(kernel.l, z, high);
                let v = Ple::from_evaluations(kernel.l, &owner.masks[1][start..end])
                    .eval_at_point(kernel.l, z, high);
                pair[0] += block_weights[j][k] * u;
                pair[1] += block_weights[j][k] * v;
            }
            pair[0] *= kernel.numerator_norm;
            pair[0] *= sharp[kernel.n_lift];
            pair[1] *= sharp[kernel.n_lift];
            // ZERO-interaction present AIRs still occupy both native interleaving slots.
            value += mu_power * pair[0];
            mu_power *= mu;
            value += mu_power * pair[1];
            mu_power *= mu;
            per_air.push(SourceMaskAirTerms {
                air_id: owner.trace_air_ids[j], numerator: pair[0], denominator: pair[1],
            });
        }
        Ok((per_air, value))
    }

}

impl<'m, SC: StarkProtocolConfig> PendingSourceMaskTerms<'m, SC> {
    pub fn per_air_terms(&self) -> &[SourceMaskAirTerms<SC::EF>] { &self.per_air }
    pub fn aggregate(&self) -> [SC::EF; 2] { self.aggregate }
    pub fn source_point(&self) -> &[SC::EF] { &self.source_point }
    pub fn original_eta(&self) -> &[SC::EF] {
        &self.source_point[..self.owner.l_skip + self.owner.n_logup]
    }

    /// Derive only the native M_mu mask component. Genuine joint Cb=M_mu+Zb and Cq
    /// authentication against the SAME precommitted primitives is still required.
    pub fn terminal_relation<'v>(
        &'v self,
        mu: SC::EF,
        r: &[SC::EF],
    ) -> Result<PendingSourceMaskTerminal<'v, 'm, SC>, SourceMaskAdapterError> {
        let owner = self.owner;
        let expected = owner.n_max + 1;
        if r.len() != expected {
            return Err(SourceMaskAdapterError::Shape { section: "native batch point", expected, actual: r.len() });
        }
        let mut point = reserve(r.len())?;
        point.extend_from_slice(r);
        let (per_air, value) = owner.terminal_components(
            &self.source_point, &self.block_weights, mu, r,
        )?;
        Ok(PendingSourceMaskTerminal { source_terms: self, mu, point, per_air, value })
    }
}

impl<'v, 'm, SC: StarkProtocolConfig> PendingSourceMaskTerminal<'v, 'm, SC> {
    pub fn source_terms(&self) -> &PendingSourceMaskTerms<'m, SC> { self.source_terms }
    pub fn per_air_terms(&self) -> &[SourceMaskAirTerms<SC::EF>] { &self.per_air }
    pub fn batch_point(&self) -> &[SC::EF] { &self.point }
    pub fn mu(&self) -> SC::EF { self.mu }
    pub fn value(&self) -> SC::EF { self.value }
}


impl<SC: StarkProtocolConfig> OwnedSourceMaskPhase<SC> {
    pub(crate) fn owner(&self) -> &OwnedSourceMasks<SC> { &self.owner }
    pub(crate) fn source_point(&self) -> &[SC::EF] { &self.source_point }
    pub(crate) fn per_air_terms(&self) -> &[SourceMaskAirTerms<SC::EF>] { &self.per_air }
    pub(crate) fn aggregate(&self) -> [SC::EF; 2] { self.aggregate }

    pub(crate) fn mask_univariate_coefficients(
        &self, mu: SC::EF,
    ) -> Result<Vec<SC::EF>, SourceMaskAdapterError> {
        let mut result = zeros::<SC::EF>(61)?;
        let mut power = SC::EF::ONE;
        for pair in &self.polynomials {
            for polynomial in pair {
                if polynomial.len() != 31 {
                    return Err(SourceMaskAdapterError::Geometry("retained native mask polynomial shape"));
                }
                for (i, &coefficient) in polynomial.iter().enumerate() {
                    result[i] += power * coefficient;
                }
                power *= mu;
            }
        }
        Ok(result)
    }

    pub(crate) fn terminal_value(
        &self, mu: SC::EF, r: &[SC::EF],
    ) -> Result<SC::EF, SourceMaskAdapterError> {
        self.owner.terminal_components(&self.source_point, &self.block_weights, mu, r)
            .map(|(_, value)| value)
    }
}

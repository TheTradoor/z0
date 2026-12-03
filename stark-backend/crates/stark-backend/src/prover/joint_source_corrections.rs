//! Immutable ordinary primitive inputs and joint corrections, for test-utils only.
//!
//! Six UNSALTED native commitments are a binding experiment, NOT a hiding guarantee or
//! protocol/profile adoption. Splitting random EF10 values into base-field cells does not
//! establish commitment hiding. No RNG, standalone mask openings or accepting path exists.
//! The source owner, zero-sum coefficients and actual primitive PCS objects move together
//! into an owned eta phase. Cb/raw E never have public getters, Debug or serialization.

use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};

use crate::{
    keygen::types::MultiStarkVerifyingKey,
    poly_common::{eval_eq_mle, horner_eval},
    prover::{
        masked_terminal::masked_terminal_expression,
        source_mask_adapter::{
            OwnedSourceMaskPhase, OwnedSourceMasks, SourceMaskAdapterError, SourceMaskAirTerms,
        },
        stacked_pcs::{stacked_commit, StackedLayout, StackedPcsData},
        ColMajorMatrix, CpuColMajorBackend, DeviceMultiStarkProvingKey, MatrixDimensions,
        ProvingContext, ReferenceDevice, StackedPcsError,
    },
    verifier::masked_source::ExpectedSourceAir,
    FiatShamirTranscript, StarkProtocolConfig, SystemParams,
};

const LEAVES: usize = 512;
const ROUNDS: usize = 9;
const DEGREE: usize = 10;
const SOURCE_DEGREE: usize = 60;
const ROOTS: usize = 6;

#[derive(Clone, Copy, Debug)]
pub struct JointCorrectionLimits {
    pub max_airs: usize,
    pub max_interactions: usize,
    pub max_public_values: usize,
    pub max_total_input_cells: usize,
    pub max_stacked_cells_per_commit: usize,
    pub max_rs_cells_per_commit: usize,
    pub max_total_stacked_cells: usize,
    pub max_total_rs_cells: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum JointCorrectionError {
    #[error("{section} has {actual} entries, expected exactly {expected}")]
    Shape { section: &'static str, expected: usize, actual: usize },
    #[error("{section} count {actual} exceeds the local maximum {maximum}")]
    LocalLimit { section: &'static str, actual: usize, maximum: usize },
    #[error("joint correction profile/context rejected: {0}")]
    ContextMismatch(&'static str),
    #[error("source-mask adapter rejected inputs: {0}")]
    SourceMasks(SourceMaskAdapterError),
    #[error("ordinary native commitment rejected inputs: {0}")]
    NativeCommitment(StackedPcsError),
    #[error("zero scale at row {index}")]
    ZeroScale { index: usize },
    #[error("offset table does not have zero Boolean sum")]
    NonZeroOffsetSum,
    #[error("quartic prefix length {actual} exceeds {maximum}")]
    RoundLimit { actual: usize, maximum: usize },
    #[error("eta[4]=1 is unsupported by the selected native raw head interpolation; no resampling")]
    SingularSourcePoint,
    #[error("internally derived joint relation mismatch: {0}")]
    RelationMismatch(&'static str),
    #[error("joint correction dimensions/storage overflow")]
    DimensionOverflow,
    #[error("joint correction reservation failed")]
    AllocationFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JointPrimitiveRole { Scale, Offset, Numerator, Denominator, QuarticFree, SourceFree }

#[derive(Clone, Copy, Debug)]
pub struct JointPrimitiveShape {
    pub role: JointPrimitiveRole,
    pub input_cells: usize,
    pub stacked_height: usize,
    pub stacked_width: usize,
    pub rs_height: usize,
}

/// Private immutable prover inputs. Public diagnostics expose roles/shapes/roots only.
pub struct PreparedJointMaskInputs<SC: StarkProtocolConfig> {
    source: OwnedSourceMasks<SC>,
    r: Vec<SC::EF>,
    s: Vec<SC::EF>,
    quartic: Vec<[SC::EF; 4]>,
    source_uni: Vec<SC::EF>,
    source_bool: [SC::EF; 4],
    expected_public_values: Vec<Vec<SC::F>>,
    roots: [SC::Digest; ROOTS],
    shapes: [JointPrimitiveShape; ROOTS],
    primitive_data: [StackedPcsData<SC::F, SC::Digest>; ROOTS],
}

/// Already public masked endpoint, not authenticated proof authority.
#[derive(Clone, Copy, Debug)]
pub struct BlindedJointTerminal<EF: Field> {
    values: [EF; 5],
}

impl<EF: Field> BlindedJointTerminal<EF> {
    /// [Pbar,Qbar,R,S,Cq]. Cq authentication against the same primitives is still pending.
    pub fn values(&self) -> [EF; 5] { self.values }
}

pub(crate) struct JointMaskEtaPhase<SC: StarkProtocolConfig> {
    source: OwnedSourceMaskPhase<SC>,
    r: Vec<SC::EF>,
    s: Vec<SC::EF>,
    quartic: Vec<[SC::EF; 4]>,
    source_uni: Vec<SC::EF>,
    source_bool: [SC::EF; 4],
    expected_public_values: Vec<Vec<SC::F>>,
    roots: [SC::Digest; ROOTS],
    shapes: [JointPrimitiveShape; ROOTS],
    primitive_data: [StackedPcsData<SC::F, SC::Digest>; ROOTS],
    xi: Vec<SC::EF>,
    alpha: SC::EF,
    terminal: BlindedJointTerminal<SC::EF>,
}

/// This stays inside the private prover witness. No public Cb/raw E diagnostics.
pub(crate) struct JointSourceTerminalWitness<SC: StarkProtocolConfig> {
    _correction: SC::EF,
}

fn cap(section: &'static str, actual: usize, maximum: usize) -> Result<(), JointCorrectionError> {
    if actual > maximum { return Err(JointCorrectionError::LocalLimit { section, actual, maximum }); }
    Ok(())
}

fn shape(section: &'static str, actual: usize, expected: usize) -> Result<(), JointCorrectionError> {
    if actual != expected { return Err(JointCorrectionError::Shape { section, expected, actual }); }
    Ok(())
}

fn reserve<T>(count: usize) -> Result<Vec<T>, JointCorrectionError> {
    count.checked_mul(core::mem::size_of::<T>()).filter(|bytes| *bytes <= isize::MAX as usize)
        .ok_or(JointCorrectionError::DimensionOverflow)?;
    let mut out = Vec::new();
    out.try_reserve_exact(count).map_err(|_| JointCorrectionError::AllocationFailed)?;
    Ok(out)
}

fn zeros<EF: Field>(count: usize) -> Result<Vec<EF>, JointCorrectionError> {
    let mut out = reserve(count)?;
    out.resize(count, EF::ZERO);
    Ok(out)
}

/// Pure coefficient-data utility; not an opening of any retained private witness.
pub fn evaluate_boolean_zero_sum_mask<EF: Field>(free: [EF; 4], t: EF) -> EF {
    let [a, b, c, d] = free;
    horner_eval::<EF, EF, EF>(&[a, -a.double() - b - c - d, b, c, d], t)
}

/// Evaluate caller-supplied known zero-sum coefficient data; no witness access.
pub fn evaluate_quartic_zero_sum_mask<EF: Field>(free: &[[EF; 4]], point: &[EF]) -> Result<EF, JointCorrectionError> {
    validate_quartic_families(free.len())?;
    shape("quartic point", point.len(), free.len())?;
    Ok(free.iter().zip(point).map(|(&mask, &t)| evaluate_boolean_zero_sum_mask(mask, t)).sum())
}

/// True coefficient-space round marginal for caller-supplied known data.
pub fn evaluate_quartic_zero_sum_round<EF: Field>(
    free: &[[EF; 4]], prefix: &[EF], node: EF,
) -> Result<EF, JointCorrectionError> {
    validate_quartic_families(free.len())?;
    if prefix.len() >= free.len() {
        return Err(JointCorrectionError::RoundLimit { actual: prefix.len(), maximum: free.len() - 1 });
    }
    let before: EF = free.iter().zip(prefix).map(|(&mask, &t)| evaluate_boolean_zero_sum_mask(mask, t)).sum();
    let factor = 1usize.checked_shl((free.len() - prefix.len() - 1) as u32)
        .ok_or(JointCorrectionError::DimensionOverflow)?;
    Ok(EF::from_usize(factor) * (before + evaluate_boolean_zero_sum_mask(free[prefix.len()], node)))
}


fn validate_quartic_families(actual: usize) -> Result<(), JointCorrectionError> {
    if actual == 0 {
        return Err(JointCorrectionError::Shape {
            section: "quartic coefficient families minimum", expected: 1, actual,
        });
    }
    if actual > ROUNDS {
        return Err(JointCorrectionError::RoundLimit { actual, maximum: ROUNDS });
    }
    Ok(())
}

/// Build the selected native D16 zero-sum polynomial from explicitly supplied known
/// free coefficients b_1..b_60. This utility accesses no retained witness or commitment.
pub fn source_zero_sum_univariate_coefficients<EF: Field>(
    free: &[EF],
) -> Result<Vec<EF>, JointCorrectionError> {
    shape("source univariate free coefficients", free.len(), SOURCE_DEGREE)?;
    let mut coefficients = zeros::<EF>(SOURCE_DEGREE + 1)?;
    for (i, &value) in free.iter().enumerate() {
        let degree = i + 1;
        coefficients[degree] = value;
        if degree % 16 == 0 { coefficients[0] -= value; }
    }
    Ok(coefficients)
}

fn coefficient_matrix<SC, FN>(
    height: usize, columns: usize, value: FN,
) -> Result<ColMajorMatrix<SC::F>, JointCorrectionError>
where
    SC: StarkProtocolConfig,
    FN: Fn(usize, usize) -> SC::EF,
{
    if columns == 0 || height == 0 || !height.is_power_of_two() {
        return Err(JointCorrectionError::ContextMismatch("primitive input dimensions"));
    }
    let width = columns.checked_mul(DEGREE).ok_or(JointCorrectionError::DimensionOverflow)?;
    let count = width.checked_mul(height).ok_or(JointCorrectionError::DimensionOverflow)?;
    let mut values = reserve(count)?;
    for column in 0..columns {
        for basis in 0..DEGREE {
            for row in 0..height {
                let element = value(column, row);
                values.push(<SC::EF as BasedVectorSpace<SC::F>>::as_basis_coefficients_slice(&element)[basis]);
            }
        }
    }
    let matrix = ColMajorMatrix::new(values, width);
    validate_joint_backing_shape(&matrix, height, width)?;
    Ok(matrix)
}

/// Construct six actual ORDINARY native commitments after complete local admission.
/// Expected statement values are independent caller inputs, not copied from a proof.
/// No hiding mode or RNG is selected. These objects are retained, never recommitted.
#[allow(clippy::too_many_arguments)]
pub fn prepare_joint_mask_inputs<SC: StarkProtocolConfig>(
    device: &ReferenceDevice<SC>,
    expected_vk: &MultiStarkVerifyingKey<SC>,
    expected: &[ExpectedSourceAir<'_, SC::F>],
    source: OwnedSourceMasks<SC>,
    r: Vec<SC::EF>,
    s: Vec<SC::EF>,
    quartic: Vec<[SC::EF; 4]>,
    source_uni_free: Vec<SC::EF>,
    source_bool_free: Vec<[SC::EF; 4]>,
    limits: JointCorrectionLimits,
) -> Result<PreparedJointMaskInputs<SC>, JointCorrectionError>
where SC::F: Ord,
{
    let params = device.params();
    cap("key AIRs", source.key_air_count(), limits.max_airs)?;
    let interactions = source.interaction_counts().iter().try_fold(0usize, |acc, &n|
        acc.checked_add(n).ok_or(JointCorrectionError::DimensionOverflow))?;
    cap("interactions", interactions, limits.max_interactions)?;
    if params != &expected_vk.inner.params || params != source.params()
        || expected_vk.pre_hash != source.key_pre_hash()
        || expected_vk.inner.per_air.len() != source.key_air_count()
    {
        return Err(JointCorrectionError::ContextMismatch("actual key/profile snapshot"));
    }
    if params.l_skip != 4 || params.n_stack != 8 || params.log_blowup != 2
        || params.max_constraint_degree != 3 || params.k_whir() != 4
        || params.whir.rounds.len() != 1 || source.n_max() != 1
        || source.n_logup() != 5 || source.leaf_count() != LEAVES
        || <SC::EF as BasedVectorSpace<SC::F>>::DIMENSION != DEGREE
    {
        return Err(JointCorrectionError::ContextMismatch("selected EF10 mixed native geometry"));
    }
    shape("expected AIRs", expected.len(), source.key_air_count())?;
    shape("R", r.len(), LEAVES)?;
    shape("S", s.len(), LEAVES)?;
    shape("quartic coefficient families", quartic.len(), ROUNDS)?;
    shape("source univariate free coefficients", source_uni_free.len(), SOURCE_DEGREE)?;
    shape("source Boolean coefficient families", source_bool_free.len(), 1)?;
    let mut offset_sum = SC::EF::ZERO;
    for (index, &scale) in r.iter().enumerate() {
        if scale == SC::EF::ZERO { return Err(JointCorrectionError::ZeroScale { index }); }
        offset_sum += s[index];
    }
    if offset_sum != SC::EF::ZERO { return Err(JointCorrectionError::NonZeroOffsetSum); }
    let mut public_count = 0usize;
    for (air_id, air) in expected.iter().enumerate() {
        if air.air_id != air_id { return Err(JointCorrectionError::ContextMismatch("expected AIR order")); }
        let position = source.trace_air_ids().iter().position(|&id| id == air_id);
        match (position, air.trace) {
            (Some(j), Some(trace)) => {
                if trace.log_height != source.heights()[j].trailing_zeros() as usize
                    || trace.public_values.len() != expected_vk.inner.per_air[air_id].params.num_public_values
                    || expected_vk.inner.per_air[air_id].num_interactions() != source.interaction_counts()[j]
                { return Err(JointCorrectionError::ContextMismatch("expected trace/arity/interactions")); }
                public_count = public_count.checked_add(trace.public_values.len())
                    .ok_or(JointCorrectionError::DimensionOverflow)?;
                cap("public values", public_count, limits.max_public_values)?;
            }
            (None, None) => {}
            _ => return Err(JointCorrectionError::ContextMismatch("expected trace presence")),
        }
    }
    // All mask/statement shapes are admitted before products, layout or matrix allocation.
    let mut uv_physical = 0usize;
    for (&h, &k) in source.heights().iter().zip(source.interaction_counts()) {
        let count = h.max(16).checked_mul(k).and_then(|n| n.checked_mul(DEGREE))
            .ok_or(JointCorrectionError::DimensionOverflow)?;
        uv_physical = uv_physical.checked_add(count).ok_or(JointCorrectionError::DimensionOverflow)?;
    }
    let uv_input = source.raw_cells_per_family().checked_mul(DEGREE)
        .ok_or(JointCorrectionError::DimensionOverflow)?;
    let input_cells = [LEAVES * DEGREE, LEAVES * DEGREE, uv_input, uv_input, 64 * DEGREE, 64 * DEGREE];
    let physical = [LEAVES * DEGREE, LEAVES * DEGREE, uv_physical, uv_physical, 64 * DEGREE, 64 * DEGREE];
    let mut total_input = 0usize;
    let mut total_stacked = 0usize;
    let mut total_rs = 0usize;
    let mut widths = [0usize; ROOTS];
    for role in 0..ROOTS {
        total_input = total_input.checked_add(input_cells[role]).ok_or(JointCorrectionError::DimensionOverflow)?;
        let width = physical[role].checked_add(4095).ok_or(JointCorrectionError::DimensionOverflow)? / 4096;
        let expected_width = if role < 2 { 2 } else { 1 };
        if width != expected_width { return Err(JointCorrectionError::ContextMismatch("six primitive widths")); }
        widths[role] = width;
        let stacked = width.checked_mul(4096).ok_or(JointCorrectionError::DimensionOverflow)?;
        let rs = width.checked_mul(16384).ok_or(JointCorrectionError::DimensionOverflow)?;
        cap("stacked cells per primitive", stacked, limits.max_stacked_cells_per_commit)?;
        cap("RS cells per primitive", rs, limits.max_rs_cells_per_commit)?;
        total_stacked = total_stacked.checked_add(stacked).ok_or(JointCorrectionError::DimensionOverflow)?;
        total_rs = total_rs.checked_add(rs).ok_or(JointCorrectionError::DimensionOverflow)?;
    }
    cap("total primitive input cells", total_input, limits.max_total_input_cells)?;
    cap("total primitive stacked cells", total_stacked, limits.max_total_stacked_cells)?;
    cap("total primitive RS cells", total_rs, limits.max_total_rs_cells)?;
    let total_width: usize = widths.iter().sum();
    if total_width > params.w_stack { return Err(JointCorrectionError::ContextMismatch("native combined width budget")); }
    let mut expected_public_values = reserve(expected.len())?;
    for air in expected {
        let mut values = reserve(air.trace.map_or(0, |t| t.public_values.len()))?;
        if let Some(trace) = air.trace { values.extend_from_slice(trace.public_values); }
        expected_public_values.push(values);
    }
    let source_uni = source_zero_sum_univariate_coefficients(&source_uni_free)?;
    drop(source_uni_free);
    let source_bool = source_bool_free.into_iter().next()
        .ok_or(JointCorrectionError::ContextMismatch("missing Boolean coefficients"))?;
    let roles = [JointPrimitiveRole::Scale, JointPrimitiveRole::Offset,
        JointPrimitiveRole::Numerator, JointPrimitiveRole::Denominator,
        JointPrimitiveRole::QuarticFree, JointPrimitiveRole::SourceFree];
    let shapes = std::array::from_fn(|i| JointPrimitiveShape {
        role: roles[i], input_cells: input_cells[i], stacked_height: 4096,
        stacked_width: widths[i], rs_height: 16384,
    });
    let mut roots = reserve(ROOTS)?;
    let mut retained = reserve(ROOTS)?;
    for role in 0..ROOTS {
        let mut matrices = reserve(source.trace_air_ids().len().max(1))?;
        if role == 0 || role == 1 {
            let table = if role == 0 { &r } else { &s };
            matrices.push(coefficient_matrix::<SC, _>(LEAVES, 1, |_, row| table[row])?);
        } else if role == 2 || role == 3 {
            let family = role - 2;
            for j in 0..source.trace_air_ids().len() {
                let h = source.heights()[j];
                let k = source.interaction_counts()[j];
                // Zero-column matrices are omitted from primitive PCS, not source mu slots.
                if k == 0 { continue; }
                let start = source.raw_starts()[j];
                matrices.push(coefficient_matrix::<SC, _>(h, k, |column, row|
                    source.raw_mask(family)[start + column * h + row])?);
            }
        } else if role == 4 {
            matrices.push(coefficient_matrix::<SC, _>(64, 1, |_, row|
                if row < ROUNDS * 4 { quartic[row / 4][row % 4] } else { SC::EF::ZERO })?);
        } else {
            matrices.push(coefficient_matrix::<SC, _>(64, 1, |_, row|
                if row < SOURCE_DEGREE { source_uni[row + 1] } else { source_bool[row - SOURCE_DEGREE] })?);
        }
        let mut meta = reserve(matrices.len())?;
        for matrix in &matrices {
            meta.push((matrix.width(), matrix.height().trailing_zeros() as usize));
        }
        let expected_layout = StackedLayout::new(4, 12, meta)
            .map_err(JointCorrectionError::NativeCommitment)?;
        if expected_layout.width() != widths[role] {
            return Err(JointCorrectionError::ContextMismatch("canonical primitive layout"));
        }
        let mut views = reserve(matrices.len())?;
        views.extend(matrices.iter());
        let (root, data) = stacked_commit(
            device.config().hasher(), params.l_skip, params.n_stack,
            params.log_blowup, params.k_whir(), &views,
        ).map_err(JointCorrectionError::NativeCommitment)?;
        if data.layout.height() != 4096 || data.layout.width() != widths[role]
            || data.tree.backing_matrix().height() != 16384
            || data.tree.backing_matrix().width() != widths[role]
            || !same_layout(&data.layout, &expected_layout)
        { return Err(JointCorrectionError::ContextMismatch("actual primitive dimensions")); }
        roots.push(root);
        retained.push(data);
    }
    let roots = roots.try_into().map_err(|_| JointCorrectionError::ContextMismatch("root count"))?;
    let primitive_data = retained.try_into().map_err(|_| JointCorrectionError::ContextMismatch("primitive count"))?;
    Ok(PreparedJointMaskInputs {
        source, r, s, quartic, source_uni, source_bool,
        expected_public_values, roots, shapes, primitive_data,
    })
}


fn same_layout(a: &StackedLayout, b: &StackedLayout) -> bool {
    a.l_skip() == b.l_skip() && a.height() == b.height() && a.width() == b.width()
        && a.mat_starts == b.mat_starts && a.sorted_cols.len() == b.sorted_cols.len()
        && a.sorted_cols.iter().zip(&b.sorted_cols).all(|(x, y)|
            x.0 == y.0 && x.1 == y.1 && x.2.col_idx == y.2.col_idx
                && x.2.row_idx == y.2.row_idx && x.2.log_height() == y.2.log_height())
}

/// DATA-ONLY matrix storage/metadata check, with no proof authority.
/// ColMajorMatrix height/width are stored fields. Exact metadata AND exact backing
/// length are independently required; neither implies the other. No native slice is read.
pub fn validate_joint_backing_shape<F>(
    matrix: &ColMajorMatrix<F>, expected_height: usize, expected_width: usize,
) -> Result<(), JointCorrectionError> {
    let actual_width = matrix.width();
    if expected_width == 0 || actual_width == 0 {
        return Err(JointCorrectionError::ContextMismatch("matrix width must be positive"));
    }
    if actual_width != expected_width {
        return Err(JointCorrectionError::Shape {
            section: "matrix stored width", expected: expected_width, actual: actual_width,
        });
    }
    if expected_height == 0 || !expected_height.is_power_of_two() {
        return Err(JointCorrectionError::ContextMismatch("expected matrix height must be a positive power of two"));
    }
    let expected_cells = expected_height.checked_mul(expected_width)
        .ok_or(JointCorrectionError::DimensionOverflow)?;
    if matrix.values.len() != expected_cells {
        return Err(JointCorrectionError::Shape {
            section: "matrix backing values", expected: expected_cells, actual: matrix.values.len(),
        });
    }
    // Only after width/product/backing checks do we inspect stored height.
    let actual_height = matrix.height();
    if actual_height != expected_height {
        return Err(JointCorrectionError::Shape {
            section: "matrix stored height", expected: expected_height, actual: actual_height,
        });
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum NativeContextOrder { Unsorted, Canonical }

fn validate_native_context<SC: StarkProtocolConfig>(
    source: &OwnedSourceMasks<SC>, expected_public: &[Vec<SC::F>],
    mpk: &DeviceMultiStarkProvingKey<CpuColMajorBackend<SC>>,
    ctx: &ProvingContext<CpuColMajorBackend<SC>>,
    order: NativeContextOrder,
) -> Result<(), JointCorrectionError> {
    if &mpk.params != source.params() || mpk.vk_pre_hash != source.key_pre_hash()
        || mpk.per_air.len() != source.key_air_count()
        || expected_public.len() != source.key_air_count()
        || ctx.per_trace.len() != source.trace_air_ids().len()
    { return Err(JointCorrectionError::ContextMismatch("native key/context dimensions")); }
    // Bound the full context count, validate IDs and duplicates BEFORE matrix metadata.
    for (i, (air_id, _)) in ctx.per_trace.iter().enumerate() {
        if !source.trace_air_ids().contains(air_id) {
            return Err(JointCorrectionError::ContextMismatch("unexpected native AIR id"));
        }
        if ctx.per_trace[..i].iter().any(|(prior, _)| prior == air_id) {
            return Err(JointCorrectionError::ContextMismatch("duplicate native AIR id"));
        }
        if matches!(order, NativeContextOrder::Canonical) && *air_id != source.trace_air_ids()[i] {
            return Err(JointCorrectionError::ContextMismatch("native present-trace order"));
        }
    }
    for expected_id in source.trace_air_ids() {
        if !ctx.per_trace.iter().any(|(id, _)| id == expected_id) {
            return Err(JointCorrectionError::ContextMismatch("missing native AIR id"));
        }
    }
    for (air_id, trace) in &ctx.per_trace {
        let j = source.trace_air_ids().iter().position(|id| id == air_id)
            .ok_or(JointCorrectionError::ContextMismatch("missing expected native geometry"))?;
        let pk = mpk.per_air.get(*air_id)
            .ok_or(JointCorrectionError::ContextMismatch("native AIR id outside key"))?;
        let height = source.heights()[j];
        validate_joint_backing_shape(&trace.common_main, height, pk.vk.params.width.common_main)?;
        if pk.vk.num_interactions() != source.interaction_counts()[j]
            || trace.public_values != expected_public[*air_id]
            || trace.cached_mains.len() != pk.vk.num_cached_mains()
        { return Err(JointCorrectionError::ContextMismatch("native statement/cache shape")); }
        for (cached, &width) in trace.cached_mains.iter().zip(&pk.vk.params.width.cached_mains) {
            validate_joint_backing_shape(&cached.trace, height, width)?;
        }
    }
    Ok(())
}

impl<SC: StarkProtocolConfig> PreparedJointMaskInputs<SC> {
    pub fn roots(&self) -> [SC::Digest; ROOTS] { self.roots }
    pub fn primitive_shapes(&self) -> &[JointPrimitiveShape; ROOTS] { &self.shapes }
    pub fn primitive_count(&self) -> usize { self.primitive_data.len() }
    pub fn params(&self) -> &SystemParams { self.source.params() }
    pub fn key_pre_hash(&self) -> SC::Digest { self.source.key_pre_hash() }
    pub fn trace_air_ids(&self) -> &[usize] { self.source.trace_air_ids() }
    pub fn n_per_trace(&self) -> &[isize] { self.source.n_per_trace() }

    pub(crate) fn r(&self) -> &[SC::EF] { &self.r }
    pub(crate) fn s(&self) -> &[SC::EF] { &self.s }
    pub(crate) fn validate_native_context(
        &self, mpk: &DeviceMultiStarkProvingKey<CpuColMajorBackend<SC>>,
        ctx: &ProvingContext<CpuColMajorBackend<SC>>,
    ) -> Result<(), JointCorrectionError> {
        validate_native_context(&self.source, &self.expected_public_values, mpk, ctx, NativeContextOrder::Canonical)
    }
    /// Pre-sort data/context precheck. It uses expected AIR heights, never sorting
    /// unvalidated backing data. The sorter itself reads stored height, not a division.
    pub(crate) fn validate_native_backings(
        &self, mpk: &DeviceMultiStarkProvingKey<CpuColMajorBackend<SC>>,
        ctx: &ProvingContext<CpuColMajorBackend<SC>>,
    ) -> Result<(), JointCorrectionError> {
        validate_native_context(&self.source, &self.expected_public_values, mpk, ctx, NativeContextOrder::Unsorted)
    }
    pub(crate) fn quartic_round_mask(
        &self, prefix_eta: &[SC::EF], node: SC::EF,
    ) -> Result<SC::EF, JointCorrectionError> {
        evaluate_quartic_zero_sum_round(&self.quartic, prefix_eta, node)
    }
    pub(crate) fn quartic_value(&self, eta: &[SC::EF]) -> Result<SC::EF, JointCorrectionError> {
        evaluate_quartic_zero_sum_mask(&self.quartic, eta)
    }

    pub(crate) fn finish_quartic(
        self, xi: Vec<SC::EF>, alpha: SC::EF, eta: Vec<SC::EF>,
        raw_terminal: [SC::EF; 4], combined_claim: SC::EF,
    ) -> Result<(BlindedJointTerminal<SC::EF>, JointMaskEtaPhase<SC>), JointCorrectionError> {
        shape("native GKR point", xi.len(), ROUNDS)?;
        shape("quartic eta", eta.len(), ROUNDS)?;
        // Completeness limitation selected explicitly in the new mode only. No retry/reset.
        if eta[4] == SC::EF::ONE { return Err(JointCorrectionError::SingularSourcePoint); }
        let zero_mask = self.quartic_value(&eta)?;
        let equality = eval_eq_mle(&xi, &eta);
        let source = self.source.into_at_eta(eta).map_err(JointCorrectionError::SourceMasks)?;
        let [u, v] = source.aggregate();
        let [p, q, r, s] = raw_terminal;
        let correction = zero_mask - equality * r * (u + (s + alpha) * v);
        let terminal = BlindedJointTerminal { values: [p + u, q + v, r, s, correction] };
        if masked_terminal_expression(equality, alpha, [p + u, q + v, r, s])
            + correction != combined_claim
        { return Err(JointCorrectionError::RelationMismatch("quartic combined terminal")); }
        let phase = JointMaskEtaPhase {
            source, r: self.r, s: self.s, quartic: self.quartic,
            source_uni: self.source_uni, source_bool: self.source_bool,
            expected_public_values: self.expected_public_values,
            roots: self.roots, shapes: self.shapes, primitive_data: self.primitive_data,
            xi, alpha, terminal,
        };
        Ok((terminal, phase))
    }
}

/// Exact new frame: after actual original preamble, BEFORE genuine LogUp PoW/alpha/beta.
/// Ordinary wrappers never call it. This binds messages, not a hiding/acceptance claim.
pub(crate) fn observe_joint_mask_frame<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS, inputs: &PreparedJointMaskInputs<SC>,
) {
    let tag = b"z0/joint-source-corrections/v1";
    for &byte in tag {
        for bit in 0..8 { transcript.observe(SC::F::from_bool(byte & (1 << bit) != 0)); }
    }
    transcript.observe_commit(inputs.key_pre_hash());
    for value in [LEAVES, ROUNDS, 1, 4, 8, 2, 3, DEGREE, ROOTS] {
        for byte in (value as u64).to_le_bytes() {
            for bit in 0..8 { transcript.observe(SC::F::from_bool(byte & (1 << bit) != 0)); }
        }
    }
    for (role, root) in inputs.roots.iter().enumerate() {
        transcript.observe(SC::F::from_usize(role));
        transcript.observe_commit(*root);
    }
}

impl<SC: StarkProtocolConfig> JointMaskEtaPhase<SC> {
    pub(crate) fn eta(&self) -> &[SC::EF] { self.source.source_point() }
    pub(crate) fn xi(&self) -> &[SC::EF] { &self.xi }
    pub(crate) fn alpha(&self) -> SC::EF { self.alpha }
    pub(crate) fn roots(&self) -> [SC::Digest; ROOTS] { self.roots }
    pub(crate) fn params(&self) -> &SystemParams { self.source.owner().params() }
    pub(crate) fn key_pre_hash(&self) -> SC::Digest { self.source.owner().key_pre_hash() }
    pub(crate) fn trace_air_ids(&self) -> &[usize] { self.source.owner().trace_air_ids() }
    pub(crate) fn n_per_trace(&self) -> &[isize] { self.source.owner().n_per_trace() }
    pub(crate) fn primitive_shapes(&self) -> &[JointPrimitiveShape; ROOTS] { &self.shapes }
    pub(crate) fn primitive_count(&self) -> usize { self.primitive_data.len() }
    pub(crate) fn blinded_terminal_values(&self) -> [SC::EF; 5] { self.terminal.values() }
    pub(crate) fn source_terms(&self) -> &[SourceMaskAirTerms<SC::EF>] { self.source.per_air_terms() }
    pub(crate) fn aggregate_masks(&self) -> [SC::EF; 2] { self.source.aggregate() }

    pub(crate) fn validate_native_context(
        &self, mpk: &DeviceMultiStarkProvingKey<CpuColMajorBackend<SC>>,
        ctx: &ProvingContext<CpuColMajorBackend<SC>>,
    ) -> Result<(), JointCorrectionError> {
        validate_native_context(self.source.owner(), &self.expected_public_values, mpk, ctx, NativeContextOrder::Canonical)
    }

    pub(crate) fn mask_univariate_coefficients(
        &self, mu: SC::EF,
    ) -> Result<Vec<SC::EF>, JointCorrectionError> {
        self.source.mask_univariate_coefficients(mu).map_err(JointCorrectionError::SourceMasks)
    }
    pub(crate) fn source_zero_univariate_coefficients(&self) -> Result<Vec<SC::EF>, JointCorrectionError> {
        let mut coefficients = reserve(SOURCE_DEGREE + 1)?;
        coefficients.extend(self.source_uni.iter().map(|&value| value.double()));
        Ok(coefficients)
    }
    pub(crate) fn source_round_additions(
        &self, mu: SC::EF, r0: SC::EF,
    ) -> Result<[SC::EF; 4], JointCorrectionError> {
        let z0 = horner_eval::<SC::EF, SC::EF, SC::EF>(&self.source_uni, r0);
        let mut additions = [SC::EF::ZERO; 4];
        for (i, addition) in additions.iter_mut().enumerate() {
            let node = SC::EF::from_usize(i + 1);
            let mask = self.source.terminal_value(mu, &[r0, node])
                .map_err(JointCorrectionError::SourceMasks)?;
            *addition = mask + z0 + evaluate_boolean_zero_sum_mask(self.source_bool, node);
        }
        Ok(additions)
    }

    pub(crate) fn check_source_terminal(
        &self, mu: SC::EF, r: &[SC::EF], raw_e: SC::EF, combined: SC::EF,
    ) -> Result<JointSourceTerminalWitness<SC>, JointCorrectionError> {
        shape("native source terminal point", r.len(), 2)?;
        let mask = self.source.terminal_value(mu, r).map_err(JointCorrectionError::SourceMasks)?;
        let zero_mask = horner_eval::<SC::EF, SC::EF, SC::EF>(&self.source_uni, r[0])
            + evaluate_boolean_zero_sum_mask(self.source_bool, r[1]);
        let correction = mask + zero_mask;
        if raw_e + correction != combined {
            return Err(JointCorrectionError::RelationMismatch("native combined terminal"));
        }
        Ok(JointSourceTerminalWitness { _correction: correction })
    }

    // Retained immutable witnesses have no public data accessors. These counts are public
    // geometry only; they keep the ownership explicit without serializing private values.
    pub(crate) fn retained_field_entries(&self) -> usize {
        self.r.len() + self.s.len() + 4 * self.quartic.len() + self.source_uni.len() + 4
    }
}

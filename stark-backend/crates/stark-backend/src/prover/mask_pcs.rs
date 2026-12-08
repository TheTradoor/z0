//! Experimental genuine openings of the SAME source-bound R/S coefficient commitments.
//!
//! A Boolean MLE at eta is not a native univariate-skip curve opening. For committed base
//! coefficient PLEs C_kj and basis e_j, use W_eta(Z), the native eq-sharp interpolation of
//! the low-bit Boolean equality weights. The bridge polynomial is
//! H(Z)=W_eta(Z)*sum_b eq_eta_hi(b)*sum_j e_j*(C_Rj(Z,b)+beta*C_Sj(Z,b)).
//! It has degree <=2*(2^l_skip-1). Its subgroup sum is the already-bound vR+beta*vS.
//!
//! Roots/eta/claims come from original source producer requests or the verifier's opaque
//! source-checked pending object, never new peer authority. Bind all H coefficients before z,
//! and all coefficient-column claims before native stacking batching. No division by W(z) or
//! sampled values, no resampling, transcript replay, proof/PCS clones or fake AIR are used.
//! Actual committed columns are evaluated as native PLEs, including when z is a subgroup node.
//!
//! Both original R/S commitments in this scope are UNSALTED ordinary stacked_commit roots.
//! Native standalone shape validation must pin that exact class and the original codeword
//! policy. This ordinary bridge/native PCS component is not joint privacy, ZK, PQ128, or a
//! production payment/default acceptance path. No old codec is added or changed.

use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField};

use crate::{
    poly_common::{eval_eq_sharp_uni, horner_eval, Squarable},
    proof::{StackingProof, WhirProof},
    prover::{
        masked_source::MaskOpeningProverRequests,
        masked_terminal::MaskedTerminalContext,
        poly::{eq_sharp_uni_poly, evals_eq_hypercube, Ple},
        stacked_pcs::{StackedLayout, StackedPcsData},
        stacked_reduction::{prove_stacked_opening_reduction, StackedReductionCpu},
        sumcheck::sumcheck_uni_round0_poly,
        whir::prove_whir_opening,
        CpuColMajorBackend, MatrixDimensions, MatrixView, ReferenceDevice,
        StackedPcsError, WhirProverError,
    },
    FiatShamirTranscript, StarkProtocolConfig, SystemParams,
};

const MASK_PCS_TAG: &[u8] = b"z0/mask-coefficient-pcs/v1";
const BRIDGE_COEFFICIENTS_TAG: &[u8] = b"z0/mask-coefficient-pcs/bridge/v1";
const COLUMN_CLAIMS_TAG: &[u8] = b"z0/mask-coefficient-pcs/column-claims/v1";

/// Rust-only proof of the Boolean-to-native-PCS bridge and actual R/S native openings.
#[derive(Debug)]
pub struct MaskPcsOpeningProof<SC: StarkProtocolConfig> {
    pub bridge_coefficients: Vec<SC::EF>,
    /// R then S; each vector is in the actual extension BASIS coefficient order.
    /// Values are EF evaluations of base-coefficient polynomials, not base-field scalars.
    pub coefficient_claims: [Vec<SC::EF>; 2],
    pub stacking: StackingProof<SC>,
    pub whir: WhirProof<SC>,
}

#[derive(Debug, thiserror::Error)]
pub enum MaskPcsContextError {
    #[error("invalid mask PCS profile/context: {0}")]
    InvalidProfile(&'static str),
    #[error("mask PCS dimensions overflow")]
    DimensionOverflow,
    #[error("mask PCS storage reservation failed")]
    AllocationFailed,
    #[error("native mask PCS layout/data rejected: {0}")]
    Layout(StackedPcsError),
}

#[derive(Debug, thiserror::Error)]
pub enum MaskPcsProverError<EF: Field> {
    #[error("mask PCS context rejected: {0}")]
    Context(MaskPcsContextError),
    #[error("mask role {role} data root differs from the original pre-GKR commitment")]
    RootMismatch { role: usize },
    #[error("native bridge polynomial has {actual} coefficients, expected {expected}")]
    PolynomialShape { expected: usize, actual: usize },
    #[error("native bridge polynomial has nonzero coefficients above its claimed degree")]
    PolynomialTailNonZero,
    #[error("mask Boolean claim mismatch: expected {expected}, actual {actual}")]
    SourceValueMismatch { expected: EF, actual: EF },
    #[error("mask bridge terminal mismatch: expected {expected}, actual {actual}")]
    TerminalMismatch { expected: EF, actual: EF },
    #[error("native mask WHIR proving rejected: {0}")]
    NativeWhir(WhirProverError),
}

pub(crate) struct MaskPcsGeometry {
    pub l_skip: usize,
    pub n_stack: usize,
    pub leaf_count: usize,
    pub mask_rounds: usize,
    pub n_high: usize,
    pub field_degree: usize,
    pub subgroup_size: usize,
    pub bridge_coefficients: usize,
    pub stacked_height: usize,
    pub rs_height: usize,
    pub query_stride: usize,
    pub rows_per_query: usize,
    pub initial_depth: usize,
    pub layouts: [StackedLayout; 2],
}

fn pow2(bits: usize) -> Result<usize, MaskPcsContextError> {
    u32::try_from(bits).ok().and_then(|bits| 1usize.checked_shl(bits))
        .ok_or(MaskPcsContextError::DimensionOverflow)
}

pub(crate) fn mask_pcs_geometry<SC: StarkProtocolConfig>(
    params: &SystemParams,
    context: &MaskedTerminalContext<SC>,
    point: &[SC::EF],
) -> Result<MaskPcsGeometry, MaskPcsContextError> {
    let mask_rounds = context.rounds();
    let leaf_count = context.leaf_count();
    let field_degree = <SC::EF as BasedVectorSpace<SC::F>>::DIMENSION;
    // This isolated bridge admits only the reviewed EF10/D16 coefficient profile.
    // Remaining dimensions still come from the independently trusted source geometry.
    if field_degree != 10 || params.l_skip != 4 {
        return Err(MaskPcsContextError::InvalidProfile("only EF10 with l_skip=4 is supported"));
    }
    if point.len() != mask_rounds || leaf_count != pow2(mask_rounds)?
        || mask_rounds < params.l_skip || field_degree == 0
    {
        return Err(MaskPcsContextError::InvalidProfile("original eta/coefficient geometry"));
    }
    let log_height = params.l_skip.checked_add(params.n_stack)
        .ok_or(MaskPcsContextError::DimensionOverflow)?;
    let log_rs = log_height.checked_add(params.log_blowup)
        .ok_or(MaskPcsContextError::DimensionOverflow)?;
    let n_high = mask_rounds - params.l_skip;
    let subgroup_size = pow2(params.l_skip)?;
    let bridge_coefficients = subgroup_size.checked_sub(1)
        .and_then(|value| value.checked_mul(2)).and_then(|value| value.checked_add(1))
        .ok_or(MaskPcsContextError::DimensionOverflow)?;
    let stacked_height = pow2(log_height)?;
    let rs_height = pow2(log_rs)?;
    if params.whir.k == 0 || params.whir.k > log_rs {
        return Err(MaskPcsContextError::InvalidProfile("native query-group geometry"));
    }
    let initial_depth = log_rs - params.whir.k;
    let query_stride = pow2(initial_depth)?;
    let rows_per_query = pow2(params.k_whir())?;
    if n_high > params.n_stack || params.l_skip > SC::F::TWO_ADICITY
        || params.l_skip > SC::EF::TWO_ADICITY || log_rs > SC::F::TWO_ADICITY
        || SC::EF::two_adic_generator(params.l_skip)
            != SC::EF::from(SC::F::two_adic_generator(params.l_skip))
    {
        return Err(MaskPcsContextError::InvalidProfile("native subgroup/height mismatch"));
    }
    leaf_count.checked_mul(field_degree)
        .and_then(|count| count.checked_mul(core::mem::size_of::<SC::F>()))
        .filter(|bytes| *bytes <= isize::MAX as usize)
        .ok_or(MaskPcsContextError::DimensionOverflow)?;
    let r_layout = StackedLayout::new(
        params.l_skip, log_height, vec![(field_degree, mask_rounds)],
    ).map_err(MaskPcsContextError::Layout)?;
    let s_layout = StackedLayout::new(
        params.l_skip, log_height, vec![(field_degree, mask_rounds)],
    ).map_err(MaskPcsContextError::Layout)?;
    let total_width = r_layout.width().checked_add(s_layout.width())
        .ok_or(MaskPcsContextError::DimensionOverflow)?;
    if total_width > params.w_stack {
        return Err(MaskPcsContextError::InvalidProfile("combined native stacked width"));
    }
    Ok(MaskPcsGeometry {
        l_skip: params.l_skip, n_stack: params.n_stack, leaf_count, mask_rounds, n_high,
        field_degree, subgroup_size, bridge_coefficients, stacked_height, rs_height,
        query_stride, rows_per_query, initial_depth,
        layouts: [r_layout, s_layout],
    })
}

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

fn observe_usize<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    value: usize,
) -> Result<(), MaskPcsContextError> {
    let value = u64::try_from(value).map_err(|_| MaskPcsContextError::DimensionOverflow)?;
    observe_bytes::<SC, TS>(transcript, &value.to_le_bytes());
    Ok(())
}

/// Wrappers must FIRST compare config/device params to their privately retained source params.
/// No peer root, profile, point or value can replace the opaque source-bound expectations.
pub(crate) fn begin_mask_pcs<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    params: &SystemParams,
    context: &MaskedTerminalContext<SC>,
    point: &[SC::EF],
    values: [SC::EF; 2],
) -> Result<(MaskPcsGeometry, SC::EF), MaskPcsContextError> {
    let geometry = mask_pcs_geometry::<SC>(params, context, point)?;
    observe_bytes::<SC, TS>(transcript, MASK_PCS_TAG);
    for value in [
        geometry.leaf_count, geometry.mask_rounds, geometry.l_skip, geometry.n_stack,
        geometry.field_degree, geometry.subgroup_size, geometry.bridge_coefficients,
        params.log_blowup, params.whir.k,
    ] {
        observe_usize::<SC, TS>(transcript, value)?;
    }
    for (role, identity) in [
        (1u8, context.source_binding_id()), (2, context.outer_context()),
        (3, context.layout_id()), (4, context.mask_roots()[0]), (5, context.mask_roots()[1]),
    ] {
        observe_bytes::<SC, TS>(transcript, &[role]);
        transcript.observe_commit(identity);
    }
    for &coordinate in point {
        transcript.observe_ext(coordinate);
    }
    transcript.observe_ext(values[0]);
    transcript.observe_ext(values[1]);
    Ok((geometry, transcript.sample_ext()))
}

fn reserve<T>(count: usize) -> Result<Vec<T>, MaskPcsContextError> {
    count.checked_mul(core::mem::size_of::<T>())
        .filter(|bytes| *bytes <= isize::MAX as usize)
        .ok_or(MaskPcsContextError::DimensionOverflow)?;
    let mut values = Vec::new();
    values.try_reserve_exact(count).map_err(|_| MaskPcsContextError::AllocationFailed)?;
    Ok(values)
}

fn mask_basis<SC: StarkProtocolConfig>() -> Result<Vec<SC::EF>, MaskPcsContextError> {
    let degree = <SC::EF as BasedVectorSpace<SC::F>>::DIMENSION;
    let mut basis = reserve(degree)?;
    for j in 0..degree {
        basis.push(SC::EF::from_basis_coefficients_fn(
            |index| if index == j { SC::F::ONE } else { SC::F::ZERO },
        ));
    }
    Ok(basis)
}

/// Actual basis UNIT VECTORS, never powers of EF::GENERATOR.
pub(crate) fn combine_mask_coefficients<SC: StarkProtocolConfig>(
    values: &[SC::EF],
) -> Result<SC::EF, MaskPcsContextError> {
    let degree = <SC::EF as BasedVectorSpace<SC::F>>::DIMENSION;
    if values.len() != degree {
        return Err(MaskPcsContextError::InvalidProfile("coefficient-claim arity"));
    }
    let basis = mask_basis::<SC>()?;
    Ok(values.iter().zip(basis).map(|(&value, unit)| value * unit).sum())
}

/// Exact trusted bridge shape, phase tag, ALL coefficients, THEN fresh z.
pub(crate) fn observe_mask_bridge_coefficients<
    SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>,
>(
    transcript: &mut TS,
    coefficients: &[SC::EF],
    geometry: &MaskPcsGeometry,
) -> Result<SC::EF, MaskPcsContextError> {
    if coefficients.len() != geometry.bridge_coefficients {
        return Err(MaskPcsContextError::InvalidProfile("bridge coefficient arity"));
    }
    observe_bytes::<SC, TS>(transcript, BRIDGE_COEFFICIENTS_TAG);
    for &coefficient in coefficients {
        transcript.observe_ext(coefficient);
    }
    Ok(transcript.sample_ext())
}

pub(crate) fn observe_mask_coefficient_claims<
    SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>,
>(
    transcript: &mut TS,
    claims: &[Vec<SC::EF>; 2],
) -> Result<(), MaskPcsContextError> {
    let degree = <SC::EF as BasedVectorSpace<SC::F>>::DIMENSION;
    if claims.iter().any(|claim| claim.len() != degree) {
        return Err(MaskPcsContextError::InvalidProfile("coefficient-claim arity"));
    }
    observe_bytes::<SC, TS>(transcript, COLUMN_CLAIMS_TAG);
    for claim in claims {
        for &value in claim {
            transcript.observe_ext(value);
        }
    }
    Ok(())
}

fn validate_data<SC: StarkProtocolConfig>(
    data: &StackedPcsData<SC::F, SC::Digest>,
    expected: &StackedLayout,
    geometry: &MaskPcsGeometry,
) -> Result<(), MaskPcsContextError> {
    if data.layout.l_skip() != expected.l_skip()
        || data.layout.height() != expected.height()
        || data.layout.width() != expected.width()
        || data.layout.mat_starts != expected.mat_starts
        || data.layout.sorted_cols.len() != expected.sorted_cols.len()
        || data.matrix.height() != geometry.stacked_height
        || data.matrix.width() != expected.width()
        || data.tree.backing_matrix().height() != geometry.rs_height
        || data.tree.backing_matrix().width() != expected.width()
        || data.tree.query_stride() != geometry.query_stride
        || data.tree.rows_per_query() != geometry.rows_per_query
        || data.tree.proof_depth() != geometry.initial_depth
    {
        return Err(MaskPcsContextError::InvalidProfile("actual committed mask data/layout"));
    }
    for (actual, expected) in data.layout.sorted_cols.iter().zip(&expected.sorted_cols) {
        if actual.0 != expected.0 || actual.1 != expected.1
            || actual.2.col_idx != expected.2.col_idx || actual.2.row_idx != expected.2.row_idx
            || actual.2.log_height() != expected.2.log_height()
        {
            return Err(MaskPcsContextError::InvalidProfile("actual coefficient column order"));
        }
    }
    #[cfg(feature = "hiding-merkle")]
    if data.tree.salt_width() != 0 {
        return Err(MaskPcsContextError::InvalidProfile("same mask roots must be unsalted"));
    }
    Ok(())
}

fn coefficient_claims<SC: StarkProtocolConfig>(
    data: &StackedPcsData<SC::F, SC::Digest>,
    geometry: &MaskPcsGeometry,
    z: SC::EF,
    high_point: &[SC::EF],
) -> Result<Vec<SC::EF>, MaskPcsContextError> {
    let view = data.mat_view(0);
    let mut claims = reserve(geometry.field_degree)?;
    for column in 0..geometry.field_degree {
        let mut values = reserve(geometry.leaf_count)?;
        for row in 0..geometry.leaf_count {
            values.push(*view.get(row, column).ok_or(
                MaskPcsContextError::InvalidProfile("actual coefficient column bounds"),
            )?);
        }
        // Native coefficient evaluation is defined at z=0 and ALL subgroup nodes; unlike
        // fold_ple_evals it never inverses z-omega_i or rejects/resamples a valid challenge.
        let polynomial = Ple::from_evaluations(geometry.l_skip, &values);
        claims.push(polynomial.eval_at_point(geometry.l_skip, z, high_point));
    }
    Ok(claims)
}

/// Continue the SAME source-prover transcript with real R/S openings. The actual owned data
/// must be retained from the SAME two pre-GKR commitments. No recommit, TS replay or PCS clone.
pub fn prove_mask_pcs_opening<SC, TS>(
    device: &ReferenceDevice<SC>,
    transcript: &mut TS,
    requests: MaskOpeningProverRequests<SC>,
    data: [StackedPcsData<SC::F, SC::Digest>; 2],
) -> Result<MaskPcsOpeningProof<SC>, MaskPcsProverError<SC::EF>>
where
    SC: StarkProtocolConfig,
    SC::F: Ord,
    SC::EF: Ord,
    TS: FiatShamirTranscript<SC>,
{
    if device.params() != requests.params() {
        return Err(MaskPcsProverError::Context(
            MaskPcsContextError::InvalidProfile("source/device parameters differ"),
        ));
    }
    let geometry = mask_pcs_geometry::<SC>(
        requests.params(), requests.context(), requests.point(),
    ).map_err(MaskPcsProverError::Context)?;
    for role in 0..2 {
        validate_data::<SC>(&data[role], &geometry.layouts[role], &geometry)
            .map_err(MaskPcsProverError::Context)?;
        if data[role].commit().map_err(|error| {
            MaskPcsProverError::Context(MaskPcsContextError::Layout(error))
        })? != requests.context().mask_roots()[role] {
            return Err(MaskPcsProverError::RootMismatch { role });
        }
    }
    let (geometry, beta) = begin_mask_pcs::<SC, TS>(
        transcript, requests.params(), requests.context(), requests.point(), requests.values(),
    ).map_err(MaskPcsProverError::Context)?;
    let point = requests.point();
    let low_point = &point[..geometry.l_skip];
    let high_point = &point[geometry.l_skip..];
    let equality_high = evals_eq_hypercube(high_point);
    let weight = eq_sharp_uni_poly(low_point);
    let basis = mask_basis::<SC>().map_err(MaskPcsProverError::Context)?;
    let views = [(data[0].mat_view(0), false), (data[1].mat_view(0), false)];
    let [native_h] = sumcheck_uni_round0_poly(
        geometry.l_skip, geometry.n_high, 2, &views, |z, high_index, rows| {
            let r_value: SC::EF = rows[0].iter().zip(&basis)
                .map(|(&coefficient, &unit)| unit * coefficient).sum();
            let s_value: SC::EF = rows[1].iter().zip(&basis)
                .map(|(&coefficient, &unit)| unit * coefficient).sum();
            [equality_high[high_index] * weight.eval_at_point(SC::EF::from(z))
                * (r_value + beta * s_value)]
        },
    );
    let mut bridge_coefficients = native_h.into_coeffs();
    let native_len = geometry.subgroup_size.checked_mul(2)
        .ok_or(MaskPcsProverError::Context(MaskPcsContextError::DimensionOverflow))?;
    if bridge_coefficients.len() != native_len {
        return Err(MaskPcsProverError::PolynomialShape {
            expected: native_len, actual: bridge_coefficients.len(),
        });
    }
    if bridge_coefficients[geometry.bridge_coefficients..].iter()
        .any(|coefficient| *coefficient != SC::EF::ZERO)
    {
        return Err(MaskPcsProverError::PolynomialTailNonZero);
    }
    bridge_coefficients.truncate(geometry.bridge_coefficients);
    let expected_initial = requests.values()[0] + beta * requests.values()[1];
    let actual_initial = bridge_coefficients.iter().step_by(geometry.subgroup_size)
        .copied().sum::<SC::EF>() * SC::F::from_usize(geometry.subgroup_size);
    if expected_initial != actual_initial {
        return Err(MaskPcsProverError::SourceValueMismatch {
            expected: expected_initial, actual: actual_initial,
        });
    }
    let z = observe_mask_bridge_coefficients::<SC, TS>(
        transcript, &bridge_coefficients, &geometry,
    ).map_err(MaskPcsProverError::Context)?;
    let coefficient_claims = [
        coefficient_claims::<SC>(&data[0], &geometry, z, high_point)
            .map_err(MaskPcsProverError::Context)?,
        coefficient_claims::<SC>(&data[1], &geometry, z, high_point)
            .map_err(MaskPcsProverError::Context)?,
    ];
    let omega_powers: Vec<_> = SC::F::two_adic_generator(geometry.l_skip)
        .powers().take(geometry.subgroup_size).collect();
    let w_at_z = eval_eq_sharp_uni(&omega_powers, low_point, z);
    let combined = combine_mask_coefficients::<SC>(&coefficient_claims[0])
        .map_err(MaskPcsProverError::Context)?
        + beta * combine_mask_coefficients::<SC>(&coefficient_claims[1])
            .map_err(MaskPcsProverError::Context)?;
    let expected_terminal = w_at_z * combined;
    let actual_terminal = horner_eval(&bridge_coefficients, z);
    if expected_terminal != actual_terminal {
        return Err(MaskPcsProverError::TerminalMismatch {
            expected: expected_terminal, actual: actual_terminal,
        });
    }
    observe_mask_coefficient_claims::<SC, TS>(transcript, &coefficient_claims)
        .map_err(MaskPcsProverError::Context)?;
    let mut prism_point = reserve(high_point.len() + 1).map_err(MaskPcsProverError::Context)?;
    prism_point.push(z);
    prism_point.extend_from_slice(high_point);
    let (stacking, u_prism) = prove_stacked_opening_reduction::<
        SC, CpuColMajorBackend<SC>, ReferenceDevice<SC>, TS, StackedReductionCpu<SC>,
    >(
        device, transcript, geometry.n_stack, vec![&data[0], &data[1]],
        coefficient_claims.iter().map(|c| vec![vec![false; c.len()]]).collect(), &prism_point,
    );
    let Some((&u0, rest)) = u_prism.split_first() else {
        return Err(MaskPcsProverError::Context(
            MaskPcsContextError::InvalidProfile("native stacked point is empty"),
        ));
    };
    let u_cube: Vec<_> = u0.exp_powers_of_2().take(geometry.l_skip)
        .chain(rest.iter().copied()).collect();
    let committed = [
        (&data[0].matrix, &data[0].tree), (&data[1].matrix, &data[1].tree),
    ];
    let whir = prove_whir_opening::<SC, TS>(
        transcript, device.config().hasher(), geometry.l_skip, requests.params().log_blowup,
        &requests.params().whir, &committed, &u_cube,
    ).map_err(MaskPcsProverError::NativeWhir)?;
    Ok(MaskPcsOpeningProof { bridge_coefficients, coefficient_claims, stacking, whir })
}

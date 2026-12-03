//! Bounded fixed-view ONE-FOLD oracle coupling, available only with test-utils.
//!
//! This analysis model has4096 extension-field (existing EF10) coefficients, not the
//! current backend's base-field committed cells. Its one fold/final2048 and at most384
//! queried +/- pairs are not the current k4/16-row-leaf profile or an adopted engine.
//!
//! Active R_i=c[16*i+15] equals physical q[16*i] at D16 node1 under the actual native
//! block-IDFT16 plus subset-zeta encoding. The source opening point is
//! (1,1,1,1, eta[0..6], 0,0), so its functional is the native Boolean MLE of R at eta.
//! For equal source values put A(Y)=sum_i deltaR_i*Y^(8*i+7), and interpolate
//! D(Y)=A(Y)+Y^512*T(Y) to vanish at the distinct queried theta^2.
//! The shift is delta c[2j]=-alpha*D_j, delta c[2j+1]=D_j.
//!
//! Thus final G_j=c[2j]+alpha*c[2j+1] is unchanged, and the raw polynomial changes by
//! (X-alpha)*D(X^2), zero at both query signs. Native Mobius weights at low opening1
//! give delta S(x)=(x-alpha)*(2x-1)*MLE(D,(1,1,1,eta,0,0))=0. The high-zero coordinates
//! exclude T; the remaining functional is exactly the difference of source values.
//!
//! For fixed public alpha/eta/query set this is a translation bijection between IDEAL
//! free-E mask spaces, with inverse given by the reversed active difference. It depends
//! on later challenges/queries and is NOT an online prover/simulator, commitment-hiding
//! or Fiat-Shamir/QROM theorem. It excludes current base-F/k4, multi-oracle batching and
//! joint source/GKR/quartic/PCS views. No RNG, seed-entropy or whole-payment/ZK claim.
//! Never use this data-only analysis helper to adapt an already committed witness.

use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField};

use crate::{
    poly_common::horner_eval,
    prover::poly::evals_eq_hypercube,
    StarkProtocolConfig,
};

const WORD: usize = 4096;
const ACTIVE: usize = 64;
const ETA: usize = 6;
const ODD: usize = WORD / 2;
const PREFIX: usize = 512;
const MAX_DRAWS: usize = 384;
const DOMAIN_BITS: usize = 14;

/// Analysis data only, with no proof-authority/acceptance interpretation.
/// The diagnostic shift is NOT part of the claimed preserved oracle view; disclosing
/// it as an extra protocol message would change that view and its privacy obligations.
#[derive(Debug)]
pub struct OneFoldCoupling<EF: Field> {
    word: Vec<EF>,
    odd_delta: Vec<EF>,
    distinct_pairs: usize,
}

impl<EF: Field> OneFoldCoupling<EF> {
    pub fn shifted_word(&self) -> &[EF] { &self.word }
    pub fn odd_delta(&self) -> &[EF] { &self.odd_delta }
    pub fn distinct_pairs(&self) -> usize { self.distinct_pairs }
    /// Move the owned word onward; no full-word clone or replay.
    pub fn into_word(self) -> Vec<EF> { self.word }
}

#[derive(Debug, thiserror::Error)]
pub enum OneFoldCouplingError<EF: Field> {
    #[error("{section} has {actual} entries, expected exactly {expected}")]
    Shape { section: &'static str, expected: usize, actual: usize },
    #[error("query draws {actual} exceed the fixed maximum {maximum}")]
    QueryLimit { actual: usize, maximum: usize },
    #[error("this analysis component requires EF10 and native D16384 support")]
    UnsupportedField,
    #[error("invalid query representative {index}: {reason}")]
    InvalidQuery { index: usize, reason: &'static str },
    #[error("source values differ: original {original}, target {target}")]
    SourceMismatch { original: EF, target: EF },
    #[error("interpolation length {actual} exceeds {maximum}")]
    InterpolationShape { actual: usize, maximum: usize },
    #[error("zero public interpolation divisor at node {index}: {section}")]
    InvalidDivisor { index: usize, section: &'static str },
    #[error("synthetic division has nonzero remainder at node {index}")]
    SyntheticRemainder { index: usize },
    #[error("interpolation value mismatch at node {index}")]
    InterpolationMismatch { index: usize },
    #[error("coupling construction mismatch: {0}")]
    ConstructionMismatch(&'static str),
    #[error("analysis storage dimensions overflow")]
    SizeOverflow,
    #[error("analysis storage reservation failed")]
    AllocationFailed,
}

fn storage<T, EF: Field>(count: usize) -> Result<(), OneFoldCouplingError<EF>> {
    count.checked_mul(core::mem::size_of::<T>())
        .filter(|bytes| *bytes <= isize::MAX as usize)
        .ok_or(OneFoldCouplingError::SizeOverflow)?;
    Ok(())
}

fn reserve<T, EF: Field>(count: usize) -> Result<Vec<T>, OneFoldCouplingError<EF>> {
    storage::<T, EF>(count)?;
    let mut result = Vec::new();
    result.try_reserve_exact(count).map_err(|_| OneFoldCouplingError::AllocationFailed)?;
    Ok(result)
}

fn zeros<F: Field, EF: Field>(count: usize) -> Result<Vec<F>, OneFoldCouplingError<EF>> {
    let mut result = reserve::<F, EF>(count)?;
    result.resize(count, F::ZERO);
    Ok(result)
}

/// O(t^2) base-node interpolation with extension values. Product, synthetic quotient
/// and derivative denominator are base-field polynomials; no cubic Lagrange helper.
fn interpolate<SC: StarkProtocolConfig>(
    nodes: &[SC::F],
    values: &[SC::EF],
) -> Result<Vec<SC::EF>, OneFoldCouplingError<SC::EF>> {
    let t = nodes.len();
    if t != values.len() || t > MAX_DRAWS {
        return Err(OneFoldCouplingError::InterpolationShape {
            actual: t, maximum: MAX_DRAWS,
        });
    }
    // Explicit empty polynomial; do not invoke interpolation or any inversion.
    if t == 0 {
        return Ok(Vec::new());
    }
    let mut product = zeros::<SC::F, SC::EF>(t + 1)?;
    product[0] = SC::F::ONE;
    for (degree, &node) in nodes.iter().enumerate() {
        product[degree + 1] = product[degree];
        for j in (1..=degree).rev() {
            product[j] = product[j - 1] - node * product[j];
        }
        product[0] = -node * product[0];
    }
    let mut quotient = zeros::<SC::F, SC::EF>(t)?;
    let mut coefficients = zeros::<SC::EF, SC::EF>(t)?;
    for (index, (&node, &value)) in nodes.iter().zip(values).enumerate() {
        quotient[t - 1] = product[t];
        for j in (1..t).rev() {
            quotient[j - 1] = product[j] + node * quotient[j];
        }
        if product[0] + node * quotient[0] != SC::F::ZERO {
            return Err(OneFoldCouplingError::SyntheticRemainder { index });
        }
        // Q_i(node_i)=M'(node_i), nonzero for the deduplicated distinct nodes.
        // Check BEFORE inversion, including the singleton derivative1 case.
        let denominator = horner_eval::<SC::F, SC::F, SC::F>(&quotient, node);
        if denominator == SC::F::ZERO {
            return Err(OneFoldCouplingError::InvalidDivisor {
                index, section: "product derivative",
            });
        }
        let weight = value * denominator.inverse();
        for (coefficient, &q) in coefficients.iter_mut().zip(&quotient) {
            *coefficient += weight * q;
        }
    }
    for (index, (&node, &value)) in nodes.iter().zip(values).enumerate() {
        if horner_eval::<SC::EF, SC::F, SC::EF>(&coefficients, node) != value {
            return Err(OneFoldCouplingError::InterpolationMismatch { index });
        }
    }
    Ok(coefficients)
}

/// Consume and translate one owned EF10 word for a FIXED future alpha/query set.
/// All dimensions and native-domain representatives are refused before native helper
/// allocation. Repeated representatives and +/- pairs share a single squared node.
/// Alpha0, empty queries and arbitrary eta are valid; no challenge is resampled.
pub fn couple_onefold_oracle<SC: StarkProtocolConfig>(
    mut word: Vec<SC::EF>,
    target_active: &[SC::EF],
    eta: &[SC::EF],
    alpha: SC::EF,
    query_representatives: &[SC::F],
) -> Result<OneFoldCoupling<SC::EF>, OneFoldCouplingError<SC::EF>> {
    for (section, expected, actual) in [
        ("word", WORD, word.len()),
        ("active vector", ACTIVE, target_active.len()),
        ("eta", ETA, eta.len()),
    ] {
        if actual != expected {
            return Err(OneFoldCouplingError::Shape { section, expected, actual });
        }
    }
    if query_representatives.len() > MAX_DRAWS {
        return Err(OneFoldCouplingError::QueryLimit {
            actual: query_representatives.len(), maximum: MAX_DRAWS,
        });
    }
    if <SC::EF as BasedVectorSpace<SC::F>>::DIMENSION != 10
        || SC::F::TWO_ADICITY < DOMAIN_BITS || SC::EF::TWO_ADICITY < DOMAIN_BITS
    {
        return Err(OneFoldCouplingError::UnsupportedField);
    }
    for (index, &theta) in query_representatives.iter().enumerate() {
        if theta == SC::F::ZERO {
            return Err(OneFoldCouplingError::InvalidQuery { index, reason: "zero point" });
        }
        if theta.exp_u64(1u64 << DOMAIN_BITS) != SC::F::ONE {
            return Err(OneFoldCouplingError::InvalidQuery {
                index, reason: "point is outside actual native D16384",
            });
        }
    }
    storage::<SC::EF, SC::EF>(WORD)?;
    storage::<SC::EF, SC::EF>(ODD)?;
    storage::<SC::EF, SC::EF>(ACTIVE)?;
    storage::<SC::EF, SC::EF>(MAX_DRAWS)?;
    storage::<SC::F, SC::EF>(MAX_DRAWS + 1)?;
    let weights = evals_eq_hypercube(eta);
    let mut original = SC::EF::ZERO;
    let mut target = SC::EF::ZERO;
    for i in 0..ACTIVE {
        original += word[16 * i + 15] * weights[i];
        target += target_active[i] * weights[i];
    }
    if original != target {
        return Err(OneFoldCouplingError::SourceMismatch { original, target });
    }
    drop(weights);
    let mut nodes = reserve::<SC::F, SC::EF>(query_representatives.len())?;
    for &theta in query_representatives {
        let square = theta * theta;
        if !nodes.contains(&square) {
            nodes.push(square);
        }
    }
    let mut odd_delta = zeros::<SC::EF, SC::EF>(ODD)?;
    for i in 0..ACTIVE {
        odd_delta[8 * i + 7] = target_active[i] - word[16 * i + 15];
    }
    let mut values = reserve::<SC::EF, SC::EF>(nodes.len())?;
    for (index, &node) in nodes.iter().enumerate() {
        let divisor = node.exp_u64(PREFIX as u64);
        if divisor == SC::F::ZERO {
            return Err(OneFoldCouplingError::InvalidDivisor {
                index, section: "nonzero squared-node power",
            });
        }
        values.push(-horner_eval::<SC::EF, SC::F, SC::EF>(
            &odd_delta[..PREFIX], node,
        ) * divisor.inverse());
    }
    let tail = interpolate::<SC>(&nodes, &values)?;
    drop(values);
    if PREFIX.checked_add(tail.len()).filter(|&end| end <= ODD).is_none() {
        return Err(OneFoldCouplingError::InterpolationShape {
            actual: tail.len(), maximum: ODD - PREFIX,
        });
    }
    odd_delta[PREFIX..PREFIX + tail.len()].copy_from_slice(&tail);
    drop(tail);
    // Check the final D, not only the interpolated T, at every distinct public node.
    for (index, &node) in nodes.iter().enumerate() {
        if horner_eval::<SC::EF, SC::F, SC::EF>(&odd_delta, node) != SC::EF::ZERO {
            return Err(OneFoldCouplingError::InterpolationMismatch { index });
        }
    }
    for (j, &delta) in odd_delta.iter().enumerate() {
        word[2 * j] -= alpha * delta;
        word[2 * j + 1] += delta;
    }
    for i in 0..ACTIVE {
        if word[16 * i + 15] != target_active[i] {
            return Err(OneFoldCouplingError::ConstructionMismatch("target active cells"));
        }
    }
    Ok(OneFoldCoupling { word, odd_delta, distinct_pairs: nodes.len() })
}

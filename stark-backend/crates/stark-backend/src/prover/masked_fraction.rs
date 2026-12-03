//! Experimental, deterministic construction of coordinated masks for native fraction leaves.
//!
//! This module is pure data transformation and is NOT connected to the prover or verifier.
//! It does not sample randomness, change a transcript, authenticate an oracle, or accept a proof.
//!
//! For a leaf `(p_i,q_i)`, a supplied nonzero scale `r_i`, and prefix difference
//! `s_i=c_(i+1)-c_i`, construct `(r_i*(p_i+s_i*q_i), r_i*q_i)`. All original denominators
//! must also be nonzero. In the existing native `Frac` addition tree, a contiguous subtree
//! `[a,b)` with original pair `(P,Q)` has masked pair
//! `(R*(P+(c_b-c_a)*Q), R*Q)`, where `R` is the product of its leaf scales.
//! Cyclic closure `c_N=c_0` therefore gives root `(R*P,R*Q)`: a zero root numerator is
//! preserved in both directions, and the rational sum is unchanged.
//!
//! For fixed field and leaf count `N`, under IDEAL independent uniform nonzero scales and
//! independent uniform free prefix
//! coordinates, the distribution of masked leaf pairs depends only on the original rational
//! sum. This conditional algebraic view law does not establish any actual entropy law,
//! seed/mask exposure or reuse security, commitment security, or privacy of other protocol
//! messages and oracles. The caller-supplied coordinates may be deterministic and give no hiding.
//!
//! A genuine terminal constraint must authenticate the MULTILINEARIZATION of these pointwise
//! leaf operations against the original committed trace and authenticated mask oracles. It cannot
//! simply multiply their evaluations at a random point. Over the supported BabyBear extensions,
//! take `q=(1,2)`, `r=(1,2)`, zero numerators and constant prefixes. Masked denominators are
//! `(1,4)`. At `x=2`, their multilinear extension evaluates to `7`, whereas
//! `MLE(r)(2)*MLE(q)(2)=3*3=9`. No such terminal binding is implemented here.
//!
//! Whole-view privacy, sound masking entropy, degree/resource composition, and the complete
//! protocol security argument remain open. Transformed leaves must not enter an accepting
//! payment/proof path on the strength of this construction or its component tests.

use p3_field::Field;

use super::fractional_sumcheck_gkr::Frac;

/// Refusals from the isolated fraction-mask construction. No witness values are included.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MaskedFractionError {
    #[error("fraction masking requires a power-of-two leaf count of at least two (got {actual})")]
    LeafCount { actual: usize },
    #[error("leaf count {actual} exceeds caller limit {maximum}")]
    LeafLimit { actual: usize, maximum: usize },
    #[error("scale count {actual} differs from required count {expected}")]
    ScaleCount { expected: usize, actual: usize },
    #[error("prefix count {actual} differs from required count {expected}")]
    PrefixCount { expected: usize, actual: usize },
    #[error("prefix coordinates are not cyclic")]
    PrefixNotCyclic,
    #[error("original denominator is zero at leaf {index}")]
    ZeroDenominator { index: usize },
    #[error("mask scale is zero at leaf {index}")]
    ZeroScale { index: usize },
    #[error("fraction-mask output size exceeds representable allocation bounds")]
    SizeOverflow,
    #[error("fraction-mask output allocation could not be reserved")]
    AllocationFailed,
}

/// Construct a bounded vector of experimental masked native `Frac` leaves.
///
/// `leaves` must have `N>=2` entries with power-of-two `N`, `scales` must have `N` nonzero
/// entries, and `cyclic_prefix` must have `N+1` entries with matching first/last values. Every
/// original denominator must be nonzero. The minimum binary size matches the current native
/// fractional-sumcheck component, which accesses its first binary layer.
///
/// `max_leaves` is an explicit caller policy, not a hidden protocol cap or proof-resource bound.
/// Shape, domain, and representable output-size checks all finish before reserving output storage.
/// Only the output vector is allocated, using fallible reservation; input slices are unchanged.
/// This function does not check an original zero sum and provides no verifier acceptance.
pub fn mask_fractions<EF: Field>(
    leaves: &[Frac<EF>],
    scales: &[EF],
    cyclic_prefix: &[EF],
    max_leaves: usize,
) -> Result<Vec<Frac<EF>>, MaskedFractionError> {
    let n = leaves.len();
    if n < 2 || !n.is_power_of_two() {
        return Err(MaskedFractionError::LeafCount { actual: n });
    }
    if n > max_leaves {
        return Err(MaskedFractionError::LeafLimit {
            actual: n,
            maximum: max_leaves,
        });
    }
    if scales.len() != n {
        return Err(MaskedFractionError::ScaleCount {
            expected: n,
            actual: scales.len(),
        });
    }
    let prefix_len = n.checked_add(1).ok_or(MaskedFractionError::SizeOverflow)?;
    if cyclic_prefix.len() != prefix_len {
        return Err(MaskedFractionError::PrefixCount {
            expected: prefix_len,
            actual: cyclic_prefix.len(),
        });
    }
    if cyclic_prefix[0] != cyclic_prefix[n] {
        return Err(MaskedFractionError::PrefixNotCyclic);
    }
    for (index, leaf) in leaves.iter().enumerate() {
        if leaf.q == EF::ZERO {
            return Err(MaskedFractionError::ZeroDenominator { index });
        }
        if scales[index] == EF::ZERO {
            return Err(MaskedFractionError::ZeroScale { index });
        }
    }
    let bytes = n
        .checked_mul(core::mem::size_of::<Frac<EF>>())
        .ok_or(MaskedFractionError::SizeOverflow)?;
    if bytes > isize::MAX as usize {
        return Err(MaskedFractionError::SizeOverflow);
    }
    // The full validation pass above precedes any output allocation or field transformation.
    let mut masked = Vec::new();
    masked
        .try_reserve_exact(n)
        .map_err(|_| MaskedFractionError::AllocationFailed)?;
    for (index, leaf) in leaves.iter().enumerate() {
        let shift = cyclic_prefix[index + 1] - cyclic_prefix[index];
        masked.push(Frac {
            p: scales[index] * (leaf.p + shift * leaf.q),
            q: scales[index] * leaf.q,
        });
    }
    Ok(masked)
}

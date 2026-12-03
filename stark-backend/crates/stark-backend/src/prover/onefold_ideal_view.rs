//! Deterministic-coin chronological IDEAL one-fold oracle view (test-utils only).
//!
//! This model uses4096 existing EF10 coefficients, one fold/final2048 and at most384
//! nonzero D16384 paired-query draws. It is NOT the current base-F/k4 committed oracle.
//! The only permitted source input is a caller-supplied PUBLIC scalar v=L_eta(R).
//! This helper does not authenticate v or include an earlier source/GKR/quartic view.
//!
//! Native source weights are eq_eta[i] at odd-table indices8*i+7. Their sum is1 for
//! every eta. Write A=lambda(e), lambda(o)=v. Native low opening1 Mobius weights give
//! sigma(x)=(2x-1)*(A+x*v). Send sigma(1),sigma(2), then receive alpha. Conditional on
//! A,alpha, the final G=e+alpha*o is uniform on lambda(G)=A+alpha*v and independent
//! of the odd table. Its free tail o[512..2048] has1536 coordinates. At <=384 distinct
//! nonzero squared nodes their Vandermonde map is surjective, so each new O(Y) remains
//! independent uniform even under adaptive queries; duplicate/sign queries reuse O(Y).
//!
//! The EXACT ideal-law qualification assumes independent uniform E coins for A,
//! every free G coordinate and each newly queried O(Y), independent of the fixed
//! source/eta and appropriate earlier view. Caller-supplied deterministic fixtures
//! are not randomness, entropy or a cryptographic simulator. No RNG is called here.
//! Commitments/hash/Fiat-Shamir/QROM timing, base-F/k4, multi-oracle batching, earlier
//! source messages, finite-seed entropy, native ZK and whole-payment security remain
//! separate OPEN obligations. No proof/verification/acceptance path consumes this data.

use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField};

use crate::{
    poly_common::horner_eval,
    prover::poly::evals_eq_hypercube,
    StarkProtocolConfig,
};

const ETA: usize = 6;
const ACTIVE: usize = 64;
const FINAL: usize = 2048;
const FREE: usize = FINAL - 1;
const MAX_DRAWS: usize = 384;
const DOMAIN_BITS: usize = 14;

#[derive(Debug, thiserror::Error)]
pub enum OneFoldIdealError {
    #[error("{section} has {actual} entries, expected exactly {expected}")]
    Shape { section: &'static str, expected: usize, actual: usize },
    #[error("this analysis view requires EF10 and native D16384 support")]
    UnsupportedField,
    #[error("native source weights do not supply the required nonzero pivot")]
    WeightConstraint,
    #[error("ideal-view storage dimensions overflow")]
    SizeOverflow,
    #[error("ideal-view storage reservation failed")]
    AllocationFailed,
    #[error("successful query draws {successful} reached the fixed maximum {maximum}")]
    DrawLimit { successful: usize, maximum: usize },
    #[error("invalid query representative: {reason}")]
    InvalidQuery { reason: &'static str },
    #[error("a new squared query node requires exactly one fresh odd-value coin")]
    MissingFreshCoin,
    #[error("a duplicate/sign query must reuse its cached coin and supply None")]
    UnexpectedFreshCoin,
    #[error("ideal-view construction mismatch: {0}")]
    ConstructionMismatch(&'static str),
}

/// Prefix phase: only public v/eta and the first scalar coin have been supplied.
/// Obtain the two messages before consuming this phase with the later fold challenge.
pub struct OneFoldIdealPrefix<SC: StarkProtocolConfig> {
    source_value: SC::EF,
    a_coin: SC::EF,
    weights: Vec<SC::EF>,
    pivot: usize,
    messages: [SC::EF; 2],
}

/// Final/query phase. Fields are private; only successful paired answers change state.
/// No source vector or full4096 coefficient word is stored or reconstructed.
pub struct OneFoldIdealOracle<SC: StarkProtocolConfig> {
    alpha: SC::EF,
    final_coefficients: Vec<SC::EF>,
    cache: Vec<(SC::F, SC::EF)>,
    successful: usize,
}

/// One chronological raw-pair answer; this is analysis data, not a proof verdict.
pub struct OneFoldIdealPairAnswer<SC: StarkProtocolConfig> {
    representative: SC::F,
    squared_node: SC::F,
    rows: [SC::EF; 2],
    is_new_pair: bool,
}

impl<SC: StarkProtocolConfig> OneFoldIdealPairAnswer<SC> {
    pub fn representative(&self) -> SC::F { self.representative }
    pub fn squared_node(&self) -> SC::F { self.squared_node }
    /// Values at the supplied theta, then at its negative.
    pub fn rows(&self) -> [SC::EF; 2] { self.rows }
    pub fn is_new_pair(&self) -> bool { self.is_new_pair }
}

fn storage<T>(count: usize) -> Result<(), OneFoldIdealError> {
    count.checked_mul(core::mem::size_of::<T>())
        .filter(|bytes| *bytes <= isize::MAX as usize)
        .ok_or(OneFoldIdealError::SizeOverflow)?;
    Ok(())
}

fn lambda<SC: StarkProtocolConfig>(weights: &[SC::EF], table: &[SC::EF]) -> SC::EF {
    weights.iter().enumerate().map(|(i, &weight)| table[8 * i + 7] * weight).sum()
}

/// Start using only the PUBLIC source value, fixed eta and first deterministic coin.
/// With ideal fresh uniform A, the two messages have their exact native conditional law.
/// No fold challenge, final-table coins, future query points or source vector are inputs.
pub fn begin_onefold_ideal<SC: StarkProtocolConfig>(
    public_v: SC::EF,
    eta: &[SC::EF],
    a_coin: SC::EF,
) -> Result<OneFoldIdealPrefix<SC>, OneFoldIdealError> {
    if eta.len() != ETA {
        return Err(OneFoldIdealError::Shape {
            section: "eta", expected: ETA, actual: eta.len(),
        });
    }
    if <SC::EF as BasedVectorSpace<SC::F>>::DIMENSION != 10
        || SC::F::TWO_ADICITY < DOMAIN_BITS || SC::EF::TWO_ADICITY < DOMAIN_BITS
    {
        return Err(OneFoldIdealError::UnsupportedField);
    }
    storage::<SC::EF>(ACTIVE)?;
    let weights = evals_eq_hypercube(eta);
    if weights.len() != ACTIVE || weights.iter().copied().sum::<SC::EF>() != SC::EF::ONE {
        return Err(OneFoldIdealError::WeightConstraint);
    }
    let pivot = weights.iter().position(|weight| *weight != SC::EF::ZERO)
        .ok_or(OneFoldIdealError::WeightConstraint)?;
    let messages = [
        a_coin + public_v,
        SC::EF::from_u32(3) * a_coin + SC::EF::from_u32(6) * public_v,
    ];
    Ok(OneFoldIdealPrefix { source_value: public_v, a_coin, weights, pivot, messages })
}

impl<SC: StarkProtocolConfig> OneFoldIdealPrefix<SC> {
    pub fn messages(&self) -> [SC::EF; 2] { self.messages }
    /// Public eta-derived coordinate omitted from the2047 free final coins.
    pub fn pivot_coordinate(&self) -> usize { 8 * self.pivot + 7 }
    pub fn pivot_weight(&self) -> SC::EF { self.weights[self.pivot] }

    /// Consume the prefix after the verifier supplies alpha, including alpha0/1/2.
    /// The2047 supplied coins are in ascending final-coordinate order EXCLUDING the
    /// first nonzero source-weight pivot8*i+7. Independent uniform coins give uniform
    /// G on its required hyperplane. This operation moves the input Vec and inserts
    /// one pivot; it never clones a final table or full4096 word.
    ///
    /// A transition error consumes its owned inputs and creates no oracle. Query-stage
    /// errors, in contrast, preserve an already-created oracle exactly.
    pub fn respond_to_fold(
        self,
        alpha: SC::EF,
        mut free_g: Vec<SC::EF>,
    ) -> Result<OneFoldIdealOracle<SC>, OneFoldIdealError> {
        if free_g.len() != FREE {
            return Err(OneFoldIdealError::Shape {
                section: "free final coefficients", expected: FREE, actual: free_g.len(),
            });
        }
        storage::<SC::EF>(FINAL)?;
        storage::<(SC::F, SC::EF)>(MAX_DRAWS)?;
        let pivot_weight = *self.weights.get(self.pivot)
            .ok_or(OneFoldIdealError::WeightConstraint)?;
        if pivot_weight == SC::EF::ZERO {
            return Err(OneFoldIdealError::WeightConstraint);
        }
        let pivot_coordinate = 8 * self.pivot + 7;
        if pivot_coordinate >= FINAL {
            return Err(OneFoldIdealError::WeightConstraint);
        }
        // Reserve the complete future cache now. No successful query can allocate.
        let mut cache = Vec::new();
        cache.try_reserve_exact(MAX_DRAWS).map_err(|_| OneFoldIdealError::AllocationFailed)?;
        free_g.try_reserve_exact(1).map_err(|_| OneFoldIdealError::AllocationFailed)?;
        free_g.insert(pivot_coordinate, SC::EF::ZERO);
        let required = self.a_coin + alpha * self.source_value;
        let other_sum = lambda::<SC>(&self.weights, &free_g);
        // The only field inverse: a checked NONZERO native lambda weight, never alpha
        // or theta-alpha. Arbitrary eta still supplies a pivot because sum(weights)=1.
        free_g[pivot_coordinate] = (required - other_sum) * pivot_weight.inverse();
        if lambda::<SC>(&self.weights, &free_g) != required {
            return Err(OneFoldIdealError::ConstructionMismatch("final hyperplane"));
        }
        Ok(OneFoldIdealOracle { alpha, final_coefficients: free_g, cache, successful: 0 })
    }
}

impl<SC: StarkProtocolConfig> OneFoldIdealOracle<SC> {
    pub fn final_coefficients(&self) -> &[SC::EF] { &self.final_coefficients }
    pub fn successful_draws(&self) -> usize { self.successful }
    pub fn distinct_pairs(&self) -> usize { self.cache.len() }
    pub fn into_final_coefficients(self) -> Vec<SC::EF> { self.final_coefficients }

    /// Query adaptively after G. A NEW theta^2 requires Some(b), and duplicate/sign
    /// queries require None and reuse b. The exact ideal-law assumption is a fresh
    /// independent UNIFORM E value on each new squared node; this helper enforces
    /// coin arity/cache consistency, not randomness or entropy of caller data.
    ///
    /// ALL errors leave final coefficients, cache and counters unchanged. The cap
    /// counts SUCCESSFUL draws including duplicates. Invalid/domain/coin errors do
    /// not spend a draw. After validation the answer is computed without mutation,
    /// then the preallocated cache/counter are committed with no fallible operations.
    pub fn query_pair(
        &mut self,
        theta: SC::F,
        fresh_odd_coin: Option<SC::EF>,
    ) -> Result<OneFoldIdealPairAnswer<SC>, OneFoldIdealError> {
        if self.successful >= MAX_DRAWS {
            return Err(OneFoldIdealError::DrawLimit {
                successful: self.successful, maximum: MAX_DRAWS,
            });
        }
        if theta == SC::F::ZERO {
            return Err(OneFoldIdealError::InvalidQuery { reason: "zero point" });
        }
        if theta.exp_u64(1u64 << DOMAIN_BITS) != SC::F::ONE {
            return Err(OneFoldIdealError::InvalidQuery {
                reason: "point is outside actual native D16384",
            });
        }
        let squared_node = theta * theta;
        let existing = self.cache.iter().find(|(node, _)| *node == squared_node)
            .map(|(_, coin)| *coin);
        let (coin, is_new_pair) = match (existing, fresh_odd_coin) {
            (Some(coin), None) => (coin, false),
            (Some(_), Some(_)) => return Err(OneFoldIdealError::UnexpectedFreshCoin),
            (None, Some(coin)) => (coin, true),
            (None, None) => return Err(OneFoldIdealError::MissingFreshCoin),
        };
        let g_at_node = horner_eval::<SC::EF, SC::F, SC::EF>(
            &self.final_coefficients, squared_node,
        );
        let theta_ext = SC::EF::from(theta);
        let rows = [
            g_at_node + (theta_ext - self.alpha) * coin,
            g_at_node + (-theta_ext - self.alpha) * coin,
        ];
        // successful<384 and cache.len()<=successful; capacity was reserved384.
        if is_new_pair {
            self.cache.push((squared_node, coin));
        }
        self.successful += 1;
        Ok(OneFoldIdealPairAnswer { representative: theta, squared_node, rows, is_new_pair })
    }
}

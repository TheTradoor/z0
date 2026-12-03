//! Batch constraints (M5 step 1, plan 13.14): the native
//! `verifier::batch_constraints::verify_zerocheck_and_logup`, up to its final evaluation.
//!
//! After GKR has reduced the LogUp sum to `p(xi)`, `q(xi)`, the batch-constraint protocol proves
//! the zerocheck of every AIR and the two LogUp input-layer claims in one sumcheck:
//!
//! 1. per trace the prover sends its share `(p_T, q_T)` of the two claims;
//!    `p(xi) = sum p_T` and `q(xi) = alpha + sum q_T` ([`BatchClaimAir`]);
//! 2. the sumcheck claim is `sum_T p_T mu^(2T) + q_T mu^(2T+1)` (same AIR);
//! 3. the univariate round over the skip domain (`stack::StackUniAir`, the same relation);
//! 4. `n_max` sumcheck rounds of degree `d + 1` ([`BatchSumcheckAir`]);
//! 5. the last claim equals the batched evaluation of all constraints and interactions at the
//!    column openings: not written yet (it evaluates the AIRs' symbolic constraints).
//!
//! [`BatchShape`] holds what the layout needs from the verifying key and the trace heights;
//! [`BatchLayout`] gives the transcript position of every message from the vk hash to the column
//! openings, where the stacked reduction (`stack::StackLayout`) continues.

use openvm_stark_backend::{
    calculate_n_logup,
    interaction::{BusIndex, InteractionBuilder},
    keygen::types::MultiStarkVerifyingKey0,
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir, StarkProtocolConfig,
};
use p3_baby_bear::BabyBear;

use crate::{
    ef10::{self, coeffs, Ef10, Ext, D},
    gkr::{gkr_witness, GkrLayout, GkrWitness},
    poseidon2_24::DIGEST,
};

/// One present trace, in the native sorted order (by decreasing height, then AIR id).
#[derive(Clone, Debug)]
pub struct TraceShape {
    pub air_id: usize,
    /// `log_height - l_skip` (negative for traces shorter than the skip domain).
    pub n: isize,
    pub interactions: usize,
    pub need_rot: bool,
    /// Columns per part, in the order of the proof's column openings: common main, preprocessed
    /// (if any), cached mains.
    pub parts: Vec<usize>,
    pub has_preprocessed: bool,
    /// Transcript positions of the AIR public values.
    pub t_public_values: Vec<usize>,
}

/// What the transcript layout depends on: the verifying key and the trace heights.
#[derive(Clone, Debug)]
pub struct BatchShape {
    pub l_skip: usize,
    pub max_constraint_degree: usize,
    pub traces: Vec<TraceShape>,
    /// Transcript elements before `alpha` (vk hash, commitments, heights, public values).
    pub preamble: usize,
}

impl BatchShape {
    /// `log_heights[air]`: the trace's log height, `None` for an absent AIR.
    pub fn new<SC: StarkProtocolConfig>(mvk: &MultiStarkVerifyingKey0<SC>, log_heights: &[Option<usize>]) -> Self {
        let l_skip = mvk.params.l_skip;
        assert_eq!(mvk.params.logup.pow_bits, 0, "only parameter sets without grinding are supported");
        assert_eq!(log_heights.len(), mvk.per_air.len());
        // The native order of `prepare_verification`.
        let mut ids: Vec<usize> = (0..log_heights.len()).filter(|&a| log_heights[a].is_some()).collect();
        ids.sort_by_key(|&a| (core::cmp::Reverse(log_heights[a].unwrap()), a));
        // vk hash and the common main commitment, then per AIR.
        let mut preamble = 2 * DIGEST;
        let mut t_public_values = Vec::with_capacity(mvk.per_air.len());
        for (vk, h) in mvk.per_air.iter().zip(log_heights) {
            preamble += usize::from(!vk.is_required);
            if h.is_some() {
                preamble += if vk.preprocessed_data.is_some() { DIGEST } else { 1 };
                preamble += DIGEST * vk.params.width.cached_mains.len();
            }
            t_public_values.push((preamble..preamble + vk.params.num_public_values).collect::<Vec<_>>());
            preamble += vk.params.num_public_values;
        }
        let traces = ids
            .iter()
            .map(|&air_id| {
                let vk = &mvk.per_air[air_id];
                let w = &vk.params.width;
                let mut parts = vec![w.common_main];
                parts.extend(w.preprocessed);
                parts.extend(w.cached_mains.iter().copied());
                TraceShape {
                    air_id,
                    n: log_heights[air_id].unwrap() as isize - l_skip as isize,
                    interactions: vk.symbolic_constraints.interactions.len(),
                    need_rot: vk.params.need_rot,
                    parts,
                    has_preprocessed: vk.preprocessed_data.is_some(),
                    t_public_values: t_public_values[air_id].clone(),
                }
            })
            .collect();
        Self { l_skip, max_constraint_degree: mvk.params.max_constraint_degree, traces, preamble }
    }

    pub fn total_interactions(&self) -> u64 {
        self.traces.iter().map(|t| (t.interactions as u64) << (self.l_skip + t.n.max(0) as usize)).sum()
    }

    pub fn n_logup(&self) -> usize {
        calculate_n_logup(self.l_skip, self.total_interactions())
    }

    pub fn n_max(&self) -> usize {
        self.traces.iter().map(|t| t.n).max().unwrap().max(0) as usize
    }

    /// Degree of the sumcheck round polynomials.
    pub fn s_deg(&self) -> usize {
        self.max_constraint_degree + 1
    }

    /// Coefficients of the univariate round polynomial.
    pub fn n_uni(&self) -> usize {
        (self.max_constraint_degree + 1) * ((1 << self.l_skip) - 1) + 1
    }
}

/// Transcript positions (absolute) of the batch-constraint messages.
#[derive(Clone, Debug)]
pub struct BatchLayout {
    pub t_alpha: usize,
    pub t_beta: usize,
    /// `None` if no trace has interactions.
    pub gkr: Option<GkrLayout>,
    /// Positions of the coordinates of `xi` (`l_skip + max(n_max, n_logup)`): GKR's point, then
    /// directly sampled coordinates.
    pub t_xi: Vec<usize>,
    pub t_lambda: usize,
    /// Per trace `p_T`; `q_T` follows it.
    pub t_terms: Vec<usize>,
    pub t_mu: usize,
    pub t_coeffs: usize,
    pub n_uni: usize,
    pub t_r0: usize,
    /// Per sumcheck round: the position of `s(1)` (`s_deg` evaluations follow each other) and of
    /// the challenge.
    pub rounds: Vec<(usize, usize)>,
    pub s_deg: usize,
    /// `[trace][part][column]`: the position of the column's opening; its rotation follows.
    pub t_openings: Vec<Vec<Vec<usize>>>,
    /// The first position after the column openings.
    pub end: usize,
}

impl BatchLayout {
    pub fn new(shape: &BatchShape) -> Self {
        let t_alpha = shape.preamble;
        let t_beta = t_alpha + D;
        let mut at = t_beta + D;
        let n_logup = shape.n_logup();
        let (gkr, mut t_xi) = if shape.total_interactions() > 0 {
            let g = GkrLayout::new(at, shape.l_skip + n_logup);
            at = g.end;
            let xi = g.t_xi();
            (Some(g), xi)
        } else {
            (None, Vec::new())
        };
        let n_max = shape.n_max();
        while t_xi.len() < shape.l_skip + n_max.max(n_logup) {
            t_xi.push(at);
            at += D;
        }
        let t_lambda = at;
        at += D;
        let t_terms = (0..shape.traces.len()).map(|i| at + 2 * D * i).collect();
        at += 2 * D * shape.traces.len();
        let t_mu = at;
        let t_coeffs = t_mu + D;
        let n_uni = shape.n_uni();
        let t_r0 = t_coeffs + n_uni * D;
        at = t_r0 + D;
        let s_deg = shape.s_deg();
        let rounds = (0..n_max)
            .map(|_| {
                at += (s_deg + 1) * D;
                (at - (s_deg + 1) * D, at - D)
            })
            .collect();
        // Common main of every trace first, then the other parts trace by trace.
        let mut t_openings: Vec<Vec<Vec<usize>>> = shape.traces.iter().map(|t| vec![Vec::new(); t.parts.len()]).collect();
        let mut place = |slot: &mut Vec<usize>, columns: usize| {
            *slot = (0..columns).map(|c| at + 2 * D * c).collect();
            at += 2 * D * columns;
        };
        for (t, trace) in shape.traces.iter().enumerate() {
            place(&mut t_openings[t][0], trace.parts[0]);
        }
        for (t, trace) in shape.traces.iter().enumerate() {
            for (part, &columns) in trace.parts.iter().enumerate().skip(1) {
                place(&mut t_openings[t][part], columns);
            }
        }
        Self { t_alpha, t_beta, gkr, t_xi, t_lambda, t_terms, t_mu, t_coeffs, n_uni, t_r0, rounds, s_deg, t_openings, end: at }
    }

    /// `true` = sampled, for every operation from `alpha` to the last column opening.
    pub fn is_sample(&self) -> Vec<bool> {
        let mut ops = vec![false; self.end - self.t_alpha];
        let base = self.t_alpha;
        let mut sampled = |t: usize| ops[t - base..t - base + D].fill(true);
        sampled(self.t_alpha);
        sampled(self.t_beta);
        let gkr_len = self.gkr.as_ref().map_or(0, |g| g.layers.len());
        for &t in &self.t_xi[gkr_len..] {
            sampled(t);
        }
        sampled(self.t_lambda);
        sampled(self.t_mu);
        sampled(self.t_r0);
        for &(_, t) in &self.rounds {
            sampled(t);
        }
        if let Some(g) = &self.gkr {
            for (i, s) in g.is_sample().into_iter().enumerate() {
                ops[g.t_q0 - base + i] = s;
            }
        }
        ops
    }

    /// Positions of `r_0 ..= r_n_max`.
    pub fn t_r(&self) -> Vec<usize> {
        core::iter::once(self.t_r0).chain(self.rounds.iter().map(|&(_, t)| t)).collect()
    }

    /// Adds the transcript lookups of GKR, [`BatchClaimAir`], the univariate round and
    /// [`BatchSumcheckAir`] (per base element).
    pub fn add_lookups(&self, lookups: &mut [u32]) {
        if let Some(g) = &self.gkr {
            g.add_lookups(lookups);
        }
        let mut span = |from: usize, to: usize| lookups[from..to].iter_mut().for_each(|x| *x += 1);
        span(self.t_alpha, self.t_alpha + D);
        span(self.t_terms[0], self.t_r0 + D);
        for &(t, r) in &self.rounds {
            span(t, r + D);
        }
    }
}

/// Every intermediate value of the native batch-constraint verifier up to the final evaluation.
#[derive(Clone, Debug)]
pub struct BatchWitness {
    pub alpha: Ef10,
    pub beta: Ef10,
    pub gkr: Option<GkrWitness>,
    pub xi: Vec<Ef10>,
    pub lambda: Ef10,
    /// `(p_T, q_T)` per trace.
    pub terms: Vec<(Ef10, Ef10)>,
    pub mu: Ef10,
    pub sum_claim: Ef10,
    pub uni_coeffs: Vec<Ef10>,
    /// `r_0 ..= r_n_max`.
    pub r: Vec<Ef10>,
    /// The value of the univariate round polynomial at `r_0`.
    pub first_claim: Ef10,
    /// Per sumcheck round: the claim entering it and `s(1..=s_deg)`.
    pub rounds: Vec<(Ef10, Vec<Ef10>)>,
    /// The claim after the last round (the native evaluated claim must equal it).
    pub last_claim: Ef10,
    /// `[trace][part][column]`: the opening and its rotation.
    pub openings: Vec<Vec<Vec<(Ef10, Ef10)>>>,
}

/// Forward differences `Delta^k e_0` of the evaluations `e_0 ..= e_d` at `0 ..= d`.
fn forward_differences<E: PrimeCharacteristicRing>(evals: &[Ext<E>]) -> Vec<Ext<E>> {
    let mut cur = evals.to_vec();
    let mut out = Vec::with_capacity(evals.len());
    while !cur.is_empty() {
        out.push(cur[0].clone());
        cur = cur.windows(2).map(|w| ef10::sub(&w[1], &w[0])).collect();
    }
    out
}

/// The polynomial through `(0, claim - s_1), (1, s_1), .., (d, s_d)` at `r`, in Newton form:
/// `sum_k Delta^k e_0 binom(r, k)` with the binomials `binom[k - 2] = binom(r, k)` for `k >= 2`.
fn newton_at<E: PrimeCharacteristicRing>(claim: &Ext<E>, s: &[Ext<E>], r: &Ext<E>, binom: &[Ext<E>]) -> Ext<E> {
    let mut evals = vec![ef10::sub(claim, &s[0])];
    evals.extend(s.iter().cloned());
    let delta = forward_differences(&evals);
    let mut out = ef10::add(&delta[0], &ef10::mul(&delta[1], r));
    for (d, b) in delta[2..].iter().zip(binom) {
        out = ef10::add(&out, &ef10::mul(d, b));
    }
    out
}

/// `binom(r, k) = binom(r, k - 1) (r - (k - 1)) / k`.
fn binom_step<E: PrimeCharacteristicRing>(prev: &Ext<E>, r: &Ext<E>, k: usize, inv_k: &E) -> Ext<E> {
    let shifted = ef10::sub(r, &ef10::from_base(E::from_usize(k - 1)));
    ef10::scale(&ef10::mul(prev, &shifted), inv_k)
}

fn native(x: &Ext<BabyBear>) -> Ef10 {
    ef10::from_coeffs(x)
}

/// `binom(r, 2) ..= binom(r, d)`.
fn binomials(r: Ef10, d: usize) -> Vec<Ef10> {
    let mut out = Vec::with_capacity(d - 1);
    let mut prev = r;
    for k in 2..=d {
        prev = native(&binom_step(&coeffs(prev), &coeffs(r), k, &BabyBear::from_usize(k).inverse()));
        out.push(prev);
    }
    out
}

/// The round polynomial of degree `s.len()` through `(0, claim - s[0])`, `(i, s[i - 1])` at `r`.
pub fn round_poly_at(claim: Ef10, s: &[Ef10], r: Ef10) -> Ef10 {
    let binom: Vec<Ext<BabyBear>> = binomials(r, s.len()).into_iter().map(coeffs).collect();
    let s: Vec<Ext<BabyBear>> = s.iter().map(|&x| coeffs(x)).collect();
    native(&newton_at(&coeffs(claim), &s, &coeffs(r), &binom))
}

/// Replays the native batch-constraint verifier on the transcript, up to the final evaluation.
/// Returns `None` where the native verifier rejects (GKR, the numerator and denominator sums, the
/// univariate round).
pub fn batch_witness(shape: &BatchShape, layout: &BatchLayout, transcript: &[BabyBear]) -> Option<BatchWitness> {
    use openvm_stark_backend::poly_common::horner_eval;
    let ext = |at: usize| ef10::from_coeffs(&core::array::from_fn(|k| transcript[at + k]));
    let (alpha, beta) = (ext(layout.t_alpha), ext(layout.t_beta));
    let gkr = match &layout.gkr {
        Some(g) => Some(gkr_witness(g, transcript)?),
        None => None,
    };
    let (mut p, mut q) = gkr.as_ref().map_or((Ef10::ZERO, alpha), |g| (g.numer, g.denom));
    let xi = layout.t_xi.iter().map(|&t| ext(t)).collect();
    let lambda = ext(layout.t_lambda);
    let terms: Vec<(Ef10, Ef10)> = layout.t_terms.iter().map(|&t| (ext(t), ext(t + D))).collect();
    let mu = ext(layout.t_mu);
    let (mut sum_claim, mut mu_pow) = (Ef10::ZERO, Ef10::ONE);
    for &(pt, qt) in &terms {
        p -= pt;
        q -= qt;
        sum_claim += (pt + qt * mu) * mu_pow;
        mu_pow *= mu * mu;
    }
    if p != Ef10::ZERO || q != alpha {
        return None;
    }
    let uni_coeffs: Vec<Ef10> = (0..layout.n_uni).map(|c| ext(layout.t_coeffs + c * D)).collect();
    let order = 1usize << shape.l_skip;
    let sum: Ef10 = uni_coeffs.iter().step_by(order).copied().sum();
    if sum_claim != sum * BabyBear::from_usize(order) {
        return None;
    }
    let mut r = vec![ext(layout.t_r0)];
    let first_claim: Ef10 = horner_eval::<Ef10, Ef10, Ef10>(&uni_coeffs, r[0]);
    let mut claim = first_claim;
    let mut rounds = Vec::with_capacity(layout.rounds.len());
    for &(t, tr) in &layout.rounds {
        let s: Vec<Ef10> = (0..layout.s_deg).map(|i| ext(t + i * D)).collect();
        let rj = ext(tr);
        let next = round_poly_at(claim, &s, rj);
        rounds.push((claim, s));
        claim = next;
        r.push(rj);
    }
    let openings = layout
        .t_openings
        .iter()
        .map(|parts| parts.iter().map(|cols| cols.iter().map(|&t| (ext(t), ext(t + D))).collect()).collect())
        .collect();
    Some(BatchWitness { alpha, beta, gkr, xi, lambda, terms, mu, sum_claim, uni_coeffs, r, first_claim, rounds, last_claim: claim, openings })
}

fn put(row: &mut [BabyBear], at: usize, x: Ef10) {
    row[at..at + D].copy_from_slice(&coeffs(x));
}

// ---------------------------------------------------------------------------------------------
// The per-trace terms.
// ---------------------------------------------------------------------------------------------

/// `p_T` on a trace row, `alpha` on the tail row.
pub const BC_P: usize = 0;
pub const BC_Q: usize = D;
/// Running sums of `p_T`, `q_T`.
pub const BC_SP: usize = 2 * D;
pub const BC_SQ: usize = 3 * D;
/// Running `sum p_T mu^(2T) + q_T mu^(2T+1)`.
pub const BC_ACC: usize = 4 * D;
/// `mu^(2T)`.
pub const BC_MUPOW: usize = 5 * D;
pub const BC_MU: usize = 6 * D;
/// `mu^2`.
pub const BC_MU2: usize = 7 * D;
/// `p_T + mu q_T`.
pub const BC_M: usize = 8 * D;
/// Main width of [`BatchClaimAir`].
pub const BATCH_CLAIM_WIDTH: usize = 9 * D;

const PB_FIRST: usize = 0;
const PB_STEP: usize = 1;
const PB_TAIL: usize = 2;
const PB_T: usize = 3;

/// The per-trace terms, one row per trace and a tail row: `p(xi) = sum p_T`,
/// `q(xi) = alpha + sum q_T`, and the sumcheck claim `sum p_T mu^(2T) + q_T mu^(2T+1)`.
///
/// Buses: transcript bus (`p_T`, `q_T`; `mu` on the first row; `alpha` on the tail row); result
/// bus (receives GKR's `(p(xi)[10], q(xi)[10])` on the tail row; without interactions there is no
/// GKR and both sums are constrained to zero); sum bus (sends `(0, claim[10])` on the tail row).
pub struct BatchClaimAir {
    transcript_bus: BusIndex,
    result_bus: BusIndex,
    sum_bus: BusIndex,
    t_alpha: usize,
    t_mu: usize,
    has_gkr: bool,
    prep: RowMajorMatrix<BabyBear>,
}

impl BatchClaimAir {
    pub fn new(transcript_bus: BusIndex, result_bus: BusIndex, sum_bus: BusIndex, layout: &BatchLayout) -> Self {
        let n = layout.t_terms.len();
        let rows = (n + 1).next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * 4];
        for (i, &t) in layout.t_terms.iter().enumerate() {
            prep[i * 4 + PB_FIRST] = BabyBear::from_bool(i == 0);
            prep[i * 4 + PB_STEP] = BabyBear::ONE;
            prep[i * 4 + PB_T] = BabyBear::from_usize(t);
        }
        prep[n * 4 + PB_TAIL] = BabyBear::ONE;
        Self {
            transcript_bus,
            result_bus,
            sum_bus,
            t_alpha: layout.t_alpha,
            t_mu: layout.t_mu,
            has_gkr: layout.gkr.is_some(),
            prep: RowMajorMatrix::new(prep, 4),
        }
    }
}

impl BaseAirWithPublicValues<BabyBear> for BatchClaimAir {}
impl PartitionedBaseAir<BabyBear> for BatchClaimAir {}
impl BaseAir<BabyBear> for BatchClaimAir {
    fn width(&self) -> usize {
        BATCH_CLAIM_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for BatchClaimAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let at = |col: usize| -> Ext<AB::Expr> { ef10::read(local, col) };
        let (pt, qt, sp, sq, acc, mupow, mu, mu2, m) =
            (at(BC_P), at(BC_Q), at(BC_SP), at(BC_SQ), at(BC_ACC), at(BC_MUPOW), at(BC_MU), at(BC_MU2), at(BC_M));
        let (first, step, tail) = (p[PB_FIRST].clone(), p[PB_STEP].clone(), p[PB_TAIL].clone());
        let zero = || ef10::from_base(AB::Expr::ZERO);

        ef10::assert_eq(builder, &mu2, &ef10::mul(&mu, &mu));
        ef10::assert_eq_when(builder, &step, &m, &ef10::add(&pt, &ef10::mul(&mu, &qt)));
        ef10::assert_eq_when(builder, &first, &sp, &zero());
        ef10::assert_eq_when(builder, &first, &sq, &zero());
        ef10::assert_eq_when(builder, &first, &acc, &zero());
        ef10::assert_eq_when(builder, &first, &mupow, &ef10::one());
        // The tail follows the last trace, so no transition selector is needed.
        ef10::assert_eq_when(builder, &step, &ef10::read(next, BC_SP), &ef10::add(&sp, &pt));
        ef10::assert_eq_when(builder, &step, &ef10::read(next, BC_SQ), &ef10::add(&sq, &qt));
        ef10::assert_eq_when(builder, &step, &ef10::read(next, BC_ACC), &ef10::add(&acc, &ef10::mul(&m, &mupow)));
        ef10::assert_eq_when(builder, &step, &ef10::read(next, BC_MUPOW), &ef10::mul(&mupow, &mu2));
        // `mu` is the same on every row (padding included); the first row binds it.
        let next_mu: Ext<AB::Expr> = ef10::read(next, BC_MU);
        for k in 0..D {
            let at = AB::Expr::from_usize(k);
            builder.when_transition().assert_zero(next_mu[k].clone() - mu[k].clone());
            builder.push_interaction(self.transcript_bus, [AB::Expr::from_usize(self.t_mu + k), mu[k].clone()], first.clone(), 1);
            builder.push_interaction(self.transcript_bus, [p[PB_T].clone() + at.clone(), pt[k].clone()], step.clone(), 1);
            builder.push_interaction(self.transcript_bus, [p[PB_T].clone() + at + AB::Expr::from_usize(D), qt[k].clone()], step.clone(), 1);
            // On the tail row the `p` column holds `alpha`.
            builder.push_interaction(self.transcript_bus, [AB::Expr::from_usize(self.t_alpha + k), pt[k].clone()], tail.clone(), 1);
        }
        if self.has_gkr {
            let mut result: Vec<AB::Expr> = sp.to_vec();
            result.extend(ef10::add(&sq, &pt));
            builder.push_interaction(self.result_bus, result, -tail.clone(), 1);
        } else {
            ef10::assert_eq_when(builder, &tail, &sp, &zero());
            ef10::assert_eq_when(builder, &tail, &sq, &zero());
        }
        let mut claim = vec![AB::Expr::ZERO];
        claim.extend(acc.iter().cloned());
        builder.push_interaction(self.sum_bus, claim, tail, 1);
    }
}

/// Main trace of [`BatchClaimAir`].
pub fn batch_claim_trace(w: &BatchWitness) -> RowMajorMatrix<BabyBear> {
    let n = w.terms.len();
    let rows = (n + 1).next_power_of_two();
    let mut values = vec![BabyBear::ZERO; rows * BATCH_CLAIM_WIDTH];
    let mu2 = w.mu * w.mu;
    let (mut sp, mut sq, mut acc, mut mupow) = (Ef10::ZERO, Ef10::ZERO, Ef10::ZERO, Ef10::ONE);
    for r in 0..rows {
        let row = &mut values[r * BATCH_CLAIM_WIDTH..(r + 1) * BATCH_CLAIM_WIDTH];
        put(row, BC_MU, w.mu);
        put(row, BC_MU2, mu2);
        if r <= n {
            put(row, BC_SP, sp);
            put(row, BC_SQ, sq);
            put(row, BC_ACC, acc);
            put(row, BC_MUPOW, mupow);
        }
        if let Some(&(pt, qt)) = w.terms.get(r) {
            let m = pt + w.mu * qt;
            put(row, BC_P, pt);
            put(row, BC_Q, qt);
            put(row, BC_M, m);
            sp += pt;
            sq += qt;
            acc += m * mupow;
            mupow *= mu2;
        } else if r == n {
            put(row, BC_P, w.alpha);
        }
    }
    RowMajorMatrix::new(values, BATCH_CLAIM_WIDTH)
}

// ---------------------------------------------------------------------------------------------
// The sumcheck rounds.
// ---------------------------------------------------------------------------------------------

const PR_ACTIVE: usize = 0;
const PR_FIRST: usize = 1;
const PR_LAST: usize = 2;
const PR_CHAIN: usize = 3;
const PR_T: usize = 4;
const PR_WIDTH: usize = 5;

/// The sumcheck rounds after the univariate round, one row per round, with round polynomials of
/// degree `d` given by their evaluations at `1 ..= d`.
///
/// Columns: the claim, `s(1) ..= s(d)`, the challenge `r`, `binom(r, 2) ..= binom(r, d)`, the
/// next claim.
///
/// Buses: transcript bus (the evaluations and the challenge, consecutive); claim bus (receives
/// `(0, 0, claim[10])` on the first round, sends `(0, 1, claim[10])` on the last).
pub struct BatchSumcheckAir {
    transcript_bus: BusIndex,
    claim_bus: BusIndex,
    d: usize,
    prep: RowMajorMatrix<BabyBear>,
}

impl BatchSumcheckAir {
    pub fn new(transcript_bus: BusIndex, claim_bus: BusIndex, layout: &BatchLayout) -> Self {
        assert!(layout.s_deg >= 2);
        let n = layout.rounds.len();
        let rows = n.max(1).next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * PR_WIDTH];
        for (i, &(t, _)) in layout.rounds.iter().enumerate() {
            let p = &mut prep[i * PR_WIDTH..(i + 1) * PR_WIDTH];
            p[PR_ACTIVE] = BabyBear::ONE;
            p[PR_FIRST] = BabyBear::from_bool(i == 0);
            p[PR_LAST] = BabyBear::from_bool(i + 1 == n);
            p[PR_CHAIN] = BabyBear::from_bool(i + 1 < n);
            p[PR_T] = BabyBear::from_usize(t);
        }
        Self { transcript_bus, claim_bus, d: layout.s_deg, prep: RowMajorMatrix::new(prep, PR_WIDTH) }
    }

    /// Column of `s(1)`.
    pub const S: usize = D;

    fn col_r(&self) -> usize {
        (1 + self.d) * D
    }
    fn col_binom(&self) -> usize {
        (2 + self.d) * D
    }
    fn col_out(&self) -> usize {
        (1 + 2 * self.d) * D
    }
}

impl BaseAirWithPublicValues<BabyBear> for BatchSumcheckAir {}
impl PartitionedBaseAir<BabyBear> for BatchSumcheckAir {}
impl BaseAir<BabyBear> for BatchSumcheckAir {
    fn width(&self) -> usize {
        (2 + 2 * self.d) * D
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for BatchSumcheckAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let at = |col: usize| -> Ext<AB::Expr> { ef10::read(local, col) };
        let d = self.d;
        let claim = at(0);
        let s: Vec<Ext<AB::Expr>> = (0..d).map(|i| at(Self::S + i * D)).collect();
        let r = at(self.col_r());
        let binom: Vec<Ext<AB::Expr>> = (0..d - 1).map(|i| at(self.col_binom() + i * D)).collect();
        let out = at(self.col_out());

        // All-zero padding rows satisfy these relations.
        let mut prev = r.clone();
        for (i, b) in binom.iter().enumerate() {
            let k = i + 2;
            ef10::assert_eq(builder, b, &binom_step(&prev, &r, k, &AB::Expr::from(BabyBear::from_usize(k).inverse())));
            prev = b.clone();
        }
        ef10::assert_eq(builder, &out, &newton_at(&claim, &s, &r, &binom));
        // A chained row is never the last row of the trace.
        ef10::assert_eq_when(builder, &p[PR_CHAIN], &ef10::read(next, 0), &out);

        for k in 0..D {
            for (i, x) in s.iter().chain([&r]).enumerate() {
                let t = p[PR_T].clone() + AB::Expr::from_usize(i * D + k);
                builder.push_interaction(self.transcript_bus, [t, x[k].clone()], p[PR_ACTIVE].clone(), 1);
            }
        }
        let mut first = vec![AB::Expr::ZERO, AB::Expr::ZERO];
        first.extend(claim.iter().cloned());
        builder.push_interaction(self.claim_bus, first, -p[PR_FIRST].clone(), 1);
        let mut last = vec![AB::Expr::ZERO, AB::Expr::ONE];
        last.extend(out.iter().cloned());
        builder.push_interaction(self.claim_bus, last, p[PR_LAST].clone(), 1);
    }
}

/// Main trace of [`BatchSumcheckAir`].
pub fn batch_sumcheck_trace(layout: &BatchLayout, w: &BatchWitness) -> RowMajorMatrix<BabyBear> {
    let d = layout.s_deg;
    let width = (2 + 2 * d) * D;
    let rows = w.rounds.len().max(1).next_power_of_two();
    let mut values = vec![BabyBear::ZERO; rows * width];
    for (i, (claim, s)) in w.rounds.iter().enumerate() {
        let row = &mut values[i * width..(i + 1) * width];
        let r = w.r[i + 1];
        put(row, 0, *claim);
        for (k, &x) in s.iter().enumerate() {
            put(row, (1 + k) * D, x);
        }
        put(row, (1 + d) * D, r);
        for (k, b) in binomials(r, d).into_iter().enumerate() {
            put(row, (2 + d + k) * D, b);
        }
        put(row, (1 + 2 * d) * D, round_poly_at(*claim, s, r));
    }
    RowMajorMatrix::new(values, width)
}

//! The GKR verifier of the fractional sumcheck (M5 step 1, plan 13.14): the native
//! `verifier::fractional_sumcheck_gkr::verify_gkr`.
//!
//! GKR reduces the LogUp sum `sum_y p(y) / q(y) = 0` over the hypercube of `R = l_skip + n_logup`
//! variables to the two claims `p(xi)`, `q(xi)` at a random point `xi`. Layer `j` of the tree has
//! `j` variables:
//!
//! * layer 0: the four claims give the root, `p = p0 q1 + p1 q0 = 0` and `q = q0 q1 = q0_claim`;
//! * layer `j >= 1`: a sumcheck of `j` rounds with cubic round polynomials reduces the claim
//!   `numer + lambda_j denom` of layer `j - 1` to the layer's four claims, which must satisfy
//!   `(p0 q1 + p1 q0 + lambda_j q0 q1) eq(xi_prev, rho) = claim`;
//! * the four claims are reduced to one point with `mu_j`: `numer = p0 + mu (p1 - p0)`,
//!   `denom = q0 + mu (q1 - q0)`, and the point becomes `xi = (mu_j, rho)`.
//!
//! Two AIRs: [`GkrSumcheckAir`] (one row per sumcheck round) and [`GkrLayerAir`] (one row per
//! layer). The point `xi` is never a bus message: its coordinates are transcript samples, so every
//! user looks them up at the positions of [`GkrLayout`].

use openvm_stark_backend::{
    interaction::{BusIndex, InteractionBuilder},
    p3_air::{Air, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir,
};
use p3_baby_bear::BabyBear;

use crate::ef10::{self, coeffs, Ef10, Ext, D};

/// Transcript positions of one GKR layer.
#[derive(Clone, Debug)]
pub struct GkrLayerLayout {
    /// The batching challenge `lambda_j` (layers `j >= 1`).
    pub t_lambda: Option<usize>,
    /// Per sumcheck round the position of `s(1)`; `s(2)`, `s(3)` and the challenge follow it.
    pub t_rounds: Vec<usize>,
    /// `p0`; `q0`, `p1`, `q1` follow it.
    pub t_claims: usize,
    pub t_mu: usize,
}

/// Transcript positions (absolute) of the GKR messages.
#[derive(Clone, Debug)]
pub struct GkrLayout {
    pub t_q0: usize,
    pub layers: Vec<GkrLayerLayout>,
    /// The first position after GKR.
    pub end: usize,
}

impl GkrLayout {
    /// `start`: the position of `q0_claim`; `total_rounds = l_skip + n_logup > 0`.
    pub fn new(start: usize, total_rounds: usize) -> Self {
        assert!(total_rounds > 0);
        let mut at = start + D;
        let mut layers = Vec::with_capacity(total_rounds);
        for j in 0..total_rounds {
            let t_lambda = (j > 0).then(|| {
                at += D;
                at - D
            });
            let t_rounds = (0..j)
                .map(|_| {
                    at += 4 * D;
                    at - 4 * D
                })
                .collect();
            let t_claims = at;
            let t_mu = at + 4 * D;
            at += 5 * D;
            layers.push(GkrLayerLayout { t_lambda, t_rounds, t_claims, t_mu });
        }
        Self { t_q0: start, layers, end: at }
    }

    /// `true` = sampled, for every operation of GKR.
    pub fn is_sample(&self) -> Vec<bool> {
        let mut ops = vec![false; self.end - self.t_q0];
        let mut sampled = |t: usize| ops[t - self.t_q0..t - self.t_q0 + D].fill(true);
        for l in &self.layers {
            if let Some(t) = l.t_lambda {
                sampled(t);
            }
            for &t in &l.t_rounds {
                sampled(t + 3 * D);
            }
            sampled(l.t_mu);
        }
        ops
    }

    /// Position of coordinate `i` of the point after layer `j`: `xi = (mu_j, rho_0, ..)`.
    pub fn t_point(&self, j: usize, i: usize) -> usize {
        if i == 0 {
            self.layers[j].t_mu
        } else {
            self.layers[j].t_rounds[i - 1] + 3 * D
        }
    }

    /// Positions of the final point `xi` (`total_rounds` coordinates).
    pub fn t_xi(&self) -> Vec<usize> {
        let last = self.layers.len() - 1;
        (0..self.layers.len()).map(|i| self.t_point(last, i)).collect()
    }

    /// Adds the transcript lookups of the two GKR AIRs (per base element).
    pub fn add_lookups(&self, lookups: &mut [u32]) {
        let mut ext = |t: usize| lookups[t..t + D].iter_mut().for_each(|x| *x += 1);
        ext(self.t_q0);
        for (j, l) in self.layers.iter().enumerate() {
            if let Some(t) = l.t_lambda {
                ext(t);
            }
            for (i, &t) in l.t_rounds.iter().enumerate() {
                for k in 0..4 {
                    ext(t + k * D);
                }
                ext(self.t_point(j - 1, i));
            }
            for k in 0..5 {
                ext(l.t_claims + k * D);
            }
        }
    }
}

/// One sumcheck round of a layer.
#[derive(Clone, Copy, Debug)]
pub struct GkrRoundWitness {
    pub claim: Ef10,
    pub s: [Ef10; 3],
    pub r: Ef10,
    /// The coordinate of the previous point paired with `r`.
    pub xi: Ef10,
    /// `eq` before this round.
    pub eq: Ef10,
}

/// One layer.
#[derive(Clone, Debug)]
pub struct GkrLayerWitness {
    pub lambda: Ef10,
    pub rounds: Vec<GkrRoundWitness>,
    /// The claim and `eq` after the last sumcheck round (zero for layer 0).
    pub sumcheck_claim: Ef10,
    pub eq: Ef10,
    /// `p0, q0, p1, q1`.
    pub claims: [Ef10; 4],
    pub mu: Ef10,
    pub numer: Ef10,
    pub denom: Ef10,
}

/// Every intermediate value of the native `verify_gkr`.
#[derive(Clone, Debug)]
pub struct GkrWitness {
    pub layers: Vec<GkrLayerWitness>,
    /// `p(xi)`, `q(xi)`.
    pub numer: Ef10,
    pub denom: Ef10,
    pub xi: Vec<Ef10>,
}

fn cubic_coeffs<E: PrimeCharacteristicRing>(e: &[Ext<E>; 4], inv2: &E, inv6: &E) -> [Ext<E>; 3] {
    // Third and second finite differences.
    let d3 = ef10::sub(&ef10::sub(&e[3], &e[0]), &ef10::scale(&ef10::sub(&e[2], &e[1]), &E::from_u8(3)));
    let d2 = ef10::add(&ef10::sub(&e[2], &ef10::scale(&e[1], &E::TWO)), &e[0]);
    let c3 = ef10::scale(&d3, inv6);
    let c2 = ef10::sub(&ef10::scale(&d2, inv2), &ef10::scale(&c3, &E::from_u8(3)));
    let c1 = ef10::sub(&ef10::sub(&ef10::sub(&e[1], &e[0]), &c2), &c3);
    [c1, c2, c3]
}

/// The cubic through `(0, claim - s1), (1, s1), (2, s2), (3, s3)` at `r`, given `r2 = r^2`.
fn cubic_at<E: PrimeCharacteristicRing>(claim: &Ext<E>, s: &[Ext<E>; 3], r: &Ext<E>, r2: &Ext<E>, inv2: &E, inv6: &E) -> Ext<E> {
    let e0 = ef10::sub(claim, &s[0]);
    let [c1, c2, c3] = cubic_coeffs(&[e0.clone(), s[0].clone(), s[1].clone(), s[2].clone()], inv2, inv6);
    let r3 = ef10::mul(r2, r);
    ef10::add(&ef10::add(&e0, &ef10::mul(&c1, r)), &ef10::add(&ef10::mul(&c2, r2), &ef10::mul(&c3, &r3)))
}

/// `xi r + (1 - xi)(1 - r)`.
fn eq_factor<E: PrimeCharacteristicRing>(xi: &Ext<E>, r: &Ext<E>) -> Ext<E> {
    let both = ef10::mul(xi, r);
    ef10::sub(&ef10::add(&ef10::one(), &ef10::scale(&both, &E::TWO)), &ef10::add(xi, r))
}

fn native(x: &Ext<BabyBear>) -> Ef10 {
    ef10::from_coeffs(x)
}

/// Replays the native `verify_gkr` on the transcript. Returns `None` where the native verifier
/// rejects (root zero check, root denominator, layer consistency).
pub fn gkr_witness(layout: &GkrLayout, transcript: &[BabyBear]) -> Option<GkrWitness> {
    let ext = |at: usize| ef10::from_coeffs(&core::array::from_fn(|k| transcript[at + k]));
    let (inv2, inv6) = (BabyBear::TWO.inverse(), BabyBear::from_u8(6).inverse());
    let q0_claim = ext(layout.t_q0);
    let mut layers: Vec<GkrLayerWitness> = Vec::with_capacity(layout.layers.len());
    let (mut numer, mut denom) = (Ef10::ZERO, Ef10::ZERO);
    for (j, l) in layout.layers.iter().enumerate() {
        let lambda = l.t_lambda.map(&ext).unwrap_or(Ef10::ZERO);
        let mut claim = numer + lambda * denom;
        let mut eq = Ef10::ONE;
        let mut rounds = Vec::with_capacity(j);
        for (i, &t) in l.t_rounds.iter().enumerate() {
            let s = [ext(t), ext(t + D), ext(t + 2 * D)];
            let r = ext(t + 3 * D);
            let xi = ext(layout.t_point(j - 1, i));
            rounds.push(GkrRoundWitness { claim, s, r, xi, eq });
            claim = native(&cubic_at(&coeffs(claim), &s.map(coeffs), &coeffs(r), &coeffs(r * r), &inv2, &inv6));
            eq *= native(&eq_factor(&coeffs(xi), &coeffs(r)));
        }
        let claims: [Ef10; 4] = core::array::from_fn(|k| ext(l.t_claims + k * D));
        let [p0, q0, p1, q1] = claims;
        let (pc, qc) = (p0 * q1 + p1 * q0, q0 * q1);
        if j == 0 {
            if pc != Ef10::ZERO || qc != q0_claim {
                return None;
            }
            (claim, eq) = (Ef10::ZERO, Ef10::ZERO);
        } else if (pc + lambda * qc) * eq != claim {
            return None;
        }
        let mu = ext(l.t_mu);
        numer = p0 + mu * (p1 - p0);
        denom = q0 + mu * (q1 - q0);
        layers.push(GkrLayerWitness { lambda, rounds, sumcheck_claim: claim, eq, claims, mu, numer, denom });
    }
    let xi = layout.t_xi().into_iter().map(ext).collect();
    Some(GkrWitness { layers, numer, denom, xi })
}

fn put(row: &mut [BabyBear], at: usize, x: Ef10) {
    row[at..at + D].copy_from_slice(&coeffs(x));
}

// ---------------------------------------------------------------------------------------------
// The sumcheck rounds.
// ---------------------------------------------------------------------------------------------

pub const GS_CLAIM: usize = 0;
/// `s(1)`, `s(2)`, `s(3)`.
pub const GS_S: usize = D;
pub const GS_R: usize = 4 * D;
pub const GS_XI: usize = 5 * D;
pub const GS_EQ: usize = 6 * D;
/// `r^2`.
pub const GS_R2: usize = 7 * D;
pub const GS_OUT: usize = 8 * D;
pub const GS_EQ_OUT: usize = 9 * D;
/// Main width of [`GkrSumcheckAir`].
pub const GKR_SUMCHECK_WIDTH: usize = 10 * D;

const PS_ACTIVE: usize = 0;
const PS_FIRST: usize = 1;
const PS_LAST: usize = 2;
/// The next row is the next round of the same layer.
const PS_CHAIN: usize = 3;
const PS_LAYER: usize = 4;
const PS_T: usize = 5;
const PS_T_XI: usize = 6;
const PS_WIDTH: usize = 7;

/// The sumcheck rounds of all layers, one row per round: the cubic claim update and the running
/// `eq(xi_prev, rho)`.
///
/// Buses: transcript bus (`s(1..3)`, the challenge, the paired coordinate of the previous point);
/// claim bus (receives `(layer, claim[10])` on a layer's first round); out bus (sends
/// `(layer, claim[10], eq[10])` on its last round).
pub struct GkrSumcheckAir {
    transcript_bus: BusIndex,
    claim_bus: BusIndex,
    out_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

impl GkrSumcheckAir {
    pub fn new(transcript_bus: BusIndex, claim_bus: BusIndex, out_bus: BusIndex, layout: &GkrLayout) -> Self {
        let n: usize = layout.layers.iter().map(|l| l.t_rounds.len()).sum();
        let rows = n.max(1).next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * PS_WIDTH];
        let mut row = 0;
        for (j, l) in layout.layers.iter().enumerate() {
            for (i, &t) in l.t_rounds.iter().enumerate() {
                let p = &mut prep[row * PS_WIDTH..(row + 1) * PS_WIDTH];
                p[PS_ACTIVE] = BabyBear::ONE;
                p[PS_FIRST] = BabyBear::from_bool(i == 0);
                p[PS_LAST] = BabyBear::from_bool(i + 1 == j);
                p[PS_CHAIN] = BabyBear::from_bool(i + 1 < j);
                p[PS_LAYER] = BabyBear::from_usize(j);
                p[PS_T] = BabyBear::from_usize(t);
                p[PS_T_XI] = BabyBear::from_usize(layout.t_point(j - 1, i));
                row += 1;
            }
        }
        Self { transcript_bus, claim_bus, out_bus, prep: RowMajorMatrix::new(prep, PS_WIDTH) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for GkrSumcheckAir {}
impl PartitionedBaseAir<BabyBear> for GkrSumcheckAir {}
impl BaseAir<BabyBear> for GkrSumcheckAir {
    fn width(&self) -> usize {
        GKR_SUMCHECK_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for GkrSumcheckAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let at = |col: usize| -> Ext<AB::Expr> { ef10::read(local, col) };
        let (claim, r, xi, eq, r2, out, eq_out) = (at(GS_CLAIM), at(GS_R), at(GS_XI), at(GS_EQ), at(GS_R2), at(GS_OUT), at(GS_EQ_OUT));
        let s: [Ext<AB::Expr>; 3] = core::array::from_fn(|k| at(GS_S + k * D));
        let inv2 = AB::Expr::from(BabyBear::TWO.inverse());
        let inv6 = AB::Expr::from(BabyBear::from_u8(6).inverse());

        // All-zero padding rows satisfy the three relations.
        ef10::assert_eq(builder, &r2, &ef10::mul(&r, &r));
        ef10::assert_eq(builder, &out, &cubic_at(&claim, &s, &r, &r2, &inv2, &inv6));
        ef10::assert_eq(builder, &eq_out, &ef10::mul(&eq, &eq_factor(&xi, &r)));
        ef10::assert_eq_when(builder, &p[PS_FIRST], &eq, &ef10::one());
        // A chained row is never the last row of the trace.
        ef10::assert_eq_when(builder, &p[PS_CHAIN], &ef10::read(next, GS_CLAIM), &out);
        ef10::assert_eq_when(builder, &p[PS_CHAIN], &ef10::read(next, GS_EQ), &eq_out);

        let active = p[PS_ACTIVE].clone();
        for k in 0..D {
            for (i, x) in s.iter().chain([&r]).enumerate() {
                let t = p[PS_T].clone() + AB::Expr::from_usize(i * D + k);
                builder.push_interaction(self.transcript_bus, [t, x[k].clone()], active.clone(), 1);
            }
            let t = p[PS_T_XI].clone() + AB::Expr::from_usize(k);
            builder.push_interaction(self.transcript_bus, [t, xi[k].clone()], active.clone(), 1);
        }
        let mut first = vec![p[PS_LAYER].clone()];
        first.extend(claim.iter().cloned());
        builder.push_interaction(self.claim_bus, first, -p[PS_FIRST].clone(), 1);
        let mut last = vec![p[PS_LAYER].clone()];
        last.extend(out.iter().cloned());
        last.extend(eq_out.iter().cloned());
        builder.push_interaction(self.out_bus, last, p[PS_LAST].clone(), 1);
    }
}

/// Main trace of [`GkrSumcheckAir`].
pub fn gkr_sumcheck_trace(w: &GkrWitness) -> RowMajorMatrix<BabyBear> {
    let n: usize = w.layers.iter().map(|l| l.rounds.len()).sum();
    let rows = n.max(1).next_power_of_two();
    let (inv2, inv6) = (BabyBear::TWO.inverse(), BabyBear::from_u8(6).inverse());
    let mut values = vec![BabyBear::ZERO; rows * GKR_SUMCHECK_WIDTH];
    for (r, round) in w.layers.iter().flat_map(|l| &l.rounds).enumerate() {
        let row = &mut values[r * GKR_SUMCHECK_WIDTH..(r + 1) * GKR_SUMCHECK_WIDTH];
        let r2 = round.r * round.r;
        put(row, GS_CLAIM, round.claim);
        for (k, &s) in round.s.iter().enumerate() {
            put(row, GS_S + k * D, s);
        }
        put(row, GS_R, round.r);
        put(row, GS_XI, round.xi);
        put(row, GS_EQ, round.eq);
        put(row, GS_R2, r2);
        let out = cubic_at(&coeffs(round.claim), &round.s.map(coeffs), &coeffs(round.r), &coeffs(r2), &inv2, &inv6);
        row[GS_OUT..GS_OUT + D].copy_from_slice(&out);
        put(row, GS_EQ_OUT, round.eq * native(&eq_factor(&coeffs(round.xi), &coeffs(round.r))));
    }
    RowMajorMatrix::new(values, GKR_SUMCHECK_WIDTH)
}

// ---------------------------------------------------------------------------------------------
// The layers.
// ---------------------------------------------------------------------------------------------

/// `p0`, `q0`, `p1`, `q1`.
pub const GL_CLAIMS: usize = 0;
pub const GL_LAMBDA: usize = 4 * D;
pub const GL_MU: usize = 5 * D;
/// `p0 q1 + p1 q0`.
pub const GL_PC: usize = 6 * D;
/// `q0 q1`.
pub const GL_QC: usize = 7 * D;
/// The claim and `eq` after the layer's sumcheck.
pub const GL_SC: usize = 8 * D;
pub const GL_EQ: usize = 9 * D;
pub const GL_NUMER: usize = 10 * D;
pub const GL_DENOM: usize = 11 * D;
/// The next layer's sumcheck claim, `numer + lambda_next denom`.
pub const GL_NEXT: usize = 12 * D;
/// Main width of [`GkrLayerAir`].
pub const GKR_LAYER_WIDTH: usize = 13 * D;

const PG_ACTIVE: usize = 0;
const PG_FIRST: usize = 1;
/// Layers `j >= 1`.
const PG_REST: usize = 2;
const PG_HAS_NEXT: usize = 3;
const PG_LAST: usize = 4;
const PG_LAYER: usize = 5;
const PG_T_CLAIMS: usize = 6;
const PG_T_LAMBDA: usize = 7;
const PG_WIDTH: usize = 8;

/// The layers, one row each: the recursive relation against the sumcheck's last claim, the
/// reduction to one point with `mu`, and the next layer's claim.
///
/// Buses: transcript bus (the four claims and `mu`; `lambda_j` for `j >= 1`; `q0_claim`, looked
/// up as the value `q0 q1` of layer 0); out bus (receives `(layer, claim[10], eq[10])`); claim bus
/// (sends `(layer + 1, claim[10])`); result bus (sends `(p(xi)[10], q(xi)[10])` on the last
/// layer).
pub struct GkrLayerAir {
    transcript_bus: BusIndex,
    claim_bus: BusIndex,
    out_bus: BusIndex,
    result_bus: BusIndex,
    t_q0: usize,
    prep: RowMajorMatrix<BabyBear>,
}

impl GkrLayerAir {
    pub fn new(transcript_bus: BusIndex, claim_bus: BusIndex, out_bus: BusIndex, result_bus: BusIndex, layout: &GkrLayout) -> Self {
        let n = layout.layers.len();
        let rows = n.next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * PG_WIDTH];
        for (j, l) in layout.layers.iter().enumerate() {
            let p = &mut prep[j * PG_WIDTH..(j + 1) * PG_WIDTH];
            p[PG_ACTIVE] = BabyBear::ONE;
            p[PG_FIRST] = BabyBear::from_bool(j == 0);
            p[PG_REST] = BabyBear::from_bool(j > 0);
            p[PG_HAS_NEXT] = BabyBear::from_bool(j + 1 < n);
            p[PG_LAST] = BabyBear::from_bool(j + 1 == n);
            p[PG_LAYER] = BabyBear::from_usize(j);
            p[PG_T_CLAIMS] = BabyBear::from_usize(l.t_claims);
            p[PG_T_LAMBDA] = BabyBear::from_usize(l.t_lambda.unwrap_or(0));
        }
        Self { transcript_bus, claim_bus, out_bus, result_bus, t_q0: layout.t_q0, prep: RowMajorMatrix::new(prep, PG_WIDTH) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for GkrLayerAir {}
impl PartitionedBaseAir<BabyBear> for GkrLayerAir {}
impl BaseAir<BabyBear> for GkrLayerAir {
    fn width(&self) -> usize {
        GKR_LAYER_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for GkrLayerAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let at = |col: usize| -> Ext<AB::Expr> { ef10::read(local, col) };
        let [p0, q0, p1, q1]: [Ext<AB::Expr>; 4] = core::array::from_fn(|k| at(GL_CLAIMS + k * D));
        let (lambda, mu, pc, qc, sc, eq) = (at(GL_LAMBDA), at(GL_MU), at(GL_PC), at(GL_QC), at(GL_SC), at(GL_EQ));
        let (numer, denom, next_claim) = (at(GL_NUMER), at(GL_DENOM), at(GL_NEXT));

        ef10::assert_eq(builder, &pc, &ef10::add(&ef10::mul(&p0, &q1), &ef10::mul(&p1, &q0)));
        ef10::assert_eq(builder, &qc, &ef10::mul(&q0, &q1));
        // Layer 0: the numerator of the root is zero (its denominator is looked up below).
        ef10::assert_eq_when(builder, &p[PG_FIRST], &pc, &ef10::from_base(AB::Expr::ZERO));
        // Layers j >= 1: `(pc + lambda qc) eq` is the sumcheck's last claim. On layer 0 and on
        // padding rows `sc` and `eq` are free and zero.
        ef10::assert_eq(builder, &sc, &ef10::mul(&ef10::add(&pc, &ef10::mul(&lambda, &qc)), &eq));
        ef10::assert_eq(builder, &numer, &ef10::add(&p0, &ef10::mul(&mu, &ef10::sub(&p1, &p0))));
        ef10::assert_eq(builder, &denom, &ef10::add(&q0, &ef10::mul(&mu, &ef10::sub(&q1, &q0))));
        // A row with a next layer is never the last row of the trace.
        let next_lambda: Ext<AB::Expr> = ef10::read(next, GL_LAMBDA);
        ef10::assert_eq_when(builder, &p[PG_HAS_NEXT], &next_claim, &ef10::add(&numer, &ef10::mul(&next_lambda, &denom)));

        let (active, first, rest) = (p[PG_ACTIVE].clone(), p[PG_FIRST].clone(), p[PG_REST].clone());
        for k in 0..D {
            for (i, x) in [&p0, &q0, &p1, &q1, &mu].into_iter().enumerate() {
                let t = p[PG_T_CLAIMS].clone() + AB::Expr::from_usize(i * D + k);
                builder.push_interaction(self.transcript_bus, [t, x[k].clone()], active.clone(), 1);
            }
            builder.push_interaction(self.transcript_bus, [p[PG_T_LAMBDA].clone() + AB::Expr::from_usize(k), lambda[k].clone()], rest.clone(), 1);
            builder.push_interaction(self.transcript_bus, [AB::Expr::from_usize(self.t_q0 + k), qc[k].clone()], first.clone(), 1);
        }
        let mut from_sumcheck = vec![p[PG_LAYER].clone()];
        from_sumcheck.extend(sc.iter().cloned());
        from_sumcheck.extend(eq.iter().cloned());
        builder.push_interaction(self.out_bus, from_sumcheck, -rest, 1);
        let mut to_sumcheck = vec![p[PG_LAYER].clone() + AB::Expr::ONE];
        to_sumcheck.extend(next_claim.iter().cloned());
        builder.push_interaction(self.claim_bus, to_sumcheck, p[PG_HAS_NEXT].clone(), 1);
        let mut result: Vec<AB::Expr> = numer.to_vec();
        result.extend(denom.iter().cloned());
        builder.push_interaction(self.result_bus, result, p[PG_LAST].clone(), 1);
    }
}

/// Main trace of [`GkrLayerAir`].
pub fn gkr_layer_trace(w: &GkrWitness) -> RowMajorMatrix<BabyBear> {
    let rows = w.layers.len().next_power_of_two();
    let mut values = vec![BabyBear::ZERO; rows * GKR_LAYER_WIDTH];
    for (j, l) in w.layers.iter().enumerate() {
        let row = &mut values[j * GKR_LAYER_WIDTH..(j + 1) * GKR_LAYER_WIDTH];
        let [p0, q0, p1, q1] = l.claims;
        for (k, &c) in l.claims.iter().enumerate() {
            put(row, GL_CLAIMS + k * D, c);
        }
        put(row, GL_LAMBDA, l.lambda);
        put(row, GL_MU, l.mu);
        put(row, GL_PC, p0 * q1 + p1 * q0);
        put(row, GL_QC, q0 * q1);
        put(row, GL_SC, l.sumcheck_claim);
        put(row, GL_EQ, l.eq);
        put(row, GL_NUMER, l.numer);
        put(row, GL_DENOM, l.denom);
        if let Some(next) = w.layers.get(j + 1) {
            put(row, GL_NEXT, l.numer + next.lambda * l.denom);
        }
    }
    RowMajorMatrix::new(values, GKR_LAYER_WIDTH)
}

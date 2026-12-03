//! z0 fork, ZK milestone 3.3: masked sumcheck over the prismalinear domain `D x H_n` with SWIRL's
//! univariate-skip first round, generic in the extension field.
//!
//! Statement: `sum_{z in D} sum_{y in {0,1}^n} F(T_1(z, y), ..., T_m(z, y)) = c` where `D` is the
//! two-adic subgroup of order `2^l` of the base field (the skip domain), each column `T_i` is a
//! table on `D x H_n` (index `z_idx + 2^l * y`, `z = omega^z_idx`), extended to a polynomial of
//! degree `< 2^l` in `Z` and multilinear in `Y`, and `F` has total degree `deg`. This is the shape
//! of the batch-constraint (zerocheck + LogUp input) sumcheck and of the stacked reduction.
//!
//! Masking (docs/zk-engine-plan.md 13.2, 13.7): `g(Z, Y) = a_0 + g_0(Z) + sum_j g_j(Y_j)` with
//! `deg g_0 = deg (2^l - 1)` (the univariate round degree) and `deg g_j = deg`, committed in the
//! mask vector; the sumcheck runs on `F + rho g`. A secret offset `K` (the mask part of a masked
//! incoming claim, e.g. the GKR leaf claims of M3.2) is folded into `a_0`, so the public claim is
//! the masked one and `sum F = c - K`.
//!
//! Messages: round 0 sends the coefficients of `s_0(Z)` (degree `deg (2^l - 1)`); the verifier
//! checks `sum_{z in D} s_0(z) = |D| sum_{k = 0 mod |D|} s_0[k] = c + rho G`, samples `r_0`. Rounds
//! `1..=n` are ordinary (values at `1..=deg`). The final column values at `(r_0, r)` are returned as
//! opening claims, and `g*(r_0, r)` is a linear functional of the mask vector.

use p3_field::{ExtensionField, Field, PrimeCharacteristicRing, TwoAdicField};
use p3_maybe_rayon::prelude::*;
use rand::RngCore;

use super::{
    mask_vector::{LinearClaim, LinearMaskOracle, LinearMaskVerifier},
    masked_sumcheck::{interpolate_at, uniform_ext},
};
use crate::{FiatShamirTranscript, StarkProtocolConfig};

/// Libra mask with a univariate-skip component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkipMask<EF> {
    pub a0: EF,
    /// `g_0(Z)`, coefficients low to high, length `d0 + 1`.
    pub g0: Vec<EF>,
    /// `g_j(Y_j)`, `n` polynomials of degree `deg`.
    pub g: Vec<Vec<EF>>,
}

pub(crate) fn horner<EF: Field>(c: &[EF], x: EF) -> EF {
    c.iter().rev().fold(EF::ZERO, |acc, &v| acc * x + v)
}

impl<EF: Field> SkipMask<EF> {
    pub fn sample<F: p3_field::PrimeField64>(l_skip: usize, n: usize, deg: usize, rng: &mut impl RngCore) -> Self
    where
        EF: ExtensionField<F>,
    {
        let d0 = deg * ((1 << l_skip) - 1);
        Self {
            a0: uniform_ext::<F, EF>(rng),
            g0: (0..=d0).map(|_| uniform_ext::<F, EF>(rng)).collect(),
            g: (0..n)
                .map(|_| (0..=deg).map(|_| uniform_ext::<F, EF>(rng)).collect())
                .collect(),
        }
    }

    /// A mask whose univariate part has the explicit degree `d0` (z0 fork, M3.5: the blinded
    /// batch-constraint round 0 has degree `(D+1)(2^l - 1) + D * blind_deg`).
    pub fn sample_d0<F: p3_field::PrimeField64>(d0: usize, n: usize, deg: usize, rng: &mut impl RngCore) -> Self
    where
        EF: ExtensionField<F>,
    {
        Self {
            a0: uniform_ext::<F, EF>(rng),
            g0: (0..=d0).map(|_| uniform_ext::<F, EF>(rng)).collect(),
            g: (0..n)
                .map(|_| (0..=deg).map(|_| uniform_ext::<F, EF>(rng)).collect())
                .collect(),
        }
    }

    pub fn len_d0(d0: usize, n: usize, deg: usize) -> usize {
        1 + d0 + 1 + n * (deg + 1)
    }

    /// Weights `w` with `g(r0, r) = <coeffs, w>` for a mask with univariate degree `d0`.
    pub fn eval_weights_d0(d0: usize, n: usize, deg: usize, r0: EF, r: &[EF]) -> Vec<EF> {
        let mut w = vec![EF::ONE];
        w.extend(r0.powers().take(d0 + 1));
        for &rj in &r[..n] {
            w.extend(rj.powers().take(deg + 1));
        }
        w
    }

    pub fn zero(l_skip: usize, n: usize, deg: usize) -> Self {
        let d0 = deg * ((1 << l_skip) - 1);
        Self {
            a0: EF::ZERO,
            g0: vec![EF::ZERO; d0 + 1],
            g: vec![vec![EF::ZERO; deg + 1]; n],
        }
    }

    pub fn len(l_skip: usize, n: usize, deg: usize) -> usize {
        1 + deg * ((1 << l_skip) - 1) + 1 + n * (deg + 1)
    }

    pub fn coeffs(&self) -> Vec<EF> {
        std::iter::once(self.a0)
            .chain(self.g0.iter().copied())
            .chain(self.g.iter().flatten().copied())
            .collect()
    }

    /// Weights `w` with `g(r0, r) = <coeffs, w>`.
    pub fn eval_weights(l_skip: usize, n: usize, deg: usize, r0: EF, r: &[EF]) -> Vec<EF> {
        let d0 = deg * ((1 << l_skip) - 1);
        let mut w = vec![EF::ONE];
        w.extend(r0.powers().take(d0 + 1));
        for &rj in &r[..n] {
            w.extend(rj.powers().take(deg + 1));
        }
        w
    }

    pub fn eval(&self, r0: EF, r: &[EF]) -> EF {
        self.a0
            + horner(&self.g0, r0)
            + self.g.iter().zip(r).map(|(gj, &rj)| horner(gj, rj)).sum::<EF>()
    }

    fn ends(&self, from: usize) -> EF {
        self.g[from..]
            .iter()
            .map(|gj| horner(gj, EF::ZERO) + horner(gj, EF::ONE))
            .sum()
    }

    /// `sum_{z in D, y in H_n} g`.
    pub fn domain_sum(&self, domain: &[EF]) -> EF {
        let n = self.g.len();
        let dsz = EF::from_usize(domain.len());
        let g0_sum: EF = domain.iter().map(|&z| horner(&self.g0, z)).sum();
        let mut v = dsz * EF::from_u64(1u64 << n) * self.a0 + EF::from_u64(1u64 << n) * g0_sum;
        if n >= 1 {
            v += dsz * EF::from_u64(1u64 << (n - 1)) * self.ends(0);
        }
        v
    }

    /// Round-0 g-part as a polynomial in `Z` (coefficients): `2^n (a_0 + g_0(Z)) + 2^{n-1} ends`.
    pub fn round0_poly(&self) -> Vec<EF> {
        let n = self.g.len();
        let scale = EF::from_u64(1u64 << n);
        let mut p: Vec<EF> = self.g0.iter().map(|&c| scale * c).collect();
        p[0] += scale * self.a0;
        if n >= 1 {
            p[0] += EF::from_u64(1u64 << (n - 1)) * self.ends(0);
        }
        p
    }

    /// Round `t >= 1` g-part (multilinear variable `t - 1`), with `Z = r0` and prefix `r`.
    pub fn round_value(&self, t: usize, r0: EF, prefix: &[EF], x: EF) -> EF {
        let n = self.g.len();
        let j = t - 1;
        let rest = n - j - 1;
        let fixed = self.a0
            + horner(&self.g0, r0)
            + self.g[..j].iter().zip(prefix).map(|(gj, &rj)| horner(gj, rj)).sum::<EF>()
            + horner(&self.g[j], x);
        let mut v = EF::from_u64(1u64 << rest) * fixed;
        if rest >= 1 {
            v += EF::from_u64(1u64 << (rest - 1)) * self.ends(j + 1);
        }
        v
    }
}

/// `sum_{z in D} p(z)` for a polynomial given by coefficients.
pub fn domain_sum_of_poly<EF: Field>(coeffs: &[EF], domain_size: usize) -> EF {
    EF::from_usize(domain_size)
        * coeffs
            .iter()
            .enumerate()
            .filter(|(k, _)| k % domain_size == 0)
            .map(|(_, &c)| c)
            .sum::<EF>()
}

/// The skip domain `D = <omega>`, `|D| = 2^l`, as extension-field elements.
pub fn skip_domain<F: TwoAdicField, EF: ExtensionField<F>>(l_skip: usize) -> Vec<EF> {
    F::two_adic_generator(l_skip)
        .powers()
        .take(1 << l_skip)
        .map(EF::from)
        .collect()
}

/// Coefficients (degree `< |D|`) of the polynomial with the given values on `D` (naive inverse DFT:
/// `c_k = |D|^{-1} sum_i v_i omega^{-ik}`).
pub(crate) fn interpolate_on_domain<EF: Field>(vals: &[EF], domain: &[EF]) -> Vec<EF> {
    let m = domain.len();
    let inv_m = EF::from_usize(m).inverse();
    (0..m)
        .map(|k| {
            let mut acc = EF::ZERO;
            for (i, &v) in vals.iter().enumerate() {
                // omega^{-ik} = domain[(m - (i*k % m)) % m]
                acc += v * domain[(m - (i * k) % m) % m];
            }
            acc * inv_m
        })
        .collect()
}

/// Coefficients of the polynomial of degree `<= pts.len() - 1` through `(x_i, y_i)`, `x_i = i`.
fn coeffs_from_values<EF: Field>(ys: &[EF]) -> Vec<EF> {
    let n = ys.len();
    let mut out = vec![EF::ZERO; n];
    for i in 0..n {
        // basis polynomial L_i = prod_{j != i} (X - j) / (i - j)
        let mut num = vec![EF::ONE];
        let mut den = EF::ONE;
        for j in 0..n {
            if j == i {
                continue;
            }
            let xj = EF::from_usize(j);
            let mut next = vec![EF::ZERO; num.len() + 1];
            for (k, &c) in num.iter().enumerate() {
                next[k + 1] += c;
                next[k] -= c * xj;
            }
            num = next;
            den *= EF::from_usize(i) - xj;
        }
        let f = ys[i] * den.inverse();
        for (o, c) in out.iter_mut().zip(num) {
            *o += f * c;
        }
    }
    out
}

/// One masked skip-sumcheck message set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkipSumcheckProof<EF> {
    pub mask_sum: EF,
    /// Coefficients of `s_0(Z)`.
    pub univariate: Vec<EF>,
    /// Rounds `1..=n`, values at `1..=deg`.
    pub round_polys: Vec<Vec<EF>>,
    /// Column values at `(r0, r)` that are revealed (the opening claims).
    pub column_evals: Vec<EF>,
    /// `g*(r0, r)`.
    pub mask_eval: EF,
}

/// Prover. `cols[i]` has `2^l * 2^n` entries (`z_idx + 2^l y`). `k` is the secret offset
/// (`sum F = claim - k`). Returns the proof, `(r0, r)`, `rho` and `delta = k / (rho |D| 2^n)`.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn prove_skip_sumcheck<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    ts: &mut TS,
    l_skip: usize,
    n: usize,
    deg: usize,
    cols: &[Vec<SC::EF>],
    combiner: impl Fn(&[SC::EF]) -> SC::EF + Sync,
    k: SC::EF,
    mask: &SkipMask<SC::EF>,
) -> (SkipSumcheckProof<SC::EF>, SC::EF, Vec<SC::EF>, SC::EF, SC::EF) {
    let dsz = 1usize << l_skip;
    let domain: Vec<SC::EF> = skip_domain::<SC::F, SC::EF>(l_skip);
    let d0 = deg * (dsz - 1);
    let mask_sum = mask.domain_sum(&domain);
    ts.observe_ext(mask_sum);
    let rho = ts.sample_ext();
    let delta = k * (rho * SC::EF::from_usize(dsz) * SC::EF::from_u64(1u64 << n)).inverse();
    let mut gstar = mask.clone();
    gstar.a0 += delta;

    // Round 0: per y, column polynomials in Z; evaluate F at Z = 0..=d0 and sum over y.
    let col_polys: Vec<Vec<Vec<SC::EF>>> = cols
        .iter()
        .map(|c| {
            (0..1usize << n)
                .into_par_iter()
                .map(|y| interpolate_on_domain(&c[y * dsz..(y + 1) * dsz], &domain))
                .collect()
        })
        .collect();
    let f_vals: Vec<SC::EF> = (0..=d0)
        .into_par_iter()
        .map(|x| {
            let xe = SC::EF::from_usize(x);
            (0..1usize << n)
                .map(|y| {
                    let row: Vec<SC::EF> = col_polys.iter().map(|cp| horner(&cp[y], xe)).collect();
                    combiner(&row)
                })
                .sum::<SC::EF>()
        })
        .collect();
    let mut univariate = coeffs_from_values(&f_vals);
    for (u, g) in univariate.iter_mut().zip(gstar.round0_poly()) {
        *u += rho * g;
    }
    for &c in &univariate {
        ts.observe_ext(c);
    }
    let r0 = ts.sample_ext();
    // Fold Z = r0: multilinear tables over H_n.
    let mut tables: Vec<Vec<SC::EF>> = col_polys
        .iter()
        .map(|cp| cp.par_iter().map(|p| horner(p, r0)).collect())
        .collect();

    let mut r = Vec::with_capacity(n);
    let mut round_polys = Vec::with_capacity(n);
    for t in 1..=n {
        let h = tables[0].len();
        let f: Vec<SC::EF> = (0..h / 2)
            .into_par_iter()
            .map(|y| {
                let mut row: Vec<SC::EF> = tables.iter().map(|c| c[2 * y + 1]).collect();
                let delta: Vec<SC::EF> = tables.iter().map(|c| c[2 * y + 1] - c[2 * y]).collect();
                let mut out = Vec::with_capacity(deg);
                for x in 1..=deg {
                    if x > 1 {
                        for (v, &d) in row.iter_mut().zip(&delta) {
                            *v += d;
                        }
                    }
                    out.push(combiner(&row));
                }
                out
            })
            .reduce(
                || vec![SC::EF::ZERO; deg],
                |a, b| a.into_iter().zip(b).map(|(x, y)| x + y).collect(),
            );
        let s: Vec<SC::EF> = (1..=deg)
            .map(|x| f[x - 1] + rho * gstar.round_value(t, r0, &r, SC::EF::from_usize(x)))
            .collect();
        for &v in &s {
            ts.observe_ext(v);
        }
        round_polys.push(s);
        let rt = ts.sample_ext();
        tables = tables
            .iter()
            .map(|c| c.par_chunks_exact(2).map(|p| p[0] + (p[1] - p[0]) * rt).collect())
            .collect();
        r.push(rt);
    }
    let column_evals: Vec<SC::EF> = tables.iter().map(|c| c[0]).collect();
    let mask_eval = gstar.eval(r0, &r);
    for &v in &column_evals {
        ts.observe_ext(v);
    }
    ts.observe_ext(mask_eval);
    (
        SkipSumcheckProof {
            mask_sum,
            univariate,
            round_polys,
            column_evals,
            mask_eval,
        },
        r0,
        r,
        rho,
        delta,
    )
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SkipSumcheckError {
    #[error("proof shape")]
    Shape,
    #[error("univariate round: sum over the skip domain differs from the claim")]
    UnivariateSum,
    #[error("final check failed")]
    FinalCheck,
    #[error("mask opening: {0}")]
    MaskOpening(String),
}

/// Verifier. Returns `(r0, r, rho)`; checks every round and
/// `combiner(column_evals) + rho g*(r0, r) = s_n(r_n)` (for `n = 0`: `= s_0(r0)`).
#[allow(clippy::too_many_arguments)]
pub fn verify_skip_sumcheck<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    ts: &mut TS,
    l_skip: usize,
    n: usize,
    deg: usize,
    num_cols: usize,
    proof: &SkipSumcheckProof<SC::EF>,
    combiner: impl Fn(&[SC::EF]) -> SC::EF,
    claim: SC::EF,
) -> Result<(SC::EF, Vec<SC::EF>, SC::EF), SkipSumcheckError> {
    let dsz = 1usize << l_skip;
    let d0 = deg * (dsz - 1);
    if proof.univariate.len() != d0 + 1
        || proof.round_polys.len() != n
        || proof.round_polys.iter().any(|s| s.len() != deg)
        || proof.column_evals.len() != num_cols
    {
        return Err(SkipSumcheckError::Shape);
    }
    ts.observe_ext(proof.mask_sum);
    let rho = ts.sample_ext();
    if domain_sum_of_poly(&proof.univariate, dsz) != claim + rho * proof.mask_sum {
        return Err(SkipSumcheckError::UnivariateSum);
    }
    for &c in &proof.univariate {
        ts.observe_ext(c);
    }
    let r0 = ts.sample_ext();
    let mut running = horner(&proof.univariate, r0);
    let mut r = Vec::with_capacity(n);
    for s in &proof.round_polys {
        let s0 = running - s[0];
        for &v in s {
            ts.observe_ext(v);
        }
        let rt = ts.sample_ext();
        running = interpolate_at(s0, s, rt);
        r.push(rt);
    }
    for &v in &proof.column_evals {
        ts.observe_ext(v);
    }
    ts.observe_ext(proof.mask_eval);
    if combiner(&proof.column_evals) + rho * proof.mask_eval != running {
        return Err(SkipSumcheckError::FinalCheck);
    }
    Ok((r0, r, rho))
}

/// Mask-vector functional for `g*(r0, r) = g(r0, r) + delta` where the mask block starts at
/// `offset` in a vector of length `len`, and `delta` is given by `extra` (index, weight) pairs.
#[allow(clippy::too_many_arguments)]
pub fn skip_mask_claim<EF: Field>(
    len: usize,
    offset: usize,
    l_skip: usize,
    n: usize,
    deg: usize,
    r0: EF,
    r: &[EF],
    extra: &[(usize, EF)],
    value: EF,
) -> LinearClaim<EF> {
    let mut weights = vec![EF::ZERO; len];
    for (i, w) in SkipMask::<EF>::eval_weights(l_skip, n, deg, r0, r).into_iter().enumerate() {
        weights[offset + i] = w;
    }
    for &(i, w) in extra {
        weights[i] += w;
    }
    LinearClaim { weights, value }
}

/// Convenience: a standalone masked skip sumcheck whose mask is the whole committed vector.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn prove_skip_sumcheck_with_oracle<SC, TS, O>(
    ts: &mut TS,
    oracle: &mut O,
    l_skip: usize,
    n: usize,
    deg: usize,
    cols: &[Vec<SC::EF>],
    combiner: impl Fn(&[SC::EF]) -> SC::EF + Sync,
    mask: &SkipMask<SC::EF>,
) -> (O::Commitment, SkipSumcheckProof<SC::EF>, O::Opening, SC::EF, Vec<SC::EF>)
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
    O: LinearMaskOracle<SC>,
{
    let v = mask.coeffs();
    let commitment = oracle.commit(ts, &v);
    let (proof, r0, r, _rho, _delta) =
        prove_skip_sumcheck::<SC, TS>(ts, l_skip, n, deg, cols, combiner, SC::EF::ZERO, mask);
    let claim = skip_mask_claim(v.len(), 0, l_skip, n, deg, r0, &r, &[], proof.mask_eval);
    let opening = oracle.open(ts, &[claim]);
    (commitment, proof, opening, r0, r)
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn verify_skip_sumcheck_with_oracle<SC, TS, V>(
    ts: &mut TS,
    oracle: &V,
    commitment: &V::Commitment,
    opening: &V::Opening,
    l_skip: usize,
    n: usize,
    deg: usize,
    num_cols: usize,
    proof: &SkipSumcheckProof<SC::EF>,
    combiner: impl Fn(&[SC::EF]) -> SC::EF,
    claim: SC::EF,
) -> Result<(SC::EF, Vec<SC::EF>), SkipSumcheckError>
where
    SC: StarkProtocolConfig,
    TS: FiatShamirTranscript<SC>,
    V: LinearMaskVerifier<SC>,
{
    oracle.observe(ts, commitment);
    let (r0, r, _rho) = verify_skip_sumcheck::<SC, TS>(ts, l_skip, n, deg, num_cols, proof, combiner, claim)?;
    let len = SkipMask::<SC::EF>::len(l_skip, n, deg);
    let mc = skip_mask_claim(len, 0, l_skip, n, deg, r0, &r, &[], proof.mask_eval);
    oracle.verify(ts, commitment, &[mc], opening).map_err(SkipSumcheckError::MaskOpening)?;
    Ok((r0, r))
}

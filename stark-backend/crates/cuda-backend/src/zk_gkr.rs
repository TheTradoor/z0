//! z0 fork, feature `pq128` (used by `zk`): the zero-knowledge LogUp-GKR prover on the GPU.
//!
//! [`prove_zk_gkr_steps_gpu`] computes exactly what stark-backend's
//! `zk::gkr::prove_zk_gkr_steps` computes (same steps, mask functionals and leaf claims, same
//! transcript operations in the same order) for leaves already on the device. The transcript,
//! the Libra masks (`MaskPoly`) and the small steps (root, layer 1 and layers below
//! [`HOST_LAYER_MAX`]) run on the host with a line-by-line port of the host prover; the fraction
//! tree, the eq tables and every large layer sumcheck (round values at `1..=5` and the folds,
//! `cuda/src/zk_gkr.cu`) run on the device. All arithmetic is exact field arithmetic, so the
//! results are byte-identical whatever the evaluation order.

use openvm_cuda_common::{
    copy::{MemCopyD2H, MemCopyH2D},
    d_buffer::DeviceBuffer,
    error::CudaError,
    stream::{cudaStream_t, GpuDeviceCtx},
};
use openvm_stark_backend::{
    p3_field::{Field, PrimeCharacteristicRing},
    prover::{fractional_sumcheck_gkr::Frac, poly::evals_eq_hypercube},
    zk::{
        gkr::{ZkGkrMasks, ZkGkrOutput, ZkGkrStep, LAYER_DEGREE, ROOT_DEGREE},
        mask_vector::LinearClaim,
        masked_sumcheck::MaskPoly,
    },
    FiatShamirTranscript, StarkProtocolConfig,
};

use crate::prelude::EF;

/// Layers whose child table has at most `2^HOST_LAYER_MAX` nodes are proven on the host.
pub const HOST_LAYER_MAX: usize = 10;

extern "C" {
    fn _zk_gkr_prepare_leaves(
        out: *mut Frac<EF>,
        input: *const Frac<EF>,
        real_len: usize,
        logical_len: usize,
        alpha: EF,
        stream: cudaStream_t,
    ) -> i32;
    fn _zk_gkr_tree_layer(out: *mut Frac<EF>, child: *const Frac<EF>, n_out: usize, stream: cudaStream_t) -> i32;
    fn _zk_gkr_eq_suffix(tables: *mut EF, x: *const EF, m: u32, stream: cudaStream_t) -> i32;
    fn _zk_gkr_round0(
        child: *const Frac<EF>,
        er: *const EF,
        n: usize,
        beta: EF,
        lambda: EF,
        qa0: EF,
        qa1: EF,
        qa2: EF,
        qa3: EF,
        tmp: *mut EF,
        out: *mut EF,
        stream: cudaStream_t,
    ) -> i32;
    fn _zk_gkr_fold0(
        child: *const Frac<EF>,
        n: usize,
        qa0: EF,
        qa1: EF,
        qa2: EF,
        qa3: EF,
        r: EF,
        cols: *mut EF,
        stream: cudaStream_t,
    ) -> i32;
    fn _zk_gkr_round(
        cols: *const EF,
        eq: *const EF,
        len: usize,
        stride: usize,
        lambda: EF,
        tmp: *mut EF,
        out: *mut EF,
        stream: cudaStream_t,
    ) -> i32;
    fn _zk_gkr_fold(
        input: *const EF,
        len: usize,
        stride_in: usize,
        out: *mut EF,
        stride_out: usize,
        r: EF,
        stream: cudaStream_t,
    ) -> i32;
}

#[derive(Debug, thiserror::Error)]
pub enum ZkGkrGpuError {
    #[error("the fractional sum of the leaves is not zero")]
    NonZeroRootSum,
    #[error("cuda: {0}")]
    Cuda(#[from] CudaError),
    #[error("memcpy: {0}")]
    Copy(#[from] openvm_cuda_common::error::MemCopyError),
}

/// The device leaf layer in the host prover's layout: logical length `2^R`, `alpha` added to
/// every denominator, `(0, alpha)` padding (input: the GPU GKR input layer of `real_len`).
pub fn zk_gkr_leaves(
    inputs: &DeviceBuffer<Frac<EF>>,
    real_len: usize,
    logical_len: usize,
    alpha: EF,
    ctx: &GpuDeviceCtx,
) -> Result<DeviceBuffer<Frac<EF>>, ZkGkrGpuError> {
    let out = DeviceBuffer::<Frac<EF>>::with_capacity_on(logical_len, ctx);
    unsafe {
        CudaError::from_result(_zk_gkr_prepare_leaves(
            out.as_mut_ptr(),
            if real_len == 0 { std::ptr::null() } else { inputs.as_ptr() },
            real_len,
            logical_len,
            alpha,
            ctx.stream.as_raw(),
        ))?;
    }
    Ok(out)
}

// ---- offsets of the mask blocks in `ZkGkrMasks::vector` (zk::gkr `g_offset` / `a_offset`) ----
fn g_offset(l: usize) -> usize {
    if l == 0 {
        return 0;
    }
    let mut off = 1 + (ROOT_DEGREE + 1);
    for k in 1..l {
        off += 1 + k * (LAYER_DEGREE + 1);
    }
    off
}
fn a_offset(num_layers: usize, layer: usize) -> usize {
    g_offset(num_layers) + 4 * (layer - 1)
}
fn mask_vector_len(num_layers: usize) -> usize {
    a_offset(num_layers, 1) + 4 * num_layers
}
fn functional(num_layers: usize, step: usize, degree: usize, r: &[EF], a: Option<(usize, [EF; 4])>) -> Vec<EF> {
    let mut w = vec![EF::ZERO; mask_vector_len(num_layers)];
    let gw = MaskPoly::<EF>::eval_weights(r.len(), degree, r);
    let off = g_offset(step);
    w[off..off + gw.len()].copy_from_slice(&gw);
    if let Some((layer, coeffs)) = a {
        let ao = a_offset(num_layers, layer);
        for (i, c) in coeffs.into_iter().enumerate() {
            w[ao + i] += c;
        }
    }
    w
}

/// zk::gkr `layer_claim`.
fn layer_claim(l: usize, prev_r: &[EF], claims: &[EF], lambda: EF, beta: EF) -> [EF; 4] {
    if l == 1 {
        let z = prev_r[0];
        let v = z * (EF::ONE - z);
        [v, EF::ZERO, lambda * v, EF::ZERO]
    } else {
        let _ = claims;
        let v = prev_r[0] * (EF::ONE - prev_r[0]);
        let one_b = EF::ONE + beta;
        [v * one_b, v * beta, v * lambda * one_b, v * lambda * beta]
    }
}

/// Column source of one masked sumcheck.
trait Cols {
    /// Unmasked round values at `1..=degree` (`t` = round index).
    fn round_values(&mut self, t: usize, degree: usize) -> Result<Vec<EF>, ZkGkrGpuError>;
    fn fold(&mut self, t: usize, r: EF) -> Result<(), ZkGkrGpuError>;
    fn claims(&mut self, revealed: &[usize]) -> Result<Vec<EF>, ZkGkrGpuError>;
}

/// Host columns: a port of zk::gkr `MaskedCols` / `round_values` / `fold_cols`.
struct HostCols<C: Fn(&[EF]) -> EF> {
    cols: Vec<Vec<EF>>,
    quad: Vec<EF>,
    combiner: C,
}

impl<C: Fn(&[EF]) -> EF> Cols for HostCols<C> {
    fn round_values(&mut self, t: usize, degree: usize) -> Result<Vec<EF>, ZkGkrGpuError> {
        let first = t == 0;
        let m = self.cols.len();
        let h = self.cols[0].len();
        let mut out = vec![EF::ZERO; degree];
        for y in 0..h / 2 {
            let mut cur: Vec<EF> = (0..m).map(|i| self.cols[i][2 * y + 1]).collect();
            let diff: Vec<EF> = (0..m).map(|i| self.cols[i][2 * y + 1] - self.cols[i][2 * y]).collect();
            for x in 1..=degree {
                if x > 1 {
                    for i in 0..m {
                        cur[i] += diff[i];
                    }
                }
                let v: Vec<EF> = if first {
                    let xe = EF::from_usize(x);
                    let c = xe * (EF::ONE - xe);
                    (0..m).map(|i| cur[i] + c * self.quad[i]).collect()
                } else {
                    cur.clone()
                };
                out[x - 1] += (self.combiner)(&v);
            }
        }
        Ok(out)
    }

    fn fold(&mut self, t: usize, r: EF) -> Result<(), ZkGkrGpuError> {
        let first = t == 0;
        for (c, &a) in self.cols.iter_mut().zip(&self.quad) {
            let shift = if first { r * (EF::ONE - r) * a } else { EF::ZERO };
            *c = c.chunks_exact(2).map(|t| t[0] + (t[1] - t[0]) * r + shift).collect();
        }
        Ok(())
    }

    fn claims(&mut self, revealed: &[usize]) -> Result<Vec<EF>, ZkGkrGpuError> {
        Ok(revealed.iter().map(|&i| self.cols[i][0]).collect())
    }
}

/// Device columns of a layer step `l >= 2` (see `cuda/src/zk_gkr.cu`): the four data columns
/// `cp0, cp1, cq0, cq1`; `E = (1 | beta) eq(prev_r, .)` is not materialized: after round 0 it is
/// `c * L_t(X) * T_t(y'')`, `T_t = eq(prev_r[t..], .)` (suffix tables `eqs`, offset
/// `2^(m - t) - 1`, `m = l - 1`), `L_t(X) = (1 - p) (1 - X) + p X`, `p = prev_r[t - 1]`.
struct GpuCols<'a> {
    child: &'a DeviceBuffer<Frac<EF>>,
    eqs: DeviceBuffer<EF>,
    prev_r: Vec<EF>,
    c: EF,
    n0: usize,
    beta: EF,
    lambda: EF,
    quad: [EF; 4],
    cols: [DeviceBuffer<EF>; 2],
    cur: usize,
    len: usize,
    tmp: DeviceBuffer<EF>,
    out: DeviceBuffer<EF>,
    ctx: &'a GpuDeviceCtx,
}

impl Cols for GpuCols<'_> {
    fn round_values(&mut self, t: usize, degree: usize) -> Result<Vec<EF>, ZkGkrGpuError> {
        assert_eq!(degree, LAYER_DEGREE);
        let s = self.ctx.stream.as_raw();
        unsafe {
            if t == 0 {
                let m = self.prev_r.len();
                CudaError::from_result(_zk_gkr_round0(
                    self.child.as_ptr(),
                    self.eqs.as_ptr().add((1usize << m) - 1),
                    self.n0,
                    self.beta,
                    self.lambda,
                    self.quad[0],
                    self.quad[1],
                    self.quad[2],
                    self.quad[3],
                    self.tmp.as_mut_ptr(),
                    self.out.as_mut_ptr(),
                    s,
                ))?;
            } else {
                let m = self.prev_r.len();
                CudaError::from_result(_zk_gkr_round(
                    self.cols[self.cur].as_ptr(),
                    self.eqs.as_ptr().add((1usize << (m - t)) - 1),
                    self.len,
                    self.n0,
                    self.lambda,
                    self.tmp.as_mut_ptr(),
                    self.out.as_mut_ptr(),
                    s,
                ))?;
            }
        }
        let v = self.out.to_host_on(self.ctx)?;
        if t == 0 {
            return Ok(v[..LAYER_DEGREE].to_vec());
        }
        // q(1), q(2), q(3) of the quadratic q; s(x) = c L_t(x) q(x) at x = 1..=5.
        let (q1, q2, q3) = (v[0], v[1], v[2]);
        let three = EF::from_u64(3);
        let q4 = q1 - three * q2 + three * q3;
        let q5 = q2 - three * q3 + three * q4;
        let p = self.prev_r[t - 1];
        Ok([q1, q2, q3, q4, q5]
            .into_iter()
            .enumerate()
            .map(|(i, q)| {
                let x = EF::from_usize(i + 1);
                self.c * ((EF::ONE - p) * (EF::ONE - x) + p * x) * q
            })
            .collect())
    }

    fn fold(&mut self, t: usize, r: EF) -> Result<(), ZkGkrGpuError> {
        let s = self.ctx.stream.as_raw();
        unsafe {
            if t == 0 {
                CudaError::from_result(_zk_gkr_fold0(
                    self.child.as_ptr(),
                    self.n0,
                    self.quad[0],
                    self.quad[1],
                    self.quad[2],
                    self.quad[3],
                    r,
                    self.cols[0].as_mut_ptr(),
                    s,
                ))?;
                self.cur = 0;
                self.len = self.n0;
                // E(r_0, j) = (1 + r_0 (beta - 1)) eq(prev_r, j)
                self.c = EF::ONE + r * (self.beta - EF::ONE);
            } else {
                let (src, dst) = (self.cur, 1 - self.cur);
                CudaError::from_result(_zk_gkr_fold(
                    self.cols[src].as_ptr(),
                    self.len,
                    self.n0,
                    self.cols[dst].as_mut_ptr(),
                    self.n0,
                    r,
                    s,
                ))?;
                self.cur = dst;
                self.len /= 2;
                let p = self.prev_r[t - 1];
                self.c *= (EF::ONE - p) * (EF::ONE - r) + p * r;
            }
        }
        Ok(())
    }

    fn claims(&mut self, revealed: &[usize]) -> Result<Vec<EF>, ZkGkrGpuError> {
        // after all rounds every column has length 1; device columns are cp0, cp1, cq0, cq1
        // (host column index 2..=5 = device index 0..=3)
        // (only the 4 entries at the column starts are copied, not the whole buffer)
        assert_eq!(self.len, 1);
        let mut out = vec![EF::ZERO; revealed.len()];
        for (o, &i) in out.iter_mut().zip(revealed) {
            // SAFETY: column (i - 2) starts at (i - 2) n0 < 4 n0 = the buffer length.
            unsafe {
                openvm_cuda_common::copy::cuda_memcpy_on::<true, false>(
                    o as *mut EF as *mut std::ffi::c_void,
                    self.cols[self.cur].as_ptr().add((i - 2) * self.n0) as *const std::ffi::c_void,
                    size_of::<EF>(),
                    self.ctx,
                )?;
            }
        }
        self.ctx.stream.to_host_sync().map_err(openvm_cuda_common::error::MemCopyError::from)?;
        Ok(out)
    }
}

/// zk::gkr `prove_step` over a column source.
#[allow(clippy::too_many_arguments)]
fn prove_step<C: StarkProtocolConfig<EF = EF>, TS: FiatShamirTranscript<C>>(
    ts: &mut TS,
    cols: &mut impl Cols,
    degree: usize,
    k: EF,
    g: &MaskPoly<EF>,
    revealed: &[usize],
) -> Result<(ZkGkrStep<EF>, Vec<EF>, EF), ZkGkrGpuError> {
    let n = g.n();
    let mask_sum = g.cube_sum();
    ts.observe_ext(mask_sum);
    let rho = ts.sample_ext();
    let delta = k * (rho * EF::from_u64(1u64 << n)).inverse();
    let mut gstar = g.clone();
    gstar.a0 += delta;
    let mut r = Vec::with_capacity(n);
    let mut round_polys = Vec::with_capacity(n);
    for t in 0..n {
        let f = cols.round_values(t, degree)?;
        let s: Vec<EF> = (1..=degree)
            .map(|x| f[x - 1] + rho * gstar.round_value(t, &r, EF::from_usize(x)))
            .collect();
        for &v in &s {
            ts.observe_ext(v);
        }
        round_polys.push(s);
        let rt = ts.sample_ext();
        cols.fold(t, rt)?;
        r.push(rt);
    }
    let claims = cols.claims(revealed)?;
    let mask_eval = gstar.eval(&r);
    for &v in &claims {
        ts.observe_ext(v);
    }
    ts.observe_ext(mask_eval);
    Ok((
        ZkGkrStep {
            mask_sum,
            round_polys,
            claims,
            mask_eval,
        },
        r,
        rho,
    ))
}

/// GPU `prove_zk_gkr_steps` (stark-backend `zk::gkr`): `leaves` = the device leaf layer of length
/// `2^R`, `R >= 1` (see [`zk_gkr_leaves`]). The device buffer is consumed (it is the tree's
/// leaf layer).
#[allow(clippy::type_complexity)]
pub fn prove_zk_gkr_steps_gpu<C: StarkProtocolConfig<EF = EF>, TS: FiatShamirTranscript<C>>(
    ts: &mut TS,
    masks: &ZkGkrMasks<EF>,
    leaves: DeviceBuffer<Frac<EF>>,
    ctx: &GpuDeviceCtx,
) -> Result<(Vec<ZkGkrStep<EF>>, Vec<LinearClaim<EF>>, ZkGkrOutput<EF>), ZkGkrGpuError> {
    let num_layers = leaves.len().trailing_zeros() as usize;
    assert!(num_layers >= 1 && leaves.len() == 1 << num_layers);
    assert_eq!(masks.num_layers(), num_layers);
    let s = ctx.stream.as_raw();

    // Tree: layers[l] has 2^l nodes, l = 1..=R (layers[0] unused).
    let tree_span = tracing::info_span!("zk_gkr.tree").entered();
    let mut layers: Vec<DeviceBuffer<Frac<EF>>> = (0..num_layers).map(|_| DeviceBuffer::new()).collect();
    layers.push(leaves);
    for l in (1..num_layers).rev() {
        let out = DeviceBuffer::<Frac<EF>>::with_capacity_on(1 << l, ctx);
        unsafe {
            CudaError::from_result(_zk_gkr_tree_layer(out.as_mut_ptr(), layers[l + 1].as_ptr(), 1 << l, s))?;
        }
        layers[l] = out;
    }
    let l1 = layers[1].to_host_on(ctx)?;
    drop(tree_span);
    if (l1[0] + l1[1]).p != EF::ZERO {
        return Err(ZkGkrGpuError::NonZeroRootSum);
    }

    let mut steps = Vec::with_capacity(num_layers);
    let mut functionals = Vec::with_capacity(num_layers);

    // Root step: 0 = sum_b P'_1(b) Q'_1(1 - b) (host).
    let mut root = HostCols {
        cols: vec![vec![l1[0].p, l1[1].p], vec![l1[1].q, l1[0].q]],
        quad: vec![masks.ap[0][0], masks.aq[0][0]],
        combiner: |c: &[EF]| c[0] * c[1],
    };
    let (step, r0, _rho) = prove_step::<C, TS>(ts, &mut root, ROOT_DEGREE, EF::ZERO, &masks.g[0], &[0, 1])?;
    functionals.push(LinearClaim {
        weights: functional(num_layers, 0, ROOT_DEGREE, &r0, None),
        value: step.mask_eval,
    });
    let mut claims = step.claims.clone();
    steps.push(step);
    let mut prev_r = r0;

    let mut tmp = DeviceBuffer::<EF>::new();
    for l in 1..num_layers {
        let _layer_span = tracing::info_span!("zk_gkr.layer", l).entered();
        let lambda: EF = ts.sample_ext();
        let beta: EF = if l >= 2 { ts.sample_ext() } else { EF::ZERO };
        let k_coeffs = layer_claim(l, &prev_r, &claims, lambda, beta);
        let (ap, aq) = (masks.ap[l - 1], masks.aq[l - 1]);
        let k = k_coeffs[0] * ap[0] + k_coeffs[1] * ap[1] + k_coeffs[2] * aq[0] + k_coeffs[3] * aq[1];
        let (cap, caq) = (masks.ap[l], masks.aq[l]);
        let half = 1usize << l;
        let (step, r, rho) = if l == 1 || l + 1 <= HOST_LAYER_MAX {
            // host: the same columns as zk::gkr
            let child = layers[l + 1].to_host_on(ctx)?;
            let (e_p, e_q) = if l == 1 {
                let z = prev_r[0];
                (evals_eq_hypercube(&[z]), evals_eq_hypercube(&[EF::ONE - z]))
            } else {
                let er = evals_eq_hypercube(&prev_r);
                let e: Vec<EF> = (0..half)
                    .map(|y| if y & 1 == 0 { er[y >> 1] } else { beta * er[y >> 1] })
                    .collect();
                (e.clone(), e)
            };
            let col_p = |b: usize| (0..half).map(|y| child[2 * y + b].p).collect::<Vec<_>>();
            let col_q = |b: usize| (0..half).map(|y| child[2 * y + b].q).collect::<Vec<_>>();
            let mut mc = HostCols {
                cols: vec![e_p, e_q, col_p(0), col_p(1), col_q(0), col_q(1)],
                quad: vec![EF::ZERO, EF::ZERO, cap[0], cap[0] + cap[1], caq[0], caq[0] + caq[1]],
                combiner: move |c: &[EF]| c[0] * (c[2] * c[5] + c[3] * c[4]) + lambda * c[1] * (c[4] * c[5]),
            };
            prove_step::<C, TS>(ts, &mut mc, LAYER_DEGREE, k, &masks.g[l], &[2, 3, 4, 5])?
        } else {
            let n0 = half / 2;
            let m = prev_r.len();
            debug_assert_eq!(1usize << m, n0);
            let eqs = DeviceBuffer::<EF>::with_capacity_on((2usize << m) - 1, ctx);
            unsafe {
                CudaError::from_result(_zk_gkr_eq_suffix(eqs.as_mut_ptr(), prev_r.as_ptr(), m as u32, s))?;
            }
            if tmp.len() < 1024 * LAYER_DEGREE {
                tmp = DeviceBuffer::<EF>::with_capacity_on(1024 * LAYER_DEGREE, ctx);
            }
            let mut gc = GpuCols {
                child: &layers[l + 1],
                eqs,
                prev_r: prev_r.clone(),
                c: EF::ONE,
                n0,
                beta,
                lambda,
                quad: [cap[0], cap[0] + cap[1], caq[0], caq[0] + caq[1]],
                cols: [
                    DeviceBuffer::<EF>::with_capacity_on(4 * n0, ctx),
                    DeviceBuffer::<EF>::with_capacity_on(4 * n0, ctx),
                ],
                cur: 0,
                len: 0,
                tmp: std::mem::replace(&mut tmp, DeviceBuffer::new()),
                out: DeviceBuffer::<EF>::with_capacity_on(LAYER_DEGREE, ctx),
                ctx,
            };
            let res = prove_step::<C, TS>(ts, &mut gc, LAYER_DEGREE, k, &masks.g[l], &[2, 3, 4, 5])?;
            tmp = gc.tmp;
            res
        };
        // the child layer l + 1 is no longer needed
        layers[l + 1] = DeviceBuffer::new();
        let scale = (rho * EF::from_u64(1u64 << l)).inverse();
        functionals.push(LinearClaim {
            weights: functional(num_layers, l, LAYER_DEGREE, &r, Some((l, k_coeffs.map(|x| x * scale)))),
            value: step.mask_eval,
        });
        claims = step.claims.clone();
        steps.push(step);
        prev_r = r;
    }
    let points = if num_layers == 1 {
        vec![vec![prev_r[0]], vec![EF::ONE - prev_r[0]]]
    } else {
        let mut p0 = vec![EF::ZERO];
        p0.extend_from_slice(&prev_r);
        let mut p1 = vec![EF::ONE];
        p1.extend_from_slice(&prev_r);
        vec![p0, p1]
    };
    Ok((steps, functionals, ZkGkrOutput { claims, points }))
}

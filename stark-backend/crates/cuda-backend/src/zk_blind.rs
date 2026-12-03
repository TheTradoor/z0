//! z0 fork, feature `zk` (GPU side of ZK milestone 3.5): virtual trace blinding in the
//! batch-constraint sumcheck (stark-backend `zk::protocol`, section 13.12 of the z0 plan).
//!
//! Every column `t` of every view matrix (preprocessed, cached..., common; each followed by its
//! rotation when the AIR needs rotations) is replaced by `t + Z_D(Z) B_t(Z)`, `Z_D = Z^{2^l} - 1`,
//! `B_t` a base-field polynomial of degree `< D_EF` (coefficients `ZkProver::trace_blinding`).
//!
//! * Round 0: the round-0 kernels add `Z_D(z) B_t(z)` at every coset point `z` they evaluate
//!   (`dag_entry.cuh::BlindParams`); the table is built here on the host for the GPU's own coset
//!   points (`g_shift^(c + first) omega_skip^i`, `g_shift` = the round-0 `omega_root`).
//! * After the round-0 fold every folded column is shifted by `Z_D(r_0) B_t(r_0)`
//!   (`zk::protocol::blind_value_at`).

use openvm_cuda_common::{
    copy::{MemCopyD2H, MemCopyH2D},
    d_buffer::DeviceBuffer,
    error::MemCopyError,
    stream::{cudaStream_t, GpuDeviceCtx},
};
use openvm_stark_backend::{poly_common::eval_eq_uni, prover::poly::evals_eq_hypercube};
use p3_field::{Field, PrimeCharacteristicRing, TwoAdicField};

use crate::{
    base::DeviceMatrix,
    cuda::logup_zerocheck::BlindParams,
    prelude::{EF, F},
};
use openvm_stark_backend::prover::MatrixDimensions;

extern "C" {
    fn _zk_rterm_p_partial(
        r: *const F,
        ey: *const EF,
        out: *mut EF,
        l_skip: u32,
        num_y: u32,
        chunk_len: u32,
        num_chunks: u32,
        stream: cudaStream_t,
    ) -> i32;
    fn _zk_rterm_round_partial(
        a: *const EF,
        b: *const EF,
        out: *mut EF,
        half: u32,
        num_blocks: u32,
        stream: cudaStream_t,
    ) -> i32;
    fn _zk_rterm_fold(input: *const EF, out: *mut EF, half: u32, u: EF, stream: cudaStream_t) -> i32;
    fn _zk_add_column_shifts(
        mat: *mut EF,
        shifts: *const EF,
        height: u32,
        width: u32,
        stream: cudaStream_t,
    ) -> i32;
}

/// Blinder coefficients of one present trace.
pub(crate) struct TraceBlinding {
    /// Per view matrix (CPU `view_mats` order), per column, `blind_deg` base coefficients.
    views: Vec<Vec<Vec<F>>>,
    has_pre: bool,
    need_rot: bool,
    num_cached: usize,
}

/// A round-0 blinding table on the device.
pub(crate) struct DeviceBlindTable {
    table: DeviceBuffer<F>,
    view_base: DeviceBuffer<u32>,
    num_cosets: u32,
}

impl DeviceBlindTable {
    pub(crate) fn params(&self) -> BlindParams {
        BlindParams {
            table: self.table.as_ptr(),
            view_base: self.view_base.as_ptr(),
            num_cosets: self.num_cosets,
        }
    }
}

impl TraceBlinding {
    pub(crate) fn new(
        views: Vec<Vec<Vec<F>>>,
        has_pre: bool,
        need_rot: bool,
        num_cached: usize,
    ) -> Result<Self, String> {
        let parts = usize::from(has_pre) + num_cached + 1;
        let expect = parts * (1 + usize::from(need_rot));
        if views.len() != expect {
            return Err(format!(
                "trace blinding has {} view matrices, expected {expect}",
                views.len()
            ));
        }
        Ok(Self {
            views,
            has_pre,
            need_rot,
            num_cached,
        })
    }

    /// Coefficients per blinder (`D_EF`), 0 if the trace has no columns.
    pub(crate) fn blind_deg(&self) -> usize {
        self.views
            .iter()
            .flat_map(|v| v.first())
            .map(Vec::len)
            .next()
            .unwrap_or(0)
    }

    /// Kernel key (`2 * (0 preprocessed | 1 + main part) + rotation`) of every view matrix, in
    /// view order.
    fn view_keys(&self) -> Vec<usize> {
        let rots: &[usize] = if self.need_rot { &[0, 1] } else { &[0] };
        let mut keys = Vec::with_capacity(self.views.len());
        if self.has_pre {
            keys.extend_from_slice(rots);
        }
        for p in 0..=self.num_cached {
            keys.extend(rots.iter().map(|&o| 2 * (1 + p) + o));
        }
        keys
    }

    /// The round-0 table for `num_cosets` cosets `shift^(c + first_exp) D`:
    /// `[((view_base + col) * num_cosets + c) * 2^l + i] = Z_D(z) B_col(z)`,
    /// `z = shift^(c + first_exp) omega_skip^i`.
    pub(crate) fn device_table(
        &self,
        l_skip: usize,
        num_cosets: usize,
        shift: F,
        first_exp: u64,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<DeviceBlindTable, MemCopyError> {
        let keys = self.view_keys();
        let mut view_base = vec![u32::MAX; 2 * (2 + self.num_cached)];
        let mut base = 0usize;
        for (k, v) in keys.iter().zip(&self.views) {
            view_base[*k] = base as u32;
            base += v.len();
        }
        let skip = 1usize << l_skip;
        let omega = F::two_adic_generator(l_skip);
        // points per coset
        let points: Vec<Vec<F>> = (0..num_cosets)
            .map(|c| {
                let s = shift.exp_u64(c as u64 + first_exp);
                let mut z = s;
                (0..skip)
                    .map(|_| {
                        let out = z;
                        z *= omega;
                        out
                    })
                    .collect()
            })
            .collect();
        let zd: Vec<Vec<F>> = points
            .iter()
            .map(|p| p.iter().map(|&z| z.exp_power_of_2(l_skip) - F::ONE).collect())
            .collect();
        let mut table = F::zero_vec(base.max(1) * num_cosets * skip);
        let mut g = 0usize;
        for v in &self.views {
            for coeffs in v {
                for c in 0..num_cosets {
                    let row = &mut table[(g * num_cosets + c) * skip..(g * num_cosets + c + 1) * skip];
                    for (i, out) in row.iter_mut().enumerate() {
                        let z = points[c][i];
                        let b = coeffs.iter().rev().fold(F::ZERO, |acc, &x| acc * z + x);
                        *out = zd[c][i] * b;
                    }
                }
                g += 1;
            }
        }
        Ok(DeviceBlindTable {
            table: table.to_device_on(device_ctx)?,
            view_base: view_base.to_device_on(device_ctx)?,
            num_cosets: num_cosets as u32,
        })
    }

    /// Shifts of the folded matrix of part `part` (fold order: preprocessed, cached..., common;
    /// width `w (1 + need_rot)`: plain columns, then rotated columns) at `r_0`.
    pub(crate) fn part_shifts(&self, part: usize, l_skip: usize, r0: EF) -> Vec<EF> {
        let per = 1 + usize::from(self.need_rot);
        self.views[part * per..(part + 1) * per]
            .iter()
            .flatten()
            .map(|c| openvm_stark_backend::zk::protocol::blind_value_at::<F, EF>(l_skip, c, r0))
            .collect()
    }
}

/// `mat[.., col] += shifts[col]` on the device (column-major EF matrix).
pub(crate) fn add_column_shifts(
    mat: &DeviceMatrix<EF>,
    shifts: &[EF],
    device_ctx: &GpuDeviceCtx,
) -> Result<(), String> {
    if mat.width() == 0 || mat.height() == 0 {
        return Ok(());
    }
    if shifts.len() != mat.width() {
        return Err(format!("{} shifts for a matrix of width {}", shifts.len(), mat.width()));
    }
    let d_shifts = shifts.to_device_on(device_ctx).map_err(|e| e.to_string())?;
    // SAFETY: `mat` is a `height x width` device matrix and `d_shifts` has `width` elements.
    let err = unsafe {
        _zk_add_column_shifts(
            mat.buffer().as_mut_ptr(),
            d_shifts.as_ptr(),
            mat.height() as u32,
            mat.width() as u32,
            device_ctx.stream.as_raw(),
        )
    };
    if err != 0 {
        return Err(format!("_zk_add_column_shifts: CUDA error {err}"));
    }
    Ok(())
}

fn check(err: i32, what: &str) -> Result<(), String> {
    if err != 0 {
        return Err(format!("{what}: CUDA error {err}"));
    }
    Ok(())
}

/// Coefficients of the polynomial of degree `< 2^l` with the given values on the skip domain
/// (natural order `omega^z`).
fn coeffs_on_skip_domain(vals: &[EF], l_skip: usize) -> Vec<EF> {
    let n = vals.len();
    let w_inv = F::two_adic_generator(l_skip).inverse();
    let n_inv = F::from_usize(n).inverse();
    let pows: Vec<F> = w_inv.powers().take(n).collect();
    (0..n)
        .map(|k| (0..n).map(|z| vals[z] * pows[(z * k) % n]).sum::<EF>() * n_inv)
        .collect()
}

/// z0 fork, feature `zk` (M4 device hook): the stacked-reduction masking term
/// `rho (R_1 E_1 + R_2 E_2)`, `E_i = eq_prism(., zeta_i) = L(Z, zeta_i0) eq(Y, zeta_i[1..])`, on the
/// device (`ZkProver::set_external_stack_masking`). Mirrors stark-backend `RTerm` / `DenseTerm`:
/// round 0 is `rho L(Z, zeta_0) P(Z)` with `P(z) = sum_y R(z, y) eq(y, zeta_rest)`; after `u_0` the
/// term is `rho sum_y a(y) b(y)` with `a` = the `u_0`-folded `R` column (the stacked reduction's own
/// folded common-main column) and `b = eq(., zeta_rest) L(u_0, zeta_0)`.
pub(crate) struct DeviceStackMasking {
    l_skip: usize,
    rho: EF,
    zetas: [Vec<EF>; 2],
    ey: [Vec<EF>; 2],
    /// `b_i` after round 0 (folded with every `u`).
    b: Vec<DeviceBuffer<EF>>,
}

impl DeviceStackMasking {
    pub(crate) fn new(l_skip: usize, rho: EF, zetas: [Vec<EF>; 2]) -> Self {
        let ey = [0, 1].map(|i| evals_eq_hypercube(&zetas[i][1..]));
        Self { l_skip, rho, zetas, ey, b: Vec::new() }
    }

    /// Round-0 coefficients (`2 (2^l - 1) + 1`) of `rho (R_1 E_1 + R_2 E_2)`; `r[i]` = the `R_i`
    /// column (evaluations, stacked height `height`).
    pub(crate) fn round0(
        &self,
        r: [*const F; 2],
        height: usize,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<Vec<EF>, String> {
        let l = 1usize << self.l_skip;
        let num_y = height >> self.l_skip;
        debug_assert_eq!(num_y, self.ey[0].len());
        let chunk_len = 64usize;
        let num_chunks = num_y.div_ceil(chunk_len);
        let omega = F::two_adic_generator(self.l_skip);
        let mut out = vec![EF::ZERO; 2 * l - 1];
        for i in 0..2 {
            let d_ey = self.ey[i].to_device_on(device_ctx).map_err(|e| e.to_string())?;
            let d_out = DeviceBuffer::<EF>::with_capacity_on(num_chunks * l, device_ctx);
            // SAFETY: `r[i]` holds `height = num_y 2^l` values, `d_ey` `num_y`, `d_out`
            // `num_chunks 2^l`.
            check(
                unsafe {
                    _zk_rterm_p_partial(
                        r[i],
                        d_ey.as_ptr(),
                        d_out.as_mut_ptr(),
                        self.l_skip as u32,
                        num_y as u32,
                        chunk_len as u32,
                        num_chunks as u32,
                        device_ctx.stream.as_raw(),
                    )
                },
                "_zk_rterm_p_partial",
            )?;
            let parts = d_out.to_host_on(device_ctx).map_err(|e| e.to_string())?;
            let mut p = vec![EF::ZERO; l];
            for blk in parts.chunks_exact(l) {
                p.iter_mut().zip(blk).for_each(|(x, &y)| *x += y);
            }
            let lz: Vec<EF> = omega
                .powers()
                .take(l)
                .map(|z| eval_eq_uni(self.l_skip, EF::from(z), self.zetas[i][0]))
                .collect();
            let cl = coeffs_on_skip_domain(&lz, self.l_skip);
            let cp = coeffs_on_skip_domain(&p, self.l_skip);
            for (a, &x) in cl.iter().enumerate() {
                for (b, &y) in cp.iter().enumerate() {
                    out[a + b] += x * y * self.rho;
                }
            }
        }
        Ok(out)
    }

    /// After `u_0`: `b_i = eq(., zeta_i[1..]) L(u_0, zeta_i0)`.
    pub(crate) fn fold0(&mut self, u0: EF, device_ctx: &GpuDeviceCtx) -> Result<(), String> {
        self.b = (0..2)
            .map(|i| {
                let c = eval_eq_uni(self.l_skip, u0, self.zetas[i][0]);
                let b: Vec<EF> = self.ey[i].iter().map(|&e| e * c).collect();
                b.to_device_on(device_ctx).map_err(|e| e.to_string())
            })
            .collect::<Result<_, _>>()?;
        Ok(())
    }

    /// Round values at `X = 1, 2` of `rho sum_y a_i(y) b_i(y)`; `a[i]` = the folded `R_i` column
    /// (current length `len`, the length of `b_i`).
    pub(crate) fn round(
        &self,
        a: [*const EF; 2],
        len: usize,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<[EF; 2], String> {
        if len < 2 {
            return Err(format!("R-term round on length {len}"));
        }
        let mut v = [EF::ZERO; 2];
        let half = len / 2;
        let num_blocks = half.div_ceil(128).min(256);
        for i in 0..2 {
            debug_assert_eq!(self.b[i].len(), len);
            let d_out = DeviceBuffer::<EF>::with_capacity_on(2 * num_blocks, device_ctx);
            // SAFETY: `a[i]` and `b_i` hold `len` values, `d_out` `2 num_blocks`.
            check(
                unsafe {
                    _zk_rterm_round_partial(
                        a[i],
                        self.b[i].as_ptr(),
                        d_out.as_mut_ptr(),
                        half as u32,
                        num_blocks as u32,
                        device_ctx.stream.as_raw(),
                    )
                },
                "_zk_rterm_round_partial",
            )?;
            let parts = d_out.to_host_on(device_ctx).map_err(|e| e.to_string())?;
            for blk in parts.chunks_exact(2) {
                v[0] += blk[0];
                v[1] += blk[1];
            }
        }
        Ok([v[0] * self.rho, v[1] * self.rho])
    }

    /// Fold `b_i` with `u` (the stacked reduction folds the `R` columns itself).
    pub(crate) fn fold(&mut self, u: EF, device_ctx: &GpuDeviceCtx) -> Result<(), String> {
        for b in &mut self.b {
            let half = b.len() / 2;
            let out = DeviceBuffer::<EF>::with_capacity_on(half, device_ctx);
            // SAFETY: `b` holds `2 half` values, `out` `half`.
            check(
                unsafe {
                    _zk_rterm_fold(b.as_ptr(), out.as_mut_ptr(), half as u32, u, device_ctx.stream.as_raw())
                },
                "_zk_rterm_fold",
            )?;
            *b = out;
        }
        Ok(())
    }
}

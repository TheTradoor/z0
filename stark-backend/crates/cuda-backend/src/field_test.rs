//! z0 fork, GPU PQ: host wrappers around batch kernels (`cuda/src/field_test.cu`) exposing the
//! device extension-field arithmetic (`FpExt`) and the device Poseidon2 permutation, for
//! differential tests against the CPU (Plonky3) implementations. Compiled in both
//! configurations: BabyBear^4 / Poseidon2-16 by default, BabyBear^10 / Poseidon2-24 with feature
//! `pq128`.

use openvm_cuda_common::{
    copy::{MemCopyD2H, MemCopyH2D},
    d_buffer::DeviceBuffer,
    error::CudaError,
    stream::{cudaStream_t, GpuDeviceCtx},
};

use crate::prelude::{EF, F, WIDTH};

extern "C" {
    fn _ext_op_batch(
        out: *mut EF,
        a: *const EF,
        b: *const EF,
        n: u32,
        op: u32,
        exp: u32,
        stream: cudaStream_t,
    ) -> i32;
    fn _poseidon2_perm_batch(states: *mut F, n: u32, stream: cudaStream_t) -> i32;
    fn _poseidon2_width() -> u32;
    fn _fpext_degree() -> u32;
}

pub type FieldTestError = Box<dyn std::error::Error + Send + Sync>;

/// Element-wise device operation of [`ext_op_gpu`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ExtOp {
    /// `a * b`
    Mul = 0,
    /// `a + b`
    Add = 1,
    /// `a - b`
    Sub = 2,
    /// `a^{-1}` (`b` ignored; 0 maps to 0)
    Inv = 3,
    /// `a^exp` (`b` ignored)
    Pow = 4,
    /// `a * b_0` (multiplication by the base-field constant coefficient of `b`)
    BaseMul = 5,
}

/// `(poseidon2 width, extension degree)` the kernels were compiled with.
pub fn device_config() -> (usize, usize) {
    unsafe { (_poseidon2_width() as usize, _fpext_degree() as usize) }
}

/// Applies `op` element-wise on the device: `out[i] = op(a[i], b[i])`.
pub fn ext_op_gpu(
    op: ExtOp,
    a: &[EF],
    b: &[EF],
    exp: u32,
    device_ctx: &GpuDeviceCtx,
) -> Result<Vec<EF>, FieldTestError> {
    assert_eq!(a.len(), b.len());
    let n = a.len();
    if n == 0 {
        return Ok(Vec::new());
    }
    let d_a = a.to_device_on(device_ctx)?;
    let d_b = b.to_device_on(device_ctx)?;
    let d_out = DeviceBuffer::<EF>::with_capacity_on(n, device_ctx);
    unsafe {
        CudaError::from_result(_ext_op_batch(
            d_out.as_mut_ptr(),
            d_a.as_ptr(),
            d_b.as_ptr(),
            n as u32,
            op as u32,
            exp,
            device_ctx.stream.as_raw(),
        ))?;
    }
    Ok(d_out.to_host_on(device_ctx)?)
}

/// Applies the device Poseidon2 permutation (width [`WIDTH`]) to each state.
pub fn poseidon2_permute_gpu(
    states: &[[F; WIDTH]],
    device_ctx: &GpuDeviceCtx,
) -> Result<Vec<[F; WIDTH]>, FieldTestError> {
    let n = states.len();
    if n == 0 {
        return Ok(Vec::new());
    }
    let flat: Vec<F> = states.iter().flatten().copied().collect();
    let d = flat.to_device_on(device_ctx)?;
    unsafe {
        CudaError::from_result(_poseidon2_perm_batch(
            d.as_mut_ptr(),
            n as u32,
            device_ctx.stream.as_raw(),
        ))?;
    }
    let out = d.to_host_on(device_ctx)?;
    Ok(out
        .chunks_exact(WIDTH)
        .map(|c| core::array::from_fn(|i| c[i]))
        .collect())
}

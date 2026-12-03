/*
 * z0 fork, feature `zk` (GPU side of ZK milestone 3.5, virtual trace blinding): after the round-0
 * fold of the batch-constraint sumcheck every folded column `c` of a view matrix is shifted by the
 * constant `Z_D(r_0) B_c(r_0)` (stark-backend `zk::protocol::blind_value_at`). The round-0
 * blinding itself lives in `dag_entry.cuh` (`BlindParams`). Compiled in every build.
 */

#include "fp.h"
#include "fpext.h"
#include "launcher.cuh"
#include <cstdint>

namespace zk_blind {

// `mat` is column-major `height x width`; `mat[col * height + row] += shifts[col]`.
__global__ void add_column_shifts_kernel(
    FpExt *mat,
    const FpExt *shifts,
    uint32_t height,
    uint32_t width
) {
    size_t idx = blockIdx.x * static_cast<size_t>(blockDim.x) + threadIdx.x;
    if (idx >= static_cast<size_t>(height) * width) {
        return;
    }
    mat[idx] = mat[idx] + shifts[idx / height];
}

} // namespace zk_blind

extern "C" int _zk_add_column_shifts(
    FpExt *mat,
    const FpExt *shifts,
    uint32_t height,
    uint32_t width,
    cudaStream_t stream
) {
    size_t count = static_cast<size_t>(height) * width;
    if (count == 0) {
        return 0;
    }
    auto [grid, block] = kernel_launch_params(count, 256);
    zk_blind::add_column_shifts_kernel<<<grid, block, 0, stream>>>(mat, shifts, height, width);
    return CHECK_KERNEL();
}

/*
 * z0 fork, feature `zk` (M4 device hook `ZkProver::set_external_stack_masking`): the stacked-
 * reduction masking term `rho (R_1 E_1 + R_2 E_2)`, `E_i = eq_prism(., zeta_i)`, computed from the
 * device-resident `R` columns of the committed common-main stacked matrix.
 */
namespace zk_rterm {

// Round 0: partial sums of `P(z) = sum_y R(z + 2^l y) ey[y]`; thread (chunk, z) sums `chunk_len`
// values of y into out[chunk * 2^l + z].
__global__ void p_partial_kernel(
    const Fp *r,
    const FpExt *ey,
    FpExt *out,
    uint32_t l_skip,
    uint32_t num_y,
    uint32_t chunk_len,
    uint32_t num_chunks
) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint32_t skip = 1u << l_skip;
    if (tid >= num_chunks * skip) {
        return;
    }
    uint32_t z = tid & (skip - 1);
    uint32_t ch = tid >> l_skip;
    uint32_t y0 = ch * chunk_len;
    uint32_t y1 = min(y0 + chunk_len, num_y);
    FpExt acc(Fp::zero());
    for (uint32_t y = y0; y < y1; y++) {
        acc = acc + ey[y] * r[(static_cast<size_t>(y) << l_skip) + z];
    }
    out[tid] = acc;
}

constexpr uint32_t RT_THREADS = 128;

// Round values at X = 1, 2 of `sum_y a(y) b(y)` (variable pairs (2y, 2y + 1)): per-block partial
// sums out[2 * block + {0, 1}].
__global__ void round_partial_kernel(const FpExt *a, const FpExt *b, FpExt *out, uint32_t half) {
    __shared__ __align__(16) char smem_raw[2 * RT_THREADS * sizeof(FpExt)];
    FpExt *s0 = reinterpret_cast<FpExt *>(smem_raw);
    FpExt *s1 = s0 + RT_THREADS;
    FpExt v0(Fp::zero());
    FpExt v1(Fp::zero());
    for (uint32_t y = blockIdx.x * blockDim.x + threadIdx.x; y < half; y += gridDim.x * blockDim.x) {
        FpExt a0 = a[2 * y], a1 = a[2 * y + 1], b0 = b[2 * y], b1 = b[2 * y + 1];
        v0 = v0 + a1 * b1;
        v1 = v1 + (a1 + a1 - a0) * (b1 + b1 - b0);
    }
    s0[threadIdx.x] = v0;
    s1[threadIdx.x] = v1;
    __syncthreads();
    for (uint32_t s = blockDim.x / 2; s > 0; s >>= 1) {
        if (threadIdx.x < s) {
            s0[threadIdx.x] = s0[threadIdx.x] + s0[threadIdx.x + s];
            s1[threadIdx.x] = s1[threadIdx.x] + s1[threadIdx.x + s];
        }
        __syncthreads();
    }
    if (threadIdx.x == 0) {
        out[2 * blockIdx.x] = s0[0];
        out[2 * blockIdx.x + 1] = s1[0];
    }
}

__global__ void fold_kernel(const FpExt *in, FpExt *out, uint32_t half, FpExt u) {
    uint32_t y = blockIdx.x * blockDim.x + threadIdx.x;
    if (y >= half) {
        return;
    }
    FpExt x0 = in[2 * y];
    out[y] = x0 + (in[2 * y + 1] - x0) * u;
}

} // namespace zk_rterm

extern "C" int _zk_rterm_p_partial(
    const Fp *r,
    const FpExt *ey,
    FpExt *out,
    uint32_t l_skip,
    uint32_t num_y,
    uint32_t chunk_len,
    uint32_t num_chunks,
    cudaStream_t stream
) {
    auto [grid, block] = kernel_launch_params(static_cast<size_t>(num_chunks) << l_skip, 256);
    zk_rterm::p_partial_kernel<<<grid, block, 0, stream>>>(
        r, ey, out, l_skip, num_y, chunk_len, num_chunks
    );
    return CHECK_KERNEL();
}

extern "C" int _zk_rterm_round_partial(
    const FpExt *a,
    const FpExt *b,
    FpExt *out,
    uint32_t half,
    uint32_t num_blocks,
    cudaStream_t stream
) {
    zk_rterm::round_partial_kernel<<<num_blocks, zk_rterm::RT_THREADS, 0, stream>>>(a, b, out, half);
    return CHECK_KERNEL();
}

extern "C" int _zk_rterm_fold(
    const FpExt *in,
    FpExt *out,
    uint32_t half,
    FpExt u,
    cudaStream_t stream
) {
    auto [grid, block] = kernel_launch_params(half, 256);
    zk_rterm::fold_kernel<<<grid, block, 0, stream>>>(in, out, half, u);
    return CHECK_KERNEL();
}

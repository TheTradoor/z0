/*
 * z0 fork, feature `zk` (GPU side of ZK milestone 3.2/3.4): kernels of the zero-knowledge
 * LogUp-GKR prover (stark-backend `zk::gkr::prove_zk_gkr_steps`). The host drives the transcript
 * and the Libra masks; the device builds the fraction tree and evaluates / folds the masked
 * layer-sumcheck columns. Generic in FpExt (compiled in both builds; used with BabyBear^10).
 *
 * Layer step l >= 2 (child layer l + 1 of size 2^(l+1)): the columns over y in H_l are
 *   E(y)   = (y & 1 ? beta : 1) * er[y >> 1]        (er = eq(prev_r, .), size 2^(l-1))
 *   cpb(y) = child[2y + b].p,  cqb(y) = child[2y + b].q   (b = 0, 1)
 * with round-0 vanishing terms X(1 - X) a: a = 0 for E, ap0 / ap0 + ap1 / aq0 / aq0 + aq1 for
 * cp0 / cp1 / cq0 / cq1; combiner E (cp0 cq1 + cp1 cq0 + lambda cq0 cq1); round values at
 * X = 1..5. After round 0 the four folded data columns live in a [4][n] buffer (cp0, cp1, cq0, cq1);
 * E is not materialized: after round 0 it is C * L_t(X) * T_t(y'') with T_t = eq(prev_r[t..], .)
 * (all suffix tables built once by doubling), so rounds t >= 1 sum q(x) = sum T_t F(x) at x = 1, 2, 3
 * (F quadratic) and the host forms s(x) = C L_t(x) q(x) at x = 1..5 (exact, same values).
 */

#include "fp.h"
#include "fpext.h"
#include "frac_ext.cuh"
#include "launcher.cuh"
#include "sumcheck.cuh"
#include <cstdint>

namespace zk_gkr {

constexpr int DEG = 5;
// BabyBear^10 round kernels hold ~25 extension elements per thread: 128 threads per block keep
// the block within the register file.
constexpr uint32_t THREADS = 128;

__device__ __forceinline__ FpExt combine(FpExt e, FpExt cp0, FpExt cp1, FpExt cq0, FpExt cq1, FpExt lambda) {
    // cp0 cq1 + cp1 cq0 + lambda cq0 cq1 with 3 products
    return e * (cp0 * cq1 + cq0 * (cp1 + lambda * cq1));
}

// Block-reduce N sums; thread 0 writes block_sums[blockIdx.x * N + k].
template <int N = DEG>
__device__ __forceinline__ void reduce_out(FpExt *acc, FpExt *shared, FpExt *block_sums) {
#pragma unroll 1
    for (int k = 0; k < N; k++) {
        FpExt v = sumcheck::block_reduce_sum(acc[k], shared);
        if (threadIdx.x == 0) {
            block_sums[blockIdx.x * N + k] = v;
        }
        __syncthreads();
    }
}

// Rounds t >= 1: q(x) at x = 1, 2, 3.
constexpr int QPTS = 3;

__global__ __launch_bounds__(256) void prepare_leaves_kernel(
    FracExt *out,
    const FracExt *in,
    size_t real_len,
    size_t logical_len,
    FpExt alpha
) {
    size_t i = size_t(blockIdx.x) * blockDim.x + threadIdx.x;
    if (i >= logical_len)
        return;
    FracExt f;
    if (i < real_len) {
        f = in[i];
        f.q += alpha;
    } else {
        f.p = FpExt(Fp::zero());
        f.q = alpha;
    }
    out[i] = f;
}

__global__ __launch_bounds__(256) void tree_layer_kernel(FracExt *out, const FracExt *child, size_t n_out) {
    size_t i = size_t(blockIdx.x) * blockDim.x + threadIdx.x;
    if (i >= n_out)
        return;
    out[i] = frac_add(child[2 * i], child[2 * i + 1]);
}

// Suffix eq tables T_t = eq(x[t..m], .) (stark-backend `evals_eq_hypercube` order: bit i of the
// index <-> x[t + i]) at offset 2^(m - t) - 1; T_m = [1]. One doubling step: T_t from T_{t+1}.
__global__ __launch_bounds__(256) void eq_one_kernel(FpExt *t) { t[0] = FpExt(Fp::one()); }

__global__ __launch_bounds__(256) void eq_double_kernel(FpExt *dst, const FpExt *src, FpExt xt, size_t n) {
    size_t y = size_t(blockIdx.x) * blockDim.x + threadIdx.x;
    if (y >= n)
        return;
    FpExt v = src[y >> 1];
    dst[y] = (y & 1) ? v * xt : v * (FpExt(Fp::one()) - xt);
}

struct Quad {
    FpExt a[4]; // cp0, cp1, cq0, cq1
};

// Round 0: pairs j in [0, n), n = 2^(l-1); y = 2j, 2j + 1.
__global__ __launch_bounds__(128) void round0_kernel(
    const FracExt *child,
    const FpExt *er,
    size_t n,
    FpExt beta,
    FpExt lambda,
    Quad quad,
    FpExt *block_sums
) {
    extern __shared__ char smem[];
    FpExt *shared = reinterpret_cast<FpExt *>(smem);
    FpExt acc[DEG];
#pragma unroll
    for (int k = 0; k < DEG; k++)
        acc[k] = FpExt();
    for (size_t j = size_t(blockIdx.x) * blockDim.x + threadIdx.x; j < n;
         j += size_t(gridDim.x) * blockDim.x) {
        FpExt e0 = er[j];
        FpExt e1 = beta * e0;
        FracExt a0 = child[4 * j], a1 = child[4 * j + 1], b0 = child[4 * j + 2], b1 = child[4 * j + 3];
        // t0 (y = 2j), t1 (y = 2j + 1) per column
        FpExt t0[5] = {e0, a0.p, a1.p, a0.q, a1.q};
        FpExt t1[5] = {e1, b0.p, b1.p, b0.q, b1.q};
        FpExt d[5];
#pragma unroll
        for (int i = 0; i < 5; i++)
            d[i] = t1[i] - t0[i];
        FpExt cur[5];
#pragma unroll
        for (int i = 0; i < 5; i++)
            cur[i] = t1[i];
#pragma unroll
        for (int x = 1; x <= DEG; x++) {
            if (x > 1) {
#pragma unroll
                for (int i = 0; i < 5; i++)
                    cur[i] += d[i];
            }
            // x (1 - x) as a field element
            Fp c = Fp(uint32_t(x)) * (Fp::one() - Fp(uint32_t(x)));
            FpExt v1 = cur[1] + quad.a[0] * c;
            FpExt v2 = cur[2] + quad.a[1] * c;
            FpExt v3 = cur[3] + quad.a[2] * c;
            FpExt v4 = cur[4] + quad.a[3] * c;
            acc[x - 1] += combine(cur[0], v1, v2, v3, v4, lambda);
        }
    }
    reduce_out(acc, shared, block_sums);
}

// Fold of round 0 with challenge r into the data columns [4][n] (E is not materialized).
__global__ __launch_bounds__(256) void fold0_kernel(
    const FracExt *child,
    size_t n,
    Quad quad,
    FpExt r,
    FpExt *cols
) {
    size_t j = size_t(blockIdx.x) * blockDim.x + threadIdx.x;
    if (j >= n)
        return;
    FpExt shift = r * (FpExt(Fp::one()) - r);
    FracExt a0 = child[4 * j], a1 = child[4 * j + 1], b0 = child[4 * j + 2], b1 = child[4 * j + 3];
    cols[0 * n + j] = a0.p + (b0.p - a0.p) * r + shift * quad.a[0];
    cols[1 * n + j] = a1.p + (b1.p - a1.p) * r + shift * quad.a[1];
    cols[2 * n + j] = a0.q + (b0.q - a0.q) * r + shift * quad.a[2];
    cols[3 * n + j] = a1.q + (b1.q - a1.q) * r + shift * quad.a[3];
}

// Rounds t >= 1 on the data columns [4][stride] of current length len (pairs j in [0, len / 2)):
// q(x) = sum_j T[j] (cp0 cq1 + cp1 cq0 + lambda cq0 cq1)(x) at x = 1, 2, 3.
__global__ __launch_bounds__(128) void round_kernel(
    const FpExt *cols,
    const FpExt *eq,
    size_t len,
    size_t stride,
    FpExt lambda,
    FpExt *block_sums
) {
    extern __shared__ char smem[];
    FpExt *shared = reinterpret_cast<FpExt *>(smem);
    FpExt acc[QPTS];
#pragma unroll
    for (int k = 0; k < QPTS; k++)
        acc[k] = FpExt();
    size_t half = len / 2;
    for (size_t j = size_t(blockIdx.x) * blockDim.x + threadIdx.x; j < half;
         j += size_t(gridDim.x) * blockDim.x) {
        FpExt cur[4], d[4];
#pragma unroll
        for (int i = 0; i < 4; i++) {
            FpExt t0 = cols[i * stride + 2 * j];
            FpExt t1 = cols[i * stride + 2 * j + 1];
            cur[i] = t1;
            d[i] = t1 - t0;
        }
        FpExt e = eq[j];
#pragma unroll
        for (int x = 1; x <= QPTS; x++) {
            if (x > 1) {
#pragma unroll
                for (int i = 0; i < 4; i++)
                    cur[i] += d[i];
            }
            acc[x - 1] += e * (cur[0] * cur[3] + cur[2] * (cur[1] + lambda * cur[3]));
        }
    }
    reduce_out<QPTS>(acc, shared, block_sums);
}

__global__ __launch_bounds__(256) void fold_kernel(
    const FpExt *in,
    size_t len,
    size_t stride_in,
    FpExt *out,
    size_t stride_out,
    FpExt r
) {
    size_t j = size_t(blockIdx.x) * blockDim.x + threadIdx.x;
    size_t half = len / 2;
    if (j >= half)
        return;
#pragma unroll
    for (int i = 0; i < 4; i++) {
        FpExt t0 = in[i * stride_in + 2 * j];
        FpExt t1 = in[i * stride_in + 2 * j + 1];
        out[i * stride_out + j] = t0 + (t1 - t0) * r;
    }
}

inline uint32_t grid_for(size_t work) {
    size_t g = (work + THREADS - 1) / THREADS;
    if (g < 1)
        g = 1;
    if (g > 1024)
        g = 1024;
    return uint32_t(g);
}

} // namespace zk_gkr

using namespace zk_gkr;

extern "C" int _zk_gkr_prepare_leaves(
    FracExt *out,
    const FracExt *in,
    size_t real_len,
    size_t logical_len,
    FpExt alpha,
    cudaStream_t stream
) {
    auto [grid, block] = kernel_launch_params(logical_len, 256);
    prepare_leaves_kernel<<<grid, block, 0, stream>>>(out, in, real_len, logical_len, alpha);
    return CHECK_KERNEL();
}

extern "C" int _zk_gkr_tree_layer(FracExt *out, const FracExt *child, size_t n_out, cudaStream_t stream) {
    auto [grid, block] = kernel_launch_params(n_out, 256);
    tree_layer_kernel<<<grid, block, 0, stream>>>(out, child, n_out);
    return CHECK_KERNEL();
}

// All suffix tables of eq(x[0..m], .) into `tables` (2^(m+1) - 1 elements); x on the host.
extern "C" int _zk_gkr_eq_suffix(FpExt *tables, const FpExt *x, uint32_t m, cudaStream_t stream) {
    eq_one_kernel<<<1, 1, 0, stream>>>(tables);
    cudaError_t err = cudaGetLastError();
    if (err != cudaSuccess)
        return err;
    for (int t = int(m) - 1; t >= 0; t--) {
        size_t n = size_t(1) << (m - t);
        FpExt *dst = tables + (n - 1);
        const FpExt *src = tables + (n / 2 - 1);
        auto [grid, block] = kernel_launch_params(n, 256);
        eq_double_kernel<<<grid, block, 0, stream>>>(dst, src, x[t], n);
        err = cudaGetLastError();
        if (err != cudaSuccess)
            return err;
    }
    return CHECK_KERNEL();
}

// `out` receives DEG sums; `tmp` holds at least 1024 * DEG elements.
extern "C" int _zk_gkr_round0(
    const FracExt *child,
    const FpExt *er,
    size_t n,
    FpExt beta,
    FpExt lambda,
    FpExt qa0,
    FpExt qa1,
    FpExt qa2,
    FpExt qa3,
    FpExt *tmp,
    FpExt *out,
    cudaStream_t stream
) {
    Quad q;
    q.a[0] = qa0;
    q.a[1] = qa1;
    q.a[2] = qa2;
    q.a[3] = qa3;
    uint32_t grid = grid_for(n);
    size_t shmem = (THREADS / WARP_SIZE) * sizeof(FpExt);
    round0_kernel<<<grid, THREADS, shmem, stream>>>(child, er, n, beta, lambda, q, tmp);
    cudaError_t err = cudaGetLastError();
    if (err != cudaSuccess)
        return err;
    sumcheck::final_reduce_block_sums<false><<<DEG, THREADS, shmem, stream>>>(tmp, out, grid);
    return CHECK_KERNEL();
}

extern "C" int _zk_gkr_fold0(
    const FracExt *child,
    size_t n,
    FpExt qa0,
    FpExt qa1,
    FpExt qa2,
    FpExt qa3,
    FpExt r,
    FpExt *cols,
    cudaStream_t stream
) {
    Quad q;
    q.a[0] = qa0;
    q.a[1] = qa1;
    q.a[2] = qa2;
    q.a[3] = qa3;
    auto [grid, block] = kernel_launch_params(n, 256);
    fold0_kernel<<<grid, block, 0, stream>>>(child, n, q, r, cols);
    return CHECK_KERNEL();
}

extern "C" int _zk_gkr_round(
    const FpExt *cols,
    const FpExt *eq,
    size_t len,
    size_t stride,
    FpExt lambda,
    FpExt *tmp,
    FpExt *out,
    cudaStream_t stream
) {
    uint32_t grid = grid_for(len / 2);
    size_t shmem = (THREADS / WARP_SIZE) * sizeof(FpExt);
    round_kernel<<<grid, THREADS, shmem, stream>>>(cols, eq, len, stride, lambda, tmp);
    cudaError_t err = cudaGetLastError();
    if (err != cudaSuccess)
        return err;
    sumcheck::final_reduce_block_sums<false><<<QPTS, THREADS, shmem, stream>>>(tmp, out, grid);
    return CHECK_KERNEL();
}

extern "C" int _zk_gkr_fold(
    const FpExt *in,
    size_t len,
    size_t stride_in,
    FpExt *out,
    size_t stride_out,
    FpExt r,
    cudaStream_t stream
) {
    auto [grid, block] = kernel_launch_params(len / 2, 256);
    fold_kernel<<<grid, block, 0, stream>>>(in, len, stride_in, out, stride_out, r);
    return CHECK_KERNEL();
}

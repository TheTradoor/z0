/*
 * z0 fork, GPU PQ: batch kernels exposing the device field and permutation arithmetic for
 * differential tests against the CPU (Plonky3) implementations. Compiled in both
 * configurations: FpExt is BabyBear^4 by default and BabyBear^10 with -DZ0_PQ128; the
 * permutation is Poseidon2-16 by default and Poseidon2-24 with -DZ0_PQ128.
 */

#include "fp.h"
#include "fpext.h"
#include "launcher.cuh"
#include "poseidon2.cuh"
#include <cstdint>

// op: 0 = a*b, 1 = a+b, 2 = a-b, 3 = inv(a), 4 = a^e (e = exp), 5 = a*b[0] (base mul by b.elems[0])
__global__ void ext_op_kernel(
    FpExt *out,
    const FpExt *a,
    const FpExt *b,
    uint32_t n,
    uint32_t op,
    uint32_t exp
) {
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n)
        return;
    FpExt x = a[i];
    FpExt y = b[i];
    FpExt r;
    switch (op) {
    case 0:
        r = x * y;
        break;
    case 1:
        r = x + y;
        break;
    case 2:
        r = x - y;
        break;
    case 3:
        r = inv(x);
        break;
    case 4:
        r = pow(x, exp);
        break;
    default:
        r = x * y.elems[0];
        break;
    }
    out[i] = r;
}

__global__ void poseidon2_perm_kernel(Fp *states, uint32_t n) {
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n)
        return;
    Fp cells[CELLS];
#pragma unroll
    for (int j = 0; j < CELLS; j++)
        cells[j] = states[i * CELLS + j];
    poseidon2::poseidon2_mix(cells);
#pragma unroll
    for (int j = 0; j < CELLS; j++)
        states[i * CELLS + j] = cells[j];
}

extern "C" int _ext_op_batch(
    FpExt *out,
    const FpExt *a,
    const FpExt *b,
    uint32_t n,
    uint32_t op,
    uint32_t exp,
    cudaStream_t stream
) {
    if (n == 0)
        return cudaSuccess;
    auto [grid, block] = kernel_launch_params(n);
    ext_op_kernel<<<grid, block, 0, stream>>>(out, a, b, n, op, exp);
    return CHECK_KERNEL();
}

extern "C" int _poseidon2_perm_batch(Fp *states, uint32_t n, cudaStream_t stream) {
    if (n == 0)
        return cudaSuccess;
    auto [grid, block] = kernel_launch_params(n);
    poseidon2_perm_kernel<<<grid, block, 0, stream>>>(states, n);
    return CHECK_KERNEL();
}

extern "C" uint32_t _poseidon2_width() { return CELLS; }
extern "C" uint32_t _fpext_degree() { return FPEXT_DEGREE; }

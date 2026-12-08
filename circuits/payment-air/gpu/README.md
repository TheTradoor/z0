# GPU bench (Windows, local only)

Built on Windows from a copy of the sibling checkouts (it depends on this repo by relative
path). The WSL distro has the NVIDIA driver (`nvidia-smi`, `libcuda`) but **no Linux CUDA toolkit
(no `nvcc`)**; Windows has CUDA 13.2 and MSVC, so the CUDA backend is built natively on Windows.

Upstream stark-backend v2.1.0 CUDA sources assume a GCC/glibc host (`uint`, `__builtin_clz/ctz`,
C99 designated initializers, traditional-preprocessor-incompatible CCCL). They build unmodified
with a pre-included shim and three nvcc flags (no upstream file is changed):

    set CUDA_ARCH=89
    set NVCC_APPEND_FLAGS=-std=c++20 --pre-include %USERPROFILE%/z0-gpu-bench/compat/msvc_compat.h -Xcompiler /Zc:preprocessor
    cargo build --release
    set VPMM_VA_SIZE=34359738368
    target\release\z0-gpu-bench.exe <keccak|sha3|membership|origin> <N> [log_stacked] [repeats]

`VPMM_VA_SIZE` (32 GiB) is needed because the default 8 TB virtual-address reservation of the
CUDA memory manager fails under WDDM (out of memory at start-up).

GPU: NVIDIA GeForce RTX 4050 Laptop (6 GB, sm_89, 35 W class). Results:
`../bench/results/gpu_run1.jsonl`. Proofs are verified by the same engine; proof sizes are
byte-identical to the CPU backend's for the same AIRs and parameters.

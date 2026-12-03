# payment-air on the GPU

CUDA builds of the payment-air bench and prover (`gpu/`, upstream stark-backend v2.1.0) and of
the zero-knowledge prover (`gpu/pqzk/`, the stark-backend fork). Each has its own workspace and
lock file.

Windows needs the CUDA toolkit, MSVC and the shim in `compat/`:

    set CUDA_ARCH=89
    set NVCC_APPEND_FLAGS=-std=c++20 --pre-include <path to gpu>/compat/msvc_compat.h -Xcompiler /Zc:preprocessor
    cargo build --release
    set VPMM_VA_SIZE=34359738368

`VPMM_VA_SIZE` (32 GiB) is needed because the default 8 TB virtual address reservation of the
CUDA memory manager fails under WDDM. nvcc cannot build from a UNC path, so build from a local
copy of the repository.

Proof sizes are byte identical to the CPU backend's for the same AIRs and parameters.

# stake-air on the GPU

CUDA bench of the stake-air relations. Same toolchain setup as `../../payment-air/gpu/README.md`.

    cargo build --release
    stake-air-gpu <attest|exit|create> ../bench/fixtures/<attest|exit|create1|create2>.bin [repeats]

`BENCH_COLD=1` measures a fresh engine and proving key upload per proof. Every proof is checked by
the GPU engine and by the stake-air statement verifier on the CPU.

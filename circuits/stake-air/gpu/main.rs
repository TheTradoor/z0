//! stark-backend v2.1.0 CUDA backend on the stake-air relations, same AIRs and parameters as the
//! CPU bench (`stake-bench`). Keygen once; warm = proving key resident on the device, only the
//! traces are uploaded per proof (a staking daemon / prover service); cold = new engine and key
//! upload per proof (a one-shot CLI prover). Every proof is verified twice: by the GPU engine
//! and by stake-air's verifier on the CPU (public values rebuilt from the statement).
//!
//! Usage: stake-air-gpu <attest|exit|create> <fixture.bin> [repeats]   (BENCH_COLD=1 for cold)
//! On Windows/WDDM set VPMM_VA_SIZE (e.g. 32 GiB).

use std::time::Instant;

use openvm_cuda_backend::{prelude::SC, BabyBearPoseidon2GpuEngine, GpuBackend};
use openvm_stark_backend::{
    codec::Encode,
    prover::{AirProvingContext, DeviceDataTransporter, ProvingContext},
    StarkEngine,
};
use openvm_stark_sdk::config::app_params_with_100_bits_security;
use stake_air::bench::workload;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let kind = args.get(1).expect("kind").clone();
    let path = args.get(2).expect("fixture").clone();
    let repeats: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3);
    let params = app_params_with_100_bits_security(20);
    let w = workload(&kind, &path);
    let t = Instant::now();
    let keygen_engine = BabyBearPoseidon2GpuEngine::new(params.clone());
    let (pk, vk) = keygen_engine.keygen(&w.airs);
    drop(keygen_engine);
    let keygen_s = t.elapsed().as_secs_f64();
    let resident = std::env::var_os("BENCH_COLD").is_none();
    let mut warm = resident.then(|| {
        let e = BabyBearPoseidon2GpuEngine::new(params.clone());
        let d = <_ as DeviceDataTransporter<SC, GpuBackend>>::transport_pk_to_device(e.device(), &pk);
        (e, d)
    });
    for rep in 0..repeats {
        let t_w = Instant::now();
        let wr = workload(&kind, &path);
        let witness_s = t_w.elapsed().as_secs_f64();
        let cells = wr.cells();
        let t_total = Instant::now();
        let mut cold_engine;
        let cold_pk;
        let (engine, d_pk) = if let Some((e, d)) = warm.as_mut() {
            (e, &*d)
        } else {
            cold_engine = BabyBearPoseidon2GpuEngine::new(params.clone());
            cold_pk = <_ as DeviceDataTransporter<SC, GpuBackend>>::transport_pk_to_device(cold_engine.device(), &pk);
            (&mut cold_engine, &cold_pk)
        };
        let device = engine.device();
        let t_h2d = Instant::now();
        let ctxs = wr
            .traces
            .into_iter()
            .map(|(t, pv)| {
                let d = openvm_cuda_backend::data_transporter::transport_matrix_h2d_row(&t, &device.device_ctx).unwrap();
                AirProvingContext::simple(d, pv)
            })
            .enumerate()
            .collect();
        let h2d_s = t_h2d.elapsed().as_secs_f64();
        let t_prove = Instant::now();
        let proof = engine.prove(d_pk, ProvingContext::new(ctxs)).expect("proving failed");
        let prove_s = t_prove.elapsed().as_secs_f64();
        let total_s = t_total.elapsed().as_secs_f64();
        let t_v = Instant::now();
        engine.verify(&vk, &proof).expect("GPU-engine verification failed");
        let verify_gpu_s = t_v.elapsed().as_secs_f64();
        let t_v = Instant::now();
        w.verify(stake_air::engine(20), &vk, &proof).expect("CPU verification failed");
        let verify_cpu_s = t_v.elapsed().as_secs_f64();
        let bytes = proof.encode_to_vec().unwrap().len();
        let mode = if resident { "warm" } else { "cold" };
        println!(
            "{{\"relation\":\"{kind}\",\"backend\":\"gpu\",\"pk\":\"{mode}\",\"rep\":{rep},\"airs\":{},\"cells\":{cells},\"keygen_s\":{keygen_s:.1},\"witness_s\":{witness_s:.2},\"h2d_s\":{h2d_s:.3},\"prove_s\":{prove_s:.3},\"engine_total_s\":{total_s:.3},\"verify_gpu_s\":{verify_gpu_s:.3},\"verify_cpu_pa1_s\":{verify_cpu_s:.3},\"proof_bytes\":{bytes}}}",
            w.airs.len()
        );
    }
}

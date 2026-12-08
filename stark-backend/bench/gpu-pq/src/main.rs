//! z0 GPU PQ benchmark: the same workloads proven on the forked CUDA backend in the default
//! configuration (BabyBear^4, Poseidon2-16, upstream 100-bit app params) or, when built with
//! `--features pq128`, in the PQ inner configuration (BabyBear^10, Poseidon2-24 with 16-element
//! digests, `pq_app_params`). The CUDA backend's `pq128` feature is a compile-time switch, so the
//! two configurations are two builds of this binary.
//!
//! Usage: zkb-gpu-pq <keccak|lookup> <N> [log_stacked_height] [repeats] [cpu]
//!
//! * `keccak N`: N Keccak-f[1600] permutations (p3-keccak-air, no interactions).
//! * `lookup N`: 4 sender/receiver pairs of `DummyInteractionAir` (2 fields each), height N:
//!   LogUp-GKR dominated.
//! * `cpu` (5th argument): also prove on the CPU engine of the same configuration and check that
//!   the GPU and CPU proofs are byte-identical (deterministic: no PoW in the PQ params; the
//!   default params' PoW witnesses are the first found, also deterministic).
//!
//! Every GPU proof is verified by the CPU verifier. Prints one JSON line per repeat (the first
//! repeat includes CUDA context / kernel warm-up). On Windows/WDDM set `VPMM_VA_SIZE` (32 GiB).
//!
//! Build (Windows, CUDA 13.2 + MSVC; the WSL distro has no nvcc). nvcc/cl cannot use the
//! WSL UNC path as working directory (relative `-I cuda/include` breaks), so the
//! fork's `crates/`, `vendor/`, `Cargo.toml` and this crate are mirrored one-way to a Windows
//! directory (rsync) and built there, with the same compat shim and flags as
//! `payment-air/gpu` (M7):
//!
//! ```text
//! set RUSTUP_TOOLCHAIN=stable            (the fork pins 1.90.0, not installed on Windows)
//! set CUDA_ARCH=89
//! set NVCC_APPEND_FLAGS=-std=c++20 --pre-include %USERPROFILE%/z0-gpu-bench/compat/msvc_compat.h -Xcompiler /Zc:preprocessor
//! set CARGO_TARGET_DIR=%USERPROFILE%\z0-gpu-bench\target
//! cargo build --release --offline [--features pq128]
//! cargo test  --release --offline [--features pq128] -- --test-threads=1
//! set VPMM_VA_SIZE=34359738368
//! zkb-gpu-pq.exe lookup 65536 20 3 cpu
//! ```
//!
//! This crate has its own workspace and Cargo.lock (bench/ is excluded from the fork workspace),
//! with `dtor` held at 0.1.0 so that it resolves offline from the Windows cargo cache.

use std::{sync::Arc, time::Instant};

use openvm_cuda_backend::{prelude::SC, GpuBackend};
use openvm_stark_backend::{
    codec::Encode,
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::dense::RowMajorMatrix,
    prover::{AirProvingContext, ColMajorMatrix, DeviceDataTransporter, ProvingContext},
    test_utils::dummy_airs::interaction::dummy_interaction_air::DummyInteractionAir,
    AirRef, PartitionedBaseAir, StarkEngine, SystemParams,
};
use p3_baby_bear::BabyBear;
use p3_keccak_air::KeccakAir;
use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};

#[cfg(not(feature = "pq128"))]
mod cfg {
    pub use openvm_cuda_backend::BabyBearPoseidon2GpuEngine as GpuEngine;
    pub type CpuEngine = openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2CpuEngine;
    pub const NAME: &str = "default";
    /// `ZKB_NO_POW=1` zeroes the grinding bits (not a secure parameter set; used only to make
    /// GPU and CPU proofs of the default configuration deterministic and comparable).
    pub fn params(ls: usize) -> super::SystemParams {
        let mut p = openvm_stark_sdk::config::app_params_with_100_bits_security(ls);
        if std::env::var("ZKB_NO_POW").is_ok_and(|v| v == "1") {
            p.logup.pow_bits = 0;
            p.whir.mu_pow_bits = 0;
            p.whir.query_phase_pow_bits = 0;
            p.whir.folding_pow_bits = 0;
        }
        p
    }
}

#[cfg(feature = "pq128")]
mod cfg {
    pub use openvm_cuda_backend::Pq128GpuEngine as GpuEngine;
    use openvm_stark_sdk::config::pq::Pq128InnerConfig;
    pub type CpuEngine = openvm_stark_sdk::config::pq::PqCpuEngine<Pq128InnerConfig>;
    #[cfg(feature = "zk")]
    pub const NAME: &str = "zk";
    #[cfg(all(feature = "hiding", not(feature = "zk")))]
    pub const NAME: &str = "pq128+hiding";
    #[cfg(not(feature = "hiding"))]
    pub const NAME: &str = "pq128";
    pub fn params(ls: usize) -> super::SystemParams {
        openvm_stark_sdk::config::pq::pq_app_params(ls).expect("pq_app_params below target")
    }
}

struct TestAir(KeccakAir);
impl<F> BaseAir<F> for TestAir {
    fn width(&self) -> usize {
        BaseAir::<F>::width(&self.0)
    }
}
impl<F: Field> BaseAirWithPublicValues<F> for TestAir {}
impl<F: Field> PartitionedBaseAir<F> for TestAir {}
impl<AB: AirBuilder> Air<AB> for TestAir {
    fn eval(&self, builder: &mut AB) {
        self.0.eval(builder);
    }
}

type Traces = Vec<(RowMajorMatrix<BabyBear>, Vec<BabyBear>)>;

const LOOKUP_PAIRS: usize = 4;
const LOOKUP_FIELDS: usize = 2;

fn workload(mode: &str, n: usize, rng: &mut StdRng) -> (Vec<AirRef<SC>>, Traces) {
    match mode {
        "keccak" => {
            let inputs: Vec<[u64; 25]> = (0..n).map(|_| rng.random()).collect();
            let t = p3_keccak_air::generate_trace_rows::<BabyBear>(inputs, 0);
            (vec![Arc::new(TestAir(KeccakAir {})) as AirRef<SC>], vec![(t, vec![])])
        }
        "lookup" => {
            assert!(n.is_power_of_two());
            let mut airs: Vec<AirRef<SC>> = Vec::new();
            let mut traces = Vec::new();
            for bus in 0..LOOKUP_PAIRS {
                airs.push(Arc::new(DummyInteractionAir::new(LOOKUP_FIELDS, true, bus as u16)));
                airs.push(Arc::new(DummyInteractionAir::new(LOOKUP_FIELDS, false, bus as u16)));
                let rows: Vec<[u32; 3]> = (0..n)
                    .map(|_| [rng.random_range(1..4), rng.random(), rng.random()])
                    .collect();
                let mut perm = rows.clone();
                perm.shuffle(rng);
                let to_trace = |rs: &[[u32; 3]]| {
                    RowMajorMatrix::new(
                        rs.iter()
                            .flat_map(|r| r.map(|x| BabyBear::from_u32(x % 0x7800_0000)))
                            .collect(),
                        1 + LOOKUP_FIELDS,
                    )
                };
                traces.push((to_trace(&rows), vec![]));
                traces.push((to_trace(&perm), vec![]));
            }
            (airs, traces)
        }
        _ => panic!("mode must be keccak or lookup"),
    }
}

/// `merkle LOG_H WIDTH [repeats]`: GPU Merkle tree over a random 2^LOG_H x WIDTH base matrix
/// (rows per query 1), device time only.
fn merkle_bench(log_h: usize, width: usize, repeats: usize) {
    use openvm_cuda_backend::{base::DeviceMatrix, merkle_tree::MerkleTreeGpu, prelude::Digest};
    use openvm_cuda_common::{
        common::get_device,
        copy::MemCopyH2D,
        stream::{CudaStream, GpuDeviceCtx, StreamGuard},
    };
    let ctx = GpuDeviceCtx {
        device_id: get_device().unwrap() as u32,
        stream: StreamGuard::new(CudaStream::new_non_blocking().unwrap()),
    };
    let h = 1usize << log_h;
    let mut rng = StdRng::seed_from_u64(5);
    let vals: Vec<BabyBear> = (0..h * width)
        .map(|_| BabyBear::from_u32(rng.random_range(0..0x7800_0000)))
        .collect();
    let d = Arc::new(vals.to_device_on(&ctx).unwrap());
    for rep in 0..repeats {
        ctx.stream.synchronize().unwrap();
        let t = Instant::now();
        let tree = MerkleTreeGpu::<BabyBear, Digest>::new(
            DeviceMatrix::new(d.clone(), h, width),
            1,
            false,
            &ctx,
        )
        .unwrap();
        ctx.stream.synchronize().unwrap();
        let s = t.elapsed().as_secs_f64();
        let _ = tree.root();
        println!(
            "{{\"config\":\"{}\",\"mode\":\"merkle\",\"log_h\":{log_h},\"width\":{width},\"rep\":{rep},\"s\":{s:.4},\"ns_per_leaf\":{:.2}}}",
            cfg::NAME,
            s * 1e9 / h as f64
        );
    }
}

/// `zkgkr R [repeats]`: ZK-GKR steps on 2^R zero-sum leaves, host (`prove_zk_gkr_steps`) vs GPU
/// (`prove_zk_gkr_steps_gpu`, leaves already on the device), results checked equal.
#[cfg(feature = "pq128")]
fn zk_gkr_bench(r: usize, repeats: usize) {
    use openvm_cuda_backend::{prelude::EF, zk_gkr::prove_zk_gkr_steps_gpu};
    use openvm_cuda_common::{
        common::get_device,
        copy::MemCopyH2D,
        stream::{CudaStream, GpuDeviceCtx, StreamGuard},
    };
    use openvm_stark_backend::{
        p3_field::BasedVectorSpace,
        prover::fractional_sumcheck_gkr::Frac,
        zk::gkr::{prove_zk_gkr_steps, ZkGkrMasks},
    };
    let ctx = GpuDeviceCtx {
        device_id: get_device().unwrap() as u32,
        stream: StreamGuard::new(CudaStream::new_non_blocking().unwrap()),
    };
    let mut rng = StdRng::seed_from_u64(3);
    let half = 1usize << (r - 1);
    let first: Vec<Frac<EF>> = (0..half)
        .map(|_| {
            let mut re = || {
                EF::from_basis_coefficients_fn(|_| BabyBear::from_u32(rng.random_range(0..0x7800_0000)))
            };
            Frac { p: re(), q: re() }
        })
        .collect();
    let mut leaves = first.clone();
    leaves.extend(first.iter().map(|f| Frac { p: -f.p, q: f.q }));
    let masks = ZkGkrMasks::<EF>::sample::<BabyBear>(r, &mut rng);
    for rep in 0..repeats {
        let mut ts_c = openvm_stark_sdk::config::pq::p24_duplex_sponge();
        let mut ts_g = ts_c.clone();
        let t = Instant::now();
        let c = prove_zk_gkr_steps::<SC, _>(&mut ts_c, &masks, &leaves).unwrap();
        let host_s = t.elapsed().as_secs_f64();
        let d = leaves.to_device_on(&ctx).unwrap();
        ctx.stream.synchronize().unwrap();
        let t = Instant::now();
        let g = prove_zk_gkr_steps_gpu::<SC, _>(&mut ts_g, &masks, d, &ctx).unwrap();
        let gpu_s = t.elapsed().as_secs_f64();
        let same = c.0 == g.0 && c.2 == g.2;
        println!(
            "{{\"mode\":\"zkgkr\",\"R\":{r},\"rep\":{rep},\"host_s\":{host_s:.3},\"gpu_s\":{gpu_s:.3},\"identical\":{same}}}"
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).cloned().unwrap_or_else(|| "keccak".into());
    let n: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1024);
    let ls: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(20);
    let repeats: usize = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(3);
    let with_cpu = args.get(5).is_some_and(|s| s == "cpu");
    if std::env::var("ZKB_TRACE").is_ok_and(|v| v == "1") {
        openvm_stark_sdk::utils::setup_tracing_with_log_level(tracing::Level::INFO);
    }
    if mode == "merkle" {
        merkle_bench(n, ls, repeats);
        return;
    }
    // `zkgkr R _ repeats`
    #[cfg(feature = "pq128")]
    if mode == "zkgkr" {
        zk_gkr_bench(n, repeats);
        return;
    }
    let params = cfg::params(ls);

    let mut rng = StdRng::seed_from_u64(42);
    let (airs, _) = workload(&mode, n, &mut rng);
    let keygen_engine = cfg::GpuEngine::new(params.clone());
    let (pk, vk) = keygen_engine.keygen(&airs);
    drop(keygen_engine);

    for rep in 0..repeats {
        let mut rng = StdRng::seed_from_u64(1000 + rep as u64);
        let (_, traces) = workload(&mode, n, &mut rng);
        let cells: usize = traces.iter().map(|(t, _)| t.values.len()).sum();
        let t_total = Instant::now();
        let mut engine = cfg::GpuEngine::new(params.clone());
        if mode == "keccak" {
            // no interactions: the save-memory zerocheck heuristic is bad here (upstream example)
            engine.device_mut().prover_config_mut().zerocheck_save_memory = false;
        }
        let device = engine.device();
        let d_pk = <_ as DeviceDataTransporter<SC, GpuBackend>>::transport_pk_to_device(device, &pk);
        let t_h2d = Instant::now();
        let ctxs = traces
            .iter()
            .map(|(t, pv)| {
                let d = <_ as DeviceDataTransporter<SC, GpuBackend>>::transport_matrix_to_device(
                    device,
                    &ColMajorMatrix::from_row_major(t),
                );
                AirProvingContext::simple(d, pv.clone())
            })
            .enumerate()
            .collect();
        let h2d_s = t_h2d.elapsed().as_secs_f64();
        let t_prove = Instant::now();
        let proof = engine
            .prove(&d_pk, ProvingContext::new(ctxs))
            .expect("proving failed");
        let prove_s = t_prove.elapsed().as_secs_f64();
        let total_s = t_total.elapsed().as_secs_f64();
        let t_v = Instant::now();
        engine.verify(&vk, &proof).expect("verification failed");
        let verify_s = t_v.elapsed().as_secs_f64();
        let bytes = proof.encode_to_vec().unwrap();
        let mut cpu_fields = String::new();
        if with_cpu {
            let cpu = cfg::CpuEngine::new(params.clone());
            let ctxs = traces
                .iter()
                .map(|(t, pv)| AirProvingContext::simple(t.clone(), pv.clone()))
                .enumerate()
                .collect();
            let t_c = Instant::now();
            let cpu_proof = cpu
                .prove(&cpu.device().transport_pk_to_device(&pk), ProvingContext::new(ctxs))
                .expect("cpu proving failed");
            let cpu_s = t_c.elapsed().as_secs_f64();
            let cpu_bytes = cpu_proof.encode_to_vec().unwrap();
            let first_diff = bytes.iter().zip(&cpu_bytes).position(|(a, b)| a != b);
            cpu_fields = format!(
                ",\"cpu_prove_s\":{cpu_s:.3},\"cpu_proof_identical\":{},\"cpu_first_diff\":{}",
                bytes == cpu_bytes,
                first_diff.map_or("null".to_string(), |d| d.to_string())
            );
        }
        println!(
            "{{\"config\":\"{}\",\"mode\":\"{mode}-gpu\",\"n\":{n},\"log_stacked\":{ls},\"rep\":{rep},\"cells\":{cells},\"h2d_s\":{h2d_s:.3},\"prove_s\":{prove_s:.3},\"engine_total_s\":{total_s:.3},\"verify_s\":{verify_s:.4},\"proof_bytes\":{}{cpu_fields}}}",
            cfg::NAME,
            bytes.len()
        );
    }
}

//! stark-backend v2.1.0 CUDA backend on (a) the plain Keccak-f AIR (p3-keccak-air, as in the CPU
//! bench) and (b) the payment-air programs (SHA3-512 through the full bus layer, membership and
//! origin paths), same AIRs and parameters as the CPU bench in payment-air.
//!
//! Usage: z0-gpu-bench <keccak|sha3|membership|origin> <N> [log_stacked_height] [repeats]
//! Prints one JSON line per repeat (the first includes CUDA context / kernel warm-up).
//! On Windows/WDDM set VPMM_VA_SIZE (e.g. 32 GiB): the default 8 TB reservation fails.

mod diff;

use std::{sync::Arc, time::Instant};

use openvm_cuda_backend::{prelude::SC, GpuBackend};
use openvm_stark_backend::{
    codec::Encode,
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::dense::RowMajorMatrix,
    prover::{AirProvingContext, ColMajorMatrix, DeviceDataTransporter, ProvingContext},
    AirRef, PartitionedBaseAir, StarkEngine,
};
#[cfg(not(feature = "pqzk"))]
use openvm_cuda_backend::BabyBearPoseidon2GpuEngine as GpuEngine;
#[cfg(feature = "pqzk")]
use openvm_cuda_backend::Pq128GpuEngine as GpuEngine;
use p3_baby_bear::BabyBear;
use p3_keccak_air::KeccakAir;
use payment_air::{
    program::{build, evaluate, Witness},
    programs::{hash_messages, membership, membership_witness, origin, origin_witness},
    sponge::{RATE_SHA3_512, SHA3_DOMAIN},
};
use rand::{rngs::StdRng, Rng, SeedableRng};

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

/// Probe for the per-AIR fixed cost: width `w`, `x0 * x1 = x2` per row and one self-balancing
/// permutation interaction (send and receive the same message).
struct ProbeAir(usize);
impl<F> BaseAir<F> for ProbeAir {
    fn width(&self) -> usize {
        self.0
    }
}
impl<F: Field> BaseAirWithPublicValues<F> for ProbeAir {}
impl<F: Field> PartitionedBaseAir<F> for ProbeAir {}
impl<AB: openvm_stark_backend::interaction::InteractionBuilder> Air<AB> for ProbeAir {
    fn eval(&self, builder: &mut AB) {
        use openvm_stark_backend::p3_matrix::Matrix;
        let main = builder.main();
        let r: Vec<AB::Expr> = main.row_slice(0).unwrap().iter().map(|&x| x.into()).collect();
        for c in (0..self.0).step_by(3).take_while(|c| c + 2 < self.0) {
            builder.assert_zero(r[c].clone() * r[c + 1].clone() - r[c + 2].clone());
        }
        let bus = openvm_stark_backend::interaction::PermutationCheckBus::new(99);
        bus.send(builder, [r[0].clone()], AB::Expr::ONE);
        bus.receive(builder, [r[0].clone()], AB::Expr::ONE);
    }
}

type Traces = Vec<(RowMajorMatrix<BabyBear>, Vec<BabyBear>)>;

fn fixture(name: &str) -> String {
    let mut d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    while !d.join("bench/fixtures").is_dir() {
        assert!(d.pop(), "payment-air bench/fixtures not found");
    }
    d.join("bench/fixtures").join(name).to_string_lossy().into_owned()
}

fn workload(mode: &str, n: usize, rng: &mut StdRng) -> (Vec<AirRef<SC>>, Traces) {
    match mode {
        "keccak" => {
            let inputs: Vec<[u64; 25]> = (0..n).map(|_| rng.random()).collect();
            let t = p3_keccak_air::generate_trace_rows::<BabyBear>(inputs, 0);
            (vec![Arc::new(TestAir(KeccakAir {})) as AirRef<SC>], vec![(t, vec![])])
        }
        "sha3" => {
            let mut lens = vec![482usize; n / 7];
            if n % 7 > 0 {
                lens.push(72 * (n % 7) - 1);
            }
            let (p, ins, _) = hash_messages(RATE_SHA3_512, SHA3_DOMAIN, &lens, 1);
            let mut w = Witness::default();
            for (o, &len) in ins.iter().zip(&lens) {
                w.bytes.insert(*o, (0..len).map(|_| rng.random()).collect());
            }
            let b = build(&p, &evaluate(&p, &w));
            (b.airs, b.traces)
        }
        "membership" | "origin" => {
            let mut r64 = || {
                let mut a = [0u8; 64];
                rng.fill(&mut a[..]);
                a
            };
            let sibs: Vec<[u8; 64]> = (0..32).map(|_| r64()).collect();
            let leaf = r64();
            let chain = [7u8; 32];
            let b = if mode == "membership" {
                let (p, ids) = membership(32);
                let w0 = membership_witness(&ids, chain, leaf, 12345, &sibs, [0; 64]);
                let root: [u8; 64] = evaluate(&p, &w0).vals[ids.root as usize][..64].try_into().unwrap();
                build(&p, &evaluate(&p, &membership_witness(&ids, chain, leaf, 12345, &sibs, root)))
            } else {
                let (p, ids) = origin(32);
                let rec = [3u8; 215];
                let w0 = origin_witness(&ids, chain, &rec, 12345, 1 << 20, &sibs, [0; 64]);
                let root: [u8; 64] = evaluate(&p, &w0).vals[ids.root as usize][..64].try_into().unwrap();
                build(&p, &evaluate(&p, &origin_witness(&ids, chain, &rec, 12345, 1 << 20, &sibs, root)))
            };
            (b.airs, b.traces)
        }
        "dag" => {
            // one probe AIR of width n, height PROBE_H (constraint-DAG size cost)
            let h: usize = std::env::var("PROBE_H").ok().and_then(|v| v.parse().ok()).unwrap_or(32);
            let w = n;
            let mut v = vec![BabyBear::ZERO; h * w];
            for row in v.chunks_mut(w) {
                for c in (0..w - 2).step_by(3) {
                    let (a, b) = (BabyBear::from_u32(rng.random_range(0..1000)), BabyBear::from_u32(rng.random_range(0..1000)));
                    row[c] = a;
                    row[c + 1] = b;
                    row[c + 2] = a * b;
                }
            }
            (vec![Arc::new(ProbeAir(w)) as AirRef<SC>], vec![(RowMajorMatrix::new(v, w), vec![])])
        }
        "airs" => {
            // n probe AIRs of height 2^9, width 30 (per-AIR fixed cost)
            let mut airs: Vec<AirRef<SC>> = vec![];
            let mut trs = vec![];
            for _ in 0..n {
                airs.push(Arc::new(ProbeAir(30)));
                let mut v = vec![BabyBear::ZERO; 512 * 30];
                for row in v.chunks_mut(30) {
                    for c in (0..30).step_by(3) {
                        let (a, b) = (BabyBear::from_u32(rng.random_range(0..1000)), BabyBear::from_u32(rng.random_range(0..1000)));
                        row[c] = a;
                        row[c + 1] = b;
                        row[c + 2] = a * b;
                    }
                }
                trs.push((RowMajorMatrix::new(v, 30), vec![]));
            }
            (airs, trs)
        }
        "shape" => diff::shape_workload(n / 10, n % 10, &std::env::var("BENCH_KEY").unwrap_or_else(|_| "d2".into())),
        "ntt-dsa" | "ntt-kem" => {
            let (mp, trs) = payment_air::ntt::payment_transforms(&mode[4..], 42);
            payment_air::ntt::build_ntt(mp, &trs)
        }
        "d2" => payment_air::d2air::bench_d2(42),
        "payment" => payment_air::payment::bench_payment(&fixture("payment_v1.bin"), payment_air::payment::KeyMode::V1),
        "payment-d2" => payment_air::payment::bench_payment(&fixture("payment_d2.bin"), payment_air::payment::KeyMode::D2),
        "gcm" => payment_air::aes_air::bench_gcm(),
        "kem" => payment_air::kem_air::bench_kem(&fixture("mlkem1024_ek.bin")),
        "mldsa" => payment_air::mldsa_air::bench_mldsa(&fixture("mldsa87_case.bin")),
        _ => panic!("mode must be keccak, sha3, membership, origin, ntt-dsa or ntt-kem"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("zeroize") {
        // zeroize-on-free check: a freed device buffer is zero when its memory is handed out again
        use openvm_cuda_common::{copy::{MemCopyD2H, MemCopyH2D}, d_buffer::DeviceBuffer, stream::GpuDeviceCtx};
        let ctx = GpuDeviceCtx::for_current_device().unwrap();
        for len in [64usize << 20, 8 << 20, 1000] {
            let secret = vec![0xA5u8; len];
            let buf = secret.to_device_on(&ctx).unwrap();
            let addr = buf.as_raw_ptr();
            drop(buf);
            let again = DeviceBuffer::<u8>::with_capacity_on(len, &ctx);
            let back = again.to_host_on(&ctx).unwrap();
            let stale = back.iter().filter(|&&b| b == 0xA5).count();
            println!("{{\"mode\":\"zeroize\",\"len\":{len},\"same_address\":{},\"stale_bytes\":{stale}}}", again.as_raw_ptr() == addr);
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("diff") {
        return diff::run(&args);
    }
    let mode = args.get(1).cloned().unwrap_or_else(|| "keccak".into());
    let n: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1024);
    let ls: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(20);
    let repeats: usize = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(3);
    let params = payment_air::params(ls);

    let mut rng = StdRng::seed_from_u64(42);
    let (airs, _) = workload(&mode, n, &mut rng);
    let keygen_engine = GpuEngine::new(params.clone());
    let (pk, vk) = keygen_engine.keygen(&airs);
    drop(keygen_engine);

    if std::env::var_os("BENCH_EVENTS").is_some() {
        // timestamped events (per-AIR progress inside the prover phases)
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_timer(tracing_subscriber::fmt::time::uptime())
            .with_ansi(false)
            .with_writer(std::io::stderr)
            .init();
    } else if std::env::var_os("BENCH_TRACE").is_some() {
        openvm_stark_sdk::utils::setup_tracing();
    }
    // Cold: a fresh engine per repeat, proving key copied to the device each time (what a
    // one-shot prover pays). Warm: one engine with the proving key resident on the device, only
    // the traces are copied per proof (what a long-running wallet/prover service pays).
    let resident = std::env::var_os("BENCH_COLD").is_none();
    let mut warm = resident.then(|| {
        let e = GpuEngine::new(params.clone());
        let d = <_ as DeviceDataTransporter<SC, GpuBackend>>::transport_pk_to_device(e.device(), &pk);
        (e, d)
    });
    for rep in 0..repeats {
        let (_, traces) = workload(&mode, n, &mut rng);
        let cells: usize = traces.iter().map(|(t, _)| t.values.len()).sum();
        let t_total = Instant::now();
        let mut cold_engine;
        let cold_pk;
        let (engine, d_pk) = if let Some((e, d)) = warm.as_mut() {
            (e, &*d)
        } else {
            cold_engine = GpuEngine::new(params.clone());
            cold_pk = <_ as DeviceDataTransporter<SC, GpuBackend>>::transport_pk_to_device(cold_engine.device(), &pk);
            (&mut cold_engine, &cold_pk)
        };
        if mode == "keccak" || std::env::var_os("BENCH_NOSAVE").is_some() {
            // the save-memory zerocheck mode (default for log_blowup = 1) trades speed for memory
            engine.device_mut().prover_config_mut().zerocheck_save_memory = false;
        }
        let device = engine.device();
        let t_h2d = Instant::now();
        let ctxs = traces
            .into_iter()
            .map(|(t, pv)| {
                // row-major upload + transpose on the device (default), or a CPU transpose
                let d = if std::env::var_os("BENCH_CPU_TRANSPOSE").is_none() {
                    openvm_cuda_backend::data_transporter::transport_matrix_h2d_row(&t, &device.device_ctx).unwrap()
                } else {
                    <_ as DeviceDataTransporter<SC, GpuBackend>>::transport_matrix_to_device(
                        device,
                        &ColMajorMatrix::from_row_major(&t),
                    )
                };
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
        engine.verify(&vk, &proof).expect("verification failed");
        let verify_s = t_v.elapsed().as_secs_f64();
        let bytes = proof.encode_to_vec().unwrap().len();
        let kind = if resident { "warm" } else { "cold" };
        println!(
            "{{\"mode\":\"{mode}-gpu\",\"pk\":\"{kind}\",\"n\":{n},\"log_stacked\":{ls},\"rep\":{rep},\"cells\":{cells},\"h2d_s\":{h2d_s:.3},\"prove_s\":{prove_s:.3},\"engine_total_s\":{total_s:.3},\"verify_s\":{verify_s:.4},\"proof_bytes\":{bytes}}}"
        );
    }
}

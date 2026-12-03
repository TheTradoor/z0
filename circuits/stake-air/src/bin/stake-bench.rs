//! CPU measurement of one stake relation: keygen once, then `repeats` proofs of the fixture
//! (witness generation timed separately), verification, proof size, peak RSS.
//!
//! Usage: stake-bench <attest|exit|create> <fixture.bin> [repeats] [--shape]
//! Prints one JSON line per proof (and the per-AIR shape with --shape).

use std::time::Instant;

use openvm_stark_backend::{
    codec::Encode,
    prover::{AirProvingContext, DeviceDataTransporter, ProvingContext},
    StarkEngine,
};
use stake_air::bench::workload;

fn vm_hwm_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM:")).and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok())))
        .unwrap_or(0)
}

fn load1() -> String {
    std::fs::read_to_string("/proc/loadavg").ok().and_then(|s| s.split_whitespace().next().map(str::to_string)).unwrap_or_default()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let kind = args.get(1).expect("kind").clone();
    let path = args.get(2).expect("fixture").clone();
    let repeats: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3);
    let t = Instant::now();
    let w = workload(&kind, &path);
    let witness_s = t.elapsed().as_secs_f64();
    if args.iter().any(|a| a == "--shape") {
        for (name, h, wd) in w.shape() {
            println!("{{\"air\":\"{name}\",\"height\":{h},\"width\":{wd},\"cells\":{}}}", h * wd);
        }
    }
    let t = Instant::now();
    let engine = stake_air::engine(20);
    let (pk, vk) = engine.keygen(&w.airs);
    let keygen_s = t.elapsed().as_secs_f64();
    let d_pk = engine.device().transport_pk_to_device(&pk);
    let cells = w.cells();
    let n_airs = w.airs.len();
    for rep in 0..repeats {
        let t = Instant::now();
        let wr = if rep == 0 { None } else { Some(workload(&kind, &path)) };
        let wit_s = if rep == 0 { witness_s } else { t.elapsed().as_secs_f64() };
        let traces = wr.map(|x| x.traces).unwrap_or_else(|| w.traces.clone());
        let ctx = ProvingContext::new(traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect());
        let l = load1();
        let t = Instant::now();
        let proof = engine.prove(&d_pk, ctx).expect("prove");
        let prove_s = t.elapsed().as_secs_f64();
        let bytes = proof.encode_to_vec().unwrap().len();
        let t = Instant::now();
        w.verify(stake_air::engine(20), &vk, &proof).expect("verification");
        let verify_s = t.elapsed().as_secs_f64();
        println!(
            "{{\"relation\":\"{kind}\",\"backend\":\"cpu\",\"rep\":{rep},\"airs\":{n_airs},\"cells\":{cells},\"witness_s\":{wit_s:.2},\"keygen_s\":{keygen_s:.1},\"prove_s\":{prove_s:.2},\"verify_s\":{verify_s:.3},\"proof_bytes\":{bytes},\"peak_rss_mb\":{},\"load1\":{l},\"threads\":{}}}",
            vm_hwm_kb() / 1024,
            std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0)
        );
    }
}

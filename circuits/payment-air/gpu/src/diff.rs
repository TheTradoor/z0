//! Differential suite of large payment shapes on the GPU prover (same fixtures and mutations as
//! `payment-air/tests/payment_air.rs`): for each case the GPU proof, verified by
//! `PaymentVerifier` (CPU verifier, pinned verifying key), is accepted iff the kernel
//! accepts (v1 mode: the same bytes; d2 mode: the v1 twin).
//!
//! Usage: z0-gpu-bench diff <n_in> <n_out> <v1|d2> [all|valid]

#[path = "../../tests/common/fixture.rs"]
mod fixture;
#[path = "../../tests/common/cases.rs"]
mod cases;

use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    time::Instant,
};

use openvm_cuda_backend::{prelude::SC, GpuBackend};
use openvm_stark_backend::{
    codec::Encode,
    keygen::types::MultiStarkProvingKey,
    prover::{AirProvingContext, DeviceDataTransporter, ProvingContext},
    StarkEngine,
};
#[cfg(not(feature = "pqzk"))]
use openvm_cuda_backend::BabyBearPoseidon2GpuEngine as GpuEngine;
#[cfg(feature = "pqzk")]
use openvm_cuda_backend::Pq128GpuEngine as GpuEngine;
use payment_air::payment::{build_payment, parse_transport_input, KeyMode, TransportFields, PaymentVerifier};
use z0_relation::{evaluate_transport_payment, TransportContext};

struct Gpu {
    engine: GpuEngine,
    pk: MultiStarkProvingKey<SC>,
}

/// One proof; a prover panic (a GPU allocation failure: the shapes past the 6 GiB device grow the
/// memory pool on their first full proof and can fail there) is retried once, so an out-of-memory
/// is never counted as a decision. Key generation is not the cause: it runs on the host
/// (`StarkEngine::keygen` builds the keys on the CPU and holds no device memory).
fn prove(g: &mut Gpu, f: &TransportFields, ctx: &TransportContext, mode: KeyMode) -> Result<openvm_stark_backend::proof::Proof<SC>, String> {
    match prove_once(g, f, ctx, mode) {
        Err(e) if e == "prover panicked" => {
            eprintln!("    (prover panicked: retrying once)");
            prove_once(g, f, ctx, mode)
        }
        r => r,
    }
}

fn prove_once(g: &mut Gpu, f: &TransportFields, ctx: &TransportContext, mode: KeyMode) -> Result<openvm_stark_backend::proof::Proof<SC>, String> {
    let built = catch_unwind(AssertUnwindSafe(|| build_payment(f, ctx, mode))).map_err(|_| "witness generation panicked".to_string())??;
    let device = g.engine.device();
    let d_pk = <_ as DeviceDataTransporter<SC, GpuBackend>>::transport_pk_to_device(device, &g.pk);
    let ctxs = built
        .traces
        .into_iter()
        .map(|(t, pv)| {
            let d = openvm_cuda_backend::data_transporter::transport_matrix_h2d_row(&t, &device.device_ctx).unwrap();
            AirProvingContext::simple(d, pv)
        })
        .enumerate()
        .collect();
    match catch_unwind(AssertUnwindSafe(|| g.engine.prove(&d_pk, ProvingContext::new(ctxs)))) {
        Ok(Ok(p)) => Ok(p),
        Ok(Err(e)) => Err(format!("prover: {e:?}")),
        Err(_) => Err("prover panicked".into()),
    }
}

fn decide(g: &mut Gpu, v: &PaymentVerifier, bytes: &[u8], ctx: &TransportContext, mode: KeyMode) -> Result<(), String> {
    let f = parse_transport_input(bytes).ok_or("parse")?;
    let t = Instant::now();
    let proof = prove(g, &f, ctx, mode)?;
    let prove_s = t.elapsed().as_secs_f64();
    let r = v.verify(&proof, &f.statement, ctx).map_err(|e| format!("{e:?}"));
    eprintln!("    (proof {} bytes, build+upload+prove {prove_s:.2} s)", proof.encode_to_vec().unwrap().len());
    r
}

pub fn run(args: &[String]) {
    let n_in: usize = args[2].parse().unwrap();
    let n_out: usize = args[3].parse().unwrap();
    let mode = if args[4] == "d2" { KeyMode::D2 } else { KeyMode::V1 };
    let only_valid = args.get(5).map(String::as_str) == Some("valid");
    let keys = fixture::Keys::generate(n_in, n_out);
    let o = fixture::Opts { reward: true, fee: 7, multi_asset: n_in >= 2 && n_out >= 2, skew: 0 };
    let t1 = fixture::build(&keys, 31, false, o);
    let t2 = fixture::build(&keys, 31, true, o);
    let (target, twin) = if mode == KeyMode::D2 { (&t2, &t1) } else { (&t1, &t1) };
    let t = Instant::now();
    let built = build_payment(&target.fields, &target.fields.context, mode).expect("setup build");
    let cells: usize = built.traces.iter().map(|(m, _)| m.values.len()).sum();
    eprintln!("{n_in}->{n_out} {mode:?}: {} AIRs, {cells} cells, build {:.1} s", built.airs.len(), t.elapsed().as_secs_f64());
    let t = Instant::now();
    let params = payment_air::params(20);
    let engine = GpuEngine::new(params);
    let (pk, vk) = engine.keygen(&built.airs);
    {
        let per = &vk.inner.per_air;
        let mi = per.iter().map(|a| a.symbolic_constraints.interactions.len()).max().unwrap_or(0);
        let mc = per.iter().map(|a| a.symbolic_constraints.constraints.constraint_idx.len()).max().unwrap_or(0);
        let cols: usize = per.iter().map(|a| a.params.width.total_width()).sum();
        let snd = openvm_stark_backend::soundness::SoundnessCalculator::calculate_from_vk(&vk);
        eprintln!(
            "SOUNDNESS total {:.2} bits (logup {:.2}, constraint batching {:.2}, whir {:.2}); max interactions/AIR {mi}, max constraints/AIR {mc}, columns {cols}",
            snd.total_bits, snd.logup_bits, snd.constraint_batching_bits, snd.whir_bits
        );
    }
    let v = PaymentVerifier::new(payment_air::engine(20), &built);
    eprintln!("keygen (GPU prover key + CPU verifier key) {:.1} s", t.elapsed().as_secs_f64());
    drop(built);
    let mut g = Gpu { engine, pk };

    let mut cases: Vec<(String, TransportFields, TransportFields, TransportContext, TransportContext)> = vec![];
    cases.push(("valid".into(), twin.fields.clone(), target.fields.clone(), twin.fields.context.clone(), target.fields.context.clone()));
    if !only_valid {
        let sk = fixture::Opts { skew: 1, ..o };
        let (s1, s2) = (fixture::build(&keys, 32, false, sk), fixture::build(&keys, 32, true, sk));
        let (st, stw) = if mode == KeyMode::D2 { (s2, s1) } else { (s1.clone_fixture(), s1) };
        cases.push(("conservation: outputs exceed inputs by 1".into(), stw.fields.clone(), st.fields.clone(), stw.fields.context.clone(), st.fields.context.clone()));
        for (label, edit) in cases::mutation_edits(n_in, n_out) {
            let (mut a, mut b) = (twin.fields.clone(), target.fields.clone());
            let (mut ca, mut cb) = (a.context.clone(), b.context.clone());
            edit(&mut a, &mut ca);
            edit(&mut b, &mut cb);
            cases.push((label, a, b, ca, cb));
        }
    }
    let mut agree = 0;
    let total = cases.len();
    for (label, tw, tg, ctw, ctg) in cases {
        let oracle = evaluate_transport_payment(&fixture::encode(&tw), &ctw);
        let circuit = decide(&mut g, &v, &fixture::encode(&tg), &ctg, mode);
        let ok = oracle.is_ok() == circuit.is_ok();
        agree += ok as usize;
        eprintln!(
            "CASE {label}: oracle {:?} | circuit {:?}{}",
            oracle.as_ref().map(|_| "accept"),
            circuit.as_ref().map(|_| "accept").map_err(|e| e.chars().take(90).collect::<String>()),
            if ok { "" } else { "   <-- DISAGREE" }
        );
    }
    println!("{{\"mode\":\"diff\",\"shape\":\"{n_in}x{n_out}\",\"key\":\"{mode:?}\",\"cases\":{total},\"agree\":{agree}}}");
    assert_eq!(agree, total, "oracle and circuit disagree");
}

trait CloneFixture {
    fn clone_fixture(&self) -> fixture::Fixture;
}
impl CloneFixture for fixture::Fixture {
    fn clone_fixture(&self) -> fixture::Fixture {
        fixture::Fixture { fields: self.fields.clone(), owner_pk: self.owner_pk.clone() }
    }
}

/// Bench workload: a valid `n_in -> n_out` payment (fresh fixture) in key mode `key`.
pub fn shape_workload(n_in: usize, n_out: usize, key: &str) -> (Vec<openvm_stark_backend::AirRef<SC>>, Vec<(openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<p3_baby_bear::BabyBear>, Vec<p3_baby_bear::BabyBear>)>) {
    let mode = if key == "d2" { KeyMode::D2 } else { KeyMode::V1 };
    let keys = fixture::Keys::generate(n_in, n_out);
    let o = fixture::Opts { reward: true, fee: 7, multi_asset: n_in >= 2 && n_out >= 2, skew: 0 };
    let fx = fixture::build(&keys, 41, mode == KeyMode::D2, o);
    let b = build_payment(&fx.fields, &fx.fields.context, mode).expect("shape build");
    (b.airs, b.traces)
}

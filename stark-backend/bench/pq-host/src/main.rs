//! zk-backend milestone-2 benchmark host. App-proves the M1 benchmark guest (`bench/guest`, `n`
//! chained SHA3-512 calls, rv32i + rv32m + io, 64 public values) with the OpenVM v2.1.0 VM
//! circuits on the forked backend, under one of:
//!
//! * `default`  - BabyBear^4, Poseidon2-16, `app_params_with_100_bits_security` (upstream);
//! * `pq-inner` - BabyBear^10, Poseidon2-BabyBear-24 (16-element digests), `pq_app_params`
//!                (M-QROM 128: RBR >= 260, unique decoding, no grinding);
//! * `pq-root`  - BabyBear^10, SHA3-512 Merkle + SHAKE256 transcript, same parameters;
//! * `rom`      - BabyBear^6, Poseidon2-BabyBear-24, `rom_app_params` (classical M-ROM 128).
//!
//! Verification: every segment proof is verified by the native STARK verifier (`PqVerifier` with
//! the pinned parameter set for the PQ modes). OpenVM's segment-continuity / exe-commit checks
//! (`verify_segments`) need 8-element program commitments and are skipped here for every mode
//! (M5 item). Prints one JSON line.
//!
//! Usage: zkb-pq-host <mode> <guest.vmexe> <n> <log_stacked_height>
use std::time::Instant;

use eyre::{bail, Result};
use openvm_circuit::arch::{
    execution_mode::Segment, vm::VirtualMachine, Executor, MeteredExecutor,
    PreflightExecutionOutput, PreflightExecutor, Streams, VmBuilder, VmExecutionConfig,
};
use openvm_instructions::exe::VmExe;
use openvm_rv32im_circuit::{Rv32ImConfig, Rv32ImCpuBuilder};
use openvm_stark_backend::{
    codec::{EncodableConfig, Encode},
    keygen::types::MultiStarkVerifyingKey,
    p3_field::PrimeCharacteristicRing,
    proof::Proof,
    soundness::pq::{PqTarget, PqWorkload},
    StarkEngine, SystemParams, Val,
};
use openvm_stark_sdk::{
    config::{
        app_params_with_100_bits_security,
        baby_bear_poseidon2::BabyBearPoseidon2CpuEngine,
        pq::{
            estimate, pq_app_params, rom_app_params, Pq128InnerConfig, Pq128RootConfig,
            PqConfig, PqCpuEngine, PqParamSet, PqVerifier, Rom128InnerConfig,
        },
    },
    p3_baby_bear::BabyBear,
};

type F = BabyBear;

struct Run<SC: openvm_stark_backend::StarkProtocolConfig> {
    vk: MultiStarkVerifyingKey<SC>,
    proofs: Vec<Proof<SC>>,
    keygen_s: f64,
    prove_s: f64,
    segments: usize,
}

fn prove<E>(params: SystemParams, exe: &VmExe<F>, input: Streams<F>) -> Result<Run<E::SC>>
where
    E: StarkEngine,
    E::SC: openvm_stark_backend::StarkProtocolConfig<F = F>,
    Rv32ImCpuBuilder: VmBuilder<E, VmConfig = Rv32ImConfig>,
    <Rv32ImConfig as VmExecutionConfig<Val<E::SC>>>::Executor: Executor<Val<E::SC>>
        + MeteredExecutor<Val<E::SC>>
        + PreflightExecutor<Val<E::SC>, <Rv32ImCpuBuilder as VmBuilder<E>>::RecordArena>,
{
    let config = Rv32ImConfig::with_public_values(64);
    let t = Instant::now();
    let engine = E::new(params);
    let (mut vm, pk) =
        VirtualMachine::<E, Rv32ImCpuBuilder>::new_with_keygen(engine, Rv32ImCpuBuilder, config)?;
    let vk = pk.get_vk();
    let keygen_s = t.elapsed().as_secs_f64();

    let t = Instant::now();
    let metered_ctx = vm.build_metered_ctx(exe);
    let (segments, _) = vm
        .metered_interpreter(exe)?
        .execute_metered(input.clone(), metered_ctx)?;
    let cached_program_trace = vm.commit_program_on_device(&exe.program);
    vm.load_program(cached_program_trace);
    let mut interp = vm.preflight_interpreter(exe)?;
    let mut state = Some(vm.create_initial_state(exe, input));
    let mut proofs = Vec::new();
    for segment in &segments {
        let Segment {
            num_insns,
            trace_heights,
            ..
        } = segment.clone();
        let from_state = state.take().unwrap();
        vm.transport_init_memory_to_device(&from_state.memory);
        let PreflightExecutionOutput {
            system_records,
            record_arenas,
            to_state,
        } = vm.execute_preflight(&mut interp, from_state, Some(num_insns), &trace_heights)?;
        state = Some(to_state);
        let ctx = vm.generate_proving_ctx(system_records, record_arenas)?;
        let proof = vm
            .engine
            .prove(vm.pk(), ctx)
            .map_err(|e| eyre::eyre!("prove failed: {e:?}"))?;
        proofs.push(proof);
    }
    let prove_s = t.elapsed().as_secs_f64();
    Ok(Run {
        vk,
        proofs,
        keygen_s,
        prove_s,
        segments: segments.len(),
    })
}

fn sizes<SC: EncodableConfig>(run: &Run<SC>) -> (usize, usize) {
    let codec: usize = run
        .proofs
        .iter()
        .map(|p| p.encode_to_vec().expect("encode").len())
        .sum();
    let bitcode = bitcode::serialize(&run.proofs).expect("bitcode").len();
    (codec, bitcode)
}

fn report<SC: EncodableConfig>(
    mode: &str,
    n: u32,
    params: &SystemParams,
    run: &Run<SC>,
    verify_s: f64,
    extra: serde_json::Value,
) {
    let (codec_bytes, bitcode_bytes) = sizes(run);
    let queries: Vec<usize> = params.whir.rounds.iter().map(|r| r.num_queries).collect();
    println!(
        "{}",
        serde_json::json!({
            "mode": mode,
            "n": n,
            "segments": run.segments,
            "d_ef": SC::D_EF,
            "log_blowup": params.log_blowup,
            "whir_queries": queries,
            "keygen_s": run.keygen_s,
            "prove_s": run.prove_s,
            "verify_s": verify_s,
            "proof_bytes_codec": codec_bytes,
            "proof_bytes_bitcode": bitcode_bytes,
            "extra": extra,
        })
    );
}

fn run_pq<SC: PqConfig>(
    mode: &str,
    params: SystemParams,
    exe: &VmExe<F>,
    input: Streams<F>,
    n: u32,
) -> Result<()>
where
    Rv32ImCpuBuilder: VmBuilder<PqCpuEngine<SC>, VmConfig = Rv32ImConfig>,
    <Rv32ImConfig as VmExecutionConfig<F>>::Executor: Executor<F>
        + MeteredExecutor<F>
        + PreflightExecutor<F, <Rv32ImCpuBuilder as VmBuilder<PqCpuEngine<SC>>>::RecordArena>,
{
    let target = if SC::D_EF >= 10 {
        PqTarget::QROM_128
    } else {
        PqTarget::ROM_128
    };
    let family = PqWorkload::app_family(&params);
    let pinned = PqParamSet {
        config_id: SC::CONFIG_ID.into(),
        target,
        params: params.clone(),
    };
    // The family estimate must meet the target before proving (refuses below-target presets).
    estimate::<SC>(&params, family, target)
        .check()
        .map_err(|e| eyre::eyre!("pinned params refused: {e}"))?;
    let run = prove::<PqCpuEngine<SC>>(params.clone(), exe, input)?;
    // The verifier owns the expected key (here the locally generated one) and the pinned set.
    let verifier = PqVerifier::<SC>::new(pinned.clone(), run.vk.clone())
        .map_err(|e| eyre::eyre!("pinned params/key refused: {e}"))?;
    let t = Instant::now();
    let mut vk_estimate = None;
    for p in &run.proofs {
        vk_estimate = Some(
            verifier
                .verify(p)
                .map_err(|e| eyre::eyre!("verify failed: {e}"))?,
        );
    }
    let verify_s = t.elapsed().as_secs_f64();
    let fam = estimate::<SC>(&params, family, target);
    let vke = vk_estimate.unwrap();
    report(
        mode,
        n,
        &params,
        &run,
        verify_s,
        serde_json::json!({
            "config_id": SC::CONFIG_ID,
            "params_id": pinned.params_id(),
            "family_rbr_bits": fam.rbr_bits,
            "family_security_bits": fam.security_bits,
            "vk_rbr_bits": vke.rbr_bits,
            "vk_security_bits": vke.security_bits,
            "vk_estimate": format!("{vke}"),
        }),
    );
    Ok(())
}

fn main() -> Result<()> {
    // ZKB_TRACE=1: print the backend tracing span tree (timings) to stderr.
    if std::env::var_os("ZKB_TRACE").is_some() {
        openvm_stark_sdk::utils::setup_tracing();
    }
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 5 {
        bail!("usage: zkb-pq-host <default|pq-inner|pq-root|rom> <guest.vmexe> <n> <log_stacked_height>");
    }
    let mode = a[1].as_str();
    let bytes = std::fs::read(&a[2])?;
    let exe: VmExe<F> = bitcode::deserialize(&bytes)?;
    let n: u32 = a[3].parse()?;
    let lsh: usize = a[4].parse()?;
    let input: Streams<F> = Streams::new(vec![n
        .to_le_bytes()
        .iter()
        .map(|b| F::from_u8(*b))
        .collect::<Vec<_>>()]);

    match mode {
        "default" => {
            let params = app_params_with_100_bits_security(lsh);
            let run = prove::<BabyBearPoseidon2CpuEngine>(params.clone(), &exe, input)?;
            let engine = <BabyBearPoseidon2CpuEngine as StarkEngine>::new(params.clone());
            let t = Instant::now();
            for p in &run.proofs {
                engine
                    .verify(&run.vk, p)
                    .map_err(|e| eyre::eyre!("verify failed: {e:?}"))?;
            }
            let verify_s = t.elapsed().as_secs_f64();
            report(mode, n, &params, &run, verify_s, serde_json::json!({}));
        }
        "pq-inner" => {
            let params = pq_app_params(lsh).map_err(|e| eyre::eyre!("{e}"))?;
            run_pq::<Pq128InnerConfig>(mode, params, &exe, input, n)?;
        }
        "pq-root" => {
            let params = pq_app_params(lsh).map_err(|e| eyre::eyre!("{e}"))?;
            run_pq::<Pq128RootConfig>(mode, params, &exe, input, n)?;
        }
        "rom" => {
            let params = rom_app_params(lsh).map_err(|e| eyre::eyre!("{e}"))?;
            run_pq::<Rom128InnerConfig>(mode, params, &exe, input, n)?;
        }
        _ => bail!("unknown mode {mode}"),
    }
    Ok(())
}

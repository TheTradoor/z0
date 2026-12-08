//! zk-backend milestone-1 benchmark host: app-proves the benchmark guest with the stock OpenVM
//! v2.1.0 SDK (100-bit app parameter family, as the z0 OpenVM prover) on top of the forked backend,
//! then verifies with the expected exe commit. Prints one JSON line.
//! Usage: zkb-bench-host <openvm.toml> <guest.vmexe> <n> <log_stacked_height>
use std::{fs, time::Instant};

use eyre::{bail, Result};
use openvm_sdk::{
    config::{AggregationSystemParams, AppConfig},
    fs::read_object_from_file,
    openvm_circuit::arch::instructions::exe::VmExe,
    prover::verify_app_proof_with_expected_exe_commit,
    CpuSdk, DefaultStarkEngine, StdIn, F,
};
use openvm_sdk_config::SdkVmConfig;
use openvm_stark_sdk::config::app_params_with_100_bits_security;

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 5 {
        bail!("usage: zkb-bench-host <openvm.toml> <guest.vmexe> <n> <log_stacked_height>");
    }
    let mut cfg: AppConfig<SdkVmConfig> = toml::from_str(&fs::read_to_string(&a[1])?)?;
    cfg.system_params = app_params_with_100_bits_security(a[4].parse()?);
    cfg.app_vm_config.system.config =
        cfg.app_vm_config.system.config.clone().with_public_values(64);
    let exe: VmExe<F> = read_object_from_file(&a[2])?;
    let n: u32 = a[3].parse()?;
    let mut stdin = StdIn::default();
    stdin.write_bytes(&n.to_le_bytes());

    let sdk = CpuSdk::new(cfg, AggregationSystemParams::default())?;
    let (_pk, vk) = sdk.app_keygen();
    let mut prover = sdk.app_prover(exe)?;
    let commit = prover.app_exe_commit();
    let t = Instant::now();
    let proof = prover.prove(stdin)?;
    let prove_s = t.elapsed().as_secs_f64();
    let bytes = bitcode::serialize(&proof)?;
    let t = Instant::now();
    verify_app_proof_with_expected_exe_commit::<DefaultStarkEngine>(&vk, &proof, Some(commit))?;
    let verify_s = t.elapsed().as_secs_f64();
    let salt_elems: usize = proof.per_segment.iter().map(salt_field_elems).sum();
    println!(
        "{}",
        serde_json::json!({
            "hiding": cfg!(feature = "hiding"),
            "n": n,
            "segments": proof.per_segment.len(),
            "prove_s": prove_s,
            "verify_s": verify_s,
            "proof_bytes": bytes.len(),
            "salt_field_elems": salt_elems,
            "exe_commit": format!("{:?}", commit),
        })
    );
    Ok(())
}

#[cfg(feature = "hiding")]
fn salt_field_elems<SC: openvm_stark_sdk::openvm_stark_backend::StarkProtocolConfig>(
    p: &openvm_stark_sdk::openvm_stark_backend::proof::Proof<SC>,
) -> usize {
    let w = &p.whir_proof;
    w.initial_round_salts.iter().flatten().map(|s| s.len()).sum::<usize>()
        + w.codeword_salts
            .iter()
            .flatten()
            .map(|s| s.len() * SC::D_EF)
            .sum::<usize>()
}

#[cfg(not(feature = "hiding"))]
fn salt_field_elems<T>(_p: &T) -> usize {
    0
}

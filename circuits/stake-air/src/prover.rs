//! Wallet-side `SA2-V1` prover (as payment-air's `prover.rs`, DESIGN 17 there): a private
//! stake input in, an encoded proof out, with proving keys cached on disk and bound to
//! the node's pinned manifest.
//!
//! * Proving keys are not shipped: keygen is deterministic, so a missing one is generated from the
//!   program and written to the cache (`pk2_<program>.bin` and its file digest). Every load
//!   recomputes `pk.get_vk()` and compares its SHA3-512 with the manifest line; a mismatch is
//!   regenerated, and a freshly generated key that still differs is an error (this build cannot
//!   prove for that manifest).
//! * Compact cache: no preprocessed prover data; it is rebuilt on load from the AIRs'
//!   preprocessed traces and each rebuilt commitment must equal the verifying key's.
//! * The duty: an attestation input does not carry it (the ledger derives it). `None` proves the
//!   checkpoint duty; a finality registration passes `session_key_duty_id(q)`.
//! * Before returning, the proof is verified with the pinned verifying key (the node's code
//!   path), so a proof the node would refuse is never handed out.
//! * Host hygiene: the input buffer belongs to the caller (which zeroes it); the parsed secret
//!   fields are dropped after witness generation. The CPU backend frees trace memory unzeroed
//!   (payment-air DESIGN 17.4 residual).

use std::{path::PathBuf, time::Instant};

use openvm_stark_backend::{
    keygen::types::MultiStarkProvingKey,
    prover::{AirProvingContext, DeviceDataTransporter, DeviceMultiStarkProvingKey, ProvingContext},
    AirRef, StarkEngine,
};
use payment_air::{
    suite::{encode_vk, sha3_hex},
    SC,
};

use crate::{
    attest::{build_attestation_for_duty, parse_attestation_input, BuiltStake},
    create::{build_create_m, parse_create_input},
    exit::{build_exit_with, parse_exit_input},
    unbond::{build_unbond_with, parse_unbond_input},
    suite::{add_verifier_cached, manifest_entries, StakeProgram},
    verifier::StakeVerifier,
};

/// One progress event (no secrets).
#[derive(Clone, Debug)]
pub struct Progress {
    pub phase: &'static str,
    pub elapsed_s: f64,
}

/// A prover bound to one suite's key directory and manifest pin.
pub struct StakeProver {
    pub keys: PathBuf,
    pub manifest_sha3_512: String,
    pub cache: PathBuf,
    pub log_stacked_height: usize,
}

/// What a prove call needs to self-check: the statement and the relation's context.
enum Check {
    Attest(Vec<u8>, z0_stake::TransportAttestationContext, [u8; 32]),
    Exit(Vec<u8>, z0_stake::TransportBondExitContext),
    Create(Vec<u8>, z0_stake::TransportBondCreateContext),
    Unbond(Vec<u8>, z0_stake::TransportUnbondContext),
}

type Parts = (Vec<AirRef<SC>>, Vec<(openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<payment_air::F>, Vec<payment_air::F>)>);

fn parts<I>(b: BuiltStake<I>) -> Parts {
    (b.airs, b.traces)
}

impl StakeProver {
    pub fn pk_path(&self, program: StakeProgram) -> PathBuf {
        self.cache.join(format!("pk2_{}.bin", program.name()))
    }

    fn pinned_vk_digest(&self, program: StakeProgram) -> Result<String, String> {
        manifest_entries(&self.keys, &self.manifest_sha3_512)?
            .into_iter()
            .find(|(p, _, _)| *p == program)
            .map(|(_, d, _)| d)
            .ok_or_else(|| format!("program {} is not in the pinned manifest", program.name()))
    }

    /// The manifest is readable and matches the pin.
    pub fn check_pin(&self) -> Result<(), String> {
        manifest_entries(&self.keys, &self.manifest_sha3_512).map(|_| ())
    }

    /// The proving key of `program` for `airs`: from the cache if its verifying key matches the
    /// manifest, else regenerated and cached.
    pub fn proving_key(
        &self,
        program: StakeProgram,
        airs: &[AirRef<SC>],
        progress: &mut dyn FnMut(Progress),
        started: Instant,
    ) -> Result<MultiStarkProvingKey<SC>, String> {
        let want = self.pinned_vk_digest(program)?;
        let path = self.pk_path(program);
        let sum = path.with_extension("sha3");
        let miss: &'static str = match (std::fs::read(&path), std::fs::read_to_string(&sum)) {
            (Err(_), _) | (_, Err(_)) => "cache_absent",
            (Ok(bytes), Ok(recorded)) if sha3_hex(&bytes) != recorded.trim() => "cache_damaged",
            (Ok(bytes), Ok(_)) => match postcard::from_bytes::<MultiStarkProvingKey<SC>>(&bytes) {
                Err(_) => "cache_undecodable",
                Ok(pk) if sha3_hex(&encode_vk(&pk.get_vk())) != want => "cache_other_keys",
                Ok(pk) if pk.per_air.len() != airs.len() || pk.per_air.iter().any(|p| p.preprocessed_data.is_some()) => "cache_other_format",
                Ok(pk) => return Ok(pk),
            },
        };
        progress(Progress { phase: miss, elapsed_s: started.elapsed().as_secs_f64() });
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&sum);
        progress(Progress { phase: "keygen", elapsed_s: started.elapsed().as_secs_f64() });
        let (mut pk, vk) = payment_air::keygen(&payment_air::engine(self.log_stacked_height), airs);
        if sha3_hex(&encode_vk(&vk)) != want {
            return Err(format!("the generated {} verifying key differs from the pinned manifest (other build or parameters)", program.name()));
        }
        pk.per_air.iter_mut().for_each(|p| p.preprocessed_data = None);
        std::fs::create_dir_all(&self.cache).map_err(|e| format!("{}: {e}", self.cache.display()))?;
        let bytes = postcard::to_allocvec(&pk).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, &bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::write(&sum, sha3_hex(&bytes)).map_err(|e| format!("{}: {e}", sum.display()))?;
        Ok(pk)
    }

    /// Prove the private prover stake input `input` (CPU engine) against the context it
    /// carries. `duty`: `None` for the checkpoint duty (or bonds), `Some(session_key_duty_id(q))`
    /// for a registration. Returns the encoded proof, already verified with the pinned key.
    pub fn prove(&self, input: &[u8], duty: Option<[u8; 32]>, progress: &mut dyn FnMut(Progress)) -> Result<Vec<u8>, String> {
        let started = Instant::now();
        let program = StakeProgram::of_input(input).ok_or("the input is not a supported stake input")?;
        if duty.is_some() && program != StakeProgram::Attest {
            return Err("a duty applies to attestations only".into());
        }
        // the key set's relation parameters (epoch length, maturity) come from its pinned manifest
        let params = crate::suite::manifest_params(&self.keys, &self.manifest_sha3_512)?;
        // and the creation inputs' owner key binding (its `binding` line)
        let mode = crate::suite::manifest_key_mode(&self.keys, &self.manifest_sha3_512)?;
        progress(Progress { phase: "witness", elapsed_s: 0.0 });
        // the parsed fields (secrets) are dropped at the end of each arm
        let ((airs, traces), check) = match program {
            StakeProgram::Attest => {
                let f = parse_attestation_input(input).ok_or("attestation input")?;
                let duty = duty.unwrap_or_else(z0_stake::checkpoint_duty_id);
                (parts(build_attestation_for_duty(&f, &f.context, &duty)?), Check::Attest(f.statement.clone(), f.context.clone(), duty))
            }
            StakeProgram::Exit => {
                let f = parse_exit_input(input).ok_or("exit input")?;
                (parts(build_exit_with(&f, &f.context, &params)?), Check::Exit(f.statement.clone(), f.context.clone()))
            }
            StakeProgram::Create(_) => {
                let f = parse_create_input(input).ok_or("creation input")?;
                (parts(build_create_m(&f, &f.context, &params, mode)?), Check::Create(f.statement.clone(), f.context.clone()))
            }
            StakeProgram::Unbond => {
                let f = parse_unbond_input(input).ok_or("unbond input")?;
                (parts(build_unbond_with(&f, &f.context, &params)?), Check::Unbond(f.statement.clone(), f.context.clone()))
            }
        };
        let pk = self.proving_key(program, &airs, progress, started)?;
        progress(Progress { phase: "preprocessed", elapsed_s: started.elapsed().as_secs_f64() });
        let engine = payment_air::engine(self.log_stacked_height);
        let d_pk = device_proving_key(&engine, &pk, &airs)?;
        progress(Progress { phase: "prove", elapsed_s: started.elapsed().as_secs_f64() });
        let ctx = ProvingContext::new(traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect());
        let proof = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.prove(&d_pk, ctx)))
            .map_err(|_| "prover panicked (inconsistent witness)".to_string())?
            .map_err(|e| format!("prover: {e:?}"))?;
        progress(Progress { phase: "verify", elapsed_s: started.elapsed().as_secs_f64() });
        // the pk's verifying key matched the manifest line: encode and verify exactly as the node will
        let mut v = StakeVerifier::with_params(params);
        v.key_mode = mode;
        add_verifier_cached(&mut v, program, pk.get_vk(), self.log_stacked_height, Some(&self.cache))?;
        let shape = match program {
            StakeProgram::Attest => v.attestation.as_ref().map(|x| &x.inner),
            StakeProgram::Exit => v.exit.as_ref().map(|x| &x.inner),
            StakeProgram::Unbond => v.unbond.as_ref().map(|x| &x.inner),
            StakeProgram::Create(n) => v.create.iter().find(|x| x.ids.n_in == n).map(|x| &x.inner),
        };
        let bytes = shape.ok_or("no verifier for the program")?.encode(&proof).map_err(|e| format!("self-check: {e}"))?;
        let r = match &check {
            Check::Attest(st, ctx, duty) => v.verify_attestation_for_duty(st, &bytes, ctx, duty),
            Check::Exit(st, ctx) => v.verify_bond_exit(st, &bytes, ctx),
            Check::Create(st, ctx) => v.verify_bond_create(st, &bytes, ctx),
            Check::Unbond(st, ctx) => v.verify_unbond(st, &bytes, ctx),
        };
        r.map_err(|e| format!("self-check: {e}"))?;
        progress(Progress { phase: "done", elapsed_s: started.elapsed().as_secs_f64() });
        Ok(bytes)
    }
}

/// The device proving key from a compact key (no preprocessed prover data): each AIR's
/// preprocessed trace is regenerated and committed, and the commitment must equal the verifying
/// key's (bound to the manifest by the caller). As payment-air's prover.
fn device_proving_key<E: StarkEngine<SC = SC>>(
    engine: &E,
    pk: &MultiStarkProvingKey<SC>,
    airs: &[AirRef<SC>],
) -> Result<DeviceMultiStarkProvingKey<E::PB>, String>
where
    E::PB: openvm_stark_backend::prover::ProverBackend<Matrix = openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<payment_air::F>>,
{
    let mut d_pk = engine.device().transport_pk_to_device(pk);
    // one commitment per AIR, or one shared by all AIRs (the fork's shared-preprocessed keys)
    payment_air::prover::rebuild_preprocessed(engine, &mut |_, trace| trace, &mut d_pk, airs)?;
    Ok(d_pk)
}

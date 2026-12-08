//! What this build is and whether it checks proofs: `z0d version`, `z0d capabilities` and
//! `z0d verify-proof`. A release is packaged only after the packaged z0d has verified a payment
//! proof and a stake proof made by the packaged provers with the packaged key packages, and has
//! refused both after one changed byte.
//!
//! The key packages are loaded exactly as a main node loads them: the pins are the ones compiled
//! into this build ([`rules::PA2_MAIN`], [`rules::SA2_MAIN`]), never a value from the caller.

use std::path::Path;

use serde_json::{json, Value};

use crate::profile::{self, rules, Profile};

/// The cargo features of this build that decide what it verifies.
pub fn features() -> Vec<&'static str> {
    let mut f = Vec::new();
    for (on, name) in [
        (cfg!(feature = "pqzk"), "pqzk"),
        (cfg!(feature = "payment-air"), "payment-air"),
        (cfg!(feature = "stake-air"), "stake-air"),
        (cfg!(feature = "dev-stake-native"), "dev-stake-native"),
        (cfg!(feature = "test-hooks"), "test-hooks"),
        (cfg!(feature = "one-day"), "one-day"),
    ] {
        if on {
            f.push(name);
        }
    }
    f
}

/// One JSON object: version, features and the suite pins of main and test.
pub fn capabilities() -> Value {
    let (pa, sa) = profile::main_suites(Profile::Main).expect("main has suite pins");
    let (tpa, tsa) = profile::main_suites(Profile::Test).expect("test has suite pins");
    json!({
        "name": "z0d",
        "version": crate::rpc::version(),
        "features": features(),
        "main_proof_checking": cfg!(feature = "pqzk"),
        "main_reward_maturity": z0_ledger::z0_core::EmissionParams::main().reward_maturity_blocks,
        "params_id": rules::PARAMS_ID,
        "note_version": rules::NOTE_VERSION,
        "payment_suite": {"suite": pa.suite, "name": pa.name, "kind": pa.kind, "keys": pa.keys, "manifest_sha3_512": pa.manifest_sha3_512},
        "stake_suite": {"suite": sa.suite, "name": sa.name, "kind": sa.kind, "keys": sa.keys, "manifest_sha3_512": sa.manifest_sha3_512},
        "test_payment_suite": {"suite": tpa.suite, "name": tpa.name, "kind": tpa.kind, "keys": tpa.keys, "manifest_sha3_512": tpa.manifest_sha3_512},
        "test_stake_suite": {"suite": tsa.suite, "name": tsa.name, "kind": tsa.kind, "keys": tsa.keys, "manifest_sha3_512": tsa.manifest_sha3_512},
    })
}

/// Verify a payment proof under the main payment suite. `bundle` holds the key packages at
/// their default places (`payment-suites/pa2-main`); `input` is the prover input the proof was
/// made from, which carries the statement and the ledger context. Returns the shape.
#[cfg(feature = "pqzk")]
pub fn verify_payment(bundle: &Path, input: &[u8], proof: &[u8]) -> Result<String, String> {
    let (pins, _) = profile::main_suites(Profile::Main).expect("main has suite pins");
    let maturity = z0_ledger::z0_core::EmissionParams::main().reward_maturity_blocks;
    let verifier = crate::node::suite_verifier(&pins, bundle, maturity, rules::NOTE_VERSION).map_err(|e| format!("{e:?}"))?;
    let fields = payment_air_zk::payment::parse_transport_input(input).ok_or("the input is not a payment prover input")?;
    let shape = fields.shape();
    verifier.verify(&fields.statement, proof, &fields.context)?;
    Ok(format!("{}x{}", shape.n_in, shape.n_out))
}

/// Verify a stake proof under the main stake suite (`stake-suites/sa2-main` in `bundle`).
/// `duty`: the attestation duty of a session-key registration; absent, the checkpoint duty.
/// Returns the program name.
#[cfg(feature = "pqzk")]
pub fn verify_stake(bundle: &Path, input: &[u8], proof: &[u8], duty: Option<[u8; 32]>) -> Result<String, String> {
    use stake_air_zk::{attest, create, exit, unbond};
    let (_, pins) = profile::main_suites(Profile::Main).expect("main has suite pins");
    let verifier = crate::stake_suites::suite_verifier(&pins, bundle).map_err(|e| format!("{e:?}"))?;
    if let Some(f) = attest::parse_attestation_input(input) {
        match duty {
            Some(d) => verifier.verify_session_registration(&f.statement, proof, &f.context, &d)?,
            None => verifier.verify_attestation(&f.statement, proof, &f.context)?,
        }
        return Ok("attest".into());
    }
    if duty.is_some() {
        return Err("a duty applies to attestations only".into());
    }
    if let Some(f) = exit::parse_exit_input(input) {
        verifier.verify_bond_exit(&f.statement, proof, &f.context)?;
        return Ok("exit".into());
    }
    if let Some(f) = unbond::parse_unbond_input(input) {
        verifier.verify_unbond(&f.statement, proof, &f.context)?;
        return Ok("unbond".into());
    }
    let f = create::parse_create_input(input).ok_or("the input is not a stake prover input")?;
    verifier.verify_bond_create(&f.statement, proof, &f.context)?;
    Ok(format!("create{}", f.inputs.len()))
}

#[cfg(not(feature = "pqzk"))]
const NO_PQZK: &str = "this z0d was built without the `pqzk` feature and verifies no main-network proof";

#[cfg(not(feature = "pqzk"))]
pub fn verify_payment(_: &Path, _: &[u8], _: &[u8]) -> Result<String, String> {
    Err(NO_PQZK.into())
}

#[cfg(not(feature = "pqzk"))]
pub fn verify_stake(_: &Path, _: &[u8], _: &[u8], _: Option<[u8; 32]>) -> Result<String, String> {
    Err(NO_PQZK.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_name_the_pins_of_this_build() {
        let c = capabilities();
        assert_eq!(c["payment_suite"]["manifest_sha3_512"], rules::PA2_MAIN.manifest_sha3_512);
        assert_eq!(c["stake_suite"]["manifest_sha3_512"], rules::SA2_MAIN.manifest_sha3_512);
        assert_eq!(c["main_proof_checking"], cfg!(feature = "pqzk"));
        assert_eq!(c["features"].as_array().unwrap().iter().any(|f| f == "pqzk"), cfg!(feature = "pqzk"));
    }

    #[cfg(not(feature = "pqzk"))]
    #[test]
    fn a_build_without_pqzk_verifies_nothing() {
        let dir = std::env::temp_dir();
        assert!(verify_payment(&dir, b"", b"").unwrap_err().contains("pqzk"));
        assert!(verify_stake(&dir, b"", b"", None).unwrap_err().contains("pqzk"));
    }
}

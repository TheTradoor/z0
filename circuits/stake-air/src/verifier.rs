//! `StakeVerifier`: the node-side entry point of stake proofs v2, with the method shapes of
//! `z0_ledger::StakeProofVerifier` (statement bytes, proof bytes, ledger-derived context ->
//! verdict). Every method decodes the proof, rebuilds every public value from the
//! canonical statement and the context (never from the proof), refuses any difference, then
//! verifies the proof under the relation's pinned verifying key. A proof of one relation can
//! never verify as another: the programs (and so the keys and public layouts) differ.
//!
//! Not implemented here on purpose: freshness (spent nullifiers, used vote nullifiers, slashed
//! exit tags), anchor/snapshot/origin authority, `B`/`W_elig` authority and the canonical
//! checkpoint id stay ledger rules, exactly as for the P2 OpenVM verifier.

use z0_stake::{TransportAttestationContext, TransportBondCreateContext, TransportBondExitContext, TransportUnbondContext, StakeParams};

use crate::{
    attest::AttestationVerifier,
    create::{CreateVerifier, KeyMode},
    exit::ExitVerifier,
    prove::decode_proof,
    unbond::UnbondVerifier,
};

pub struct StakeVerifier {
    pub attestation: Option<AttestationVerifier>,
    pub exit: Option<ExitVerifier>,
    /// The unbond request verifier (stake statement v3 key sets).
    pub unbond: Option<UnbondVerifier>,
    /// Bond creation verifiers by input count (1..=8): one fixed program per shape.
    pub create: Vec<CreateVerifier>,
    /// The relation parameters (epoch length, reward maturity, note version) of this key set:
    /// bond exit and creation derive their epoch and maturity threshold with them and their
    /// programs are those of its note version (`suite::add_verifier` copies them into those
    /// verifiers). The attestation relation does not depend on them.
    pub params: StakeParams,
    /// The owner key binding the bond creation programs prove for their inputs (the manifest's
    /// `binding` line; `suite::add_verifier` builds the creation programs with it).
    pub key_mode: KeyMode,
}

impl Default for StakeVerifier {
    /// No program, the dev parameters.
    fn default() -> Self {
        Self::with_params(StakeParams::DEV)
    }
}

impl StakeVerifier {
    /// No program yet, relation parameters `params`.
    pub fn with_params(params: StakeParams) -> Self {
        Self { attestation: None, exit: None, unbond: None, create: vec![], params, key_mode: KeyMode::V1 }
    }

    pub fn verify_attestation(&self, statement: &[u8], proof: &[u8], context: &TransportAttestationContext) -> Result<(), String> {
        let v = self.attestation.as_ref().ok_or("no attestation key pinned")?;
        let p = decode_proof(proof)?;
        v.verify(&p, statement, context).map_err(|e| format!("attestation proof refused: {e:?}"))
    }

    /// An attestation for the duty the ledger expects: a finality session-key registration
    /// (`session_key_duty_id(q)`) or the checkpoint duty. Same program and key as
    /// [`Self::verify_attestation`]; the duty is a public input bound by the proof.
    pub fn verify_attestation_for_duty(
        &self,
        statement: &[u8],
        proof: &[u8],
        context: &TransportAttestationContext,
        duty: &[u8; 32],
    ) -> Result<(), String> {
        let v = self.attestation.as_ref().ok_or("no attestation key pinned")?;
        let p = decode_proof(proof)?;
        v.verify_for_duty(&p, statement, context, duty).map_err(|e| format!("attestation proof refused: {e:?}"))
    }

    pub fn verify_bond_exit(&self, statement: &[u8], proof: &[u8], context: &TransportBondExitContext) -> Result<(), String> {
        let v = self.exit.as_ref().ok_or("no bond exit key pinned")?;
        let p = decode_proof(proof)?;
        v.verify(&p, statement, context).map_err(|e| format!("bond exit proof refused: {e:?}"))
    }

    pub fn verify_unbond(&self, statement: &[u8], proof: &[u8], context: &TransportUnbondContext) -> Result<(), String> {
        let v = self.unbond.as_ref().ok_or("no unbond request key pinned")?;
        let p = decode_proof(proof)?;
        v.verify(&p, statement, context).map_err(|e| format!("unbond request proof refused: {e:?}"))
    }

    pub fn verify_bond_create(&self, statement: &[u8], proof: &[u8], context: &TransportBondCreateContext) -> Result<(), String> {
        let n = z0_stake::BondCreateStatement::from_bytes(statement).map_err(|e| format!("statement: {e:?}"))?.input_nullifiers.len();
        let v = self.create.iter().find(|v| v.ids.n_in == n).ok_or_else(|| format!("no bond creation key pinned for {n} inputs"))?;
        let p = decode_proof(proof)?;
        v.verify(&p, statement, context).map_err(|e| format!("bond creation proof refused: {e:?}"))
    }
}

//! Restricted signing against one borrowed local ledger branch.
//!
//! Expected checkpoint, epoch, snapshot, chain parameters, budget and eligible weight
//! come from Ledger::attestation_context, never from copying the requested statement.
//! Registered bond fields, accepted vote state and slash state are checked against that
//! ledger before the signer journal is touched. An immutable ledger borrow lasts through
//! reservation, concrete independent anchor persistence, signing and the full native check.
//!
//! This authenticates consistency with the supplied configured local ledger instance.
//! It does not establish independent chain provenance, confidential finality, private
//! proof acceptance or freshness of a restored ledger. Current registry fields
//! are public. This bridge does not adopt them as a production privacy design.
//!
//! The signer's newest independently trusted anchor remains required on recovery.
//! Restoring ledger, signer journal and anchor together cannot establish freshness.
//! No node, daemon, network service or consensus feature is enabled here.

use std::collections::BTreeSet;

use z0_ledger::Ledger;
use z0_stake::{
    checkpoint_duty_id, AttestationContext, AttestationStatement, AttestationWitness,
    ACTIVATION_DELAY_EPOCHS,
};

use crate::stake_signer::{AuthorizedAttestation, RestrictedStakeSigner, SigningError};

#[derive(Debug)]
pub enum LedgerSigningError {
    ContextUnavailable,
    BondNotRegistered,
    BondRegistryMismatch,
    BondIneligible,
    InvalidOriginalWitness,
    VoteUsed,
    BondSlashed,
    Signing(SigningError),
}

impl std::fmt::Display for LedgerSigningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ContextUnavailable => "local ledger has no next-block attestation context",
            Self::BondNotRegistered => "original bond is absent from the local ledger registry",
            Self::BondRegistryMismatch => "original bond differs from the local ledger registry",
            Self::BondIneligible => "original bond is not active for the local ledger epoch",
            Self::InvalidOriginalWitness => "original bond secret failed validation",
            Self::VoteUsed => "original vote nullifier is already accepted on the local branch",
            Self::BondSlashed => "original bond is slashed on the local branch",
            Self::Signing(_) => "restricted signing coordinator refused the operation",
        })
    }
}

impl std::error::Error for LedgerSigningError {}

impl From<SigningError> for LedgerSigningError {
    fn from(error: SigningError) -> Self {
        Self::Signing(error)
    }
}

/// Sign the exact requested statement only against the current local ledger's next-block
/// context. No caller-supplied context, proof verdict or used-vote set is authority.
/// Requested roots are checked against the actual ledger-derived context.
/// The result is a native authorization signature, not a staking proof or admission result.
pub fn sign_from_ledger(
    signer: &mut RestrictedStakeSigner,
    ledger: &Ledger,
    statement: AttestationStatement,
    witness: AttestationWitness,
) -> Result<AuthorizedAttestation, LedgerSigningError> {
    let expected = ledger.attestation_context().ok_or(LedgerSigningError::ContextUnavailable)?;
    let bond = &witness.bond;
    let commitment = bond.commitment();
    let record = ledger.bond(&commitment).ok_or(LedgerSigningError::BondNotRegistered)?;
    let creation_epoch = bond.activation_epoch().checked_sub(ACTIVATION_DELAY_EPOCHS)
        .ok_or(LedgerSigningError::BondRegistryMismatch)?;
    let term = bond.unlock_epoch().checked_sub(bond.activation_epoch())
        .ok_or(LedgerSigningError::BondRegistryMismatch)?;
    let epoch_blocks = ledger.stake_epoch_blocks();
    let snapshot_height = expected.epoch.checked_mul(epoch_blocks)
        .ok_or(LedgerSigningError::ContextUnavailable)?;
    // BondNote has no creation-height field. The actual registry height must belong to
    // its implied creation epoch and precede the actual checkpoint snapshot.
    if record.commitment != commitment
        || record.denomination != bond.denomination().atomic()
        || record.activation_epoch != bond.activation_epoch()
        || record.unlock_epoch != bond.unlock_epoch()
        || record.creation_epoch != creation_epoch
        || record.term_epochs != term
        || record.height == 0
        || record.height / epoch_blocks != creation_epoch
        || record.height > snapshot_height
        || ledger.block_at(record.height).is_none()
    {
        return Err(LedgerSigningError::BondRegistryMismatch);
    }
    if expected.epoch < record.activation_epoch || expected.epoch >= record.unlock_epoch {
        return Err(LedgerSigningError::BondIneligible);
    }
    let vote_nullifier = bond.vote_nullifier(
        &witness.stake_secret, expected.epoch, &checkpoint_duty_id(),
    ).map_err(|_| LedgerSigningError::InvalidOriginalWitness)?;
    let exit_tag = bond.exit_tag(&witness.stake_secret)
        .map_err(|_| LedgerSigningError::InvalidOriginalWitness)?;
    if ledger.is_slashed(&exit_tag) {
        return Err(LedgerSigningError::BondSlashed);
    }
    if ledger.vote(&vote_nullifier).is_some() {
        return Err(LedgerSigningError::VoteUsed);
    }
    // The relation queries only this original bond's derived vote nullifier. The actual
    // ledger lookup above establishes its absence. No caller can supply an empty-set verdict.
    let unused = BTreeSet::new();
    let context = AttestationContext {
        chain_id: expected.chain_id,
        protocol_version: expected.protocol_version,
        validation_tag: expected.validation_tag,
        snapshot_anchor: expected.snapshot_anchor,
        epoch: expected.epoch,
        checkpoint_id: expected.checkpoint_id,
        reward_budget: expected.reward_budget,
        eligible_weight: expected.eligible_weight,
        duty_id: z0_stake::checkpoint_duty_id(),
        used_vote_nullifiers: &unused,
    };
    Ok(signer.reserve(statement, witness, &context)?.persist_anchor()?.sign()?)
}

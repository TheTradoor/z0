//! z0 note, capability and payment formats, and the native payment relation check over
//! private witnesses.
//!
//! This crate is the specification the payment circuits are tested against.
//!
//! * Capabilities ([`RecipientCapability`]): the receive identity an address encodes.
//! * Notes ([`NoteOpening`], [`NoteParameters`]): openings, commitments and the note versions;
//!   nullifiers are derived from the note and the owner's [`NullifierSecret`].
//! * Origins ([`OriginRecord`], [`OriginFrontier`]): where a note came from, for reward maturity.
//! * Payments ([`PaymentStatement`], [`PaymentWitness`], [`check_payment`]): the public statement,
//!   the private witness and the native check of the relation.
//! * Transport ([`TransportPaymentInput`], [`check_transport_payment`]): the private input a
//!   prover consumes and the kernel that checks it against a [`TransportContext`].
//! * Registry attachments ([`PaymentAttachment`]): short-address registrations and public burns.
//! * Local storage ([`CommitmentFrontier`], [`NullifierAccumulator`], [`LocalPublicStorage`]):
//!   append-only trees and accumulators for tests and tools; consensus state lives in `z0-ledger`.
//!
//! Anchors, spent sets and snapshot parameters are caller inputs. Senders of legacy v1 outputs
//! know the nullifier secret and can predict spend nullifiers; v2 and v3 capabilities keep it
//! out of the sender API.

#![forbid(unsafe_code)]

mod capability;
mod codec;
mod error;
mod frontier;
mod transport;
mod merkle;
mod note;
mod nullifier;
mod origin;
mod payment;
mod public_storage;
mod registry;
mod root_pair;
mod stake;
mod wallet;

pub use capability::{RecipientCapability, MAX_CAPABILITY_BYTES, RECIPIENT_CAPABILITY_VERSION, TAGGED_CAPABILITY_VERSION};
pub use error::RelationError;
pub use frontier::{
    CommitmentFrontier, FrontierAppend, FrontierError, FrontierSnapshot, FRONTIER_CAPACITY,
    FRONTIER_DEPTH, MAX_FRONTIER_BATCH,
};
pub use transport::{
    check_transport_payment, check_transport_payment_with, decode_transport_payment_input, evaluate_transport_payment, evaluate_transport_payment_with,
    expected_transport_public_output, transport_public_output_digest, DEV_REWARD_MATURITY_BLOCKS,
    TransportCheckerDefinedChecksPassed, TransportContext, TransportError, TransportOriginWitness, TransportPaymentInput,
    UnresolvedGate, TRANSPORT_FORMAT_VERSION, TRANSPORT_UNRESOLVED_GATES, TRANSPORT_INPUT_DOMAIN, TRANSPORT_INPUT_ITEM_MAX, TRANSPORT_OUTPUT_DOMAIN,
    TRANSPORT_OUTPUT_ITEM_BYTES, TRANSPORT_OUTPUT_ITEM_MAX, MAX_TRANSPORT_INPUT_BYTES,
};
#[cfg(feature = "prover-input")]
pub use transport::encode_private_transport_input;
pub use merkle::{merkle_leaf, merkle_parent, MerklePath, PrivateMerklePathView, MAX_MERKLE_DEPTH};
pub use note::{
    key_binding, BondPolicy, NoteOpening, NoteParameters, NotePolicy, NullifierSecret,
    OrdinaryRecipientSource,
    RecoveryContext, MAX_RECIPIENT_OPENING_BYTES, RECIPIENT_NOTE_VERSION,
    NO_SUBADDRESS_TAG, TAGGED_NOTE_VERSION, TAGGED_ORDINARY_OPENING_BYTES,
};
pub use nullifier::{
    NullifierAccumulator, NullifierError, NullifierInsertion, NullifierSnapshot,
    NullifierNodeFile, NullifierNodeReadError,
    MAX_NULLIFIER_BATCH, NULLIFIER_DEPTH,
};
pub use origin::{
    OriginError, OriginFrontier, OriginKindClaim, OriginRecord, OriginSnapshot,
    MAX_ORIGIN_BATCH, ORIGIN_BINDING_VERSION, ORIGIN_CAPACITY, ORIGIN_DEPTH, ORIGIN_RECORD_BYTES,
};
pub use payment::{
    check_payment, output_encryption_context, InputWitness, OutputWitness, PaymentContext,
    PaymentOutput, PaymentStatement, PaymentWitness, ATTACHED_STATEMENT_VERSION, MAX_PAYMENT_ITEMS,
};
pub use public_storage::{
    LocalPublicStorage, PublicStorageError, PublicStorageReceipt, PublicStorageSnapshot,
};
pub use registry::{
    burn_capability, registry_handle, AttachmentEntry, BurnOpening, PaymentAttachment, RegistryHandle,
    ATTACHMENT_KIND_BURN, ATTACHMENT_KIND_REGISTRATION, BURN_CAPABILITY_DOMAIN, BURN_OPENING_BYTES,
    MAX_ATTACHMENT_ENTRIES, PAYMENT_ATTACHMENT_VERSION, REGISTRY_HANDLE_BYTES, REGISTRY_HANDLE_DOMAIN,
};
pub use root_pair::{
    IndexedEffectError, LocalRootPairData, RootPairDataError, RootPairDataReceipt, RootPairSnapshot, ROOT_PAIR_DATA_VERSION,
};
pub use stake::{
    check_stake_eligibility, BondWitness, StakeClaim, StakeContext, StakeStatement, MAX_STAKE_BONDS,
};
pub use wallet::WalletKeys;

use sha3::{Digest, Sha3_512};

pub type ChainId = [u8; 32];
pub type AssetId = [u8; 32];
pub type Digest64 = [u8; 64];
pub const NATIVE_ASSET_ID: AssetId = [0; 32];
pub const FORMAT_VERSION: u16 = 1;
pub const MAX_STATEMENT_BYTES: usize = 64 * 1024;

pub(crate) fn frame(output: &mut Vec<u8>, field: &[u8]) {
    // Callers use fixed fields or bounded statement and envelope encodings.
    output.extend_from_slice(&(field.len() as u32).to_be_bytes());
    output.extend_from_slice(field);
}

pub(crate) fn statement_frame(output: &mut Vec<u8>, field: &[u8]) -> Result<(), RelationError> {
    let next = output
        .len()
        .checked_add(4)
        .and_then(|len| len.checked_add(field.len()))
        .ok_or(RelationError::LimitExceeded)?;
    if next > MAX_STATEMENT_BYTES {
        return Err(RelationError::LimitExceeded);
    }
    frame(output, field);
    Ok(())
}

pub(crate) fn hash_fields(domain: &[u8], fields: &[&[u8]]) -> Digest64 {
    let mut hash = Sha3_512::new();
    hash.update((domain.len() as u32).to_be_bytes());
    hash.update(domain);
    for field in fields {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

pub(crate) fn short_tag(digest: &Digest64) -> [u8; 32] {
    let mut tag = [0; 32];
    tag.copy_from_slice(&digest[..32]);
    tag
}

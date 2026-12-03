//! Private prover payment transport and its checking kernel.
//!
//! The input carries one `PaymentStatement`, the expected validation context and one
//! `PaymentWitness` with its origin witnesses. The kernel decodes it with exact bounds and runs
//! `check_payment` plus the origin and reward maturity checks.
//!
//! 1. Openings are RecipientV2 (410 bytes) or RecipientV3 (418 bytes); one input carries one
//!    note version. Other lengths are refused as Encoding, other domains or policies at those
//!    lengths as UnsupportedEncoding.
//! 2. The carried context must equal the caller's expected context, which the caller builds
//!    from its own authenticated node state.
//! 3. Spentness is not decided here: `check_payment` gets an empty spent set.
//! 4. Anchor acceptance, origin tree authenticity, checkpoint eligibility and finality are
//!    left to the node and reported as unresolved.
//!
//! Fixed secret fields pass through stack temporaries before they are wrapped in `Zeroizing`;
//! those are not guaranteed to be cleared.

use std::collections::BTreeSet;

use sha3::{Digest, Sha3_512};
use z0_core::{unverified_reward_blocks_remaining_with, RewardHeightError};
use z0_crypto::{
    EncryptionWitness, AUTHORIZATION_KEY_BYTES, AUTHORIZATION_SIGNATURE_BYTES, RECIPIENT_KEY_BYTES,
};
use zeroize::Zeroizing;

use crate::{
    check_payment, codec::Reader, hash_fields, ChainId, Digest64, InputWitness, MerklePath,
    NoteOpening, NullifierSecret, OrdinaryRecipientSource, TAGGED_ORDINARY_OPENING_BYTES, OriginError, OriginKindClaim,
    OriginRecord, OriginSnapshot, OutputWitness, PaymentContext, PaymentStatement, PaymentWitness,
    RelationError, MAX_MERKLE_DEPTH, MAX_PAYMENT_ITEMS, MAX_STATEMENT_BYTES, ORIGIN_DEPTH,
    ORIGIN_RECORD_BYTES,
};

/// Domain of the private prover input.
pub const TRANSPORT_INPUT_DOMAIN: &[u8] = b"z0.relation.prover-payment-input.v1";
/// Domain of the public checker output.
pub const TRANSPORT_OUTPUT_DOMAIN: &[u8] = b"z0.relation.checker-public-output.v1";
pub const TRANSPORT_FORMAT_VERSION: u16 = 1;

const DIGEST: usize = 64;
const fn framed(len: usize) -> usize {
    4 + len
}
const HEADER_MAX: usize = framed(TRANSPORT_INPUT_DOMAIN.len()) + framed(2);
const STATEMENT_MAX: usize = framed(MAX_STATEMENT_BYTES);
// chain, protocol version, tag, anchor, origin count, origin root, parent height
const CONTEXT_BYTES: usize =
    framed(32) + framed(4) + framed(32) + framed(DIGEST) + framed(8) + framed(DIGEST) + framed(8);
const COUNT_BYTES: usize = framed(4);
/// Largest encoded input item (a version 3 opening). Path siblings are one field of
/// depth * 64 bytes.
pub const TRANSPORT_INPUT_ITEM_MAX: usize = framed(TAGGED_ORDINARY_OPENING_BYTES)
    + framed(32)
    + framed(8)
    + framed(MAX_MERKLE_DEPTH * DIGEST)
    + framed(AUTHORIZATION_KEY_BYTES)
    + framed(AUTHORIZATION_SIGNATURE_BYTES)
    + framed(ORIGIN_RECORD_BYTES)
    + framed(8)
    + framed(ORIGIN_DEPTH * DIGEST);
/// Encoded output item with a version 2 opening. Every field has a fixed size.
pub const TRANSPORT_OUTPUT_ITEM_BYTES: usize =
    framed(OrdinaryRecipientSource::BYTES) + framed(RECIPIENT_KEY_BYTES) + framed(32);
/// Largest encoded output item: the one with a version 3 opening.
pub const TRANSPORT_OUTPUT_ITEM_MAX: usize =
    framed(TAGGED_ORDINARY_OPENING_BYTES) + framed(RECIPIENT_KEY_BYTES) + framed(32);
/// Upper bound of a private prover input: a 64 KiB statement and 8 inputs at the maximum
/// membership depth.
pub const MAX_TRANSPORT_INPUT_BYTES: usize = HEADER_MAX
    + STATEMENT_MAX
    + CONTEXT_BYTES
    + COUNT_BYTES
    + MAX_PAYMENT_ITEMS * TRANSPORT_INPUT_ITEM_MAX
    + COUNT_BYTES
    + MAX_PAYMENT_ITEMS * TRANSPORT_OUTPUT_ITEM_MAX;

/// Expected validation context. All values are public and must come from the
/// verifier's own authenticated node state, never from the prover or a peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportContext {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    /// Expected accepted membership anchor.
    pub anchor: Digest64,
    /// Expected origin tree snapshot of the same chain.
    pub origin_count: u64,
    pub origin_root: Digest64,
    /// Authenticated candidate parent height p. The consuming height is p + 1.
    pub parent_height: u64,
}

/// Private origin witness for one input. No Debug, Clone or serialization.
pub struct TransportOriginWitness {
    record: OriginRecord,
    index: u64,
    siblings: Zeroizing<Vec<Digest64>>,
}

impl TransportOriginWitness {
    pub fn new(record: OriginRecord, index: u64, siblings: Vec<Digest64>) -> Result<Self, TransportError> {
        if siblings.len() != ORIGIN_DEPTH {
            return Err(TransportError::Origin(OriginError::InvalidPath));
        }
        Ok(Self { record, index, siblings: Zeroizing::new(siblings) })
    }
}

/// Decoded private input. No Debug, Clone or serialization.
pub struct TransportPaymentInput {
    statement: PaymentStatement,
    context: TransportContext,
    witness: PaymentWitness,
    origins: Vec<TransportOriginWitness>,
}

impl TransportPaymentInput {
    /// The context carried in the input. The verifier must compare the guest's public output with
    /// `expected_transport_public_output` over its own context.
    pub fn carried_context(&self) -> &TransportContext {
        &self.context
    }
}

/// Errors carry categories only and never secret values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportError {
    /// Framing, length, domain, version, count or trailing byte failure.
    Encoding,
    /// The complete input exceeds MAX_TRANSPORT_INPUT_BYTES.
    TooLarge,
    /// Original relation refusal from check_payment or a type constructor.
    Relation(RelationError),
    /// Origin record parsing or inclusion failure.
    Origin(OriginError),
    /// The origin record does not describe the SAME note and creation context.
    OriginNoteMismatch,
    /// Reward origin height arithmetic failed (future origin or no successor).
    RewardHeight(RewardHeightError),
    /// Reward origin is younger than the reward maturity (10,080 blocks for the
    /// checker; the `_with` variants take another).
    ImmatureReward,
    /// An ordinary origin claims creation after the authenticated parent.
    OriginAfterParent,
    /// The input's context differs from the caller's expected context.
    ContextMismatch,
}

impl From<RelationError> for TransportError {
    fn from(error: RelationError) -> Self {
        match error {
            RelationError::InvalidEncoding => Self::Encoding,
            other => Self::Relation(other),
        }
    }
}

impl From<OriginError> for TransportError {
    fn from(error: OriginError) -> Self {
        Self::Origin(error)
    }
}

/// Gates the kernel does not decide. There is no satisfied variant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnresolvedGate {
    /// Nullifier freshness against real spent state and atomic insertion.
    NullifierFreshnessAndAtomicInsertion,
    /// Authenticity of the anchor as an accepted ledger state.
    AnchorAcceptanceAuthority,
    /// Authenticity of the origin tree, its record classes and heights.
    OriginTreeAuthority,
    /// Checkpoint eligibility and finality of every creating transition.
    CheckpointEligibilityAndFinality,
}

/// Every result carries all of these, in this order.
pub const TRANSPORT_UNRESOLVED_GATES: [UnresolvedGate; 4] = [
    UnresolvedGate::NullifierFreshnessAndAtomicInsertion,
    UnresolvedGate::AnchorAcceptanceAuthority,
    UnresolvedGate::OriginTreeAuthority,
    UnresolvedGate::CheckpointEligibilityAndFinality,
];

/// Kernel result when every check it defines passes. Not a proof or a spending authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportCheckerDefinedChecksPassed {
    public_output: Vec<u8>,
    unresolved: [UnresolvedGate; 4],
}

impl TransportCheckerDefinedChecksPassed {
    /// Public bindings for a fixed-program verifier: the statement digest and the expected context.
    pub fn public_output(&self) -> &[u8] {
        &self.public_output
    }

    /// The gates this result does NOT establish.
    pub fn unresolved_gates(&self) -> &[UnresolvedGate; 4] {
        &self.unresolved
    }
}

/// Decode a private prover input with exact bounds and strict EOF.
pub fn decode_transport_payment_input(bytes: &[u8]) -> Result<TransportPaymentInput, TransportError> {
    if bytes.len() > MAX_TRANSPORT_INPUT_BYTES {
        return Err(TransportError::TooLarge);
    }
    let mut reader = Reader::new(bytes);
    if reader.field()? != TRANSPORT_INPUT_DOMAIN
        || u16::from_be_bytes(reader.fixed()?) != TRANSPORT_FORMAT_VERSION
    {
        return Err(TransportError::Encoding);
    }
    let statement_bytes = reader.field()?;
    let statement = PaymentStatement::from_bytes(statement_bytes)?;
    if statement.canonical_bytes()?.as_slice() != statement_bytes {
        return Err(TransportError::Encoding);
    }
    let context = TransportContext {
        chain_id: reader.fixed()?,
        protocol_version: u32::from_be_bytes(reader.fixed()?),
        validation_tag: reader.fixed()?,
        anchor: reader.fixed()?,
        origin_count: u64::from_be_bytes(reader.fixed()?),
        origin_root: reader.fixed()?,
        parent_height: u64::from_be_bytes(reader.fixed()?),
    };

    let input_count = read_count(&mut reader, statement.input_nullifiers.len())?;
    let mut inputs = Vec::with_capacity(input_count);
    let mut origins = Vec::with_capacity(input_count);
    for _ in 0..input_count {
        let opening = NoteOpening::from_ordinary_recipient_private_bytes(reader.field()?)?;
        let nullifier_secret = NullifierSecret::from_backup(Zeroizing::new(reader.fixed()?));
        let index = u64::from_be_bytes(reader.fixed()?);
        let siblings = read_digests(reader.field()?, MAX_MERKLE_DEPTH, false)?;
        let membership = MerklePath::new(index, siblings)?;
        let owner_public_key = read_exact(reader.field()?, AUTHORIZATION_KEY_BYTES)?;
        let authorization = read_exact(reader.field()?, AUTHORIZATION_SIGNATURE_BYTES)?;
        let record = OriginRecord::from_private_record(reader.field()?)?;
        let origin_index = u64::from_be_bytes(reader.fixed()?);
        let origin_siblings = read_digests(reader.field()?, ORIGIN_DEPTH, true)?;
        inputs.push(InputWitness {
            opening,
            nullifier_secret,
            membership,
            owner_public_key,
            authorization,
        });
        origins.push(TransportOriginWitness::new(record, origin_index, origin_siblings)?);
    }

    let output_count = read_count(&mut reader, statement.outputs.len())?;
    let mut outputs = Vec::with_capacity(output_count);
    for _ in 0..output_count {
        let opening = NoteOpening::from_ordinary_recipient_private_bytes(reader.field()?)?;
        let recipient_public_key = read_exact(reader.field()?, RECIPIENT_KEY_BYTES)?;
        let randomness = Zeroizing::new(reader.fixed::<32>()?);
        let encryption = EncryptionWitness::from_private_prover_randomness(&randomness);
        outputs.push(OutputWitness {
            opening,
            recipient_public_key,
            encryption,
        });
    }
    reader.finish()?;
    // One input carries one note version: a chain has one, and a prover program is for one.
    let version = inputs[0].opening.encoding_version();
    if inputs.iter().map(|i| &i.opening).chain(outputs.iter().map(|o| &o.opening)).any(|o| o.encoding_version() != version) {
        return Err(TransportError::Encoding);
    }
    Ok(TransportPaymentInput {
        statement,
        context,
        witness: PaymentWitness { inputs, outputs },
        origins,
    })
}

fn read_count(reader: &mut Reader<'_>, expected: usize) -> Result<usize, TransportError> {
    let count = usize::try_from(u32::from_be_bytes(reader.fixed()?)).map_err(|_| TransportError::Encoding)?;
    if !(1..=MAX_PAYMENT_ITEMS).contains(&count) || count != expected {
        return Err(TransportError::Encoding);
    }
    Ok(count)
}

fn read_exact(field: &[u8], length: usize) -> Result<Vec<u8>, TransportError> {
    if field.len() != length {
        return Err(TransportError::Encoding);
    }
    Ok(field.to_vec())
}

fn read_digests(field: &[u8], max: usize, exact: bool) -> Result<Vec<Digest64>, TransportError> {
    if field.len() % DIGEST != 0 {
        return Err(TransportError::Encoding);
    }
    let count = field.len() / DIGEST;
    if count > max || (exact && count != max) {
        return Err(TransportError::Encoding);
    }
    let mut digests = Vec::with_capacity(count);
    for chunk in field.chunks_exact(DIGEST) {
        let mut digest = [0u8; DIGEST];
        digest.copy_from_slice(chunk);
        digests.push(digest);
    }
    Ok(digests)
}

/// Reward maturity of the checker (blocks): the original 10,080.
pub const DEV_REWARD_MATURITY_BLOCKS: u64 = 10_080;

/// Decode and check one private prover payment against the caller's
/// expected context.
pub fn evaluate_transport_payment(
    bytes: &[u8],
    expected: &TransportContext,
) -> Result<TransportCheckerDefinedChecksPassed, TransportError> {
    evaluate_transport_payment_with(bytes, expected, DEV_REWARD_MATURITY_BLOCKS)
}

/// [`evaluate_transport_payment`] with a reward maturity of `maturity` blocks (a profile's
/// `reward_maturity_blocks`, e.g. 20,160 on mainnet).
pub fn evaluate_transport_payment_with(
    bytes: &[u8],
    expected: &TransportContext,
    maturity: u64,
) -> Result<TransportCheckerDefinedChecksPassed, TransportError> {
    let input = decode_transport_payment_input(bytes)?;
    check_transport_payment_with(&input, expected, maturity)
}

/// Run the payment relation and the origin and maturity checks over one decoded witness. The
/// input's context must equal `expected`.
pub fn check_transport_payment(
    input: &TransportPaymentInput,
    expected: &TransportContext,
) -> Result<TransportCheckerDefinedChecksPassed, TransportError> {
    check_transport_payment_with(input, expected, DEV_REWARD_MATURITY_BLOCKS)
}

/// [`check_transport_payment`] with a reward maturity of `maturity` blocks.
pub fn check_transport_payment_with(
    input: &TransportPaymentInput,
    expected: &TransportContext,
    maturity: u64,
) -> Result<TransportCheckerDefinedChecksPassed, TransportError> {
    if input.context != *expected {
        return Err(TransportError::ContextMismatch);
    }
    let context = expected;
    let accepted_anchors = BTreeSet::from([context.anchor]);
    // Spentness and atomic nullifier insertion are node checks over real state.
    let spent_nullifiers = BTreeSet::new();
    check_payment(
        &input.statement,
        &input.witness,
        &PaymentContext {
            chain_id: context.chain_id,
            protocol_version: context.protocol_version,
            validation_tag: context.validation_tag,
            accepted_anchors: &accepted_anchors,
            spent_nullifiers: &spent_nullifiers,
        },
    )?;
    if input.origins.len() != input.witness.inputs.len() {
        return Err(TransportError::Encoding);
    }
    let snapshot =
        OriginSnapshot::from_expected_context(context.chain_id, context.origin_count, context.origin_root)?;
    for (item, origin) in input.witness.inputs.iter().zip(&input.origins) {
        let note = &item.opening;
        if !origin.record.matches_note(
            &note.chain_id,
            &note.commitment(),
            note.encoding_version(),
            note.creation_version,
        ) {
            return Err(TransportError::OriginNoteMismatch);
        }
        origin
            .record
            .check_inclusion(&snapshot, origin.index, &origin.siblings)?;
        match origin.record.claimed_kind() {
            OriginKindClaim::Reward => {
                let remaining =
                    unverified_reward_blocks_remaining_with(context.parent_height, origin.record.claimed_height(), maturity)
                        .map_err(TransportError::RewardHeight)?;
                if remaining != 0 {
                    return Err(TransportError::ImmatureReward);
                }
            }
            // Ordinary creations have no reward delay; the note must exist at the parent height.
            OriginKindClaim::Ordinary => {
                if origin.record.claimed_height() > context.parent_height {
                    return Err(TransportError::OriginAfterParent);
                }
            }
        }
    }
    Ok(TransportCheckerDefinedChecksPassed {
        public_output: public_output(&input.statement, context)?,
        unresolved: TRANSPORT_UNRESOLVED_GATES,
    })
}

fn public_output(statement: &PaymentStatement, context: &TransportContext) -> Result<Vec<u8>, TransportError> {
    let statement_digest = hash_fields(TRANSPORT_OUTPUT_DOMAIN, &[&statement.canonical_bytes()?]);
    let mut out = Vec::with_capacity(512);
    for field in [
        TRANSPORT_OUTPUT_DOMAIN,
        &TRANSPORT_FORMAT_VERSION.to_be_bytes(),
        &statement_digest,
        &context.chain_id,
        &context.protocol_version.to_be_bytes(),
        &context.validation_tag,
        &context.anchor,
        &context.origin_count.to_be_bytes(),
        &context.origin_root,
        &context.parent_height.to_be_bytes(),
        // 0 = all four TRANSPORT_UNRESOLVED_GATES unresolved. No other value exists.
        &[0u8],
    ] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

/// The public output a verifier rebuilds from the statement bytes and its own context. A
/// claimed output must match it byte for byte; that proves binding, not validity.
pub fn expected_transport_public_output(
    statement_bytes: &[u8],
    expected: &TransportContext,
) -> Result<Vec<u8>, TransportError> {
    if statement_bytes.len() > MAX_STATEMENT_BYTES {
        return Err(TransportError::TooLarge);
    }
    let statement = PaymentStatement::from_bytes(statement_bytes)?;
    if statement.canonical_bytes()?.as_slice() != statement_bytes {
        return Err(TransportError::Encoding);
    }
    public_output(&statement, expected)
}

/// SHA3-512 of the public output, for fixture pinning only.
pub fn transport_public_output_digest(output: &[u8]) -> Digest64 {
    Sha3_512::digest(output).into()
}

/// Encoder for fixtures (prover-input feature). The result holds secrets: never write it to
/// disk, logs, RPC or backups.
#[cfg(feature = "prover-input")]
pub fn encode_private_transport_input(
    statement: &PaymentStatement,
    context: &TransportContext,
    witness: &PaymentWitness,
    origins: &[TransportOriginWitness],
) -> Result<Zeroizing<Vec<u8>>, TransportError> {
    if witness.inputs.len() != origins.len()
        || witness.inputs.iter().any(|i| i.owner_public_key.len() != AUTHORIZATION_KEY_BYTES
            || i.authorization.len() != AUTHORIZATION_SIGNATURE_BYTES)
        || witness.outputs.iter().any(|o| o.recipient_public_key.len() != RECIPIENT_KEY_BYTES)
    {
        // Checked before writing so the protected buffer never reallocates.
        return Err(TransportError::Encoding);
    }
    let input_count = u32::try_from(witness.inputs.len()).map_err(|_| TransportError::Encoding)?;
    let output_count = u32::try_from(witness.outputs.len()).map_err(|_| TransportError::Encoding)?;
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_TRANSPORT_INPUT_BYTES));
    let put = |out: &mut Zeroizing<Vec<u8>>, field: &[u8]| {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    };
    put(&mut out, TRANSPORT_INPUT_DOMAIN);
    put(&mut out, &TRANSPORT_FORMAT_VERSION.to_be_bytes());
    put(&mut out, &statement.canonical_bytes()?);
    put(&mut out, &context.chain_id);
    put(&mut out, &context.protocol_version.to_be_bytes());
    put(&mut out, &context.validation_tag);
    put(&mut out, &context.anchor);
    put(&mut out, &context.origin_count.to_be_bytes());
    put(&mut out, &context.origin_root);
    put(&mut out, &context.parent_height.to_be_bytes());
    put(&mut out, &input_count.to_be_bytes());
    for (item, origin) in witness.inputs.iter().zip(origins) {
        put(&mut out, &item.opening.private_opening_bytes());
        put(&mut out, item.nullifier_secret.export_backup().as_ref());
        let view = item.membership.private_prover_view();
        put(&mut out, &view.index().to_be_bytes());
        let mut siblings = Zeroizing::new(Vec::with_capacity(view.siblings().len() * DIGEST));
        for sibling in view.siblings() {
            siblings.extend_from_slice(sibling);
        }
        put(&mut out, &siblings);
        put(&mut out, &item.owner_public_key);
        put(&mut out, &item.authorization);
        put(&mut out, origin.record.private_record().as_ref());
        put(&mut out, &origin.index.to_be_bytes());
        let mut origin_siblings = Zeroizing::new(Vec::with_capacity(origin.siblings.len() * DIGEST));
        for sibling in origin.siblings.iter() {
            origin_siblings.extend_from_slice(sibling);
        }
        put(&mut out, &origin_siblings);
    }
    put(&mut out, &output_count.to_be_bytes());
    for item in &witness.outputs {
        put(&mut out, &item.opening.private_opening_bytes());
        put(&mut out, &item.recipient_public_key);
        put(&mut out, item.encryption.private_prover_randomness().as_ref());
    }
    if out.len() > MAX_TRANSPORT_INPUT_BYTES {
        return Err(TransportError::TooLarge);
    }
    Ok(out)
}

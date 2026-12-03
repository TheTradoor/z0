use std::collections::{BTreeMap, BTreeSet};

use z0_core::Amount;
use z0_crypto::{
    verify_authorization, verify_encryption_witness, Context, EncryptionWitness, RecipientKey,
    SealedNote,
};

use crate::{
    codec::Reader, hash_fields, key_binding, short_tag, statement_frame, AssetId, ChainId, Digest64,
    MerklePath, NoteOpening, NotePolicy, NullifierSecret, RecipientCapability, RecoveryContext,
    RelationError, FORMAT_VERSION, MAX_STATEMENT_BYTES, NATIVE_ASSET_ID,
};

pub const MAX_PAYMENT_ITEMS: usize = 8;
const PAYMENT_STATEMENT_DOMAIN: &[u8] = b"z0.relation.payment-statement.v1";
// Statement version 3: the same fields, then one more framed field, the public attachment.
const ATTACHED_STATEMENT_DOMAIN: &[u8] = b"z0.relation.payment-statement.v3";
/// Encoding version of a statement with an attachment field.
pub const ATTACHED_STATEMENT_VERSION: u16 = 3;

/// Explicit external state view. The caller authenticates its contents.
pub struct PaymentContext<'a> {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    pub accepted_anchors: &'a BTreeSet<Digest64>,
    pub spent_nullifiers: &'a BTreeSet<Digest64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentOutput {
    pub commitment: Digest64,
    pub envelope: SealedNote,
}

/// Public relation statement. It contains no authorization evidence or private witness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentStatement {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    pub anchor: Digest64,
    pub input_nullifiers: Vec<Digest64>,
    pub outputs: Vec<PaymentOutput>,
    pub native_fee: Amount,
    /// `None`: the original statement encoding (`payment-statement.v1`). `Some(bytes)`: statement
    /// version 3 with the public attachment ([`crate::PaymentAttachment`]) as last field, empty if
    /// there is none. The spender's signature covers it; the proof does not look inside it.
    pub attachment: Option<Vec<u8>>,
}

impl PaymentStatement {
    /// Canonical bounded bytes bind every output commitment and every envelope byte.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, RelationError> {
        if !(1..=MAX_PAYMENT_ITEMS).contains(&self.input_nullifiers.len())
            || !(1..=MAX_PAYMENT_ITEMS).contains(&self.outputs.len())
        {
            return Err(RelationError::LimitExceeded);
        }
        let mut bytes = Vec::new();
        let (domain, version) = match self.attachment {
            None => (PAYMENT_STATEMENT_DOMAIN, FORMAT_VERSION),
            Some(_) => (ATTACHED_STATEMENT_DOMAIN, ATTACHED_STATEMENT_VERSION),
        };
        statement_frame(&mut bytes, domain)?;
        statement_frame(&mut bytes, &version.to_be_bytes())?;
        statement_frame(&mut bytes, &self.chain_id)?;
        statement_frame(&mut bytes, &self.protocol_version.to_be_bytes())?;
        statement_frame(&mut bytes, &self.validation_tag)?;
        statement_frame(&mut bytes, &self.anchor)?;
        statement_frame(
            &mut bytes,
            &(self.input_nullifiers.len() as u32).to_be_bytes(),
        )?;
        for nullifier in &self.input_nullifiers {
            statement_frame(&mut bytes, nullifier)?;
        }
        statement_frame(&mut bytes, &(self.outputs.len() as u32).to_be_bytes())?;
        for output in &self.outputs {
            statement_frame(&mut bytes, &output.commitment)?;
            statement_frame(&mut bytes, &output.envelope.to_bytes()?)?;
        }
        statement_frame(&mut bytes, &self.native_fee.atomic().to_be_bytes())?;
        if let Some(attachment) = &self.attachment {
            statement_frame(&mut bytes, attachment)?;
        }
        Ok(bytes)
    }

    /// Decode with bounded counts and exact consumption. Parsing authenticates nothing.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RelationError> {
        if bytes.len() > MAX_STATEMENT_BYTES {
            return Err(RelationError::LimitExceeded);
        }
        let mut reader = Reader::new(bytes);
        let version = match reader.field()? {
            d if d == PAYMENT_STATEMENT_DOMAIN => FORMAT_VERSION,
            d if d == ATTACHED_STATEMENT_DOMAIN => ATTACHED_STATEMENT_VERSION,
            _ => return Err(RelationError::UnsupportedEncoding),
        };
        if u16::from_be_bytes(reader.fixed()?) != version {
            return Err(RelationError::UnsupportedEncoding);
        }
        let chain_id = reader.fixed()?;
        let protocol_version = u32::from_be_bytes(reader.fixed()?);
        let validation_tag = reader.fixed()?;
        let anchor = reader.fixed()?;

        let input_count = payment_item_count(&mut reader)?;
        let mut input_nullifiers = Vec::with_capacity(input_count);
        for _ in 0..input_count {
            input_nullifiers.push(reader.fixed()?);
        }
        let output_count = payment_item_count(&mut reader)?;
        let mut outputs = Vec::with_capacity(output_count);
        for _ in 0..output_count {
            let commitment = reader.fixed()?;
            let envelope = SealedNote::from_bytes(reader.field()?)?;
            outputs.push(PaymentOutput {
                commitment,
                envelope,
            });
        }
        let native_fee = Amount::from_atomic(u64::from_be_bytes(reader.fixed()?));
        let attachment = if version == ATTACHED_STATEMENT_VERSION { Some(reader.field()?.to_vec()) } else { None };
        reader.finish()?;
        Ok(Self {
            chain_id,
            protocol_version,
            validation_tag,
            anchor,
            input_nullifiers,
            outputs,
            native_fee,
            attachment,
        })
    }

    /// Recover one v2 output against independently known creation data.
    pub fn recover_recipient_output(
        &self,
        output_index: usize,
        expected_validation_tag: [u8; 32],
        creation: &RecoveryContext,
        recipient: &RecipientKey,
        capability: &RecipientCapability,
        secret: &NullifierSecret,
    ) -> Result<NoteOpening, RelationError> {
        if !(1..=MAX_PAYMENT_ITEMS).contains(&self.outputs.len()) {
            return Err(RelationError::LimitExceeded);
        }
        let output = self
            .outputs
            .get(output_index)
            .ok_or(RelationError::LimitExceeded)?;
        if self.chain_id != creation.chain_id || self.chain_id != capability.chain_id() {
            return Err(RelationError::ChainMismatch);
        }
        if self.protocol_version != creation.creation_version {
            return Err(RelationError::VersionMismatch);
        }
        if self.validation_tag != expected_validation_tag {
            return Err(RelationError::ContextMismatch);
        }
        if output.commitment != creation.expected_commitment {
            return Err(RelationError::CommitmentMismatch);
        }
        if recipient.public_key().as_slice() != capability.recipient_public_key() {
            return Err(RelationError::RecipientKeyMismatch);
        }
        let context = output_encryption_context(
            self.chain_id,
            self.protocol_version,
            self.validation_tag,
            output_index as u32,
            &output.commitment,
        )?;
        let plaintext = recipient.open(&context, &output.envelope)?;
        NoteOpening::recover_recipient(&plaintext, creation, capability, secret)
    }

    /// The full statement is hashed before signing. The 64 byte digest is not a proof.
    pub fn authorization_message(&self) -> Result<Digest64, RelationError> {
        Ok(hash_fields(
            b"z0.relation.payment-authorization.v1",
            &[&self.canonical_bytes()?],
        ))
    }

    pub fn authorization_context(&self) -> Result<Context, RelationError> {
        let digest = self.authorization_message()?;
        Ok(self.authorization_context_from_digest(&digest))
    }

    fn authorization_context_from_digest(&self, digest: &Digest64) -> Context {
        Context {
            chain_id: self.chain_id,
            protocol_version: self.protocol_version,
            output_tag: short_tag(&hash_fields(
                b"z0.relation.payment-auth-context.v1",
                &[digest],
            )),
        }
    }
}

fn payment_item_count(reader: &mut Reader<'_>) -> Result<usize, RelationError> {
    let count = usize::try_from(u32::from_be_bytes(reader.fixed()?))
        .map_err(|_| RelationError::LimitExceeded)?;
    if !(1..=MAX_PAYMENT_ITEMS).contains(&count) {
        return Err(RelationError::LimitExceeded);
    }
    Ok(count)
}

pub struct InputWitness {
    pub opening: NoteOpening,
    pub nullifier_secret: NullifierSecret,
    pub membership: MerklePath,
    pub owner_public_key: Vec<u8>,
    pub authorization: Vec<u8>,
}

pub struct OutputWitness {
    pub opening: NoteOpening,
    pub recipient_public_key: Vec<u8>,
    pub encryption: EncryptionWitness,
}

/// Local secret witness. It has no Debug, cloning or serialization implementation.
pub struct PaymentWitness {
    pub inputs: Vec<InputWitness>,
    pub outputs: Vec<OutputWitness>,
}

/// A 32 byte crypto context tag derived from a full output commitment.
/// It is separate from the full 64 byte commitment checked by the relation.
pub fn output_encryption_context(
    chain_id: ChainId,
    protocol_version: u32,
    validation_tag: [u8; 32],
    output_index: u32,
    commitment: &Digest64,
) -> Result<Context, RelationError> {
    if output_index as usize >= MAX_PAYMENT_ITEMS {
        return Err(RelationError::LimitExceeded);
    }
    let binding = hash_fields(
        b"z0.relation.output-encryption-context.v1",
        &[
            &chain_id,
            &protocol_version.to_be_bytes(),
            &validation_tag,
            &output_index.to_be_bytes(),
            commitment,
        ],
    );
    Ok(Context {
        chain_id,
        protocol_version,
        output_tag: short_tag(&binding),
    })
}

/// Check one ordinary payment against explicit external state without changing it.
pub fn check_payment(
    statement: &PaymentStatement,
    witness: &PaymentWitness,
    context: &PaymentContext<'_>,
) -> Result<(), RelationError> {
    if statement.chain_id != context.chain_id {
        return Err(RelationError::ChainMismatch);
    }
    if statement.protocol_version != context.protocol_version {
        return Err(RelationError::VersionMismatch);
    }
    if statement.validation_tag != context.validation_tag {
        return Err(RelationError::ContextMismatch);
    }
    if !context.accepted_anchors.contains(&statement.anchor) {
        return Err(RelationError::UntrustedAnchor);
    }
    if witness.inputs.len() != statement.input_nullifiers.len()
        || witness.outputs.len() != statement.outputs.len()
    {
        return Err(RelationError::LimitExceeded);
    }
    let message = statement.authorization_message()?;
    let authorization_context = statement.authorization_context_from_digest(&message);
    let mut seen = BTreeSet::new();
    for nullifier in &statement.input_nullifiers {
        if !seen.insert(*nullifier) {
            return Err(RelationError::DuplicateNullifier);
        }
        if context.spent_nullifiers.contains(nullifier) {
            return Err(RelationError::AlreadySpent);
        }
    }
    let mut input_totals = BTreeMap::new();
    let mut output_totals = BTreeMap::new();
    for (input, nullifier) in witness.inputs.iter().zip(&statement.input_nullifiers) {
        let note = &input.opening;
        if note.chain_id != statement.chain_id {
            return Err(RelationError::ChainMismatch);
        }
        if note.creation_version > statement.protocol_version {
            return Err(RelationError::VersionMismatch);
        }
        if note.policy != NotePolicy::Payment {
            return Err(RelationError::BondSpendUnsupported);
        }
        if note.nullifier(&input.nullifier_secret)? != *nullifier {
            return Err(RelationError::NullifierMismatch);
        }
        if input
            .membership
            .root(&statement.chain_id, &note.commitment())
            != statement.anchor
        {
            return Err(RelationError::MembershipFailed);
        }
        if key_binding(&input.owner_public_key)? != note.owner_key_binding {
            return Err(RelationError::OwnerKeyMismatch);
        }
        verify_authorization(
            &input.owner_public_key,
            &authorization_context,
            &message,
            &input.authorization,
        )?;
        add_amount(&mut input_totals, note.asset_id, note.amount)?;
    }
    let mut output_commitments = BTreeSet::new();
    for (index, (output, private)) in statement.outputs.iter().zip(&witness.outputs).enumerate() {
        let note = &private.opening;
        if note.chain_id != statement.chain_id {
            return Err(RelationError::ChainMismatch);
        }
        if note.creation_version != statement.protocol_version {
            return Err(RelationError::VersionMismatch);
        }
        if note.commitment() != output.commitment {
            return Err(RelationError::CommitmentMismatch);
        }
        if !output_commitments.insert(output.commitment) {
            return Err(RelationError::DuplicateOutputCommitment);
        }
        note.check_recipient_key(&private.recipient_public_key)?;
        let encryption_context = output_encryption_context(
            statement.chain_id,
            statement.protocol_version,
            statement.validation_tag,
            index as u32,
            &output.commitment,
        )?;
        verify_encryption_witness(
            &private.recipient_public_key,
            &encryption_context,
            &note.private_opening_bytes(),
            &private.encryption,
            &output.envelope,
        )?;
        add_amount(&mut output_totals, note.asset_id, note.amount)?;
    }
    add_amount(&mut output_totals, NATIVE_ASSET_ID, statement.native_fee)?;
    if input_totals != output_totals {
        return Err(RelationError::ConservationFailed);
    }
    Ok(())
}

pub(crate) fn add_amount(
    totals: &mut BTreeMap<AssetId, Amount>,
    asset: AssetId,
    amount: Amount,
) -> Result<(), RelationError> {
    if amount != Amount::ZERO {
        let total = totals.entry(asset).or_default();
        *total = total
            .checked_add(amount)
            .map_err(|_| RelationError::AmountOverflow)?;
    }
    Ok(())
}

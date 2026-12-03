use sha3::{Digest, Sha3_512};
use z0_core::Amount;
use zeroize::Zeroizing;

use crate::{
    capability::recipient_key_binding, codec::Reader, frame, hash_fields, AssetId, ChainId,
    Digest64, RecipientCapability, RelationError, FORMAT_VERSION,
};

const OPENING_DOMAIN: &[u8] = b"z0.relation.note-opening.v1";
const COMMITMENT_DOMAIN: &[u8] = b"z0.relation.note-commitment.v1";
const SECRET_BINDING_DOMAIN: &[u8] = b"z0.relation.nullifier-secret-binding.v1";
const NULLIFIER_DOMAIN: &[u8] = b"z0.relation.note-nullifier.v1";
const VOTE_NULLIFIER_DOMAIN: &[u8] = b"z0.relation.vote-nullifier.v1";
const RECIPIENT_OPENING_DOMAIN: &[u8] = b"z0.relation.note-opening.v2";
const RECIPIENT_COMMITMENT_DOMAIN: &[u8] = b"z0.relation.note-commitment.v2";
const RECIPIENT_SECRET_DOMAIN: &[u8] = b"z0.relation.nullifier-secret-binding.v2";
const RECIPIENT_NULLIFIER_DOMAIN: &[u8] = b"z0.relation.note-nullifier.v2";
const RECIPIENT_VOTE_DOMAIN: &[u8] = b"z0.relation.vote-nullifier.v2";
// Version 3: the version 2 opening plus one more framed field, the 4-byte subaddress tag.
// Only the opening and the commitment get new domains. The nullifier-secret binding and the
// recipient key binding are capability fields with unchanged meaning, and the nullifiers hash
// the commitment, which already separates the versions.
const TAGGED_OPENING_DOMAIN: &[u8] = b"z0.relation.note-opening.v3";
const TAGGED_COMMITMENT_DOMAIN: &[u8] = b"z0.relation.note-commitment.v3";

pub const RECIPIENT_NOTE_VERSION: u16 = 2;
/// Encoding version of notes created for a version 3 capability.
pub const TAGGED_NOTE_VERSION: u16 = 3;
/// The tag of a payment to the capability itself (no subaddress).
pub const NO_SUBADDRESS_TAG: [u8; 4] = [0; 4];
/// Exact length of an ordinary (payment policy) version 3 opening.
pub const TAGGED_ORDINARY_OPENING_BYTES: usize = OrdinaryRecipientSource::BYTES + 4 + 4;
pub const MAX_RECIPIENT_OPENING_BYTES: usize = 1024;

/// Private nullifier authority. It has no Debug, Clone or general serialization.
pub struct NullifierSecret(Zeroizing<[u8; 32]>);

impl NullifierSecret {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Consume an already protected backup secret without an unprotected copy.
    pub fn from_backup(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    pub fn generate() -> Result<Self, RelationError> {
        let mut bytes = Zeroizing::new([0; 32]);
        getrandom::fill(bytes.as_mut())
            .map_err(|_| z0_crypto::Error::EntropyUnavailable)?;
        Ok(Self(bytes))
    }

    /// Deliberate secret authority export for a separately protected backup.
    pub fn export_backup(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.0)
    }

    pub(crate) fn recipient_binding(&self, chain: &ChainId) -> Digest64 {
        hash_fields(RECIPIENT_SECRET_DOMAIN, &[chain, self.0.as_ref()])
    }
}

/// Authenticated creation context required in addition to successful decryption.
pub struct RecoveryContext {
    pub chain_id: ChainId,
    pub creation_version: u32,
    pub expected_commitment: Digest64,
}

/// Bond policy inside a note commitment. The unlock epoch is exclusive.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BondPolicy {
    pub(crate) voting_key_binding: Digest64,
    pub(crate) activation_epoch: u64,
    pub(crate) maturity_epoch: u64,
    pub(crate) unlock_epoch: u64,
}

impl BondPolicy {
    pub fn new(
        voting_public_key: &[u8],
        activation_epoch: u64,
        maturity_epoch: u64,
        unlock_epoch: u64,
    ) -> Result<Self, RelationError> {
        if activation_epoch > maturity_epoch || maturity_epoch >= unlock_epoch {
            return Err(RelationError::InvalidBondPolicy);
        }
        Ok(Self {
            voting_key_binding: key_binding(voting_public_key)?,
            activation_epoch,
            maturity_epoch,
            unlock_epoch,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum NotePolicy {
    Payment,
    Bond(BondPolicy),
}

/// Local note fields. This type deliberately has no Debug or serialization trait.
pub struct NoteParameters {
    pub chain_id: ChainId,
    pub creation_version: u32,
    pub asset_id: AssetId,
    pub amount: Amount,
    pub serial: [u8; 32],
    pub policy: NotePolicy,
}

/// Private opening consumed directly by the transparent local checker.
pub struct NoteOpening {
    pub(crate) chain_id: ChainId,
    pub(crate) creation_version: u32,
    pub(crate) asset_id: AssetId,
    pub(crate) amount: Amount,
    pub(crate) owner_key_binding: Digest64,
    nullifier_secret_binding: Digest64,
    encoding: NoteEncoding,
    serial: [u8; 32],
    blinding: Zeroizing<[u8; 32]>,
    pub(crate) policy: NotePolicy,
}

enum NoteEncoding {
    LegacyV1(Zeroizing<[u8; 32]>),
    RecipientV2 { recipient_key_binding: Digest64 },
    /// As `RecipientV2`, with the subaddress tag as a last framed field. The tag is free
    /// bytes to the relation: it is committed and encrypted with the rest of the opening and
    /// nothing else is required of it. Zero means "no subaddress".
    RecipientV3 { recipient_key_binding: Digest64, tag: [u8; 4] },
}

impl NoteOpening {
    /// Entropy quality and uniqueness of serial, secret and blinding are caller obligations.
    pub fn new(
        parameters: NoteParameters,
        owner_public_key: &[u8],
        nullifier_secret: &NullifierSecret,
        blinding: [u8; 32],
    ) -> Result<Self, RelationError> {
        let owner_key_binding = key_binding(owner_public_key)?;
        if let NotePolicy::Bond(policy) = parameters.policy {
            if policy.voting_key_binding == owner_key_binding {
                return Err(RelationError::RestrictedKeyNotDistinct);
            }
        }
        let nullifier_secret_binding = secret_binding(&parameters.chain_id, nullifier_secret);
        Ok(Self {
            chain_id: parameters.chain_id,
            creation_version: parameters.creation_version,
            asset_id: parameters.asset_id,
            amount: parameters.amount,
            owner_key_binding,
            nullifier_secret_binding,
            encoding: NoteEncoding::LegacyV1(Zeroizing::new(*nullifier_secret.0)),
            serial: parameters.serial,
            blinding: Zeroizing::new(blinding),
            policy: parameters.policy,
        })
    }

    /// Sender construction uses only a public capability and no recipient secret. The note
    /// has the capability's version; a version 3 note gets the zero tag.
    pub fn new_recipient(
        parameters: NoteParameters,
        capability: &RecipientCapability,
        blinding: [u8; 32],
    ) -> Result<Self, RelationError> {
        Self::new_recipient_with(parameters, capability, blinding, NO_SUBADDRESS_TAG)
    }

    /// A note to subaddress `tag` of a version 3 capability. A version 2 capability has no
    /// tags and is refused.
    pub fn new_recipient_tagged(
        parameters: NoteParameters,
        capability: &RecipientCapability,
        blinding: [u8; 32],
        tag: [u8; 4],
    ) -> Result<Self, RelationError> {
        if capability.version() != TAGGED_NOTE_VERSION {
            return Err(RelationError::UnsupportedEncoding);
        }
        Self::new_recipient_with(parameters, capability, blinding, tag)
    }

    fn new_recipient_with(
        parameters: NoteParameters,
        capability: &RecipientCapability,
        blinding: [u8; 32],
        tag: [u8; 4],
    ) -> Result<Self, RelationError> {
        if parameters.chain_id != capability.chain_id {
            return Err(RelationError::ChainMismatch);
        }
        check_policy(parameters.policy, &capability.owner_key_binding)?;
        Ok(Self {
            chain_id: parameters.chain_id,
            creation_version: parameters.creation_version,
            asset_id: parameters.asset_id,
            amount: parameters.amount,
            owner_key_binding: capability.owner_key_binding,
            nullifier_secret_binding: capability.nullifier_secret_binding,
            encoding: if capability.version() == TAGGED_NOTE_VERSION {
                NoteEncoding::RecipientV3 { recipient_key_binding: capability.encryption_key_binding(), tag }
            } else {
                NoteEncoding::RecipientV2 { recipient_key_binding: capability.encryption_key_binding() }
            },
            serial: parameters.serial,
            blinding: Zeroizing::new(blinding),
            policy: parameters.policy,
        })
    }

    pub const fn encoding_version(&self) -> u16 {
        match self.encoding {
            NoteEncoding::LegacyV1(_) => FORMAT_VERSION,
            NoteEncoding::RecipientV2 { .. } => RECIPIENT_NOTE_VERSION,
            NoteEncoding::RecipientV3 { .. } => TAGGED_NOTE_VERSION,
        }
    }

    /// The subaddress tag of a version 3 note; `None` for the zero tag and for older notes.
    pub fn subaddress_tag(&self) -> Option<[u8; 4]> {
        match self.encoding {
            NoteEncoding::RecipientV3 { tag, .. } if tag != NO_SUBADDRESS_TAG => Some(tag),
            _ => None,
        }
    }

    /// Recover a v2 note against an independently known commitment and receiver keys. The payload
    /// never contains the receiver's nullifier secret.
    pub fn recover_recipient(
        bytes: &[u8],
        context: &RecoveryContext,
        capability: &RecipientCapability,
        secret: &NullifierSecret,
    ) -> Result<Self, RelationError> {
        if bytes.len() > MAX_RECIPIENT_OPENING_BYTES {
            return Err(RelationError::LimitExceeded);
        }
        let mut reader = Reader::new(bytes);
        let version = match reader.field()? {
            d if d == RECIPIENT_OPENING_DOMAIN => RECIPIENT_NOTE_VERSION,
            d if d == TAGGED_OPENING_DOMAIN => TAGGED_NOTE_VERSION,
            _ => return Err(RelationError::UnsupportedEncoding),
        };
        if u16::from_be_bytes(reader.fixed()?) != version {
            return Err(RelationError::UnsupportedEncoding);
        }
        let chain_id = reader.fixed()?;
        let creation_version = u32::from_be_bytes(reader.fixed()?);
        let asset_id = reader.fixed()?;
        let amount = Amount::from_atomic(u64::from_be_bytes(reader.fixed()?));
        let owner_key_binding = reader.fixed()?;
        let nullifier_secret_binding = reader.fixed()?;
        let encryption_key_binding = reader.fixed()?;
        let serial = reader.fixed()?;
        let blinding = Zeroizing::new(reader.fixed()?);
        let policy = match reader.fixed::<1>()? {
            [0] => NotePolicy::Payment,
            [1] => NotePolicy::Bond(BondPolicy {
                voting_key_binding: reader.fixed()?,
                activation_epoch: u64::from_be_bytes(reader.fixed()?),
                maturity_epoch: u64::from_be_bytes(reader.fixed()?),
                unlock_epoch: u64::from_be_bytes(reader.fixed()?),
            }),
            _ => return Err(RelationError::UnsupportedEncoding),
        };
        let tag = if version == TAGGED_NOTE_VERSION { Some(reader.fixed::<4>()?) } else { None };
        reader.finish()?;
        if chain_id != context.chain_id || chain_id != capability.chain_id {
            return Err(RelationError::ChainMismatch);
        }
        // A note has the version of the capability it was made for.
        if version != capability.version() {
            return Err(RelationError::CapabilityMismatch);
        }
        if creation_version != context.creation_version {
            return Err(RelationError::VersionMismatch);
        }
        check_policy(policy, &owner_key_binding)?;
        if owner_key_binding != capability.owner_key_binding
            || nullifier_secret_binding != capability.nullifier_secret_binding
            || encryption_key_binding != capability.encryption_key_binding()
        {
            return Err(RelationError::CapabilityMismatch);
        }
        if secret.recipient_binding(&chain_id) != nullifier_secret_binding {
            return Err(RelationError::NullifierSecretMismatch);
        }
        let opening = Self {
            chain_id,
            creation_version,
            asset_id,
            amount,
            owner_key_binding,
            nullifier_secret_binding,
            encoding: match tag {
                Some(tag) => NoteEncoding::RecipientV3 { recipient_key_binding: encryption_key_binding, tag },
                None => NoteEncoding::RecipientV2 { recipient_key_binding: encryption_key_binding },
            },
            serial,
            blinding,
            policy,
        };
        if opening.private_opening_bytes().as_slice() != bytes {
            return Err(RelationError::InvalidEncoding);
        }
        if opening.commitment() != context.expected_commitment {
            return Err(RelationError::CommitmentMismatch);
        }
        Ok(opening)
    }

    /// Parse an ordinary payment opening from its private encoding: RecipientV2 (410 bytes) or
    /// RecipientV3 (418 bytes, the same fields under the version 3 domain plus the subaddress
    /// tag). Legacy v1 and bond openings are refused. The bytes must re-encode exactly.
    pub(crate) fn from_ordinary_recipient_private_bytes(bytes: &[u8]) -> Result<Self, RelationError> {
        let (version, domain) = match bytes.len() {
            OrdinaryRecipientSource::BYTES => (RECIPIENT_NOTE_VERSION, RECIPIENT_OPENING_DOMAIN),
            TAGGED_ORDINARY_OPENING_BYTES => (TAGGED_NOTE_VERSION, TAGGED_OPENING_DOMAIN),
            _ => return Err(RelationError::InvalidEncoding),
        };
        let mut reader = Reader::new(bytes);
        if reader.field()? != domain || u16::from_be_bytes(reader.fixed()?) != version {
            return Err(RelationError::UnsupportedEncoding);
        }
        let chain_id = reader.fixed()?;
        let creation_version = u32::from_be_bytes(reader.fixed()?);
        let asset_id = reader.fixed()?;
        let amount = Amount::from_atomic(u64::from_be_bytes(reader.fixed()?));
        let owner_key_binding = reader.fixed()?;
        let nullifier_secret_binding = reader.fixed()?;
        let recipient_key_binding = reader.fixed()?;
        let serial = reader.fixed()?;
        let blinding = Zeroizing::new(reader.fixed()?);
        if reader.fixed::<1>()? != [0] {
            return Err(RelationError::UnsupportedEncoding);
        }
        let encoding = if version == TAGGED_NOTE_VERSION {
            NoteEncoding::RecipientV3 { recipient_key_binding, tag: reader.fixed()? }
        } else {
            NoteEncoding::RecipientV2 { recipient_key_binding }
        };
        reader.finish()?;
        let opening = Self {
            chain_id,
            creation_version,
            asset_id,
            amount,
            owner_key_binding,
            nullifier_secret_binding,
            encoding,
            serial,
            blinding,
            policy: NotePolicy::Payment,
        };
        if opening.private_opening_bytes().as_slice() != bytes {
            return Err(RelationError::InvalidEncoding);
        }
        Ok(opening)
    }

    pub fn commitment(&self) -> Digest64 {
        let bytes = self.private_opening_bytes();
        let domain = match self.encoding {
            NoteEncoding::LegacyV1(_) => COMMITMENT_DOMAIN,
            NoteEncoding::RecipientV2 { .. } => RECIPIENT_COMMITMENT_DOMAIN,
            NoteEncoding::RecipientV3 { .. } => TAGGED_COMMITMENT_DOMAIN,
        };
        hash_fields(domain, &[&bytes])
    }

    /// Explicit private export for local encryption. Never publish or log these bytes.
    pub fn private_opening_bytes(&self) -> Zeroizing<Vec<u8>> {
        // Both supported policies fit without reallocating the secret payload.
        let mut bytes = Zeroizing::new(Vec::with_capacity(768));
        let domain = match self.encoding {
            NoteEncoding::LegacyV1(_) => OPENING_DOMAIN,
            NoteEncoding::RecipientV2 { .. } => RECIPIENT_OPENING_DOMAIN,
            NoteEncoding::RecipientV3 { .. } => TAGGED_OPENING_DOMAIN,
        };
        frame(&mut bytes, domain);
        frame(&mut bytes, &self.encoding_version().to_be_bytes());
        frame(&mut bytes, &self.chain_id);
        frame(&mut bytes, &self.creation_version.to_be_bytes());
        frame(&mut bytes, &self.asset_id);
        frame(&mut bytes, &self.amount.atomic().to_be_bytes());
        frame(&mut bytes, &self.owner_key_binding);
        frame(&mut bytes, &self.nullifier_secret_binding);
        match &self.encoding {
            NoteEncoding::LegacyV1(secret) => frame(&mut bytes, secret.as_ref()),
            NoteEncoding::RecipientV2 { recipient_key_binding }
            | NoteEncoding::RecipientV3 { recipient_key_binding, .. } => {
                frame(&mut bytes, recipient_key_binding);
            }
        }
        frame(&mut bytes, &self.serial);
        frame(&mut bytes, self.blinding.as_ref());
        match self.policy {
            NotePolicy::Payment => frame(&mut bytes, &[0]),
            NotePolicy::Bond(policy) => {
                frame(&mut bytes, &[1]);
                frame(&mut bytes, &policy.voting_key_binding);
                frame(&mut bytes, &policy.activation_epoch.to_be_bytes());
                frame(&mut bytes, &policy.maturity_epoch.to_be_bytes());
                frame(&mut bytes, &policy.unlock_epoch.to_be_bytes());
            }
        }
        if let NoteEncoding::RecipientV3 { tag, .. } = &self.encoding {
            frame(&mut bytes, tag);
        }
        bytes
    }

    /// Stable for an existing note across anchors, epochs, paths and current protocol versions.
    pub fn nullifier(&self, secret: &NullifierSecret) -> Result<Digest64, RelationError> {
        self.check_secret(secret)?;
        let domain = match self.encoding {
            NoteEncoding::LegacyV1(_) => NULLIFIER_DOMAIN,
            NoteEncoding::RecipientV2 { .. } | NoteEncoding::RecipientV3 { .. } => RECIPIENT_NULLIFIER_DOMAIN,
        };
        Ok(hash_fields(
            domain,
            &[&self.chain_id, secret.0.as_ref(), &self.commitment()],
        ))
    }

    /// One nullifier per bond, epoch and duty. Owner, delegate, protocol and snapshot anchor do
    /// not enter it.
    pub fn vote_nullifier(
        &self,
        secret: &NullifierSecret,
        epoch: u64,
        duty_id: &[u8; 32],
    ) -> Result<Digest64, RelationError> {
        self.check_secret(secret)?;
        let domain = match self.encoding {
            NoteEncoding::LegacyV1(_) => VOTE_NULLIFIER_DOMAIN,
            NoteEncoding::RecipientV2 { .. } | NoteEncoding::RecipientV3 { .. } => RECIPIENT_VOTE_DOMAIN,
        };
        Ok(hash_fields(
            domain,
            &[
                &self.chain_id,
                secret.0.as_ref(),
                &self.commitment(),
                &epoch.to_be_bytes(),
                duty_id,
            ],
        ))
    }

    fn check_secret(&self, secret: &NullifierSecret) -> Result<(), RelationError> {
        let binding = match self.encoding {
            NoteEncoding::LegacyV1(_) => secret_binding(&self.chain_id, secret),
            NoteEncoding::RecipientV2 { .. } | NoteEncoding::RecipientV3 { .. } => secret.recipient_binding(&self.chain_id),
        };
        if self.nullifier_secret_binding != binding {
            return Err(RelationError::NullifierSecretMismatch);
        }
        Ok(())
    }

    pub(crate) fn check_recipient_key(&self, public_key: &[u8]) -> Result<(), RelationError> {
        if let NoteEncoding::RecipientV2 { recipient_key_binding: expected }
        | NoteEncoding::RecipientV3 { recipient_key_binding: expected, .. } = self.encoding
        {
            z0_crypto::validate_recipient_key(public_key)?;
            if recipient_key_binding(&self.chain_id, public_key) != expected {
                return Err(RelationError::RecipientKeyMismatch);
            }
        }
        Ok(())
    }
}

fn check_policy(policy: NotePolicy, owner: &Digest64) -> Result<(), RelationError> {
    if let NotePolicy::Bond(bond) = policy {
        if bond.activation_epoch > bond.maturity_epoch || bond.maturity_epoch >= bond.unlock_epoch {
            return Err(RelationError::InvalidBondPolicy);
        }
        if bond.voting_key_binding == *owner {
            return Err(RelationError::RestrictedKeyNotDistinct);
        }
    }
    Ok(())
}

fn secret_binding(chain: &ChainId, secret: &NullifierSecret) -> Digest64 {
    hash_fields(SECRET_BINDING_DOMAIN, &[chain, secret.0.as_ref()])
}

/// Exact SHA3-512 of the full ML-DSA-87 public key bytes.
pub fn key_binding(public_key: &[u8]) -> Result<Digest64, RelationError> {
    if public_key.len() != z0_crypto::AUTHORIZATION_KEY_BYTES {
        return Err(z0_crypto::Error::InvalidKey.into());
    }
    Ok(Sha3_512::digest(public_key).into())
}

/// The RecipientV2 bytes of a typed note, borrowed for the prover.
pub struct OrdinaryRecipientSource<'note>{opening:&'note NoteOpening}
// 12 framed fields: the domain, then 2+32+4+32+8+64+64+64+32+32+1 fixed bytes (410 in all).
const _: [();410]=[();12*4+RECIPIENT_OPENING_DOMAIN.len()+2+32+4+32+8+64+64+64+32+32+1];
// Version 3: a 13th framed field, the 4-byte tag (418 in all).
const _: [();418]=[();TAGGED_ORDINARY_OPENING_BYTES];
const _: [();0]=[();TAGGED_OPENING_DOMAIN.len()-RECIPIENT_OPENING_DOMAIN.len()];
impl NoteOpening{
    /// Needs only the public capability bindings in the note, no recipient secret.
    pub fn ordinary_recipient_source(&self)->Result<OrdinaryRecipientSource<'_>,RelationError>{
        if !matches!(self.encoding,NoteEncoding::RecipientV2{..})||self.policy!=NotePolicy::Payment{
            return Err(RelationError::UnsupportedEncoding);
        }
        Ok(OrdinaryRecipientSource{opening:self})
    }
}
impl OrdinaryRecipientSource<'_>{
    pub const BYTES:usize=12*4+RECIPIENT_OPENING_DOMAIN.len()+2+32+4+32+8+64+64+64+32+32+1;
    /// Write into an already allocated guarded range, without resizing or allocating.
    pub fn write_into(&self,destination:&mut Zeroizing<Vec<u8>>,first:usize)->Result<(),RelationError>{
        let end=first.checked_add(Self::BYTES).ok_or(RelationError::LimitExceeded)?;
        let target=destination.get_mut(first..end).ok_or(RelationError::InvalidEncoding)?;
        self.write_exact(target)
    }
    fn write_exact(&self,target:&mut[u8])->Result<(),RelationError>{
        let note=self.opening;
        let recipient=match &note.encoding{NoteEncoding::RecipientV2{recipient_key_binding}=>recipient_key_binding,
            _=>return Err(RelationError::UnsupportedEncoding)};
        if target.len()!=Self::BYTES||note.policy!=NotePolicy::Payment{return Err(RelationError::UnsupportedEncoding);}
        let version=RECIPIENT_NOTE_VERSION.to_be_bytes();
        // The note's original creation version, not its encoding or reward class.
        let creation=Zeroizing::new(note.creation_version.to_be_bytes());
        let amount=Zeroizing::new(note.amount.atomic().to_be_bytes());
        let mut at=0usize;
        projected_frame(target,&mut at,RECIPIENT_OPENING_DOMAIN)?;
        projected_frame(target,&mut at,&version)?;
        projected_frame(target,&mut at,&note.chain_id)?;
        projected_frame(target,&mut at,creation.as_ref())?;
        projected_frame(target,&mut at,&note.asset_id)?;
        projected_frame(target,&mut at,amount.as_ref())?;
        projected_frame(target,&mut at,&note.owner_key_binding)?;
        projected_frame(target,&mut at,&note.nullifier_secret_binding)?;
        projected_frame(target,&mut at,recipient)?;
        projected_frame(target,&mut at,&note.serial)?;
        projected_frame(target,&mut at,note.blinding.as_ref())?;
        projected_frame(target,&mut at,&[0])?;
        if at!=Self::BYTES{return Err(RelationError::InvalidEncoding);}Ok(())
    }
}
fn projected_frame(target:&mut[u8],at:&mut usize,field:&[u8])->Result<(),RelationError>{
    let length=u32::try_from(field.len()).map_err(|_|RelationError::LimitExceeded)?.to_be_bytes();
    let middle=(*at).checked_add(4).ok_or(RelationError::LimitExceeded)?;
    let end=middle.checked_add(field.len()).ok_or(RelationError::LimitExceeded)?;
    // Validate the WHOLE frame before writing either its length or contents.
    if end>target.len(){return Err(RelationError::InvalidEncoding);}
    target.get_mut(*at..middle).ok_or(RelationError::InvalidEncoding)?.copy_from_slice(&length);
    target.get_mut(middle..end).ok_or(RelationError::InvalidEncoding)?.copy_from_slice(field);
    *at=end;Ok(())
}

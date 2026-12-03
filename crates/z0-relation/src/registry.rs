//! Public payment attachments (docs/short-addresses.md, docs/issuance.md "Burns"): address
//! registrations and public burns, with the registry handle and the burn capability.
//!
//! These are formats only. Whether a handle is free, the registration burn, the per-block
//! limit, the registry state and the burned counter are ledger rules.
//!
//! ```text
//! handle     = SHA3-256(frame("z0.registry.handle.v1") || chain_id || capability)
//! frame(x)   = 4-byte big-endian length || x
//! attachment = version u8 (1) | count u8 (1..=32) | count x entry
//! entry      = kind u8 | length u16 | body
//! kind 1     registration: body = canonical version 3 capability bytes (for this chain)
//! kind 2     burn: body = output index u8 | amount u64 | serial 32 | blinding 32
//! ```
//!
//! The attachment is part of the public statement, so the spender's signature covers it
//! through the statement digest. The proof does not look inside it.
//!
//! Burns: `burn_capability(chain_id)` is a version 3 capability nobody can spend from or decrypt
//! for. Its bindings and ML-KEM key are hash outputs, and a uniform public key has no trapdoor.
//! A burn entry is the public opening of one output paid to it, so anyone can rebuild the
//! output's commitment and see the amount that left the supply.

use sha3::{Digest, Sha3_256};
use z0_core::Amount;
use z0_crypto::RECIPIENT_KEY_BYTES;

use crate::{
    hash_fields, ChainId, Digest64, NoteOpening, NoteParameters, NotePolicy, RecipientCapability, RelationError,
    MAX_CAPABILITY_BYTES, MAX_PAYMENT_ITEMS, NATIVE_ASSET_ID, TAGGED_CAPABILITY_VERSION,
};

/// Bytes of a registry handle.
pub const REGISTRY_HANDLE_BYTES: usize = 32;
/// Domain string of the handle hash.
pub const REGISTRY_HANDLE_DOMAIN: &[u8] = b"z0.registry.handle.v1";
/// Domain string of the burn capability derivation.
pub const BURN_CAPABILITY_DOMAIN: &[u8] = b"z0.burn.capability.v1";
/// Version byte of the attachment.
pub const PAYMENT_ATTACHMENT_VERSION: u8 = 1;
/// Most entries one attachment can carry.
pub const MAX_ATTACHMENT_ENTRIES: usize = 32;
/// Entry kind bytes.
pub const ATTACHMENT_KIND_REGISTRATION: u8 = 1;
pub const ATTACHMENT_KIND_BURN: u8 = 2;
/// Bytes of a burn entry body.
pub const BURN_OPENING_BYTES: usize = 1 + 8 + 32 + 32;

pub type RegistryHandle = [u8; REGISTRY_HANDLE_BYTES];

/// The registry handle of canonical capability bytes on `chain_id`. The hash is over whatever
/// bytes are given; [`RecipientCapability::registry_handle`] is the handle of a capability.
pub fn registry_handle(chain_id: &ChainId, capability: &[u8]) -> RegistryHandle {
    let mut h = Sha3_256::new();
    h.update((REGISTRY_HANDLE_DOMAIN.len() as u32).to_be_bytes());
    h.update(REGISTRY_HANDLE_DOMAIN);
    h.update(chain_id);
    h.update(capability);
    h.finalize().into()
}

impl RecipientCapability {
    /// The handle a short address of this capability carries.
    pub fn registry_handle(&self) -> RegistryHandle {
        registry_handle(&self.chain_id(), &self.to_bytes())
    }
}

/// Block `counter` of the burn derivation stream `label` on a chain:
/// `SHA3-512` over the framed fields (domain, chain id, label, 4-byte big-endian counter).
fn burn_block(chain_id: &ChainId, label: &[u8], counter: u32) -> Digest64 {
    hash_fields(BURN_CAPABILITY_DOMAIN, &[chain_id, label, &counter.to_be_bytes()])
}

/// The canonical burn capability of a chain (see the module documentation).
///
/// * owner key binding = `burn_block(chain, "owner", 0)`
/// * nullifier-secret binding = `burn_block(chain, "nullifier", 0)`
/// * ML-KEM-1024 key = `ByteEncode12` of 1,024 coefficients || rho, where the coefficients come
///   from the stream `burn_block(chain, "kem", 0) || burn_block(chain, "kem", 1) || ...` read
///   three bytes at a time as two 12-bit values (`b0 | (b1 & 15) << 8`, then `b1 >> 4 | b2 << 4`),
///   keeping those below q = 3,329, and rho = the first 32 bytes of `burn_block(chain, "rho", 0)`.
pub fn burn_capability(chain_id: ChainId) -> RecipientCapability {
    const Q: u16 = 3329;
    let mut coefficients = Vec::with_capacity(1024);
    let mut pending: Vec<u8> = Vec::new();
    let mut counter = 0u32;
    while coefficients.len() < 1024 {
        if pending.len() < 3 {
            pending.extend_from_slice(&burn_block(&chain_id, b"kem", counter));
            counter += 1;
        }
        let (b0, b1, b2) = (u16::from(pending[0]), u16::from(pending[1]), u16::from(pending[2]));
        pending.drain(..3);
        for value in [b0 | (b1 & 15) << 8, b1 >> 4 | b2 << 4] {
            if value < Q && coefficients.len() < 1024 {
                coefficients.push(value);
            }
        }
    }
    let mut key = Vec::with_capacity(RECIPIENT_KEY_BYTES);
    for pair in coefficients.chunks(2) {
        let (a, b) = (pair[0], pair[1]);
        key.extend_from_slice(&[a as u8, (a >> 8) as u8 | ((b & 15) as u8) << 4, (b >> 4) as u8]);
    }
    key.extend_from_slice(&burn_block(&chain_id, b"rho", 0)[..32]);
    RecipientCapability::from_bindings_v3(chain_id, burn_block(&chain_id, b"owner", 0), burn_block(&chain_id, b"nullifier", 0), &key)
        .expect("coefficients below q and 32 seed bytes are a valid ML-KEM-1024 key")
}

/// Public opening of one burn output of a payment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BurnOpening {
    /// Which output of the payment pays the burn capability.
    pub output_index: u8,
    /// Atoms burned. Never zero.
    pub amount: u64,
    pub serial: [u8; 32],
    pub blinding: [u8; 32],
}

impl BurnOpening {
    /// The commitment of the burn output this opening defines: a native-asset payment note of
    /// `amount` to the burn capability of `chain_id`, created at `creation_version`, no tag.
    pub fn commitment(&self, chain_id: ChainId, creation_version: u32) -> Result<Digest64, RelationError> {
        let note = NoteOpening::new_recipient(
            NoteParameters {
                chain_id,
                creation_version,
                asset_id: NATIVE_ASSET_ID,
                amount: Amount::from_atomic(self.amount),
                serial: self.serial,
                policy: NotePolicy::Payment,
            },
            &burn_capability(chain_id),
            self.blinding,
        )?;
        Ok(note.commitment())
    }

    fn to_bytes(self) -> [u8; BURN_OPENING_BYTES] {
        let mut out = [0u8; BURN_OPENING_BYTES];
        out[0] = self.output_index;
        out[1..9].copy_from_slice(&self.amount.to_be_bytes());
        out[9..41].copy_from_slice(&self.serial);
        out[41..73].copy_from_slice(&self.blinding);
        out
    }

    fn from_bytes(b: &[u8]) -> Result<Self, RelationError> {
        let b: &[u8; BURN_OPENING_BYTES] = b.try_into().map_err(|_| RelationError::InvalidEncoding)?;
        Ok(Self {
            output_index: b[0],
            amount: u64::from_be_bytes(b[1..9].try_into().expect("8 bytes")),
            serial: b[9..41].try_into().expect("32 bytes"),
            blinding: b[41..73].try_into().expect("32 bytes"),
        })
    }
}

/// One entry of a payment attachment.
#[derive(Clone, Eq, PartialEq)]
pub enum AttachmentEntry {
    /// Register this capability under its handle.
    Registration(RecipientCapability),
    /// One output of the payment is a public burn.
    Burn(BurnOpening),
}

/// The public entries of a payment: registrations and burns, in the sender's order.
#[derive(Clone, Eq, PartialEq)]
pub struct PaymentAttachment {
    entries: Vec<AttachmentEntry>,
}

impl PaymentAttachment {
    /// 1 to 32 entries. Registrations: version 3 capabilities of `chain_id`, no capability
    /// twice. Burns: a nonzero amount, an output index below the payment limit, no index twice.
    pub fn new(chain_id: ChainId, entries: Vec<AttachmentEntry>) -> Result<Self, RelationError> {
        if !(1..=MAX_ATTACHMENT_ENTRIES).contains(&entries.len()) {
            return Err(RelationError::LimitExceeded);
        }
        for (i, entry) in entries.iter().enumerate() {
            match entry {
                AttachmentEntry::Registration(c) => {
                    if c.version() != TAGGED_CAPABILITY_VERSION {
                        return Err(RelationError::UnsupportedEncoding);
                    }
                    if c.chain_id() != chain_id {
                        return Err(RelationError::ChainMismatch);
                    }
                }
                AttachmentEntry::Burn(b) => {
                    if b.amount == 0 || usize::from(b.output_index) >= MAX_PAYMENT_ITEMS {
                        return Err(RelationError::InvalidEncoding);
                    }
                }
            }
            // Equal capabilities have equal bytes and so equal handles; nothing else collides.
            let repeated = entries[..i].iter().any(|earlier| match (earlier, entry) {
                (AttachmentEntry::Registration(a), AttachmentEntry::Registration(b)) => a == b,
                (AttachmentEntry::Burn(a), AttachmentEntry::Burn(b)) => a.output_index == b.output_index,
                _ => false,
            });
            if repeated {
                return Err(RelationError::InvalidEncoding);
            }
        }
        Ok(Self { entries })
    }

    pub fn entries(&self) -> &[AttachmentEntry] {
        &self.entries
    }

    /// The registered capabilities, in entry order.
    pub fn registrations(&self) -> Vec<&RecipientCapability> {
        self.entries.iter().filter_map(|e| if let AttachmentEntry::Registration(c) = e { Some(c) } else { None }).collect()
    }

    /// The handles of the registered capabilities, in entry order.
    pub fn registration_handles(&self) -> Vec<RegistryHandle> {
        self.registrations().into_iter().map(RecipientCapability::registry_handle).collect()
    }

    /// The burn openings, in entry order.
    pub fn burns(&self) -> Vec<BurnOpening> {
        self.entries.iter().filter_map(|e| if let AttachmentEntry::Burn(b) = e { Some(*b) } else { None }).collect()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![PAYMENT_ATTACHMENT_VERSION, self.entries.len() as u8];
        for entry in &self.entries {
            // A body is at most MAX_CAPABILITY_BYTES (2,048), so the length fits.
            let (kind, body) = match entry {
                AttachmentEntry::Registration(c) => (ATTACHMENT_KIND_REGISTRATION, c.to_bytes()),
                AttachmentEntry::Burn(b) => (ATTACHMENT_KIND_BURN, b.to_bytes().to_vec()),
            };
            out.push(kind);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(&body);
        }
        out
    }

    /// Decode with exact consumption. Every registration must be a canonical version 3
    /// capability of `expected_chain` (including its ML-KEM key check); see [`Self::new`] for
    /// the other rules.
    pub fn from_bytes(bytes: &[u8], expected_chain: ChainId) -> Result<Self, RelationError> {
        let (&version, rest) = bytes.split_first().ok_or(RelationError::InvalidEncoding)?;
        if version != PAYMENT_ATTACHMENT_VERSION {
            return Err(RelationError::UnsupportedEncoding);
        }
        let (&count, mut rest) = rest.split_first().ok_or(RelationError::InvalidEncoding)?;
        if !(1..=MAX_ATTACHMENT_ENTRIES).contains(&usize::from(count)) {
            return Err(RelationError::LimitExceeded);
        }
        let mut entries = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let head = rest.get(..3).ok_or(RelationError::InvalidEncoding)?;
            let length = usize::from(u16::from_be_bytes([head[1], head[2]]));
            if length > MAX_CAPABILITY_BYTES {
                return Err(RelationError::LimitExceeded);
            }
            let body = rest.get(3..3 + length).ok_or(RelationError::InvalidEncoding)?;
            entries.push(match head[0] {
                ATTACHMENT_KIND_REGISTRATION => AttachmentEntry::Registration(RecipientCapability::from_bytes(body, expected_chain)?),
                ATTACHMENT_KIND_BURN => AttachmentEntry::Burn(BurnOpening::from_bytes(body)?),
                _ => return Err(RelationError::UnsupportedEncoding),
            });
            rest = &rest[3 + length..];
        }
        if !rest.is_empty() {
            return Err(RelationError::InvalidEncoding);
        }
        Self::new(expected_chain, entries)
    }
}

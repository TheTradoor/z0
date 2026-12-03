//! Sealed canonical source framing with borrowed wire identities.
//!
//! The two recipient domains are distinct. The KDF borrows the same AAD wire
//! IDs that its eventual consumer must use. Framing alone proves no provenance.
#![forbid(unsafe_code)]

use super::{Error, Shape, Wire, MAX_MESSAGE_BYTES};

pub const RECIPIENT_KEY_BITS: usize = 1568 * 8;
pub const CHAIN_BITS: usize = 32 * 8;
pub const SHARED_BITS: usize = 32 * 8;
pub const AAD_BITS: usize = 1789 * 8;

const ENVELOPE_RECIPIENT_DOMAIN: &[u8; 34] = b"z0.lab.crypto-lab.recipient-key.v1";
const NOTE_RECIPIENT_DOMAIN: &[u8; 44] = b"z0.lab.relation-lab.recipient-key-binding.v2";
const KDF_DOMAIN: &[u8; 42] = b"z0.lab.crypto-lab.experimental-sha3-kdf.v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Description<'a> {
    Raw(&'a [Wire]),
    EnvelopeRecipient { key: &'a [Wire; RECIPIENT_KEY_BITS] },
    NoteRecipient { chain: &'a [Wire; CHAIN_BITS], key: &'a [Wire; RECIPIENT_KEY_BITS] },
    Kdf { shared: &'a [Wire; SHARED_BITS], aad: &'a [Wire; AAD_BITS] },
}

/// A closed description, never a caller-supplied gate or message callback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message<'a> { description: Description<'a> }

impl<'a> Message<'a> {
    pub fn raw(wires: &'a [Wire]) -> Result<Self, Error> {
        if wires.len() % 8 != 0 || wires.len() > MAX_MESSAGE_BYTES * 8 {
            return Err(Error::Length);
        }
        Ok(Self { description: Description::Raw(wires) })
    }

    pub fn envelope_recipient(key: &'a [Wire; RECIPIENT_KEY_BITS]) -> Self {
        Self { description: Description::EnvelopeRecipient { key } }
    }

    pub fn note_recipient(
        chain: &'a [Wire; CHAIN_BITS], key: &'a [Wire; RECIPIENT_KEY_BITS],
    ) -> Self {
        Self { description: Description::NoteRecipient { chain, key } }
    }

    pub fn kdf(shared: &'a [Wire; SHARED_BITS], aad: &'a [Wire; AAD_BITS]) -> Self {
        Self { description: Description::Kdf { shared, aad } }
    }

    pub fn len_bytes(&self) -> usize {
        match self.description {
            Description::Raw(wires) => wires.len() / 8,
            Description::EnvelopeRecipient { .. } => 1610,
            Description::NoteRecipient { .. } => 1656,
            Description::Kdf { .. } => 1875,
        }
    }

    pub fn shape(&self) -> Result<Shape, Error> { Shape::for_message_bytes(self.len_bytes()) }

    /// MSB-first source bit within the exact framed byte message.
    pub fn wire(&self, bit: usize) -> Result<Wire, Error> {
        if bit >= self.len_bytes() * 8 { return Err(Error::Index); }
        match self.description {
            Description::Raw(wires) => Ok(wires[bit]),
            Description::EnvelopeRecipient { key } => {
                framed_wire(ENVELOPE_RECIPIENT_DOMAIN, &[key.as_slice()], bit)
            }
            Description::NoteRecipient { chain, key } => {
                framed_wire(NOTE_RECIPIENT_DOMAIN, &[chain.as_slice(), key.as_slice()], bit)
            }
            Description::Kdf { shared, aad } => {
                framed_wire(KDF_DOMAIN, &[shared.as_slice(), aad.as_slice()], bit)
            }
        }
    }

    pub(super) fn validate_sources(&self, first_output: u32) -> Result<(), Error> {
        for bit in 0..self.len_bytes() * 8 {
            if self.wire(bit)?.id() >= first_output { return Err(Error::Source); }
        }
        Ok(())
    }
}

fn constant_bit(byte: u8, bit: usize) -> Wire { Wire::new(((byte >> (7 - bit)) & 1) as u32) }

fn length_bit(length: u32, bit: usize) -> Wire {
    constant_bit(length.to_be_bytes()[bit / 8], bit % 8)
}

fn framed_wire(domain: &[u8], fields: &[&[Wire]], mut bit: usize) -> Result<Wire, Error> {
    // Only the three sealed callers above enter here, each with at most two
    // fixed-size byte-aligned fields. No collection or value witness is made.
    if bit < 32 { return Ok(length_bit(domain.len() as u32, bit)); }
    bit -= 32;
    if bit < domain.len() * 8 { return Ok(constant_bit(domain[bit / 8], bit % 8)); }
    bit -= domain.len() * 8;
    for field in fields {
        if bit < 32 { return Ok(length_bit((field.len() / 8) as u32, bit)); }
        bit -= 32;
        if bit < field.len() { return Ok(field[bit]); }
        bit -= field.len();
    }
    Err(Error::Index)
}

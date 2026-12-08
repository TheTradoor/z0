//! Complete recipient hashing and canonical key encoding over one source key.
//!
//! Each closed constructor borrows one key array for both computations. The
//! complete hash comes first and validates all key and chain source IDs against
//! the original prefix. Encoding follows the hash in the same checked namespace.
//! Its 1024 final outputs must equal zero in the eventual common witness proof.
//! This component does not establish key generation, KEM or cash provenance.
#![forbid(unsafe_code)]

// The copied primitive modules retain their complete reviewed production APIs.
// This closed facade uses only the recipient and encoding subset of those APIs.
#[allow(dead_code, unused_imports)]
#[path = "sha3.rs"]
mod sha3;
#[allow(dead_code, unused_imports)]
#[path = "encoding.rs"]
mod encoding;

pub use encoding::{COEFFICIENTS, ENCODED_BYTES, KEY_BITS, KEY_BYTES, SEED_BYTES};
pub use sha3::{Error, GateKind, GateSpec, Wire, CHAIN_BITS, MAX_LOGICAL_NODES, ONE, ZERO};

pub const ENVELOPE_HASH_OPERATIONS: u32 = 4_431_226;
pub const NOTE_HASH_OPERATIONS: u32 = 4_623_888;
pub const ENCODING_OPERATIONS: u32 = 22_528;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecipientKind { Envelope, Note }

/// One complete recipient variant and its canonical encoding equations.
///
/// The fields are private. Callers cannot supply an independent hash message,
/// second encoding key, gate provider, boundary state or validity verdict.
/// Digest and zero residual methods expose actual operation producers.
pub struct RecipientSchedule<'a> {
    kind: RecipientKind,
    hash: sha3::Sha3Schedule<'a>,
    encoding: encoding::KeyEncodingSchedule<'a>,
    operations: u32,
    end: u32,
}

impl<'a> RecipientSchedule<'a> {
    pub fn envelope(
        key: &'a [Wire; KEY_BITS], first_output: u32,
    ) -> Result<Self, Error> {
        Self::new(
            RecipientKind::Envelope, key, sha3::Message::envelope_recipient(key),
            first_output,
        )
    }

    pub fn note(
        chain: &'a [Wire; CHAIN_BITS], key: &'a [Wire; KEY_BITS], first_output: u32,
    ) -> Result<Self, Error> {
        Self::new(
            RecipientKind::Note, key, sha3::Message::note_recipient(chain, key),
            first_output,
        )
    }

    // Only the two closed constructors above can pair a message with its key.
    // In each call the message and encoding receive the identical borrowed key.
    fn new(
        kind: RecipientKind, key: &'a [Wire; KEY_BITS], message: sha3::Message<'a>,
        first_output: u32,
    ) -> Result<Self, Error> {
        let shape = message.shape()?;
        let expected_hash_operations = match kind {
            RecipientKind::Envelope => ENVELOPE_HASH_OPERATIONS,
            RecipientKind::Note => NOTE_HASH_OPERATIONS,
        };
        if shape.operations != expected_hash_operations
            || encoding::OPERATIONS != ENCODING_OPERATIONS
            || encoding::MAX_LOGICAL_NODES != MAX_LOGICAL_NODES
            || sha3::RECIPIENT_KEY_BITS != KEY_BITS
        {
            return Err(Error::Arithmetic);
        }
        let operations = shape.operations.checked_add(ENCODING_OPERATIONS)
            .ok_or(Error::Arithmetic)?;
        let end = first_output.checked_add(operations).ok_or(Error::Arithmetic)?;
        if end > MAX_LOGICAL_NODES { return Err(Error::Limit); }

        // The first constructor validates every source against the ORIGINAL
        // prefix, including chain and rho bits. No new hash output can become
        // a permitted key or chain input merely because encoding comes later.
        let hash = sha3::Sha3Schedule::new(message, first_output)?;
        let encoding = encoding::KeyEncodingSchedule::new(key, hash.total_nodes())?;
        if encoding.logical_nodes() != end { return Err(Error::Arithmetic); }
        Ok(Self { kind, hash, encoding, operations, end })
    }

    pub const fn kind(&self) -> RecipientKind { self.kind }
    pub fn first_output(&self) -> u32 { self.hash.first_output() }

    /// Includes the whole earlier prefix and both complete operation regions.
    pub const fn logical_nodes(&self) -> u32 { self.end }
    pub const fn operation_count(&self) -> u32 { self.operations }
    pub fn hash_operation_count(&self) -> u32 { self.hash.operation_count() }
    pub fn encoding_first_output(&self) -> u32 { self.encoding.first_output() }

    /// Return the fixed equation at one ordinal in the joined operation order.
    pub fn gate_at(&self, operation: u32) -> Result<GateSpec, Error> {
        if operation >= self.operations { return Err(Error::Index); }
        let hash_operations = self.hash.operation_count();
        if operation < hash_operations {
            self.hash.gate_at(operation)
        } else {
            self.encoding.gate_at(operation - hash_operations)
        }
    }

    /// Actual final SHA3 producers, in MSB-first order within each digest byte.
    pub fn digest_wires(&self) -> [Wire; 512] { self.hash.digest_wires() }

    /// Every one of these 1024 actual encoding producers must equal zero.
    pub fn residual_at(&self, coefficient: usize) -> Result<Wire, Error> {
        self.encoding.residual_at(coefficient)
    }

    /// Original key source ID for the coefficient bit of weight 2^bit.
    pub fn coefficient_bit(&self, coefficient: usize, bit: usize) -> Result<Wire, Error> {
        self.encoding.coefficient_bit(coefficient, bit)
    }

    pub fn iter(&self) -> GateIter<'_, 'a> { GateIter { schedule: self, next: 0 } }
}

/// Finite ordered traversal without a stored gate vector or value witness.
pub struct GateIter<'s, 'a> {
    schedule: &'s RecipientSchedule<'a>,
    next: u32,
}

impl Iterator for GateIter<'_, '_> {
    type Item = Result<GateSpec, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next == self.schedule.operations { return None; }
        let operation = self.next;
        self.next += 1;
        Some(self.schedule.gate_at(operation))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = (self.schedule.operations - self.next) as usize;
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for GateIter<'_, '_> {
    fn len(&self) -> usize { (self.schedule.operations - self.next) as usize }
}

impl core::iter::FusedIterator for GateIter<'_, '_> {}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

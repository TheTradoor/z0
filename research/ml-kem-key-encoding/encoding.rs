//! Fixed Boolean constraints for canonical ML-KEM-1024 key encoding.
//!
//! This independent construction implements the coefficient range condition
//! in final FIPS 203, Algorithms 3-6 and 13, and Section 7.2:
//! https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf
//! It borrows source wire IDs and emits only literal XOR and AND operations.
//! Every residual must equal zero in the eventual common witness relation.
//! No key generation, secret possession, KEM or proof property is established.
#![forbid(unsafe_code)]

pub const KEY_BYTES: usize = 1568;
pub const KEY_BITS: usize = KEY_BYTES * 8;
pub const ENCODED_BYTES: usize = 1536;
pub const SEED_BYTES: usize = 32;
pub const COEFFICIENTS: usize = 1024;
pub const OPERATIONS_PER_COEFFICIENT: u32 = 22;
pub const OPERATIONS: u32 = COEFFICIENTS as u32 * OPERATIONS_PER_COEFFICIENT;
pub const MAX_LOGICAL_NODES: u32 = 5_000_000;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Wire(u32);

impl Wire {
    /// A reference only. Construction checks the whole supplied namespace.
    pub const fn new(index: u32) -> Self { Self(index) }
    pub const fn id(self) -> u32 { self.0 }
    pub const fn index(self) -> usize { self.0 as usize }
}

pub const ZERO: Wire = Wire(0);
pub const ONE: Wire = Wire(1);

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateKind { Xor, And }

/// Sixteen element bytes: one kind, one producer ID and two operand IDs.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GateSpec {
    pub kind: GateKind,
    pub output: Wire,
    pub left: Wire,
    pub right: Wire,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { Length, Namespace, Source, Arithmetic, Index, Limit }

/// One immutable operation schedule over the exact borrowed key bit IDs.
///
/// Key bytes use MSB-first wire order. The first 1536 bytes contain 1024
/// packed coefficients, each with twelve bits in LSB-first order. The final
/// 32 bytes are rho and have no coefficient modulus restriction.
///
/// For coefficient bits a0..a11, the residual is
/// a11 AND a10 AND (a9 OR (a8 AND OR(a0..a7))). It is one exactly when the
/// unsigned coefficient is at least 3329. The low-byte OR uses the complement
/// of the product of eight complemented bits, giving 22 literal operations.
///
/// The caller must constrain constants, bitness, source identities, every
/// stored operation and every zero residual in one common witness relation.
/// Construction does not inspect witness values or return a validity verdict.
#[derive(Clone, Copy, Debug)]
pub struct KeyEncodingSchedule<'a> {
    key: &'a [Wire],
    first: u32,
    end: u32,
}

impl<'a> KeyEncodingSchedule<'a> {
    pub fn new(key: &'a [Wire], first_output: u32) -> Result<Self, Error> {
        if key.len() != KEY_BITS { return Err(Error::Length); }
        let end = first_output.checked_add(OPERATIONS).ok_or(Error::Arithmetic)?;
        if end > MAX_LOGICAL_NODES { return Err(Error::Limit); }
        if first_output < 2 { return Err(Error::Namespace); }
        // Validate rho as well as coefficient sources, even though rho does
        // not enter any of these modulus-check operations.
        for source in key {
            if source.id() >= first_output { return Err(Error::Source); }
        }
        Ok(Self { key, first: first_output, end })
    }

    pub const fn first_output(&self) -> u32 { self.first }

    /// Includes all earlier namespace nodes, not just resident descriptors.
    pub const fn logical_nodes(&self) -> u32 { self.end }

    pub const fn operation_count(&self) -> u32 { OPERATIONS }

    /// Return coefficient bit j with weight 2^j, borrowing its original ID.
    pub fn coefficient_bit(&self, coefficient: usize, bit: usize) -> Result<Wire, Error> {
        if coefficient >= COEFFICIENTS || bit >= 12 { return Err(Error::Index); }
        // The checked coordinates give packed < 12288, within the first
        // 1536 bytes. Reverse each byte's bit index for the MSB-first input.
        let packed = 12 * coefficient + bit;
        let index = 8 * (packed / 8) + 7 - (packed % 8);
        Ok(self.key[index])
    }

    /// This wire must equal zero. It is not an optional diagnostic output.
    pub fn residual_at(&self, coefficient: usize) -> Result<Wire, Error> {
        if coefficient >= COEFFICIENTS { return Err(Error::Index); }
        // The offset is at most OPERATIONS - 1. Construction checked the
        // larger endpoint first + OPERATIONS before this addition can occur.
        let offset = coefficient as u32 * OPERATIONS_PER_COEFFICIENT
            + OPERATIONS_PER_COEFFICIENT - 1;
        Ok(Wire(self.first + offset))
    }

    /// Look up one fixed literal operation without storing a gate vector.
    pub fn gate_at(&self, operation: u32) -> Result<GateSpec, Error> {
        if operation >= OPERATIONS { return Err(Error::Index); }
        let coefficient = (operation / OPERATIONS_PER_COEFFICIENT) as usize;
        let offset = operation % OPERATIONS_PER_COEFFICIENT;
        // Both additions are bounded by the admitted endpoint. Every g(k)
        // used below is an earlier output within this coefficient's block.
        let base = self.first + coefficient as u32 * OPERATIONS_PER_COEFFICIENT;
        let g = |position: u32| Wire(base + position);
        let (kind, left, right) = match offset {
            0..=7 => (GateKind::Xor, self.coefficient_bit(coefficient, offset as usize)?, ONE),
            8 => (GateKind::And, g(0), g(1)),
            9..=14 => (GateKind::And, g(offset - 1), g(offset - 7)),
            15 => (GateKind::Xor, g(14), ONE),
            16 => (GateKind::And, self.coefficient_bit(coefficient, 8)?, g(15)),
            17 => (GateKind::Xor, self.coefficient_bit(coefficient, 9)?, g(16)),
            18 => (GateKind::And, self.coefficient_bit(coefficient, 9)?, g(16)),
            19 => (GateKind::Xor, g(17), g(18)),
            20 => (GateKind::And, self.coefficient_bit(coefficient, 11)?,
                self.coefficient_bit(coefficient, 10)?),
            21 => (GateKind::And, g(20), g(19)),
            _ => return Err(Error::Index),
        };
        let output = Wire(self.first + operation);
        if left.id() >= output.id() || right.id() >= output.id() {
            return Err(Error::Source);
        }
        Ok(GateSpec { kind, output, left, right })
    }

    pub fn iter(&self) -> GateIter<'_, 'a> {
        GateIter { schedule: self, next: 0 }
    }
}

/// Fixed 22528-operation traversal. It owns no gates or witness values.
#[derive(Clone, Debug)]
pub struct GateIter<'s, 'a> {
    schedule: &'s KeyEncodingSchedule<'a>,
    next: u32,
}

impl Iterator for GateIter<'_, '_> {
    type Item = Result<GateSpec, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next == OPERATIONS { return None; }
        let operation = self.next;
        self.next += 1;
        Some(self.schedule.gate_at(operation))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = (OPERATIONS - self.next) as usize;
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for GateIter<'_, '_> {
    fn len(&self) -> usize { (OPERATIONS - self.next) as usize }
}

impl core::iter::FusedIterator for GateIter<'_, '_> {}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

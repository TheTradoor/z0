//! One fixed ML-KEM-1024 encapsulation front end over a canonical key and m.
//!
//! H(ek), G(m||H(ek)), all nine counter PRFs, their eta=2 CBD polynomials and
//! canonical key equations use one immutable namespace. Output K and coins r
//! are actual G producers. Ciphertext construction and a complete KEM proof
//! remain separate work. This relation does not generate production randomness.
#![forbid(unsafe_code)]

// Copied private primitives retain their reviewed types and complete equations.
#[allow(dead_code, unused_imports)]
#[path = "sponge.rs"]
mod sponge;
#[allow(dead_code, unused_imports)]
#[path = "encoding.rs"]
mod encoding;
#[path = "cbd.rs"]
mod cbd;

pub use encoding::{COEFFICIENTS, ENCODED_BYTES, KEY_BITS, KEY_BYTES, SEED_BYTES};
pub use sponge::{Error, GateKind, GateSpec, Wire, MAX_LOGICAL_NODES, ONE, ZERO};

pub const MESSAGE_BYTES: usize = 32;
pub const MESSAGE_BITS: usize = MESSAGE_BYTES * 8;
pub const NOISE_POLYS: usize = 9;
pub const NOISE_BYTES: usize = 128;
pub const NOISE_BITS: usize = NOISE_BYTES * 8;
pub const POLY_COEFFICIENTS: usize = 256;
pub const CBD_OPERATIONS: u32 = cbd::OPERATIONS;
pub const H_OPERATIONS: u32 = sponge::H_OPERATIONS;
pub const G_OPERATIONS: u32 = sponge::G_OPERATIONS;
pub const PRF_OPERATIONS: u32 = sponge::PRF_OPERATIONS;
pub const ENCODING_OPERATIONS: u32 = 22_528;
pub const OPERATIONS: u32 = 4_315_620;
const CBD_TOTAL: u32 = NOISE_POLYS as u32 * POLY_COEFFICIENTS as u32 * CBD_OPERATIONS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoiseRole { Ephemeral(usize), VectorError(usize), ScalarError }

pub fn noise_role(poly: usize) -> Result<NoiseRole, Error> {
    match poly {
        0..=3 => Ok(NoiseRole::Ephemeral(poly)),
        4..=7 => Ok(NoiseRole::VectorError(poly - 4)),
        8 => Ok(NoiseRole::ScalarError),
        _ => Err(Error::Index),
    }
}

/// The fixed front end accepts no independent hash, coins or noise witness.
pub struct FrontSchedule<'a> {
    key: &'a [Wire; KEY_BITS],
    message: &'a [Wire; MESSAGE_BITS],
    hash: sponge::SpongeSchedule<'a>,
    seed: sponge::SpongeSchedule<'a>,
    noise: [sponge::SpongeSchedule<'a>; NOISE_POLYS],
    encoding: encoding::KeyEncodingSchedule<'a>,
    cbd_first: u32,
    end: u32,
}

impl<'a> FrontSchedule<'a> {
    pub fn new(
        key: &'a [Wire; KEY_BITS], message: &'a [Wire; MESSAGE_BITS], first_output: u32,
    ) -> Result<Self, Error> {
        let end = first_output.checked_add(OPERATIONS).ok_or(Error::Arithmetic)?;
        if end > MAX_LOGICAL_NODES { return Err(Error::Limit); }
        if first_output < 2 { return Err(Error::Namespace); }
        if key.iter().chain(message.iter()).any(|wire| wire.id() >= first_output) {
            return Err(Error::Source);
        }
        if H_OPERATIONS + G_OPERATIONS + NOISE_POLYS as u32 * PRF_OPERATIONS
            + CBD_TOTAL + ENCODING_OPERATIONS != OPERATIONS
            || encoding::OPERATIONS != ENCODING_OPERATIONS
            || encoding::MAX_LOGICAL_NODES != MAX_LOGICAL_NODES
        { return Err(Error::Arithmetic); }

        let hash = sponge::SpongeSchedule::key_hash(key, first_output)?;
        let seed = sponge::SpongeSchedule::seed(message, &hash, hash.logical_nodes())?;
        let first_noise = sponge::SpongeSchedule::noise(&seed, 0, seed.logical_nodes())?;
        let mut noise = [first_noise; NOISE_POLYS];
        for (poly, schedule) in noise.iter_mut().enumerate().skip(1) {
            let first = seed.logical_nodes().checked_add(poly as u32 * PRF_OPERATIONS)
                .ok_or(Error::Arithmetic)?;
            *schedule = sponge::SpongeSchedule::noise(&seed, poly, first)?;
        }
        let cbd_first = noise[NOISE_POLYS - 1].logical_nodes();
        let encoding_first = cbd_first.checked_add(CBD_TOTAL).ok_or(Error::Arithmetic)?;
        let encoding = encoding::KeyEncodingSchedule::new(key, encoding_first)?;
        if encoding.logical_nodes() != end { return Err(Error::Arithmetic); }
        Ok(Self { key, message, hash, seed, noise, encoding, cbd_first, end })
    }

    pub fn first_output(&self) -> u32 { self.hash.first_output() }
    pub const fn logical_nodes(&self) -> u32 { self.end }
    pub const fn operation_count(&self) -> u32 { OPERATIONS }
    pub fn key_hash_first_output(&self) -> u32 { self.hash.first_output() }
    pub fn seed_first_output(&self) -> u32 { self.seed.first_output() }
    pub fn noise_first_output(&self, poly: usize) -> Result<u32, Error> {
        self.noise.get(poly).map(|schedule| schedule.first_output()).ok_or(Error::Index)
    }
    pub const fn cbd_first_output(&self) -> u32 { self.cbd_first }
    pub fn encoding_first_output(&self) -> u32 { self.encoding.first_output() }

    pub fn key_hash_bit(&self, bit: usize) -> Result<Wire, Error> {
        if bit >= 256 { return Err(Error::Index); }
        self.hash.output_bit(bit)
    }
    pub fn shared_secret_bit(&self, bit: usize) -> Result<Wire, Error> {
        if bit >= 256 { return Err(Error::Index); }
        self.seed.output_bit(bit)
    }
    pub fn coins_bit(&self, bit: usize) -> Result<Wire, Error> {
        if bit >= 256 { return Err(Error::Index); }
        self.seed.output_bit(256 + bit)
    }
    pub fn noise_bit(&self, poly: usize, bit: usize) -> Result<Wire, Error> {
        if bit >= NOISE_BITS { return Err(Error::Index); }
        self.noise.get(poly).ok_or(Error::Index)?.output_bit(bit)
    }
    pub fn coefficient_bit(&self, poly: usize, coefficient: usize, weight: usize) -> Result<Wire, Error> {
        if poly >= NOISE_POLYS || coefficient >= POLY_COEFFICIENTS || weight >= 12 {
            return Err(Error::Index);
        }
        let first = self.cbd_first + (poly * POLY_COEFFICIENTS + coefficient) as u32 * CBD_OPERATIONS;
        cbd::output_bit(first, weight)
    }
    pub fn key_coefficient_bit(&self, coefficient: usize, weight: usize) -> Result<Wire, Error> {
        self.encoding.coefficient_bit(coefficient, weight)
    }
    pub fn rho_bit(&self, bit: usize) -> Result<Wire, Error> {
        if bit >= SEED_BYTES * 8 { return Err(Error::Index); }
        Ok(self.key[ENCODED_BYTES * 8 + bit])
    }
    pub fn message_bit(&self, bit: usize) -> Result<Wire, Error> {
        self.message.get(bit).copied().ok_or(Error::Index)
    }
    pub fn residual_at(&self, coefficient: usize) -> Result<Wire, Error> {
        self.encoding.residual_at(coefficient)
    }

    pub fn gate_at(&self, operation: u32) -> Result<GateSpec, Error> {
        if operation >= OPERATIONS { return Err(Error::Index); }
        if operation < H_OPERATIONS { return self.hash.gate_at(operation); }
        let local = operation - H_OPERATIONS;
        if local < G_OPERATIONS { return self.seed.gate_at(local); }
        let local = local - G_OPERATIONS;
        if local < NOISE_POLYS as u32 * PRF_OPERATIONS {
            return self.noise[(local / PRF_OPERATIONS) as usize].gate_at(local % PRF_OPERATIONS);
        }
        let local = local - NOISE_POLYS as u32 * PRF_OPERATIONS;
        if local < CBD_TOTAL {
            let ordinal = local / CBD_OPERATIONS;
            let poly = ordinal as usize / POLY_COEFFICIENTS;
            let coefficient = ordinal as usize % POLY_COEFFICIENTS;
            let mut inputs = [ZERO; 4];
            // FIPS CBD uses LSB-first nibble bits, while the stream API is MSB-first.
            for (j, input) in inputs.iter_mut().enumerate() {
                let bit = 8 * (coefficient / 2) + 7 - (4 * (coefficient % 2) + j);
                *input = self.noise_bit(poly, bit)?;
            }
            return cbd::gate_at(&inputs, self.cbd_first + ordinal * CBD_OPERATIONS,
                local % CBD_OPERATIONS);
        }
        self.encoding.gate_at(local - CBD_TOTAL)
    }

    pub fn iter(&self) -> GateIter<'_, 'a> { GateIter { schedule: self, next: 0 } }
}

pub struct GateIter<'s, 'a> { schedule: &'s FrontSchedule<'a>, next: u32 }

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

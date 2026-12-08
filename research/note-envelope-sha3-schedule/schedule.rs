//! Fixed indexed SHA3-512 and Keccak-f1600 Boolean operation schedules.
//!
//! The order and bit coordinates follow the retained literal kernel at
//! ../note-envelope-boolean-circuit/keccak.rs. No whole gate vector is stored.
//! Every admitted namespace, including its earlier sources, has at most five
//! million logical nodes. This is a component, not a proof or KEM relation.
#![forbid(unsafe_code)]

#[path = "framing.rs"]
mod framing;
pub use framing::{Message, AAD_BITS, CHAIN_BITS, RECIPIENT_KEY_BITS, SHARED_BITS};

pub const MAX_LOGICAL_NODES: u32 = 5_000_000;
pub const MAX_MESSAGE_BYTES: usize = 1875;
pub const RATE_BYTES: usize = 72;
pub const RATE_BITS: usize = RATE_BYTES * 8;
pub const STATE_BITS: usize = 1600;
pub const PERMUTATION_OPERATIONS: u32 = 192_086;
pub const BLOCK_OPERATIONS: u32 = 192_662;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Wire(u32);

impl Wire {
    /// A reference only. Schedule construction checks every supplied source.
    pub const fn new(index: u32) -> Self { Self(index) }
    pub const fn id(self) -> u32 { self.0 }
    pub const fn index(self) -> usize { self.0 as usize }
}

pub const ZERO: Wire = Wire(0);
pub const ONE: Wire = Wire(1);

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateKind { Xor, And }

/// Sixteen element bytes: one kind, one output ID and two operand IDs.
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

/// Unadmitted metadata. Reporting an operation count does not create a schedule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Shape {
    pub message_bytes: usize,
    pub blocks: u32,
    pub operations: u32,
}

impl Shape {
    pub fn for_message_bytes(message_bytes: usize) -> Result<Self, Error> {
        if message_bytes > MAX_MESSAGE_BYTES { return Err(Error::Length); }
        let blocks = u32::try_from(message_bytes / RATE_BYTES + 1)
            .map_err(|_| Error::Arithmetic)?;
        let operations = blocks.checked_mul(BLOCK_OPERATIONS)
            .ok_or(Error::Arithmetic)?;
        Ok(Self { message_bytes, blocks, operations })
    }

    /// Arithmetic only. The result may exceed the admitted logical node cap.
    pub fn required_end(self, first_output: u32) -> Result<u32, Error> {
        first_output.checked_add(self.operations).ok_or(Error::Arithmetic)
    }
}

const R: [[usize; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const fn round_offsets() -> [u32; 25] {
    let mut offsets = [0; 25];
    let mut round = 0;
    while round < 24 {
        offsets[round + 1] = offsets[round] + 8000 + RC[round].count_ones();
        round += 1;
    }
    offsets
}

const ROUND_OFFSETS: [u32; 25] = round_offsets();

fn admit(first_output: u32, operations: u32) -> Result<u32, Error> {
    let end = first_output.checked_add(operations).ok_or(Error::Arithmetic)?;
    if end > MAX_LOGICAL_NODES { return Err(Error::Limit); }
    if first_output < 2 { return Err(Error::Namespace); }
    if ROUND_OFFSETS[24] != PERMUTATION_OPERATIONS
        || PERMUTATION_OPERATIONS + RATE_BITS as u32 != BLOCK_OPERATIONS
    { return Err(Error::Arithmetic); }
    Ok(end)
}

fn descriptor(
    output: u32, kind: GateKind, left: Wire, right: Wire,
) -> Result<GateSpec, Error> {
    if output >= MAX_LOGICAL_NODES || left.id() >= output || right.id() >= output {
        return Err(Error::Source);
    }
    Ok(GateSpec { kind, output: Wire(output), left, right })
}

fn at(x: usize, y: usize, z: usize) -> usize { 64 * (x + 5 * y) + z }

// The iteration order of theta and chi is x, then y, then z. It differs from
// the flattened state index at(x, y, z).
fn ordered_bit(x: usize, y: usize, z: usize) -> u32 {
    (64 * (5 * x + y) + z) as u32
}

fn round_for(operation: u32) -> usize {
    // The caller has checked operation < PERMUTATION_OPERATIONS. At most five
    // fixed comparisons select one of the 24 round intervals.
    let mut low = 0;
    let mut high = 24;
    while low + 1 < high {
        let middle = (low + high) / 2;
        if ROUND_OFFSETS[middle] <= operation { low = middle; }
        else { high = middle; }
    }
    low
}

fn column(base: u32, round: usize, x: usize, z: usize) -> Wire {
    Wire(base + ROUND_OFFSETS[round] + 4 * (64 * x + z) as u32 + 3)
}

fn difference(base: u32, round: usize, x: usize, z: usize) -> Wire {
    Wire(base + ROUND_OFFSETS[round] + 1280 + (64 * x + z) as u32)
}

fn routed(base: u32, round: usize, x: usize, y: usize, z: usize) -> Wire {
    let sx = (x + 3 * y) % 5;
    let sy = x;
    let sz = (z + 64 - R[sx][sy]) % 64;
    Wire(base + ROUND_OFFSETS[round] + 1600 + ordered_bit(sx, sy, sz))
}

fn round_output(base: u32, round: usize, bit: usize) -> Wire {
    let lane = bit / 64;
    let x = lane % 5;
    let y = lane / 5;
    let z = bit % 64;
    let start = base + ROUND_OFFSETS[round];
    if x == 0 && y == 0 && (RC[round] >> z) & 1 != 0 {
        let earlier = RC[round] & ((1u64 << z) - 1);
        Wire(start + 8000 + earlier.count_ones())
    } else {
        Wire(start + 3200 + 3 * ordered_bit(x, y, z) + 2)
    }
}

fn permutation_output(base: u32, bit: usize) -> Wire { round_output(base, 23, bit) }

enum InitialState<'a> {
    Direct(&'a [Wire; STATE_BITS]),
    Absorbed { block_base: u32, previous_permutation: Option<u32> },
}

impl InitialState<'_> {
    fn wire(&self, bit: usize) -> Wire {
        match self {
            Self::Direct(state) => state[bit],
            Self::Absorbed { block_base, previous_permutation } => {
                if bit < RATE_BITS { Wire(*block_base + bit as u32) }
                else {
                    match previous_permutation {
                        Some(base) => permutation_output(*base, bit),
                        None => ZERO,
                    }
                }
            }
        }
    }
}

fn round_input(base: u32, initial: &InitialState<'_>, round: usize, bit: usize) -> Wire {
    if round == 0 { initial.wire(bit) }
    else { round_output(base, round - 1, bit) }
}

fn permutation_gate(
    base: u32, initial: &InitialState<'_>, operation: u32,
) -> Result<GateSpec, Error> {
    if operation >= PERMUTATION_OPERATIONS { return Err(Error::Index); }
    let round = round_for(operation);
    let local = operation - ROUND_OFFSETS[round];
    let output = base.checked_add(operation).ok_or(Error::Arithmetic)?;
    let (kind, left, right) = if local < 1280 {
        // Four consecutive parity gates per (x,z), not four whole state banks.
        let coordinate = local / 4;
        let x = (coordinate / 64) as usize;
        let z = (coordinate % 64) as usize;
        let step = (local % 4) as usize;
        let left = if step == 0 { round_input(base, initial, round, at(x, 0, z)) }
            else { Wire(output - 1) };
        let right = round_input(base, initial, round, at(x, step + 1, z));
        (GateKind::Xor, left, right)
    } else if local < 1600 {
        let coordinate = (local - 1280) as usize;
        let x = coordinate / 64;
        let z = coordinate % 64;
        (GateKind::Xor, column(base, round, (x + 4) % 5, z),
            column(base, round, (x + 1) % 5, (z + 63) % 64))
    } else if local < 3200 {
        let coordinate = (local - 1600) as usize;
        let x = coordinate / (5 * 64);
        let y = (coordinate / 64) % 5;
        let z = coordinate % 64;
        (GateKind::Xor, round_input(base, initial, round, at(x, y, z)),
            difference(base, round, x, z))
    } else if local < 8000 {
        let coordinate = ((local - 3200) / 3) as usize;
        let x = coordinate / (5 * 64);
        let y = (coordinate / 64) % 5;
        let z = coordinate % 64;
        match (local - 3200) % 3 {
            0 => (GateKind::Xor, routed(base, round, (x + 1) % 5, y, z), ONE),
            1 => (GateKind::And, Wire(output - 1), routed(base, round, (x + 2) % 5, y, z)),
            _ => (GateKind::Xor, routed(base, round, x, y, z), Wire(output - 1)),
        }
    } else {
        let ordinal = local - 8000;
        let mut remaining = ordinal;
        let mut z = 0;
        // Only 64 fixed positions can be visited, even for an invalid ordinal.
        while z < 64 {
            if (RC[round] >> z) & 1 != 0 {
                if remaining == 0 { break; }
                remaining -= 1;
            }
            z += 1;
        }
        if z == 64 { return Err(Error::Index); }
        let left = Wire(base + ROUND_OFFSETS[round] + 3200 + 3 * z as u32 + 2);
        (GateKind::Xor, left, ONE)
    };
    descriptor(output, kind, left, right)
}

/// A complete 24-round permutation over the named earlier state bits.
pub struct KeccakSchedule<'a> {
    state: &'a [Wire; STATE_BITS],
    first: u32,
    end: u32,
}

impl<'a> KeccakSchedule<'a> {
    pub fn new(state: &'a [Wire; STATE_BITS], first_output: u32) -> Result<Self, Error> {
        let end = admit(first_output, PERMUTATION_OPERATIONS)?;
        if state.iter().any(|wire| wire.id() >= first_output) { return Err(Error::Source); }
        Ok(Self { state, first: first_output, end })
    }
    pub fn first_output(&self) -> u32 { self.first }
    pub fn total_nodes(&self) -> u32 { self.end }
    pub fn operation_count(&self) -> u32 { PERMUTATION_OPERATIONS }
    pub fn gate_at(&self, operation: u32) -> Result<GateSpec, Error> {
        permutation_gate(self.first, &InitialState::Direct(self.state), operation)
    }
    pub fn state_wires(&self) -> [Wire; STATE_BITS] {
        let mut out = [ZERO; STATE_BITS];
        for (bit, wire) in out.iter_mut().enumerate() {
            *wire = permutation_output(self.first, bit);
        }
        out
    }
    pub fn iter(&self) -> GateIter<'_, 'a> {
        GateIter { schedule: ScheduleRef::Keccak(self), next: 0, end: PERMUTATION_OPERATIONS }
    }
}

/// A bounded SHA3-512 schedule over one sealed, borrowed message description.
/// The full KDF shape is reportable, but its 27-block schedule exceeds the cap.
pub struct Sha3Schedule<'a> {
    message: Message<'a>,
    shape: Shape,
    first: u32,
    end: u32,
}

impl<'a> Sha3Schedule<'a> {
    pub fn new(message: Message<'a>, first_output: u32) -> Result<Self, Error> {
        let shape = message.shape()?;
        let end = admit(first_output, shape.operations)?;
        message.validate_sources(first_output)?;
        Ok(Self { message, shape, first: first_output, end })
    }
    pub fn shape(&self) -> Shape { self.shape }
    pub fn first_output(&self) -> u32 { self.first }
    pub fn total_nodes(&self) -> u32 { self.end }
    pub fn operation_count(&self) -> u32 { self.shape.operations }

    fn rate_wire(&self, block: u32, bit: usize) -> Result<Wire, Error> {
        let offset = block as usize * RATE_BYTES + bit / 8;
        let lane_bit = bit % 8;
        if offset < self.shape.message_bytes {
            return self.message.wire(offset * 8 + 7 - lane_bit);
        }
        let mut byte = if offset == self.shape.message_bytes { 0x06u8 } else { 0 };
        if offset == self.shape.blocks as usize * RATE_BYTES - 1 { byte |= 0x80; }
        Ok(Wire(((byte >> lane_bit) & 1) as u32))
    }

    pub fn gate_at(&self, operation: u32) -> Result<GateSpec, Error> {
        if operation >= self.shape.operations { return Err(Error::Index); }
        let block = operation / BLOCK_OPERATIONS;
        let local = operation % BLOCK_OPERATIONS;
        // Admitted end bounds these sums and all private helper coordinates.
        let block_base = self.first + block * BLOCK_OPERATIONS;
        let previous_permutation = if block == 0 { None }
            else { Some(block_base - BLOCK_OPERATIONS + RATE_BITS as u32) };
        if local < RATE_BITS as u32 {
            let left = match previous_permutation {
                Some(base) => permutation_output(base, local as usize),
                None => ZERO,
            };
            descriptor(block_base + local, GateKind::Xor, left, self.rate_wire(block, local as usize)?)
        } else {
            let initial = InitialState::Absorbed { block_base, previous_permutation };
            permutation_gate(block_base + RATE_BITS as u32, &initial, local - RATE_BITS as u32)
        }
    }

    pub fn digest_wires(&self) -> [Wire; 512] {
        let base = self.first + (self.shape.blocks - 1) * BLOCK_OPERATIONS + RATE_BITS as u32;
        let mut out = [ZERO; 512];
        for byte in 0..64 {
            for bit in 0..8 {
                out[byte * 8 + bit] = permutation_output(base, byte * 8 + 7 - bit);
            }
        }
        out
    }

    pub fn iter(&self) -> GateIter<'_, 'a> {
        GateIter { schedule: ScheduleRef::Sha3(self), next: 0, end: self.shape.operations }
    }
}

enum ScheduleRef<'s, 'a> {
    Keccak(&'s KeccakSchedule<'a>),
    Sha3(&'s Sha3Schedule<'a>),
}

/// Ordered, finite descriptor traversal. No descriptor collection is allocated.
pub struct GateIter<'s, 'a> {
    schedule: ScheduleRef<'s, 'a>,
    next: u32,
    end: u32,
}

impl Iterator for GateIter<'_, '_> {
    type Item = Result<GateSpec, Error>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.next == self.end { return None; }
        let index = self.next;
        self.next += 1;
        Some(match &self.schedule {
            ScheduleRef::Keccak(schedule) => schedule.gate_at(index),
            ScheduleRef::Sha3(schedule) => schedule.gate_at(index),
        })
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = (self.end - self.next) as usize;
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for GateIter<'_, '_> {}
impl std::iter::FusedIterator for GateIter<'_, '_> {}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

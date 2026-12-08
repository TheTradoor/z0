//! Closed H, G and PRF sponge schedules for the ML-KEM-1024 front end.
//!
//! Wire types, constants, round coordinates and permutation equations retain
//! the accepted ../canonical-recipient-join/sha3.rs source. Its attribution to
//! the literal kernel and Plonky3 remains at ../note-envelope-boolean-circuit/NOTICE.
//! Only absorbed-state rate selection is adapted inside the retained kernel.
//! New private message descriptions bind actual upstream producers by ID.
#![forbid(unsafe_code)]

pub const MAX_LOGICAL_NODES: u32 = 5_000_000;
pub const STATE_BITS: usize = 1600;
pub const PERMUTATION_OPERATIONS: u32 = 192_086;
pub(super) const H_OPERATIONS: u32 = 2_318_088;
pub(super) const G_OPERATIONS: u32 = 192_662;
pub(super) const PRF_OPERATIONS: u32 = 193_174;
const KEY_BITS: usize = 1568 * 8;
const MESSAGE_BITS: usize = 32 * 8;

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
    Absorbed { block_base: u32, previous_permutation: Option<u32>, rate_bits: usize },
}

impl InitialState<'_> {
    fn wire(&self, bit: usize) -> Wire {
        match self {
            Self::Direct(state) => state[bit],
            Self::Absorbed { block_base, previous_permutation, rate_bits } => {
                if bit < *rate_bits { Wire(*block_base + bit as u32) }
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

// These descriptions are closed and cannot be supplied by a caller.
// Producer coordinates come only from a constructed preceding schedule.
#[derive(Clone, Copy)]
enum Message<'a> {
    Key(&'a [Wire; KEY_BITS]),
    Seed { message: &'a [Wire; MESSAGE_BITS], key_hash_first: u32 },
    Noise { seed_first: u32, counter: u8 },
}

impl Message<'_> {
    fn message_bytes(&self) -> usize {
        match self { Self::Key(_) => 1568, Self::Seed { .. } => 64, Self::Noise { .. } => 33 }
    }
    fn rate_bytes(&self) -> usize {
        match self { Self::Seed { .. } => 72, _ => 136 }
    }
    fn output_bits(&self) -> usize {
        match self { Self::Key(_) => 256, Self::Seed { .. } => 512, Self::Noise { .. } => 1024 }
    }
    fn suffix(&self) -> u8 {
        match self { Self::Noise { .. } => 0x1f, _ => 0x06 }
    }
    fn blocks(&self) -> u32 { (self.message_bytes() / self.rate_bytes() + 1) as u32 }
    fn operations(&self) -> u32 {
        self.blocks() * (PERMUTATION_OPERATIONS + (self.rate_bytes() * 8) as u32)
    }
    fn wire(&self, bit: usize) -> Result<Wire, Error> {
        if bit >= self.message_bytes() * 8 { return Err(Error::Index); }
        match self {
            Self::Key(key) => Ok(key[bit]),
            Self::Seed { message, key_hash_first } => {
                if bit < MESSAGE_BITS { Ok(message[bit]) }
                else { Ok(digest_producer(*key_hash_first, 136 * 8, 12, bit - MESSAGE_BITS)) }
            }
            Self::Noise { seed_first, counter } => {
                if bit < MESSAGE_BITS { Ok(digest_producer(*seed_first, 72 * 8, 1, 256 + bit)) }
                else { Ok(Wire::new(((counter >> (7 - (bit - MESSAGE_BITS))) & 1) as u32)) }
            }
        }
    }
}

// The only callers supply fixed admitted shapes and a checked output bit.
fn digest_producer(first: u32, rate_bits: usize, blocks: u32, bit: usize) -> Wire {
    let block_operations = PERMUTATION_OPERATIONS + rate_bits as u32;
    let base = first + (blocks - 1) * block_operations + rate_bits as u32;
    permutation_output(base, 8 * (bit / 8) + 7 - bit % 8)
}

/// Bounded private sponge over one of the three fixed message forms.
#[derive(Clone, Copy)]
pub(super) struct SpongeSchedule<'a> {
    message: Message<'a>,
    first: u32,
    end: u32,
}

impl<'a> SpongeSchedule<'a> {
    fn new(message: Message<'a>, first_output: u32) -> Result<Self, Error> {
        let operations = message.operations();
        let end = first_output.checked_add(operations).ok_or(Error::Arithmetic)?;
        if end > MAX_LOGICAL_NODES { return Err(Error::Limit); }
        if first_output < 2 { return Err(Error::Namespace); }
        if ROUND_OFFSETS[24] != PERMUTATION_OPERATIONS { return Err(Error::Arithmetic); }
        let expected = match message {
            Message::Key(_) => H_OPERATIONS,
            Message::Seed { .. } => G_OPERATIONS,
            Message::Noise { .. } => PRF_OPERATIONS,
        };
        if operations != expected { return Err(Error::Arithmetic); }
        for bit in 0..message.message_bytes() * 8 {
            if message.wire(bit)?.id() >= first_output { return Err(Error::Source); }
        }
        Ok(Self { message, first: first_output, end })
    }

    pub(super) fn key_hash(key: &'a [Wire; KEY_BITS], first_output: u32) -> Result<Self, Error> {
        Self::new(Message::Key(key), first_output)
    }

    pub(super) fn seed(
        message: &'a [Wire; MESSAGE_BITS], hash: &Self, first_output: u32,
    ) -> Result<Self, Error> {
        if !matches!(hash.message, Message::Key(_)) || first_output != hash.end {
            return Err(Error::Source);
        }
        Self::new(Message::Seed { message, key_hash_first: hash.first }, first_output)
    }

    pub(super) fn noise(seed: &Self, counter: usize, first_output: u32) -> Result<Self, Error> {
        if counter >= 9 { return Err(Error::Index); }
        if !matches!(seed.message, Message::Seed { .. }) { return Err(Error::Source); }
        let expected = seed.end.checked_add((counter as u32) * PRF_OPERATIONS)
            .ok_or(Error::Arithmetic)?;
        if first_output != expected { return Err(Error::Source); }
        Self::new(Message::Noise { seed_first: seed.first, counter: counter as u8 }, first_output)
    }

    pub(super) const fn first_output(&self) -> u32 { self.first }
    pub(super) const fn logical_nodes(&self) -> u32 { self.end }
    pub(super) fn operation_count(&self) -> u32 { self.message.operations() }

    fn rate_wire(&self, block: u32, bit: usize) -> Result<Wire, Error> {
        let rate = self.message.rate_bytes();
        let offset = block as usize * rate + bit / 8;
        let lane_bit = bit % 8;
        if offset < self.message.message_bytes() {
            return self.message.wire(offset * 8 + 7 - lane_bit);
        }
        let mut byte = if offset == self.message.message_bytes() { self.message.suffix() } else { 0 };
        if offset == self.message.blocks() as usize * rate - 1 { byte |= 0x80; }
        Ok(Wire::new(((byte >> lane_bit) & 1) as u32))
    }

    pub(super) fn gate_at(&self, operation: u32) -> Result<GateSpec, Error> {
        if operation >= self.operation_count() { return Err(Error::Index); }
        let rate_bits = self.message.rate_bytes() * 8;
        let block_operations = PERMUTATION_OPERATIONS + rate_bits as u32;
        let block = operation / block_operations;
        let local = operation % block_operations;
        let block_base = self.first + block * block_operations;
        let previous_permutation = if block == 0 { None }
            else { Some(block_base - block_operations + rate_bits as u32) };
        if local < rate_bits as u32 {
            let left = match previous_permutation {
                Some(base) => permutation_output(base, local as usize),
                None => ZERO,
            };
            descriptor(block_base + local, GateKind::Xor, left, self.rate_wire(block, local as usize)?)
        } else {
            let initial = InitialState::Absorbed { block_base, previous_permutation, rate_bits };
            permutation_gate(block_base + rate_bits as u32, &initial, local - rate_bits as u32)
        }
    }

    pub(super) fn output_bit(&self, bit: usize) -> Result<Wire, Error> {
        if bit >= self.message.output_bits() { return Err(Error::Index); }
        Ok(digest_producer(self.first, self.message.rate_bytes() * 8, self.message.blocks(), bit))
    }
}

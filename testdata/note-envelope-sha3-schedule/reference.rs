//! Test references for the separate indexed SHA3 schedule.
//!
//! The literal Boolean kernel is imported unchanged from the retained note
//! circuit. Its original attribution is in
//! ../note-envelope-boolean-circuit/NOTICE. The word permutation and sponge
//! below are copied from that directory's tests.rs. Their round constants and
//! rotations retain the RustCrypto keccak 0.2.2 / XKCP attribution recorded in
//! ../keccak-fixed-reference/NOTICE.md and its evidence/licenses directories.
//! The word sponge's only computation change is its local length bound from
//! 464 to 1656 bytes. It is an independent reference, not a saved hash KAT.
#![forbid(unsafe_code)]

use super::super::{GateKind, GateSpec, Wire};

const MAX_LITERAL_OPERATIONS: usize = 1_348_634;
const LOGICAL_LIMIT: u32 = 5_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Error {
    Length,
    Source,
    Limit,
    Allocation,
}

// Only the imported literal kernel can append gates to this recorder. It does
// not call the candidate schedule or reconstruct candidate coordinate rules.
struct Builder {
    first: u32,
    bound: usize,
    gates: Vec<GateSpec>,
}

impl Builder {
    fn new(first: u32, bound: usize) -> Result<Self, Error> {
        if first < 2 || bound > MAX_LITERAL_OPERATIONS
            || u64::from(first) + bound as u64 > u64::from(LOGICAL_LIMIT)
        {
            return Err(Error::Limit);
        }
        let mut gates = Vec::new();
        gates.try_reserve_exact(bound).map_err(|_| Error::Allocation)?;
        Ok(Self { first, bound, gates })
    }

    fn zero(&self) -> Wire { Wire::new(0) }
    fn one(&self) -> Wire { Wire::new(1) }

    fn emit(&mut self, kind: GateKind, left: Wire, right: Wire) -> Result<Wire, Error> {
        if self.gates.len() >= self.bound { return Err(Error::Limit); }
        let output = Wire::new(self.first + self.gates.len() as u32);
        if left.id() >= output.id() || right.id() >= output.id() {
            return Err(Error::Source);
        }
        self.gates.push(GateSpec { kind, output, left, right });
        Ok(output)
    }

    fn xor(&mut self, left: Wire, right: Wire) -> Result<Wire, Error> {
        self.emit(GateKind::Xor, left, right)
    }

    fn and(&mut self, left: Wire, right: Wire) -> Result<Wire, Error> {
        self.emit(GateKind::And, left, right)
    }
}

#[path = "../note-envelope-boolean-circuit/keccak.rs"]
mod literal;

pub(super) fn literal_hash(message: &[Wire], first: u32) -> (Vec<GateSpec>, [Wire; 512]) {
    assert_eq!(message.len() % 8, 0);
    assert!(message.len() <= 464 * 8);
    assert!(message.iter().all(|wire| wire.id() < first));
    let bound = (message.len() / (72 * 8) + 1) * 192_662;
    let mut builder = Builder::new(first, bound).expect("bounded literal recorder");
    let output = literal::sha3_512(&mut builder, message).expect("retained literal hash");
    assert_eq!(builder.gates.len(), bound);
    (builder.gates, output)
}

pub(super) fn literal_permutation(
    state: &[Wire; 1600], first: u32,
) -> (Vec<GateSpec>, [Wire; 1600]) {
    assert!(state.iter().all(|wire| wire.id() < first));
    let mut builder = Builder::new(first, 192_086).expect("bounded literal recorder");
    let output = literal::permute(&mut builder, *state).expect("retained literal permutation");
    assert_eq!(builder.gates.len(), 192_086);
    (builder.gates, output)
}

// Retained word reference. Original notices are identified in the module header.
const ROUND_CONSTANTS: [u64; 24] = [0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, 0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a, 0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008];
const ROTATIONS: [[u32; 5]; 5] = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]];

fn word_permute(mut a: [u64; 25]) -> [u64; 25] {
    for rc in ROUND_CONSTANTS {
        let mut columns = [0u64; 5];
        for x in 0..5 {
            for y in 0..5 { columns[x] ^= a[x + 5 * y]; }
        }
        let mut theta = a;
        for x in 0..5 {
            let d = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
            for y in 0..5 { theta[x + 5 * y] ^= d; }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = theta[x + 5 * y].rotate_left(ROTATIONS[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
    a
}

fn word_hash_variant(message: &[u8], suffix: u8, little_endian: bool) -> [u8; 64] {
    assert!(message.len() <= 1656);
    let mut padded = vec![0u8; (message.len() / 72 + 1) * 72];
    padded[..message.len()].copy_from_slice(message);
    padded[message.len()] ^= suffix;
    let last = padded.len() - 1;
    padded[last] ^= 0x80;
    let mut state = [0u64; 25];
    for block in padded.chunks_exact(72) {
        for (i, lane) in block.chunks_exact(8).enumerate() {
            let v: [u8; 8] = lane.try_into().unwrap();
            state[i] ^= if little_endian { u64::from_le_bytes(v) } else { u64::from_be_bytes(v) };
        }
        state = word_permute(state);
    }
    let mut out = [0u8; 64];
    for i in 0..8 { out[8 * i..8 * i + 8].copy_from_slice(&state[i].to_le_bytes()); }
    out
}

pub(super) fn word_hash(message: &[u8]) -> [u8; 64] {
    word_hash_variant(message, 0x06, true)
}

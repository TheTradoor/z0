//! Independent word reference for the canonical recipient join tests.
//!
//! The retained word permutation and sponge below are copied unchanged from
//! ../note-envelope-sha3-schedule/reference.rs. Their constants and rotations
//! retain RustCrypto keccak 0.2.2 / XKCP attribution recorded in
//! ../keccak-fixed-reference/NOTICE.md and its evidence/licenses directories.
//! The 1656-byte input bound and padding behavior are unchanged. This is an
//! independent computation, not a separately saved hash test vector.
#![forbid(unsafe_code)]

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

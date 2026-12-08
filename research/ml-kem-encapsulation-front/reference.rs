//! Independent word references for the fixed ML-KEM front-end tests.
//!
//! Constants and word_permute are retained byte-for-byte from
//! ../canonical-recipient-join/reference.rs. RustCrypto keccak0.2.2 and XKCP
//! attribution remains in ../keccak-fixed-reference/NOTICE.md and its licenses.
//! New bounded padding and output selection implement the three fixed modes.
//! These are independent computations, not separately saved long-message vectors.
#![forbid(unsafe_code)]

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

fn word_sponge<const N: usize>(message: &[u8], rate: usize, suffix: u8) -> [u8; N] {
    assert!(message.len() <= 1568 && (rate == 72 || rate == 136) && N <= rate);
    let padded_length = (message.len() / rate + 1) * rate;
    let mut padded = [0u8; 1632];
    assert!(padded_length <= padded.len());
    padded[..message.len()].copy_from_slice(message);
    padded[message.len()] ^= suffix;
    padded[padded_length - 1] ^= 0x80;
    let mut state = [0u64; 25];
    for block in padded[..padded_length].chunks_exact(rate) {
        for (lane, bytes) in block.chunks_exact(8).enumerate() {
            let value: [u8; 8] = bytes.try_into().unwrap();
            state[lane] ^= u64::from_le_bytes(value);
        }
        state = word_permute(state);
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() { *byte = state[i / 8].to_le_bytes()[i % 8]; }
    out
}

pub(super) fn sha3_256(message: &[u8]) -> [u8; 32] { word_sponge(message, 136, 0x06) }
pub(super) fn sha3_512(message: &[u8]) -> [u8; 64] { word_sponge(message, 72, 0x06) }
pub(super) fn shake256_128(message: &[u8]) -> [u8; 128] { word_sponge(message, 136, 0x1f) }

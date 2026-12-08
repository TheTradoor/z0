//! Boolean Keccak-f1600 and SHA3-512 with literal rate absorption.
#![forbid(unsafe_code)]

use super::{Builder, Error, Wire};

const R: [[usize; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14]
];
const RC: [u64; 24] = [
    0x0000000000000001u64,
    0x0000000000008082u64,
    0x800000000000808au64,
    0x8000000080008000u64,
    0x000000000000808bu64,
    0x0000000080000001u64,
    0x8000000080008081u64,
    0x8000000000008009u64,
    0x000000000000008au64,
    0x0000000000000088u64,
    0x0000000080008009u64,
    0x000000008000000au64,
    0x000000008000808bu64,
    0x800000000000008bu64,
    0x8000000000008089u64,
    0x8000000000008003u64,
    0x8000000000008002u64,
    0x8000000000000080u64,
    0x000000000000800au64,
    0x800000008000000au64,
    0x8000000080008081u64,
    0x8000000000008080u64,
    0x0000000080000001u64,
    0x8000000080008008u64
];

fn at(x: usize, y: usize, z: usize) -> usize { 64 * (x + 5 * y) + z }

/// Twenty four rounds on one immutable predecessor state per round.
pub(super) fn permute(
    builder: &mut Builder, mut state: [Wire; 1600],
) -> Result<[Wire; 1600], Error> {
    let zero = builder.zero();
    let one = builder.one();
    for constant in RC {
        let mut c = [[zero; 64]; 5];
        for x in 0..5 {
            for z in 0..64 {
                let mut value = builder.xor(state[at(x, 0, z)], state[at(x, 1, z)])?;
                for y in 2..5 { value = builder.xor(value, state[at(x, y, z)])?; }
                c[x][z] = value;
            }
        }
        let mut d = [[zero; 64]; 5];
        for x in 0..5 {
            for z in 0..64 {
                d[x][z] = builder.xor(c[(x + 4) % 5][z], c[(x + 1) % 5][(z + 63) % 64])?;
            }
        }
        let mut theta = [zero; 1600];
        for x in 0..5 {
            for y in 0..5 {
                for z in 0..64 {
                    theta[at(x, y, z)] = builder.xor(state[at(x, y, z)], d[x][z])?;
                }
            }
        }
        let mut routed = [zero; 1600];
        for x in 0..5 {
            for y in 0..5 {
                let sx = (x + 3 * y) % 5;
                let sy = x;
                for z in 0..64 {
                    let sz = (z + 64 - R[sx][sy]) % 64;
                    routed[at(x, y, z)] = theta[at(sx, sy, sz)];
                }
            }
        }
        let mut next = [zero; 1600];
        for x in 0..5 {
            for y in 0..5 {
                for z in 0..64 {
                    let complement = builder.xor(routed[at((x + 1) % 5, y, z)], one)?;
                    let product = builder.and(complement, routed[at((x + 2) % 5, y, z)])?;
                    next[at(x, y, z)] = builder.xor(routed[at(x, y, z)], product)?;
                }
            }
        }
        for z in 0..64 {
            if constant >> z & 1 == 1 { next[z] = builder.xor(next[z], one)?; }
        }
        state = next;
    }
    Ok(state)
}

/// SHA3-512 only. Message wires are byte ordered, with MSB first in each byte.
pub(super) fn sha3_512(
    builder: &mut Builder, message: &[Wire],
) -> Result<[Wire; 512], Error> {
    if message.len() % 8 != 0 || message.len() > 464 * 8 { return Err(Error::Length); }
    let length = message.len() / 8;
    let blocks = length / 72 + 1;
    let last = blocks * 72 - 1;
    let zero = builder.zero();
    let one = builder.one();
    let mut state = [zero; 1600];
    for block in 0..blocks {
        let mut rate = [zero; 576];
        for byte in 0..72 {
            let offset = block * 72 + byte;
            if offset < length {
                for bit in 0..8 { rate[byte * 8 + bit] = message[offset * 8 + 7 - bit]; }
            } else if offset == length {
                rate[byte * 8 + 1] = one;
                rate[byte * 8 + 2] = one;
            }
            // The same byte becomes 0x86 when the suffix occupies the final byte.
            if offset == last { rate[byte * 8 + 7] = one; }
        }
        for bit in 0..576 { state[bit] = builder.xor(state[bit], rate[bit])?; }
        state = permute(builder, state)?;
    }
    let mut output = [zero; 512];
    for byte in 0..64 {
        for bit in 0..8 { output[byte * 8 + bit] = state[byte * 8 + 7 - bit]; }
    }
    Ok(output)
}

//! DigiByte Odocrypt (digibyte src/crypto/odocrypt.{h,cpp}, hashodo.h; DigiByte-Core/digibyte
//! master, read 2026-11-30): an 80-byte keyed permutation whose key changes every
//! `nOdoShapechangeInterval` seconds, followed by Keccak-p[800, 12].

const DIGEST_SIZE: usize = 80;
const ROUNDS: usize = 84;
const SMALL_SBOX_WIDTH: u32 = 6;
const LARGE_SBOX_WIDTH: u32 = 10;
const PBOX_SUBROUNDS: usize = 6;
const PBOX_M: usize = 3;
const ROTATION_COUNT: usize = 6;
const WORD_BITS: usize = 64;
const STATE_SIZE: usize = 10;
const SMALL_SBOX_COUNT: usize = 40;
const LARGE_SBOX_COUNT: usize = STATE_SIZE;

struct OdoRandom {
    current: u64,
    multiplicand: u64,
    addend: u64,
}

impl OdoRandom {
    const BASE_MULTIPLICAND: u64 = 6364136223846793005;
    const BASE_ADDEND: u64 = 1442695040888963407;

    fn new(seed: u32) -> Self {
        Self { current: seed as u64, multiplicand: 1, addend: 0 }
    }
    fn next_int(&mut self) -> u32 {
        self.addend = self.addend.wrapping_add(self.multiplicand.wrapping_mul(Self::BASE_ADDEND));
        self.multiplicand = self.multiplicand.wrapping_mul(Self::BASE_MULTIPLICAND);
        self.current = self.current.wrapping_mul(self.multiplicand).wrapping_add(self.addend);
        (self.current >> 32) as u32
    }
    fn next_long(&mut self) -> u64 {
        let hi = self.next_int() as u64;
        (hi << 32) | self.next_int() as u64
    }
    fn next(&mut self, n: u64) -> usize {
        ((self.next_int() as u64 * n) >> 32) as usize
    }
    fn permutation(&mut self, arr: &mut [u16]) {
        for (i, a) in arr.iter_mut().enumerate() {
            *a = i as u16;
        }
        for i in 1..arr.len() {
            let j = self.next(i as u64 + 1);
            arr.swap(i, j);
        }
    }
}

pub struct OdoCrypt {
    sbox1: Vec<[u16; 64]>,
    sbox2: Vec<[u16; 1024]>,
    mask: [[[u64; STATE_SIZE / 2]; PBOX_SUBROUNDS]; 2],
    rotation: [[[u32; STATE_SIZE / 2]; PBOX_SUBROUNDS - 1]; 2],
    rotations: [u32; ROTATION_COUNT],
    round_key: [u16; ROUNDS],
}

fn rot(x: u64, r: u32) -> u64 {
    if r == 0 { x } else { (x << r) ^ (x >> (64 - r)) }
}

impl OdoCrypt {
    pub fn new(key: u32) -> Self {
        let mut r = OdoRandom::new(key);
        let mut sbox1 = vec![[0u16; 64]; SMALL_SBOX_COUNT];
        for s in sbox1.iter_mut() {
            r.permutation(s);
        }
        let mut sbox2 = vec![[0u16; 1024]; LARGE_SBOX_COUNT];
        for s in sbox2.iter_mut() {
            r.permutation(s);
        }
        let mut mask = [[[0u64; STATE_SIZE / 2]; PBOX_SUBROUNDS]; 2];
        let mut rotation = [[[0u32; STATE_SIZE / 2]; PBOX_SUBROUNDS - 1]; 2];
        for i in 0..2 {
            for j in 0..PBOX_SUBROUNDS {
                for k in 0..STATE_SIZE / 2 {
                    mask[i][j][k] = r.next_long();
                }
            }
            for j in 0..PBOX_SUBROUNDS - 1 {
                for k in 0..STATE_SIZE / 2 {
                    rotation[i][j][k] = r.next(63) as u32 + 1;
                }
            }
        }
        let mut bits = [0u16; WORD_BITS - 1];
        r.permutation(&mut bits);
        let mut rotations = [0u32; ROTATION_COUNT];
        let mut sum = 0u32;
        for j in 0..ROTATION_COUNT - 1 {
            rotations[j] = bits[j] as u32 + 1;
            sum += rotations[j];
        }
        let mut j = ROTATION_COUNT - 1;
        loop {
            if (bits[j] as u32 + 1 + sum) % 2 == 1 {
                rotations[ROTATION_COUNT - 1] = bits[j] as u32 + 1;
                break;
            }
            j += 1;
        }
        let mut round_key = [0u16; ROUNDS];
        for k in round_key.iter_mut() {
            *k = r.next(1 << STATE_SIZE) as u16;
        }
        Self { sbox1, sbox2, mask, rotation, rotations, round_key }
    }

    pub fn encrypt(&self, block: &mut [u8; DIGEST_SIZE]) {
        let mut s = [0u64; STATE_SIZE];
        for (i, w) in s.iter_mut().enumerate() {
            *w = u64::from_le_bytes(block[8 * i..8 * i + 8].try_into().unwrap());
        }
        // PreMix
        let mut total = s.iter().fold(0u64, |a, w| a ^ w);
        total ^= total >> 32;
        s.iter_mut().for_each(|w| *w ^= total);
        for round in 0..ROUNDS {
            self.pbox(&mut s, 0);
            self.sboxes(&mut s);
            self.pbox(&mut s, 1);
            // Linear mix.
            let mut next = [0u64; STATE_SIZE];
            for i in 0..STATE_SIZE {
                next[i] = s[(i + 1) % STATE_SIZE];
            }
            for i in 0..STATE_SIZE {
                for &r in &self.rotations {
                    next[i] ^= rot(s[i], r);
                }
            }
            s = next;
            let k = self.round_key[round] as u64;
            for (i, w) in s.iter_mut().enumerate() {
                *w ^= (k >> i) & 1;
            }
        }
        for (i, w) in s.iter().enumerate() {
            block[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
        }
    }

    fn sboxes(&self, s: &mut [u64; STATE_SIZE]) {
        let (m1, m2) = ((1u64 << SMALL_SBOX_WIDTH) - 1, (1u64 << LARGE_SBOX_WIDTH) - 1);
        let mut small = 0;
        for i in 0..STATE_SIZE {
            let mut next = 0u64;
            let mut pos = 0u32;
            for _ in 0..SMALL_SBOX_COUNT / STATE_SIZE {
                next |= (self.sbox1[small][((s[i] >> pos) & m1) as usize] as u64) << pos;
                pos += SMALL_SBOX_WIDTH;
                next |= (self.sbox2[i][((s[i] >> pos) & m2) as usize] as u64) << pos;
                pos += LARGE_SBOX_WIDTH;
                small += 1;
            }
            s[i] = next;
        }
    }

    fn pbox(&self, s: &mut [u64; STATE_SIZE], p: usize) {
        let swaps = |s: &mut [u64; STATE_SIZE], mask: &[u64; STATE_SIZE / 2]| {
            for i in 0..STATE_SIZE / 2 {
                let swp = mask[i] & (s[2 * i] ^ s[2 * i + 1]);
                s[2 * i] ^= swp;
                s[2 * i + 1] ^= swp;
            }
        };
        for i in 0..PBOX_SUBROUNDS - 1 {
            swaps(s, &self.mask[p][i]);
            let mut next = [0u64; STATE_SIZE];
            for (j, w) in s.iter().enumerate() {
                next[PBOX_M * j % STATE_SIZE] = *w;
            }
            *s = next;
            for j in 0..STATE_SIZE / 2 {
                s[2 * j] = rot(s[2 * j], self.rotation[p][i][j]);
            }
        }
        swaps(s, &self.mask[p][PBOX_SUBROUNDS - 1]);
    }
}

const KECCAK_RC: [u32; 22] = [
    0x00000001, 0x00008082, 0x0000808A, 0x80008000, 0x0000808B, 0x80000001, 0x80008081, 0x00008009, 0x0000008A, 0x00000088,
    0x80008009, 0x8000000A, 0x8000808B, 0x0000008B, 0x00008089, 0x00008003, 0x00008002, 0x00000080, 0x0000800A, 0x8000000A,
    0x80008081, 0x00008080,
];
const KECCAK_RHO: [u32; 25] = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];

/// Keccak-p[800, 12]: the last 12 of Keccak-f[800]'s 22 rounds (XKCP
/// `KeccakP800_Permute_12rounds`), lanes little-endian, lane index x + 5y.
pub fn keccak_p800_12(state: &mut [u8; 100]) {
    let mut a = [0u32; 25];
    for (i, l) in a.iter_mut().enumerate() {
        *l = u32::from_le_bytes(state[4 * i..4 * i + 4].try_into().unwrap());
    }
    for rc in &KECCAK_RC[10..] {
        let mut c = [0u32; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u32; 25];
        for x in 0..5 {
            for y in 0..5 {
                let (nx, ny) = (y, (2 * x + 3 * y) % 5);
                b[nx + 5 * ny] = a[x + 5 * y].rotate_left(KECCAK_RHO[x + 5 * y] % 32);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
    for (i, l) in a.iter().enumerate() {
        state[4 * i..4 * i + 4].copy_from_slice(&l.to_le_bytes());
    }
}

/// DigiByte `HashOdo` of an 80-byte header with `key = nTime - nTime % shapechange_interval`.
pub fn hash_odo(header: &[u8; 80], key: u32) -> [u8; 32] {
    let mut state = [0u8; 100];
    let mut block = *header;
    OdoCrypt::new(key).encrypt(&mut block);
    state[..80].copy_from_slice(&block);
    state[80] = 1;
    keccak_p800_12(&mut state);
    state[..32].try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// digibyte src/test/crypto_tests.cpp `odo_testvector` (the cases with literal inputs).
    #[test]
    fn odocrypt_upstream_vectors() {
        let enc = |key: u32, input: &[u8]| {
            let mut b: [u8; 80] = input.try_into().unwrap();
            OdoCrypt::new(key).encrypt(&mut b);
            hex::encode(b)
        };
        for (key, input, out) in super::super::vectors::ODO_CASES {
            assert_eq!(enc(*key, &hex::decode(input).unwrap()), *out, "key {key:#x}");
        }
    }
}

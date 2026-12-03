//! Skein-512-512 (Skein 1.3; sphlib `sph_skein512`, as DigiByte's `HashSkein` uses it).

const IV512: [u64; 8] = [
    0x4903ADFF749C51CE, 0x0D95DE399746DF03, 0x8FD1934127C79BCE, 0x9A255629FF352CB1, 0x5DB62599DF6CA7B0, 0xEABE394CA9D5C3F4,
    0x991112C71A75B523, 0xAE18A40B660FCC33,
];
const R: [[u32; 4]; 8] = [[46, 36, 19, 37], [33, 27, 14, 42], [17, 49, 36, 39], [44, 9, 54, 56], [39, 30, 34, 24], [13, 50, 10, 17], [25, 29, 39, 43], [8, 35, 56, 22]];
const PERM: [usize; 8] = [2, 1, 4, 7, 6, 5, 0, 3];
const C240: u64 = 0x1BD11BDAA9FC1A22;
const FIRST: u64 = 1 << 62;
const FINAL: u64 = 1 << 63;
const TYPE_MSG: u64 = 48 << 56;
const TYPE_OUT: u64 = 63 << 56;

fn threefish512(key: &[u64; 8], tweak: [u64; 2], block: &[u64; 8]) -> [u64; 8] {
    let mut k = [0u64; 9];
    k[..8].copy_from_slice(key);
    k[8] = key.iter().fold(C240, |a, w| a ^ w);
    let t = [tweak[0], tweak[1], tweak[0] ^ tweak[1]];
    let mut v = *block;
    let inject = |v: &mut [u64; 8], s: usize| {
        for i in 0..8 {
            v[i] = v[i].wrapping_add(k[(s + i) % 9]);
        }
        v[5] = v[5].wrapping_add(t[s % 3]);
        v[6] = v[6].wrapping_add(t[(s + 1) % 3]);
        v[7] = v[7].wrapping_add(s as u64);
    };
    for d in 0..72 {
        if d % 4 == 0 {
            inject(&mut v, d / 4);
        }
        for j in 0..4 {
            let (a, b) = (2 * j, 2 * j + 1);
            v[a] = v[a].wrapping_add(v[b]);
            v[b] = v[b].rotate_left(R[d % 8][j]) ^ v[a];
        }
        let old = v;
        for i in 0..8 {
            v[i] = old[PERM[i]];
        }
    }
    inject(&mut v, 18);
    v
}

fn ubi(state: &mut [u64; 8], block: &[u8; 64], position: u64, flags: u64) {
    let m: [u64; 8] = core::array::from_fn(|i| u64::from_le_bytes(block[8 * i..8 * i + 8].try_into().unwrap()));
    let out = threefish512(state, [position, flags], &m);
    for i in 0..8 {
        state[i] = out[i] ^ m[i];
    }
}

/// Skein-512-512 of `data`.
pub fn skein512(data: &[u8]) -> [u8; 64] {
    let mut h = IV512;
    let n = data.len();
    let blocks = if n == 0 { 1 } else { n.div_ceil(64) };
    for b in 0..blocks {
        let mut block = [0u8; 64];
        let chunk = &data[64 * b..n.min(64 * b + 64)];
        block[..chunk.len()].copy_from_slice(chunk);
        let last = b + 1 == blocks;
        let pos = if last { n as u64 } else { 64 * (b as u64 + 1) };
        let flags = TYPE_MSG | if b == 0 { FIRST } else { 0 } | if last { FINAL } else { 0 };
        ubi(&mut h, &block, pos, flags);
    }
    ubi(&mut h, &[0u8; 64], 8, TYPE_OUT | FIRST | FINAL);
    let mut out = [0u8; 64];
    for i in 0..8 {
        out[8 * i..8 * i + 8].copy_from_slice(&h[i].to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    /// Skein 1.3 reference KAT (skein_golden_kat, Skein-512-512, message 0xFF).
    #[test]
    fn skein512_one_byte_vector() {
        assert_eq!(
            hex::encode(super::skein512(&[0xff])),
            "71b7bce6fe6452227b9ced6014249e5bf9a9754c3ad618ccc4e0aae16b316cc8ca698d864307ed3e80b6ef1570812ac5272dc409b5a012df2a579102f340617a"
        );
    }
}

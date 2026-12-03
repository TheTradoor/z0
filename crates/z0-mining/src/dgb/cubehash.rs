//! CubeHash16/32-512 (sphlib `sph_cubehash512`, the second stage of DigiByte Qubit).

const IV512: [u32; 32] = [
    0x2AEA2A61, 0x50F494D4, 0x2D538B8B, 0x4167D83E, 0x3FEE2313, 0xC701CF8C, 0xCC39968E, 0x50AC5695, 0x4D42C787, 0xA647A8B3, 0x97CF0BEF,
    0x825B4537, 0xEEF864D2, 0xF22090C4, 0xD0E5CD33, 0xA23911AE, 0xFCD398D9, 0x148FE485, 0x1B017BEF, 0xB6444532, 0x6A536159, 0x2FF5781C,
    0x91FA7934, 0x0DBADEA9, 0xD65C8A2B, 0xA5A70E75, 0xB1C62456, 0xBC796576, 0x1921C8F7, 0xE7989AF1, 0x7795D246, 0xD43E3B44,
];

fn round(x: &mut [u32; 32]) {
    for i in 0..16 {
        x[16 + i] = x[16 + i].wrapping_add(x[i]);
        x[i] = x[i].rotate_left(7);
    }
    for i in 0..8 {
        x.swap(i, i + 8);
    }
    for i in 0..16 {
        x[i] ^= x[16 + i];
    }
    for i in [16, 17, 20, 21, 24, 25, 28, 29] {
        x.swap(i, i + 2);
    }
    for i in 0..16 {
        x[16 + i] = x[16 + i].wrapping_add(x[i]);
        x[i] = x[i].rotate_left(11);
    }
    for i in [0, 1, 2, 3, 8, 9, 10, 11] {
        x.swap(i, i + 4);
    }
    for i in 0..16 {
        x[i] ^= x[16 + i];
    }
    for i in (16..32).step_by(2) {
        x.swap(i, i + 1);
    }
}

fn input(x: &mut [u32; 32], block: &[u8]) {
    for i in 0..8 {
        x[i] ^= u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
    }
}

/// CubeHash16/32-512 of `data`.
pub fn cubehash512(data: &[u8]) -> [u8; 64] {
    let mut x = IV512;
    let mut chunks = data.chunks_exact(32);
    for c in chunks.by_ref() {
        input(&mut x, c);
        (0..16).for_each(|_| round(&mut x));
    }
    let rest = chunks.remainder();
    let mut last = [0u8; 32];
    last[..rest.len()].copy_from_slice(rest);
    last[rest.len()] = 0x80;
    input(&mut x, &last);
    (0..16).for_each(|_| round(&mut x));
    x[31] ^= 1;
    (0..160).for_each(|_| round(&mut x));
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&x[i].to_le_bytes());
    }
    out
}

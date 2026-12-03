//! SIMD-512 (sphlib `sph_simd512`, the fourth stage of DigiByte Qubit), ported from
//! digibyte src/crypto/simd.cpp (small-footprint `compress_big`). The 256-point number
//! theoretic transform is computed directly (natural order, alpha = 41 mod 257); sphlib's FFT
//! gives the same values after its final reduction to -128..128.

const IV512: [u32; 32] = [
    0x0BA16B95, 0x72F999AD, 0x9FECC2AE, 0xBA3264FC, 0x5E894929, 0x8E9F30E5, 0x2F1DAA37, 0xF0F2C558, 0xAC506643, 0xA90635A5, 0xE25B878B,
    0xAAB7878F, 0x88817F7A, 0x0A02892B, 0x559A7550, 0x598F657E, 0x7EEF60A1, 0x6B70E3E8, 0x9C1714D1, 0xB958E2A8, 0xAB02675E, 0xED1C014F,
    0xCD8D65BB, 0xFDB7A257, 0x09254899, 0xD699C7BC, 0x9019B6DC, 0x2B9022E4, 0x8FA14956, 0x21BF9BD3, 0xB94D0943, 0x6FFDDC22,
];

/// alpha^(127*i) mod 257 (non-final blocks).
const YOFF_N: [u16; 256] = [
    1, 163, 98, 40, 95, 65, 58, 202, 30, 7, 113, 172, 23, 151, 198, 149, 129, 210, 49, 20, 176, 161, 29, 101, 15, 132, 185, 86, 140, 204, 99, 203,
    193, 105, 153, 10, 88, 209, 143, 179, 136, 66, 221, 43, 70, 102, 178, 230, 225, 181, 205, 5, 44, 233, 200, 218, 68, 33, 239, 150, 35, 51, 89,
    115, 241, 219, 231, 131, 22, 245, 100, 109, 34, 145, 248, 75, 146, 154, 173, 186, 249, 238, 244, 194, 11, 251, 50, 183, 17, 201, 124, 166, 73,
    77, 215, 93, 253, 119, 122, 97, 134, 254, 25, 220, 137, 229, 62, 83, 165, 167, 236, 175, 255, 188, 61, 177, 67, 127, 141, 110, 197, 243, 31,
    170, 211, 212, 118, 216, 256, 94, 159, 217, 162, 192, 199, 55, 227, 250, 144, 85, 234, 106, 59, 108, 128, 47, 208, 237, 81, 96, 228, 156, 242,
    125, 72, 171, 117, 53, 158, 54, 64, 152, 104, 247, 169, 48, 114, 78, 121, 191, 36, 214, 187, 155, 79, 27, 32, 76, 52, 252, 213, 24, 57, 39,
    189, 224, 18, 107, 222, 206, 168, 142, 16, 38, 26, 126, 235, 12, 157, 148, 223, 112, 9, 182, 111, 103, 84, 71, 8, 19, 13, 63, 246, 6, 207, 74,
    240, 56, 133, 91, 184, 180, 42, 164, 4, 138, 135, 160, 123, 3, 232, 37, 120, 28, 195, 174, 92, 90, 21, 82, 2, 69, 196, 80, 190, 130, 116,
    147, 60, 14, 226, 87, 46, 45, 139, 41,
];

/// beta^(255*i) + beta^(253*i) mod 257 (the final block).
const YOFF_F: [u16; 256] = [
    2, 203, 156, 47, 118, 214, 107, 106, 45, 93, 212, 20, 111, 73, 162, 251, 97, 215, 249, 53, 211, 19, 3, 89, 49, 207, 101, 67, 151, 130, 223,
    23, 189, 202, 178, 239, 253, 127, 204, 49, 76, 236, 82, 137, 232, 157, 65, 79, 96, 161, 176, 130, 161, 30, 47, 9, 189, 247, 61, 226, 248, 90,
    107, 64, 0, 88, 131, 243, 133, 59, 113, 115, 17, 236, 33, 213, 12, 191, 111, 19, 251, 61, 103, 208, 57, 35, 148, 248, 47, 116, 65, 119, 249,
    178, 143, 40, 189, 129, 8, 163, 204, 227, 230, 196, 205, 122, 151, 45, 187, 19, 227, 72, 247, 125, 111, 121, 140, 220, 6, 107, 77, 69, 10,
    101, 21, 65, 149, 171, 255, 54, 101, 210, 139, 43, 150, 151, 212, 164, 45, 237, 146, 184, 95, 6, 160, 42, 8, 204, 46, 238, 254, 168, 208, 50,
    156, 190, 106, 127, 34, 234, 68, 55, 79, 18, 4, 130, 53, 208, 181, 21, 175, 120, 25, 100, 192, 178, 161, 96, 81, 127, 96, 227, 210, 248, 68,
    10, 196, 31, 9, 167, 150, 193, 0, 169, 126, 14, 124, 198, 144, 142, 240, 21, 224, 44, 245, 66, 146, 238, 6, 196, 154, 49, 200, 222, 109, 9,
    210, 141, 192, 138, 8, 79, 114, 217, 68, 128, 249, 94, 53, 30, 27, 61, 52, 135, 106, 212, 70, 238, 30, 185, 10, 132, 146, 136, 117, 37, 251,
    150, 180, 188, 247, 156, 236, 192, 108, 86,
];

const WBP: [usize; 32] = [4, 6, 0, 2, 7, 5, 3, 1, 15, 11, 12, 8, 9, 13, 10, 14, 17, 18, 23, 20, 22, 21, 16, 19, 30, 24, 25, 31, 27, 29, 28, 26];
const PP8K: [usize; 11] = [1, 6, 2, 3, 5, 7, 4, 1, 6, 2, 3];

fn if_(x: u32, y: u32, z: u32) -> u32 {
    ((y ^ z) & x) ^ z
}
fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | ((x | y) & z)
}

/// One step on the 32-word state A[0..8] B[8..16] C[16..24] D[24..32].
fn step(st: &mut [u32; 32], w: &[u32], f: fn(u32, u32, u32) -> u32, r: u32, s: u32, ppb: usize) {
    let ta: [u32; 8] = core::array::from_fn(|n| st[n].rotate_left(r));
    for n in 0..8 {
        let tt = st[24 + n].wrapping_add(w[n]).wrapping_add(f(st[n], st[8 + n], st[16 + n]));
        st[n] = tt.rotate_left(s).wrapping_add(ta[ppb ^ n]);
        st[24 + n] = st[16 + n];
        st[16 + n] = st[8 + n];
        st[8 + n] = ta[n];
    }
}

fn round(st: &mut [u32; 32], w: &[u32; 64], isp: usize, p: [u32; 4]) {
    for k in 0..8 {
        let f: fn(u32, u32, u32) -> u32 = if k < 4 { if_ } else { maj };
        step(st, &w[8 * k..8 * k + 8], f, p[k % 4], p[(k + 1) % 4], PP8K[isp + k]);
    }
}

fn compress(h: &mut [u32; 32], x: &[u8; 128], last: bool) {
    // q[i] = NTT(x)[i] + yoff[i], reduced to -128..=128.
    let yoff = if last { &YOFF_F } else { &YOFF_N };
    let mut q = [0i32; 256];
    let mut alpha_pow = [0u32; 256];
    alpha_pow[0] = 1;
    for i in 1..256 {
        alpha_pow[i] = alpha_pow[i - 1] * 41 % 257;
    }
    for (i, qi) in q.iter_mut().enumerate() {
        let mut acc = yoff[i] as u32;
        for (j, &b) in x.iter().enumerate() {
            acc += b as u32 * alpha_pow[(i * j) % 256];
        }
        let r = (acc % 257) as i32;
        *qi = if r <= 128 { r } else { r - 257 };
    }
    let mut st: [u32; 32] = core::array::from_fn(|i| h[i] ^ u32::from_le_bytes(x[4 * i..4 * i + 4].try_into().unwrap()));
    let inner = |l: i32, hgh: i32, mm: i32| ((l.wrapping_mul(mm) as u32) & 0xFFFF).wrapping_add((hgh.wrapping_mul(mm) as u32) << 16);
    let wbread = |sb: usize, o1: isize, o2: isize, mm: i32| -> [u32; 64] {
        let mut w = [0u32; 64];
        for u in (0..64).step_by(8) {
            let v = (WBP[(u >> 3) + sb] << 4) as isize;
            for k in 0..8 {
                let i = v + 2 * k as isize;
                w[u + k] = inner(q[(i + o1) as usize], q[(i + o2) as usize], mm);
            }
        }
        w
    };
    round(&mut st, &wbread(0, 0, 1, 185), 0, [3, 23, 17, 27]);
    round(&mut st, &wbread(8, 0, 1, 185), 1, [28, 19, 22, 7]);
    round(&mut st, &wbread(16, -256, -128, 233), 2, [29, 9, 15, 5]);
    round(&mut st, &wbread(24, -383, -255, 233), 3, [4, 13, 10, 25]);
    step(&mut st, &h[0..8], if_, 4, 13, 5);
    step(&mut st, &h[8..16], if_, 13, 10, 7);
    step(&mut st, &h[16..24], if_, 10, 25, 4);
    step(&mut st, &h[24..32], if_, 25, 4, 1);
    *h = st;
}

/// SIMD-512 of `data`.
pub fn simd512(data: &[u8]) -> [u8; 64] {
    let mut h = IV512;
    let mut blocks = 0u64;
    let mut chunks = data.chunks_exact(128);
    for c in chunks.by_ref() {
        compress(&mut h, c.try_into().unwrap(), false);
        blocks += 1;
    }
    let rest = chunks.remainder();
    if !rest.is_empty() {
        let mut buf = [0u8; 128];
        buf[..rest.len()].copy_from_slice(rest);
        compress(&mut h, &buf, false);
    }
    let bits = (blocks << 10) + ((rest.len() as u64) << 3);
    let mut buf = [0u8; 128];
    buf[..8].copy_from_slice(&bits.to_le_bytes());
    compress(&mut h, &buf, true);
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_le_bytes());
    }
    out
}

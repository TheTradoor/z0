//! ECHO-512 (sphlib `sph_echo512`, the last stage of DigiByte Qubit), ported from
//! digibyte src/crypto/echo.cpp (32-bit, small-footprint code path).

use super::aes::round_nokey;

type Word = [u32; 4];

fn compress(v: &mut [Word; 8], buf: &[u8; 128], counter: [u32; 4]) {
    let mut w = [[0u32; 4]; 16];
    w[..8].copy_from_slice(v);
    for u in 0..8 {
        for k in 0..4 {
            w[8 + u][k] = u32::from_le_bytes(buf[16 * u + 4 * k..16 * u + 4 * k + 4].try_into().unwrap());
        }
    }
    let mut key = counter;
    for _ in 0..10 {
        // BIG.SubWords: two AES rounds per 128-bit word, the first keyed with the counter.
        for x in w.iter_mut() {
            let y = round_nokey(*x);
            let y = [y[0] ^ key[0], y[1] ^ key[1], y[2] ^ key[2], y[3] ^ key[3]];
            *x = round_nokey(y);
            let (k0, c0) = key[0].overflowing_add(1);
            key[0] = k0;
            if c0 {
                let (k1, c1) = key[1].overflowing_add(1);
                key[1] = k1;
                if c1 {
                    let (k2, c2) = key[2].overflowing_add(1);
                    key[2] = k2;
                    if c2 {
                        key[3] = key[3].wrapping_add(1);
                    }
                }
            }
        }
        // BIG.ShiftRows.
        let t = w[1];
        w[1] = w[5];
        w[5] = w[9];
        w[9] = w[13];
        w[13] = t;
        w.swap(2, 10);
        w.swap(6, 14);
        let t = w[15];
        w[15] = w[11];
        w[11] = w[7];
        w[7] = w[3];
        w[3] = t;
        // BIG.MixColumns.
        for col in 0..4 {
            let (ia, ib, ic, id) = (4 * col, 4 * col + 1, 4 * col + 2, 4 * col + 3);
            for n in 0..4 {
                let (a, b, c, d) = (w[ia][n], w[ib][n], w[ic][n], w[id][n]);
                let (ab, bc, cd) = (a ^ b, b ^ c, c ^ d);
                let x2 = |t: u32| (((t & 0x8080_8080) >> 7).wrapping_mul(27)) ^ ((t & 0x7F7F_7F7F) << 1);
                let (abx, bcx, cdx) = (x2(ab), x2(bc), x2(cd));
                w[ia][n] = abx ^ bc ^ d;
                w[ib][n] = bcx ^ a ^ cd;
                w[ic][n] = cdx ^ ab ^ d;
                w[id][n] = abx ^ bcx ^ cdx ^ ab ^ c;
            }
        }
    }
    // FINAL_BIG over flat 32-bit words.
    for u in 0..32 {
        let (i, k) = (u / 4, u % 4);
        let m = u32::from_le_bytes(buf[4 * u..4 * u + 4].try_into().unwrap());
        v[i][k] ^= m ^ w[i][k] ^ w[i + 8][k];
    }
}

/// ECHO-512 of `data`.
pub fn echo512(data: &[u8]) -> [u8; 64] {
    let mut v = [[512u32, 0, 0, 0]; 8];
    let mut counter = [0u32; 4];
    let add = |c: &mut [u32; 4], val: u32| {
        let (c0, carry) = c[0].overflowing_add(val);
        c[0] = c0;
        if carry {
            c[1] = c[1].wrapping_add(1);
        }
    };
    let mut chunks = data.chunks_exact(128);
    for c in chunks.by_ref() {
        add(&mut counter, 1024);
        compress(&mut v, c.try_into().unwrap(), counter);
    }
    let rest = chunks.remainder();
    let elen = (rest.len() as u32) << 3;
    add(&mut counter, elen);
    let total = counter;
    let mut key = if elen == 0 { [0; 4] } else { counter };
    let mut buf = [0u8; 128];
    buf[..rest.len()].copy_from_slice(rest);
    buf[rest.len()] = 0x80;
    if rest.len() + 1 > 110 {
        compress(&mut v, &buf, key);
        key = [0; 4];
        buf = [0; 128];
    }
    buf[110..112].copy_from_slice(&512u16.to_le_bytes());
    for k in 0..4 {
        buf[112 + 4 * k..116 + 4 * k].copy_from_slice(&total[k].to_le_bytes());
    }
    compress(&mut v, &buf, key);
    let mut out = [0u8; 64];
    for u in 0..16 {
        out[4 * u..4 * u + 4].copy_from_slice(&v[u / 4][u % 4].to_le_bytes());
    }
    out
}

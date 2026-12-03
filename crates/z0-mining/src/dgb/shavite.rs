//! SHAvite-3-512 (sphlib `sph_shavite512`, specification version; the third stage of
//! DigiByte Qubit), ported from digibyte src/crypto/shavite.cpp (small-footprint `c512`).

use super::aes::round_nokey;

const IV512: [u32; 16] = [
    0x72FCCDD8, 0x79CA4727, 0x128A077B, 0x40D55AEC, 0xD1901A06, 0x430AE307, 0xB29F5CD1, 0xDF07FBFC, 0x8E45D73D, 0x681AB538, 0xBDE86578,
    0xDD577E47, 0xE275EADE, 0x502D9FCD, 0xB9357178, 0x022A4B9A,
];

fn c512(h: &mut [u32; 16], msg: &[u8; 128], count: [u32; 4]) {
    let mut rk = [0u32; 448];
    for (i, w) in rk.iter_mut().take(32).enumerate() {
        *w = u32::from_le_bytes(msg[4 * i..4 * i + 4].try_into().unwrap());
    }
    let mut u = 32usize;
    loop {
        for _ in 0..4 {
            for half in 0..2 {
                let x = round_nokey([rk[u - 31], rk[u - 30], rk[u - 29], rk[u - 32]]);
                for k in 0..4 {
                    rk[u + k] = x[k] ^ rk[u - 4 + k];
                }
                match (half, u) {
                    (0, 32) => {
                        rk[32] ^= count[0];
                        rk[33] ^= count[1];
                        rk[34] ^= count[2];
                        rk[35] ^= !count[3];
                    }
                    (0, 440) => {
                        rk[440] ^= count[1];
                        rk[441] ^= count[0];
                        rk[442] ^= count[3];
                        rk[443] ^= !count[2];
                    }
                    (1, 164) => {
                        rk[164] ^= count[3];
                        rk[165] ^= count[2];
                        rk[166] ^= count[1];
                        rk[167] ^= !count[0];
                    }
                    (1, 316) => {
                        rk[316] ^= count[2];
                        rk[317] ^= count[3];
                        rk[318] ^= count[0];
                        rk[319] ^= !count[1];
                    }
                    _ => {}
                }
                u += 4;
            }
        }
        if u == 448 {
            break;
        }
        for _ in 0..8 {
            for k in 0..4 {
                rk[u + k] = rk[u - 32 + k] ^ rk[u - 7 + k];
            }
            u += 4;
        }
    }
    let mut p = *h;
    let mut u = 0usize;
    for _ in 0..14 {
        for (l, r) in [(0usize, 4usize), (8, 12)] {
            let mut x = [0u32; 4];
            for k in 0..4 {
                x[k] = p[r + k] ^ rk[u + k];
            }
            u += 4;
            for step in 0..4 {
                x = round_nokey(x);
                if step < 3 {
                    for k in 0..4 {
                        x[k] ^= rk[u + k];
                    }
                    u += 4;
                }
            }
            for k in 0..4 {
                p[l + k] ^= x[k];
            }
        }
        // WROT(p0, p4, p8, pC) etc.: (a, b, c, d) <- (d, a, b, c) per lane.
        for k in 0..4 {
            let (a, b, c, d) = (p[k], p[4 + k], p[8 + k], p[12 + k]);
            p[k] = d;
            p[4 + k] = a;
            p[8 + k] = b;
            p[12 + k] = c;
        }
    }
    for i in 0..16 {
        h[i] ^= p[i];
    }
}

/// SHAvite-3-512 of `data`.
pub fn shavite512(data: &[u8]) -> [u8; 64] {
    let mut h = IV512;
    let mut count = [0u32; 4];
    let mut chunks = data.chunks_exact(128);
    for c in chunks.by_ref() {
        // 128-bit bit counter, before compressing the block.
        let (c0, carry) = count[0].overflowing_add(1024);
        count[0] = c0;
        if carry {
            count[1] = count[1].wrapping_add(1);
        }
        c512(&mut h, c.try_into().unwrap(), count);
    }
    let rest = chunks.remainder();
    let ptr = rest.len();
    count[0] = count[0].wrapping_add((ptr as u32) << 3);
    let final_count = count;
    let mut buf = [0u8; 128];
    if ptr == 0 {
        buf[0] = 0x80;
        count = [0; 4];
    } else if ptr < 110 {
        buf[..ptr].copy_from_slice(rest);
        buf[ptr] = 0x80;
    } else {
        buf[..ptr].copy_from_slice(rest);
        buf[ptr] = 0x80;
        c512(&mut h, &buf, count);
        buf = [0; 128];
        count = [0; 4];
    }
    for (k, w) in final_count.iter().enumerate() {
        buf[110 + 4 * k..114 + 4 * k].copy_from_slice(&w.to_le_bytes());
    }
    buf[126] = (16u32 << 5) as u8;
    buf[127] = (16u32 >> 3) as u8;
    c512(&mut h, &buf, count);
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_le_bytes());
    }
    out
}

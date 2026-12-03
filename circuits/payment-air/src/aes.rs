//! Native AES-256 and AES-256-GCM (NIST SP 800-38D), split into the pieces the AIRs prove.
//! Tests check it against the `aes-gcm 0.11.1` crate (the one z0-crypto uses).

pub fn xtime(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
}

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    while b > 0 {
        if b & 1 == 1 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

pub fn sbox_table() -> [u8; 256] {
    let mut s = [0u8; 256];
    for x in 0..256usize {
        // multiplicative inverse (0 -> 0) then the affine map
        let inv = if x == 0 { 0 } else { (1..=255u8).find(|&y| gmul(x as u8, y) == 1).unwrap() };
        let mut b = inv;
        let mut r = inv;
        for _ in 0..4 {
            b = b.rotate_left(1);
            r ^= b;
        }
        s[x] = r ^ 0x63;
    }
    s
}

pub const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

/// 60 words of the AES-256 key schedule.
pub fn key_expansion(key: &[u8; 32], sb: &[u8; 256]) -> Vec<[u8; 4]> {
    let mut w: Vec<[u8; 4]> = (0..8).map(|i| key[4 * i..4 * i + 4].try_into().unwrap()).collect();
    for i in 8..60 {
        let mut t = w[i - 1];
        if i % 8 == 0 {
            t = [sb[t[1] as usize] ^ RCON[i / 8 - 1], sb[t[2] as usize], sb[t[3] as usize], sb[t[0] as usize]];
        } else if i % 8 == 4 {
            t = t.map(|b| sb[b as usize]);
        }
        let p = w[i - 8];
        w.push([p[0] ^ t[0], p[1] ^ t[1], p[2] ^ t[2], p[3] ^ t[3]]);
    }
    w
}

pub fn round_key(w: &[[u8; 4]], r: usize) -> [u8; 16] {
    let mut k = [0u8; 16];
    for c in 0..4 {
        k[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
    }
    k
}

/// ShiftRows source index: after ShiftRows, byte `4c + r` comes from `4((c + r) mod 4) + r`.
pub fn shift_src(k: usize) -> usize {
    let (c, r) = (k / 4, k % 4);
    4 * ((c + r) % 4) + r
}

/// The 15 states of one block: `states[0]` = input; row r of the AIR maps `states[r]` to
/// `states[r + 1]` (r = 0: AddRoundKey only; r = 14: no MixColumns).
pub fn encrypt_trace(w: &[[u8; 4]], input: &[u8; 16], sb: &[u8; 256]) -> Vec<[u8; 16]> {
    let mut st = *input;
    let mut out = vec![st];
    let rk0 = round_key(w, 0);
    for k in 0..16 {
        st[k] ^= rk0[k];
    }
    out.push(st);
    for r in 1..=14 {
        let s: Vec<u8> = st.iter().map(|&b| sb[b as usize]).collect();
        let sh: Vec<u8> = (0..16).map(|k| s[shift_src(k)]).collect();
        let mut nx = [0u8; 16];
        for c in 0..4 {
            for i in 0..4 {
                let a = |d: usize| sh[4 * c + (i + d) % 4];
                nx[4 * c + i] = if r == 14 { sh[4 * c + i] } else { xtime(a(0)) ^ xtime(a(1)) ^ a(1) ^ a(2) ^ a(3) };
            }
        }
        let rk = round_key(w, r);
        for k in 0..16 {
            nx[k] ^= rk[k];
        }
        st = nx;
        out.push(st);
    }
    out
}

pub fn encrypt(w: &[[u8; 4]], input: &[u8; 16], sb: &[u8; 256]) -> [u8; 16] {
    *encrypt_trace(w, input, sb).last().unwrap()
}

/// GF(2^128) multiplication in GCM bit order (coefficient i = bit 7 - i % 8 of byte i / 8).
pub fn gf_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let bit = |v: &[u8; 16], i: usize| (v[i / 8] >> (7 - i % 8)) & 1;
    let mut z = [0u8; 16];
    let mut v = *y;
    for i in 0..128 {
        if bit(x, i) == 1 {
            for k in 0..16 {
                z[k] ^= v[k];
            }
        }
        let lsb = v[15] & 1;
        for k in (1..16).rev() {
            v[k] = (v[k] >> 1) | (v[k - 1] << 7);
        }
        v[0] >>= 1;
        if lsb == 1 {
            v[0] ^= 0xe1;
        }
    }
    z
}

/// GHASH blocks of `aad || ct` (each zero-padded to 16) || lengths.
pub fn ghash_blocks(aad: &[u8], ct: &[u8]) -> Vec<[u8; 16]> {
    let mut blocks = vec![];
    for data in [aad, ct] {
        for ch in data.chunks(16) {
            let mut b = [0u8; 16];
            b[..ch.len()].copy_from_slice(ch);
            blocks.push(b);
        }
    }
    let mut l = [0u8; 16];
    l[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    l[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    blocks.push(l);
    blocks
}

pub fn counter_block(nonce: &[u8; 12], ctr: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..12].copy_from_slice(nonce);
    b[12..].copy_from_slice(&ctr.to_be_bytes());
    b
}

/// AES-256-GCM encryption: ciphertext || tag.
pub fn gcm_encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let sb = sbox_table();
    let w = key_expansion(key, &sb);
    let h = encrypt(&w, &[0u8; 16], &sb);
    let mut ct = vec![];
    for (i, ch) in pt.chunks(16).enumerate() {
        let ks = encrypt(&w, &counter_block(nonce, 2 + i as u32), &sb);
        ct.extend(ch.iter().zip(ks.iter()).map(|(a, b)| a ^ b));
    }
    let mut x = [0u8; 16];
    for b in ghash_blocks(aad, &ct) {
        for k in 0..16 {
            x[k] ^= b[k];
        }
        x = gf_mul(&x, &h);
    }
    let ej0 = encrypt(&w, &counter_block(nonce, 1), &sb);
    ct.extend((0..16).map(|k| ej0[k] ^ x[k]));
    ct
}

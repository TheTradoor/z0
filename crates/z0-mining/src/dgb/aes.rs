//! One keyless AES round (SubBytes, ShiftRows, MixColumns) on four little-endian column
//! words: sphlib's `AES_ROUND_NOKEY_LE`, used by SHAvite-3 and ECHO.

use std::sync::OnceLock;

fn sbox() -> &'static [u8; 256] {
    static S: OnceLock<[u8; 256]> = OnceLock::new();
    S.get_or_init(|| {
        let mul = |mut a: u8, mut b: u8| {
            let mut p = 0u8;
            while b != 0 {
                if b & 1 != 0 {
                    p ^= a;
                }
                let hi = a & 0x80;
                a <<= 1;
                if hi != 0 {
                    a ^= 0x1b;
                }
                b >>= 1;
            }
            p
        };
        let mut s = [0u8; 256];
        for (x, out) in s.iter_mut().enumerate() {
            // Multiplicative inverse (0 -> 0), then the affine map.
            let inv = if x == 0 { 0 } else { (1..=255u8).find(|&y| mul(x as u8, y) == 1).unwrap() };
            let mut r = inv;
            for k in 1..5 {
                r ^= inv.rotate_left(k);
            }
            *out = r ^ 0x63;
        }
        s
    })
}

fn xtime(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
}

/// AES round without AddRoundKey on the state `x` (column i = x[i], byte 0 = row 0).
pub fn round_nokey(x: [u32; 4]) -> [u32; 4] {
    let s = sbox();
    let b: [u8; 16] = core::array::from_fn(|k| s[(x[k / 4] >> (8 * (k % 4))) as u8 as usize]);
    // ShiftRows: row r of column c comes from column c + r.
    let sh: [u8; 16] = core::array::from_fn(|k| {
        let (c, r) = (k / 4, k % 4);
        b[((c + r) % 4) * 4 + r]
    });
    let mut out = [0u32; 4];
    for c in 0..4 {
        let a = &sh[4 * c..4 * c + 4];
        let col = [
            xtime(a[0]) ^ (xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3],
            a[0] ^ xtime(a[1]) ^ (xtime(a[2]) ^ a[2]) ^ a[3],
            a[0] ^ a[1] ^ xtime(a[2]) ^ (xtime(a[3]) ^ a[3]),
            (xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ xtime(a[3]),
        ];
        out[c] = u32::from_le_bytes(col);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn sbox_and_round_known_values() {
        let s = super::sbox();
        assert_eq!((s[0x00], s[0x01], s[0x53], s[0xff]), (0x63, 0x7c, 0xed, 0x16));
        // FIPS-197 appendix B, round 1: the state after SubBytes/ShiftRows/MixColumns of
        // 193de3bea0f4e22b9ac68d2ae9f84808 is 046681e5e0cb199a48f8d37a2806264c.
        let input = hex::decode("193de3bea0f4e22b9ac68d2ae9f84808").unwrap();
        let x: [u32; 4] = core::array::from_fn(|i| u32::from_le_bytes(input[4 * i..4 * i + 4].try_into().unwrap()));
        let y = super::round_nokey(x);
        let out: Vec<u8> = y.iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(hex::encode(out), "046681e5e0cb199a48f8d37a2806264c");
    }
}

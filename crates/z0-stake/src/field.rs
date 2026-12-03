//! Arithmetic modulo p = 2^255 - 19 for the equivocation tag only.
//!
//! Elements are kept canonical (< p) in four little-endian u64 limbs. The code
//! is straightforward schoolbook arithmetic, chosen for auditability and for a
//! later 32-bit guest, not for speed. It is NOT constant time: the stake secret
//! passes through `mul` once per attestation on the prover's own machine. See
//! the crate documentation for the review item.

/// p = 2^255 - 19, little-endian limbs.
const P: [u64; 4] = [
    0xffff_ffff_ffff_ffed,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
];
/// p - 2, the Fermat inversion exponent.
const P_MINUS_2: [u64; 4] = [
    0xffff_ffff_ffff_ffeb,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
];
const LOW_255: u64 = 0x7fff_ffff_ffff_ffff;

/// Canonical field element. No Debug: elements may be secret.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Fe([u64; 4]);

impl Fe {
    pub(crate) const ZERO: Self = Self([0; 4]);

    /// Canonical 32-byte big-endian decoding. Values >= p are refused.
    pub(crate) fn from_canonical_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = 32 - 8 * (i + 1);
            *limb = u64::from_be_bytes(bytes[start..start + 8].try_into().ok()?);
        }
        if geq_p(&limbs) {
            None
        } else {
            Some(Self(limbs))
        }
    }

    /// 32-byte big-endian encoding of the canonical value.
    pub(crate) fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            let start = 32 - 8 * (i + 1);
            out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    /// Reduce a 512-bit big-endian value (a SHA3-512 output) modulo p.
    /// The statistical distance from uniform is below 2^-256.
    pub(crate) fn from_wide(bytes: &[u8; 64]) -> Self {
        let mut limbs = [0u64; 8];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = 64 - 8 * (i + 1);
            let mut word = [0u8; 8];
            word.copy_from_slice(&bytes[start..start + 8]);
            *limb = u64::from_be_bytes(word);
        }
        reduce512(&limbs)
    }

    pub(crate) fn is_zero(self) -> bool {
        self.0 == [0; 4]
    }

    pub(crate) fn add(self, other: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, limb) in out.iter_mut().enumerate() {
            let value = self.0[i] as u128 + other.0[i] as u128 + carry;
            *limb = value as u64;
            carry = value >> 64;
        }
        // a + b < 2p < 2^256, so no carry leaves the top limb.
        debug_assert_eq!(carry, 0);
        Self(conditional_sub_p(out))
    }

    pub(crate) fn sub(self, other: Self) -> Self {
        let (difference, borrow) = sub_limbs(&self.0, &other.0);
        if borrow {
            // a - b + p, computed modulo 2^256.
            let mut out = [0u64; 4];
            let mut carry = 0u128;
            for (i, limb) in out.iter_mut().enumerate() {
                let value = difference[i] as u128 + P[i] as u128 + carry;
                *limb = value as u64;
                carry = value >> 64;
            }
            Self(out)
        } else {
            Self(difference)
        }
    }

    pub(crate) fn mul(self, other: Self) -> Self {
        let mut wide = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let value =
                    wide[i + j] as u128 + (self.0[i] as u128) * (other.0[j] as u128) + carry;
                wide[i + j] = value as u64;
                carry = value >> 64;
            }
            wide[i + 4] = carry as u64;
        }
        reduce512(&wide)
    }

    /// Multiplicative inverse. Zero has none.
    pub(crate) fn invert(self) -> Option<Self> {
        if self.is_zero() {
            return None;
        }
        let mut result = Self([1, 0, 0, 0]);
        for limb in P_MINUS_2.iter().rev() {
            for bit in (0..64).rev() {
                result = result.mul(result);
                if (limb >> bit) & 1 == 1 {
                    result = result.mul(self);
                }
            }
        }
        Some(result)
    }
}

fn geq_p(limbs: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if limbs[i] != P[i] {
            return limbs[i] > P[i];
        }
    }
    true
}

fn sub_limbs(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (first, under_first) = a[i].overflowing_sub(b[i]);
        let (second, under_second) = first.overflowing_sub(u64::from(borrow));
        out[i] = second;
        borrow = under_first || under_second;
    }
    (out, borrow)
}

/// Input < 2p. Output canonical.
fn conditional_sub_p(limbs: [u64; 4]) -> [u64; 4] {
    if geq_p(&limbs) {
        sub_limbs(&limbs, &P).0
    } else {
        limbs
    }
}

/// Reduce lo + 2^256 * hi, using 2^256 = 38 and 2^255 = 19 (mod p).
fn reduce512(wide: &[u64; 8]) -> Fe {
    // Step 1: lo + 38 * hi < 2^256 + 38 * 2^256, held in four limbs plus a small top.
    let mut limbs = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let value = wide[i] as u128 + (wide[i + 4] as u128) * 38 + carry;
        limbs[i] = value as u64;
        carry = value >> 64;
    }
    let mut top = carry as u64; // < 39
    // Step 2: fold everything at and above bit 255 back with factor 19, twice.
    for _ in 0..2 {
        let high = (top << 1) | (limbs[3] >> 63);
        limbs[3] &= LOW_255;
        let mut carry = high as u128 * 19;
        for limb in limbs.iter_mut() {
            let value = *limb as u128 + carry;
            *limb = value as u64;
            carry = value >> 64;
        }
        top = carry as u64;
    }
    // Now the value is below 2^255 + 19 * 2 < 2p, and top is zero.
    debug_assert_eq!(top, 0);
    Fe(conditional_sub_p(limbs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fe(hex: &str) -> Fe {
        let mut bytes = [0u8; 32];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        Fe::from_canonical_bytes(&bytes).unwrap()
    }

    fn hex(value: Fe) -> String {
        value.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    // Reference values computed with Python big integers:
    //   p = 2**255 - 19; b = 2**255 - 32 (= -13 mod p); a*b % p, (a+b) % p, (a-b) % p, pow(a, p-2, p)
    const A: &str = "1f4e2c9a8b7d6e5f40312a1b0c9d8e7f6a5b4c3d2e1f00112233445566778899";
    const B: &str = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0";
    const A_TIMES_B: &str = "6907bc26eaa16529bd80dca05bffc387995d20e4a86cff21436587a9cbee0fef";
    const A_PLUS_B: &str = "1f4e2c9a8b7d6e5f40312a1b0c9d8e7f6a5b4c3d2e1f0011223344556677888c";
    const A_MINUS_B: &str = "1f4e2c9a8b7d6e5f40312a1b0c9d8e7f6a5b4c3d2e1f001122334455667788a6";
    const A_INVERSE: &str = "700ee87f71ebea0f97d8992812707b356ca78eb0ce29e914a593b2e648824c04";

    #[test]
    fn canonical_decoding_refuses_p_and_above() {
        let p = Fe(P).to_bytes();
        assert!(Fe::from_canonical_bytes(&p).is_none());
        assert!(Fe::from_canonical_bytes(&[0xff; 32]).is_none());
        let mut p_minus_1 = p;
        p_minus_1[31] -= 1;
        assert!(Fe::from_canonical_bytes(&p_minus_1).is_some());
    }

    #[test]
    fn arithmetic_matches_reference_values() {
        let (a, b) = (fe(A), fe(B));
        assert_eq!(hex(a.add(b)), A_PLUS_B);
        assert_eq!(hex(a.sub(b)), A_MINUS_B);
        assert_eq!(hex(a.mul(b)), A_TIMES_B);
        assert_eq!(hex(a.invert().unwrap()), A_INVERSE);
    }

    #[test]
    fn field_laws_hold_on_derived_values() {
        let mut seed = [7u8; 64];
        for round in 0..64u8 {
            seed[0] = round;
            let x = Fe::from_wide(&seed);
            seed[1] = round.wrapping_mul(3);
            let y = Fe::from_wide(&seed);
            assert!(x.sub(y).add(y) == x);
            assert!(x.mul(y) == y.mul(x));
            if let Some(inverse) = x.invert() {
                assert!(x.mul(inverse) == Fe([1, 0, 0, 0]));
            }
            let z = x.sub(x);
            assert!(z.is_zero());
        }
        assert!(Fe::ZERO.invert().is_none());
    }

    #[test]
    fn wide_reduction_of_extremes() {
        // 2^512 - 1 mod p, from Python: (2**512 - 1) % (2**255 - 19).
        let all = Fe::from_wide(&[0xff; 64]);
        assert_eq!(hex(all), WIDE_ALL_ONES);
        assert!(Fe::from_wide(&[0; 64]).is_zero());
    }
    const WIDE_ALL_ONES: &str = "00000000000000000000000000000000000000000000000000000000000005a3";
}

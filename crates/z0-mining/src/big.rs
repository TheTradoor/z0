//! Exact 320-bit unsigned arithmetic for targets and cumulative work (little-endian u64 limbs).
//! 256-bit targets, the 257-bit value T+1, the at most 273-bit ASERT product and the at most
//! 319-bit cumulative work sum all fit. Every operation that could exceed 320 bits is checked.

use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct U320([u64; 5]);

impl U320 {
    pub const ZERO: Self = Self([0; 5]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// From little-endian limbs (the inverse of `limbs`).
    pub const fn from_limbs(limbs: [u64; 5]) -> Self {
        Self(limbs)
    }

    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0, 0])
    }

    /// 2^n for n < 320.
    pub fn pow2(n: u32) -> Self {
        assert!(n < 320);
        let mut limbs = [0u64; 5];
        limbs[(n / 64) as usize] = 1u64 << (n % 64);
        Self(limbs)
    }

    /// Exact 32-byte little-endian contents (the child target representation).
    pub fn from_le_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 5];
        for (i, limb) in limbs.iter_mut().take(4).enumerate() {
            *limb = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
        }
        Self(limbs)
    }

    /// 32-byte little-endian contents, or None if the value needs more than 256 bits.
    pub fn to_le_bytes(&self) -> Option<[u8; 32]> {
        if self.0[4] != 0 {
            return None;
        }
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        Some(out)
    }

    /// Parse big-endian hex of at most 80 digits (test vectors and display).
    pub fn from_be_hex(hex: &str) -> Option<Self> {
        if hex.is_empty() || hex.len() > 80 {
            return None;
        }
        let mut v = Self::ZERO;
        for c in hex.chars() {
            let d = c.to_digit(16)? as u64;
            v = v.checked_shl(4)?.checked_add(Self::from_u64(d))?;
        }
        Some(v)
    }

    pub fn limbs(&self) -> [u64; 5] {
        self.0
    }

    /// 32-byte big-endian contents, or None above 256 bits.
    pub fn to_be_bytes(&self) -> Option<[u8; 32]> {
        let mut b = self.to_le_bytes()?;
        b.reverse();
        Some(b)
    }

    pub fn to_be_hex(&self) -> String {
        self.0.iter().rev().map(|l| format!("{l:016x}")).collect::<String>()
    }

    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&l| l == 0)
    }

    pub fn bits(&self) -> u32 {
        for i in (0..5).rev() {
            if self.0[i] != 0 {
                return i as u32 * 64 + 64 - self.0[i].leading_zeros();
            }
        }
        0
    }

    pub fn checked_add(self, other: Self) -> Option<Self> {
        let mut out = [0u64; 5];
        let mut carry = 0u64;
        for (i, slot) in out.iter_mut().enumerate() {
            let (s1, c1) = self.0[i].overflowing_add(other.0[i]);
            let (s2, c2) = s1.overflowing_add(carry);
            *slot = s2;
            carry = (c1 as u64) + (c2 as u64);
        }
        (carry == 0).then_some(Self(out))
    }

    pub fn checked_sub(self, other: Self) -> Option<Self> {
        if self < other {
            return None;
        }
        let mut out = [0u64; 5];
        let mut borrow = 0u64;
        for (i, slot) in out.iter_mut().enumerate() {
            let (d1, b1) = self.0[i].overflowing_sub(other.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            *slot = d2;
            borrow = (b1 as u64) + (b2 as u64);
        }
        Some(Self(out))
    }

    pub fn checked_mul_u64(self, m: u64) -> Option<Self> {
        let mut out = [0u64; 5];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let p = self.0[i] as u128 * m as u128 + carry;
            *slot = p as u64;
            carry = p >> 64;
        }
        (carry == 0).then_some(Self(out))
    }

    /// Left shift; None if any set bit would leave the 320-bit range.
    pub fn checked_shl(self, n: u32) -> Option<Self> {
        if self.is_zero() {
            return Some(self);
        }
        if self.bits() + n > 320 {
            return None;
        }
        let (words, bits) = ((n / 64) as usize, n % 64);
        let mut out = [0u64; 5];
        for i in (words..5).rev() {
            let src = i - words;
            out[i] = self.0[src] << bits;
            if bits != 0 && src > 0 {
                out[i] |= self.0[src - 1] >> (64 - bits);
            }
        }
        Some(Self(out))
    }

    pub fn shr_floor(self, n: u32) -> Self {
        if n >= 320 {
            return Self::ZERO;
        }
        let (words, bits) = ((n / 64) as usize, n % 64);
        let mut out = [0u64; 5];
        for (i, slot) in out.iter_mut().enumerate().take(5 - words) {
            let src = i + words;
            *slot = self.0[src] >> bits;
            if bits != 0 && src + 1 < 5 {
                *slot |= self.0[src + 1] << (64 - bits);
            }
        }
        Self(out)
    }

    /// Floor division; `divisor` must be nonzero.
    pub fn div_floor(self, divisor: Self) -> Self {
        assert!(!divisor.is_zero(), "division by zero");
        let mut quotient = Self::ZERO;
        let mut remainder = Self::ZERO;
        for bit in (0..self.bits()).rev() {
            remainder = remainder.checked_shl(1).expect("remainder < divisor < 2^320");
            if (self.0[(bit / 64) as usize] >> (bit % 64)) & 1 == 1 {
                remainder.0[0] |= 1;
            }
            if remainder >= divisor {
                remainder = remainder.checked_sub(divisor).unwrap();
                quotient.0[(bit / 64) as usize] |= 1u64 << (bit % 64);
            }
        }
        quotient
    }
}

impl Ord for U320 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..5).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                o => return o,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U320 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl z0_ledger::snap::Snap for U320 {
    fn put(&self, out: &mut Vec<u8>) {
        for v in &self.0 {
            z0_ledger::snap::Snap::put(v, out);
        }
    }
    fn take(r: &mut z0_ledger::snap::Reader<'_>) -> Option<Self> {
        let mut a = [0u64; 5];
        for v in a.iter_mut() {
            *v = z0_ledger::snap::Snap::take(r)?;
        }
        Some(Self(a))
    }
}


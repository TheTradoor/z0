//! Native ML-DSA-87 verification split for relation v2 with the **d2 key binding**.
//!
//! FIPS 204 `ML-DSA.Verify` needs, from the public key, only `A^ = ExpandA(rho)` (NTT domain),
//! `t^1' = NTT(t1 * 2^d)` and `tr = H(pk, 64)`; this is exactly what `ml-dsa 0.1.1` precomputes
//! in `VerifyingKey`. Under d2 the owner computes these once at key creation ([`D2Key::from_pk`])
//! and the note's owner binding commits to them ([`D2Key::binding`]); the payment circuit then
//! verifies the signature against the committed values and never runs ExpandA (280 Keccak-f
//! permutations), never hashes the 2,592-byte key (37 + 20 permutations) and skips the 8 NTTs of
//! `t1 * 2^d`.
//!
//! [`verify_d2`] is the exact computation the ML-DSA AIRs will prove (the differential reference);
//! tests check it against `z0_crypto::verify_authorization` (ml-dsa 0.1.1) on real keys,
//! signatures and refusals.

use openvm_stark_backend::{
    p3_field::{PrimeCharacteristicRing, PrimeField32},
    p3_symmetric::Permutation,
};
use openvm_stark_sdk::p3_baby_bear::{default_babybear_poseidon2_24, BabyBear};
use sha3::{Digest, Sha3_512};
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

pub const Q: u64 = 8_380_417;
pub const N: usize = 256;
pub const K: usize = 8;
pub const L: usize = 7;
pub const D: u32 = 13;
pub const TAU: usize = 60;
pub const GAMMA1: i64 = 1 << 19;
pub const GAMMA2: u64 = (Q - 1) / 32;
pub const BETA: i64 = 120;
pub const OMEGA: usize = 75;
pub const PK_BYTES: usize = 2592;
pub const SIG_BYTES: usize = 4627;
pub const CTILDE_BYTES: usize = 64;

pub type Poly = [u64; N];

fn zetas() -> [u64; N] {
    let mut z = [0u64; N];
    for (k, zk) in z.iter_mut().enumerate() {
        let e = (k as u8).reverse_bits() as u64;
        let (mut acc, mut b, mut e) = (1u64, 1753u64, e);
        while e > 0 {
            if e & 1 == 1 {
                acc = acc * b % Q;
            }
            b = b * b % Q;
            e >>= 1;
        }
        *zk = acc;
    }
    z
}

/// FIPS 204 Algorithm 41.
pub fn ntt(w: &mut Poly) {
    let z = zetas();
    let (mut m, mut len) = (0usize, 128usize);
    while len >= 1 {
        let mut start = 0;
        while start < N {
            m += 1;
            for j in start..start + len {
                let t = z[m] * w[j + len] % Q;
                w[j + len] = (w[j] + Q - t) % Q;
                w[j] = (w[j] + t) % Q;
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

/// FIPS 204 Algorithm 42.
pub fn ntt_inverse(w: &mut Poly) {
    let z = zetas();
    let (mut m, mut len) = (N, 1usize);
    while len < N {
        let mut start = 0;
        while start < N {
            m -= 1;
            let zm = (Q - z[m]) % Q;
            for j in start..start + len {
                let t = w[j];
                w[j] = (t + w[j + len]) % Q;
                w[j + len] = (t + Q - w[j + len]) % Q * zm % Q;
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in w.iter_mut() {
        *c = *c * 8_347_681 % Q;
    }
}

fn bit_unpack(bytes: &[u8], bits: usize, count: usize) -> Vec<u64> {
    (0..count)
        .map(|i| {
            let mut v = 0u64;
            for b in 0..bits {
                let pos = i * bits + b;
                v |= (((bytes[pos / 8] >> (pos % 8)) & 1) as u64) << b;
            }
            v
        })
        .collect()
}

fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().read(out);
}

/// FIPS 204 Algorithm 30 / 32: `A^[r][s] = RejNTTPoly(rho || s || r)`.
pub fn expand_a(rho: &[u8; 32]) -> Vec<Vec<Poly>> {
    (0..K)
        .map(|r| {
            (0..L)
                .map(|s| {
                    let mut h = Shake128::default();
                    h.update(rho);
                    h.update(&[s as u8, r as u8]);
                    let mut xof = h.finalize_xof();
                    let mut a = [0u64; N];
                    let mut j = 0;
                    let mut b = [0u8; 3];
                    while j < N {
                        xof.read(&mut b);
                        let v = b[0] as u64 | (b[1] as u64) << 8 | ((b[2] & 0x7f) as u64) << 16;
                        if v < Q {
                            a[j] = v;
                            j += 1;
                        }
                    }
                    a
                })
                .collect()
        })
        .collect()
}

/// FIPS 204 Algorithm 29.
pub fn sample_in_ball(ctilde: &[u8]) -> Poly {
    let mut h = Shake256::default();
    h.update(ctilde);
    let mut xof = h.finalize_xof();
    let mut s = [0u8; 8];
    xof.read(&mut s);
    let signs = u64::from_le_bytes(s);
    let mut c = [0u64; N];
    for i in N - TAU..N {
        let mut j = [0u8; 1];
        loop {
            xof.read(&mut j);
            if (j[0] as usize) <= i {
                break;
            }
        }
        let j = j[0] as usize;
        c[i] = c[j];
        c[j] = if (signs >> (i + TAU - N)) & 1 == 1 { Q - 1 } else { 1 };
    }
    c
}

/// Values the d2 binding commits to (computed once by the key owner).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct D2Key {
    /// `A^` in NTT domain, `K x L` polynomials, coefficients in `[0, q)`.
    pub a_hat: Vec<Vec<Poly>>,
    /// `NTT(t1 * 2^d)`, `K` polynomials.
    pub t1_2d_hat: Vec<Poly>,
    /// `tr = H(pk, 64)`.
    pub tr: [u8; 64],
}

pub const D2_BINDING_DOMAIN: &[u8] = b"z0.relation-v2.owner-key-binding.d2.v1";
pub const D2_TAG_A: u32 = 1;
pub const D2_TAG_T: u32 = 2;

/// Poseidon2-BabyBear-24 sponge commitment: rate 8, capacity 16, `state[8] = tag`,
/// `state[9] = length` before absorbing (fixed-length inputs, multiple of 8), 16-element output
/// (two squeezes of 8), encoded as 64 bytes (u32 little-endian per element).
pub fn poseidon2_commit(tag: u32, input: &[u64]) -> [u8; 64] {
    assert_eq!(input.len() % 8, 0);
    let perm = default_babybear_poseidon2_24();
    let mut st = [BabyBear::ZERO; 24];
    st[8] = BabyBear::from_u32(tag);
    st[9] = BabyBear::from_u32(input.len() as u32);
    for chunk in input.chunks(8) {
        for (i, &v) in chunk.iter().enumerate() {
            st[i] += BabyBear::from_u64(v);
        }
        perm.permute_mut(&mut st);
    }
    let mut out = [0u8; 64];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&st[i].as_canonical_u32().to_le_bytes());
    }
    perm.permute_mut(&mut st);
    for i in 0..8 {
        out[32 + 4 * i..36 + 4 * i].copy_from_slice(&st[i].as_canonical_u32().to_le_bytes());
    }
    out
}

impl D2Key {
    /// Owner-side computation from the encoded ML-DSA-87 public key (pkDecode + ExpandA +
    /// NTT(t1 * 2^d) + tr). Any 2,592 bytes decode, as in FIPS 204.
    pub fn from_pk(pk: &[u8]) -> Self {
        assert_eq!(pk.len(), PK_BYTES);
        let rho: [u8; 32] = pk[..32].try_into().unwrap();
        let t1 = bit_unpack(&pk[32..], 10, K * N);
        let t1_2d_hat = (0..K)
            .map(|r| {
                let mut p = [0u64; N];
                for i in 0..N {
                    p[i] = (t1[r * N + i] << D) % Q;
                }
                ntt(&mut p);
                p
            })
            .collect();
        let mut tr = [0u8; 64];
        shake256(&[pk], &mut tr);
        Self { a_hat: expand_a(&rho), t1_2d_hat, tr }
    }

    pub fn commit_a(&self) -> [u8; 64] {
        let v: Vec<u64> = self.a_hat.iter().flatten().flat_map(|p| p.iter().copied()).collect();
        poseidon2_commit(D2_TAG_A, &v)
    }

    pub fn commit_t(&self) -> [u8; 64] {
        let v: Vec<u64> = self.t1_2d_hat.iter().flat_map(|p| p.iter().copied()).collect();
        poseidon2_commit(D2_TAG_T, &v)
    }

    /// d2 owner key binding: `hash_fields(D2_BINDING_DOMAIN, [tr, C_A, C_T])` with SHA3-512
    /// (4 Keccak-f permutations in-circuit instead of 37 for `SHA3-512(pk)`).
    pub fn binding(&self) -> [u8; 64] {
        binding_from_parts(&self.tr, &self.commit_a(), &self.commit_t())
    }
}

pub fn binding_from_parts(tr: &[u8; 64], ca: &[u8; 64], ct: &[u8; 64]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    for f in [D2_BINDING_DOMAIN, tr, ca, ct] {
        Digest::update(&mut h, (f.len() as u32).to_be_bytes());
        Digest::update(&mut h, f);
    }
    h.finalize().into()
}

fn use_hint(h: bool, r: u64) -> u64 {
    let alpha = 2 * GAMMA2;
    let mut r0 = (r % alpha) as i64;
    if r0 > (alpha / 2) as i64 {
        r0 -= alpha as i64;
    }
    let (r1, r0) = if (r as i64 - r0) as u64 == Q - 1 {
        (0i64, r0 - 1)
    } else {
        ((r as i64 - r0) / alpha as i64, r0)
    };
    let m = ((Q - 1) / alpha) as i64; // 16
    if h && r0 > 0 {
        (r1 + 1).rem_euclid(m) as u64
    } else if h {
        (r1 - 1).rem_euclid(m) as u64
    } else {
        r1 as u64
    }
}

/// FIPS 204 Algorithm 21 (HintBitUnpack); `None` = malformed (refused).
fn hint_unpack(y: &[u8]) -> Option<Vec<[bool; N]>> {
    let mut h = vec![[false; N]; K];
    let mut index = 0usize;
    for (i, hi) in h.iter_mut().enumerate() {
        let end = y[OMEGA + i] as usize;
        if end < index || end > OMEGA {
            return None;
        }
        let first = index;
        while index < end {
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            hi[y[index] as usize] = true;
            index += 1;
        }
    }
    if y[index..OMEGA].iter().any(|&b| b != 0) {
        return None;
    }
    Some(h)
}

/// ML-DSA-87 `Verify` (FIPS 204 Algorithm 3/8, pure mode with context string `ctx`) using only
/// the d2 values. This is the computation the v2 ML-DSA AIRs prove.
pub fn verify_d2(key: &D2Key, ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SIG_BYTES || ctx.len() > 255 {
        return false;
    }
    let ctilde = &sig[..CTILDE_BYTES];
    let zraw = bit_unpack(&sig[CTILDE_BYTES..CTILDE_BYTES + L * 640], 20, L * N);
    let Some(h) = hint_unpack(&sig[CTILDE_BYTES + L * 640..]) else {
        return false;
    };
    // z = gamma1 - raw, ||z||inf < gamma1 - beta
    let z: Vec<i64> = zraw.iter().map(|&v| GAMMA1 - v as i64).collect();
    if z.iter().any(|&c| c.abs() >= GAMMA1 - BETA) {
        return false;
    }
    let mut mu = [0u8; 64];
    shake256(&[&key.tr, &[0u8, ctx.len() as u8], ctx, msg], &mut mu);
    let mut c_hat = sample_in_ball(ctilde);
    ntt(&mut c_hat);
    let z_hat: Vec<Poly> = (0..L)
        .map(|s| {
            let mut p = [0u64; N];
            for i in 0..N {
                p[i] = z[s * N + i].rem_euclid(Q as i64) as u64;
            }
            ntt(&mut p);
            p
        })
        .collect();
    let mut w1_enc = Vec::with_capacity(K * 128);
    for r in 0..K {
        let mut w = [0u64; N];
        for i in 0..N {
            let mut acc = 0u64;
            for s in 0..L {
                acc = (acc + key.a_hat[r][s][i] * z_hat[s][i]) % Q;
            }
            w[i] = (acc + Q - c_hat[i] * key.t1_2d_hat[r][i] % Q) % Q;
        }
        ntt_inverse(&mut w);
        let w1: Vec<u64> = (0..N).map(|i| use_hint(h[r][i], w[i])).collect();
        for i in 0..N / 2 {
            w1_enc.push((w1[2 * i] | w1[2 * i + 1] << 4) as u8);
        }
    }
    let mut ct2 = [0u8; CTILDE_BYTES];
    shake256(&[&mu, &w1_enc], &mut ct2);
    ct2[..] == ctilde[..]
}

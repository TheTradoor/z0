//! Native ML-KEM-1024 deterministic encapsulation (FIPS 203 Alg. 17 `ML-KEM.Encaps_internal` +
//! Alg. 14 `K-PKE.Encrypt`), split into the pieces the AIRs prove. Tests check it against
//! `ml-kem 0.3.3` `encapsulate_deterministic` (the implementation z0-crypto uses).

use sha3::{Digest, Sha3_256, Sha3_512};
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

use crate::ntt::{apply, kem_intt, kem_ntt, Q_KEM};

pub const KK: usize = 4;
pub const DU: usize = 11;
pub const DV: usize = 5;
pub const EK_BYTES: usize = 1568;
pub const CT_BYTES: usize = 1568;
/// SHAKE128 output blocks per SampleNTT stream (672 bytes, 224 candidate pairs; fewer than 256
/// accepted coefficients has probability far below 2^-100).
pub const SAMPLE_BLOCKS: usize = 4;
const Q: u64 = Q_KEM;

pub type P = Vec<u64>;

/// FIPS 203 Alg. 7 on a fixed-length stream: returns coefficients and, per candidate pair, the
/// accept flags actually used.
pub fn sample_ntt_stream(stream: &[u8]) -> Option<P> {
    let mut a = Vec::with_capacity(256);
    for ch in stream.chunks_exact(3) {
        let d1 = ch[0] as u64 + 256 * (ch[1] as u64 & 15);
        let d2 = (ch[1] as u64 >> 4) + 16 * ch[2] as u64;
        if d1 < Q && a.len() < 256 {
            a.push(d1);
        }
        if d2 < Q && a.len() < 256 {
            a.push(d2);
        }
    }
    (a.len() == 256).then_some(a)
}

pub fn xof_stream(rho: &[u8], j: u8, i: u8) -> Vec<u8> {
    let mut h = Shake128::default();
    h.update(rho);
    h.update(&[j, i]);
    let mut out = vec![0u8; SAMPLE_BLOCKS * 168];
    h.finalize_xof().read(&mut out);
    out
}

pub fn prf(r: &[u8], n: u8) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(r);
    h.update(&[n]);
    let mut out = vec![0u8; 128];
    h.finalize_xof().read(&mut out);
    out
}

/// FIPS 203 Alg. 8, eta = 2.
pub fn cbd2(b: &[u8]) -> P {
    (0..256)
        .map(|i| {
            let byte = b[i / 2] >> (4 * (i % 2));
            let x = (byte & 1) + ((byte >> 1) & 1);
            let y = ((byte >> 2) & 1) + ((byte >> 3) & 1);
            (x as u64 + Q - y as u64) % Q
        })
        .collect()
}

pub fn gamma(i: usize) -> u64 {
    let e = 2 * (((i as u8).reverse_bits() >> 1) as u64) + 1;
    (0..e).fold(1u64, |g, _| g * 17 % Q)
}

/// MultiplyNTTs (FIPS 203 Alg. 11).
pub fn basemul(a: &[u64], b: &[u64]) -> P {
    let mut c = vec![0u64; 256];
    for i in 0..128 {
        let (a0, a1, b0, b1) = (a[2 * i], a[2 * i + 1], b[2 * i], b[2 * i + 1]);
        c[2 * i] = (a0 * b0 + a1 * b1 % Q * gamma(i)) % Q;
        c[2 * i + 1] = (a0 * b1 + a1 * b0) % Q;
    }
    c
}

pub fn compress(x: u64, d: usize) -> u64 {
    ((x << (d + 1)) + Q) / (2 * Q) % (1 << d)
}

fn byte_encode(v: &[u64], d: usize) -> Vec<u8> {
    let mut out = vec![0u8; v.len() * d / 8];
    for (i, &x) in v.iter().enumerate() {
        for b in 0..d {
            if (x >> b) & 1 == 1 {
                let pos = i * d + b;
                out[pos / 8] |= 1 << (pos % 8);
            }
        }
    }
    out
}

/// All intermediate values of one encapsulation.
#[derive(Clone, Debug)]
pub struct Encaps {
    pub t_hat: Vec<P>,
    /// raw 12-bit values of ByteDecode12(ek) (may be >= q for an invalid key)
    pub t_raw: Vec<P>,
    pub h_ek: [u8; 32],
    pub k: [u8; 32],
    pub r: [u8; 32],
    pub a_hat: Vec<Vec<P>>,  // [i][j]
    pub streams: Vec<Vec<Vec<u8>>>, // [i][j]
    pub prf: Vec<Vec<u8>>,   // N = 0..8
    pub y: Vec<P>,
    pub e1: Vec<P>,
    pub e2: P,
    pub y_hat: Vec<P>,
    pub u_hat: Vec<P>,  // basemul sums (INTT inputs)
    pub v_hat: P,
    pub u_intt: Vec<P>,
    pub v_intt: P,
    pub u: Vec<P>,
    pub v: P,
    pub ct: Vec<u8>,
    /// every 12-bit coefficient of ek is < q (FIPS 203 input check)
    pub ek_valid: bool,
}

pub fn encaps(ek: &[u8], m: &[u8; 32]) -> Option<Encaps> {
    assert_eq!(ek.len(), EK_BYTES);
    let mut ek_valid = true;
    let t_raw: Vec<P> = (0..KK)
        .map(|j| {
            (0..256)
                .map(|n| {
                    let b = &ek[384 * j + 3 * (n / 2)..];
                    if n % 2 == 0 { b[0] as u64 | (b[1] as u64 & 15) << 8 } else { (b[1] as u64) >> 4 | (b[2] as u64) << 4 }
                })
                .collect()
        })
        .collect();
    let t_hat: Vec<P> = (0..KK)
        .map(|j| {
            (0..256)
                .map(|n| {
                    let b = &ek[384 * j + 3 * (n / 2)..];
                    let v = if n % 2 == 0 { b[0] as u64 | (b[1] as u64 & 15) << 8 } else { (b[1] as u64) >> 4 | (b[2] as u64) << 4 };
                    ek_valid &= v < Q;
                    v % Q
                })
                .collect()
        })
        .collect();
    let rho = &ek[384 * KK..];
    let h_ek: [u8; 32] = Sha3_256::digest(ek).into();
    let g: [u8; 64] = Sha3_512::new().chain_update(m).chain_update(h_ek).finalize().into();
    let (k, r): ([u8; 32], [u8; 32]) = (g[..32].try_into().unwrap(), g[32..].try_into().unwrap());
    let mut streams = vec![vec![vec![]; KK]; KK];
    let mut a_hat = vec![vec![vec![]; KK]; KK];
    for i in 0..KK {
        for j in 0..KK {
            streams[i][j] = xof_stream(rho, j as u8, i as u8);
            a_hat[i][j] = sample_ntt_stream(&streams[i][j])?;
        }
    }
    let prf: Vec<Vec<u8>> = (0..2 * KK + 1).map(|n| crate::kem::prf(&r, n as u8)).collect();
    let y: Vec<P> = (0..KK).map(|i| cbd2(&prf[i])).collect();
    let e1: Vec<P> = (0..KK).map(|i| cbd2(&prf[KK + i])).collect();
    let e2 = cbd2(&prf[2 * KK]);
    let y_hat: Vec<P> = y.iter().map(|p| apply(Q, &kem_ntt(), p).pop().unwrap()).collect();
    let sum = |polys: Vec<P>| -> P { (0..256).map(|n| polys.iter().map(|p| p[n]).sum::<u64>() % Q).collect() };
    let u_hat: Vec<P> = (0..KK).map(|i| sum((0..KK).map(|j| basemul(&a_hat[j][i], &y_hat[j])).collect())).collect();
    let v_hat = sum((0..KK).map(|j| basemul(&t_hat[j], &y_hat[j])).collect());
    let u_intt: Vec<P> = u_hat.iter().map(|p| apply(Q, &kem_intt(), p).pop().unwrap()).collect();
    let v_intt = apply(Q, &kem_intt(), &v_hat).pop().unwrap();
    let u: Vec<P> = (0..KK).map(|i| (0..256).map(|n| (u_intt[i][n] + e1[i][n]) % Q).collect()).collect();
    let mu = |n: usize| ((m[n / 8] >> (n % 8)) & 1) as u64 * 1665;
    let v: P = (0..256).map(|n| (v_intt[n] + e2[n] + mu(n)) % Q).collect();
    let mut ct = vec![];
    for p in &u {
        ct.extend(byte_encode(&p.iter().map(|&x| compress(x, DU)).collect::<Vec<_>>(), DU));
    }
    ct.extend(byte_encode(&v.iter().map(|&x| compress(x, DV)).collect::<Vec<_>>(), DV));
    Some(Encaps { t_hat, t_raw, h_ek, k, r, a_hat, streams, prf, y, e1, e2, y_hat, u_hat, v_hat, u_intt, v_intt, u, v, ct, ek_valid })
}

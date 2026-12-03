//! DigiByte proof-of-work hashes for the five active algorithms (digibyte
//! src/primitives/block.cpp `GetPoWAlgoHash`; DigiByte-Core/digibyte master, read 2026-11-30):
//! SHA256d, scrypt, Skein (SHA256(Skein-512)), Qubit (Luffa, CubeHash, SHAvite-3, SIMD, ECHO,
//! all 512-bit, truncated to 256 bits) and Odo (Odocrypt keyed by the time, then
//! Keccak-p[800, 12]). Groestl was replaced by Odo at height 9,112,320 and is not implemented:
//! headers above any post-Odo checkpoint never use it.
//!
//! Ported from DigiByte's sphlib-based sources (MIT) into Rust; verified against real mainnet
//! headers of every algorithm (`vectors/dgb-mainnet-headers.txt`, tests/anchoring.rs).

mod aes;
mod cubehash;
mod echo;
mod luffa;
mod odo;
mod shavite;
mod simd;
mod skein;
mod vectors;

use sha2::{Digest as _, Sha256};

pub use odo::{hash_odo, keccak_p800_12, OdoCrypt};

/// Mainnet `nOdoShapechangeInterval` (10 days).
pub const ODO_SHAPECHANGE_MAINNET: u32 = 10 * 24 * 60 * 60;

pub fn hash_skein(header: &[u8]) -> [u8; 32] {
    Sha256::digest(skein::skein512(header)).into()
}

pub fn hash_qubit(header: &[u8]) -> [u8; 32] {
    let h = luffa::luffa512(header);
    let h = cubehash::cubehash512(&h);
    let h = shavite::shavite512(&h);
    let h = simd::simd512(&h);
    let h = echo::echo512(&h);
    h[..32].try_into().unwrap()
}

/// `OdoKey`: the Odocrypt key for a header time.
pub fn odo_key(time: u32, shapechange_interval: u32) -> u32 {
    time - time % shapechange_interval
}

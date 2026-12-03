//! z0 merged mining with Quantus-compatible work (UNQUALIFIED; family not active).
//!
//! Quantus QPoW (Quantus-Network/chain @ 75fe2ccc, qpow-math `get_nonce_hash`):
//!   hash = BE-U512( qp_poseidon_core::hash_squeeze_twice(pre_hash[32] || nonce[64]) )
//!   Quantus-valid iff hash < U512::MAX / difficulty; any nonce except all-zero.
//!
//! z0 binding: the nonce's high 256 bits (bytes 0..32, big-endian) MUST equal the z0 commitment
//! (the child header's aux hash). The miner searches only the low 256 bits, so one GPU search
//! is simultaneously a Quantus attempt and a z0 attempt. `pre_hash` is whatever Quantus block
//! the miner worked on; z0 does not need it to be a valid Quantus block (as with AuxPoW parents).
//!
//! z0 target rule (z0's own, not Quantus difficulty): with H = floor(hash / 2^256) as a 256-bit
//! value, the seal meets z0 target T iff H <= T. So work(T) = floor(2^256/(T+1)) applies
//! unchanged and the z0 side reuses the SHA256d family's arithmetic.

pub mod header;
pub mod relay;
pub mod trie;

pub const NONCE_BYTES: usize = 64;

pub use header::{QuantusHeader, QUANTUS_HEADER_BYTES};

/// Seal wire size: unsealed Quantus header fields, then the 64-byte nonce.
pub const SEAL_BYTES: usize = QUANTUS_HEADER_BYTES + NONCE_BYTES;

/// A Quantus-compatible seal. It carries the unsealed Quantus header (not just its hash), so
/// z0 recomputes the mining pre-hash itself and can read the block's rewards preimage, which
/// determines who the Quantus runtime pays. That is what makes the treasury rule enforceable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuantusSeal {
    pub header: QuantusHeader,
    pub nonce: [u8; NONCE_BYTES],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    /// Nonce high half is not the z0 commitment.
    CommitmentMismatch,
    /// All-zero nonce (Quantus consensus rejects it).
    ZeroNonce,
    /// Seal hash is above the z0 target.
    InsufficientWork,
}

/// Quantus nonce hash, big-endian 64 bytes (exactly qpow-math `get_nonce_hash`).
pub fn nonce_hash(pre_hash: &[u8; 32], nonce: &[u8; NONCE_BYTES]) -> [u8; 64] {
    let mut input = [0u8; 96];
    input[..32].copy_from_slice(pre_hash);
    input[32..].copy_from_slice(nonce);
    qp_poseidon_core::hash_squeeze_twice(&input)
}

impl QuantusSeal {
    /// The Quantus mining pre-hash this seal's work is over.
    pub fn pre_hash(&self) -> [u8; 32] {
        self.header.pre_hash()
    }

    pub fn to_bytes(&self) -> [u8; SEAL_BYTES] {
        let mut out = [0u8; SEAL_BYTES];
        out[..QUANTUS_HEADER_BYTES].copy_from_slice(&self.header.to_bytes());
        out[QUANTUS_HEADER_BYTES..].copy_from_slice(&self.nonce);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SEAL_BYTES {
            return None;
        }
        Some(Self {
            header: QuantusHeader::from_bytes(&bytes[..QUANTUS_HEADER_BYTES])?,
            nonce: bytes[QUANTUS_HEADER_BYTES..].try_into().ok()?,
        })
    }

    /// High 256 bits of the seal hash (big-endian), after checking the commitment binding.
    pub fn z0_value(&self, commitment: &[u8; 32]) -> Result<[u8; 32], SealError> {
        if self.nonce.iter().all(|&b| b == 0) {
            return Err(SealError::ZeroNonce);
        }
        if &self.nonce[..32] != commitment {
            return Err(SealError::CommitmentMismatch);
        }
        let h = nonce_hash(&self.pre_hash(), &self.nonce);
        Ok(h[..32].try_into().unwrap())
    }

    /// Full z0 check against a big-endian 256-bit target.
    pub fn check(&self, commitment: &[u8; 32], target_be: &[u8; 32]) -> Result<(), SealError> {
        let v = self.z0_value(commitment)?;
        if v <= *target_be { Ok(()) } else { Err(SealError::InsufficientWork) }
    }
}

/// The Quantus account the runtime pays a block's whole reward to, for the block's rewards
/// preimage: `qp_wormhole::derive_wormhole_address` (a Poseidon rehash of the preimage's four
/// field elements, same crate and version as Quantus-Network/chain @ 75fe2ccc). None for a
/// non-canonical preimage, which the Quantus runtime also refuses to pay.
pub fn rewards_account(preimage: &[u8; 32]) -> Option<[u8; 32]> {
    qp_poseidon_core::rehash_to_bytes(preimage).ok()
}

/// Reference CPU search over the low 256 bits (tests/regtest only; real mining is GPU).
pub fn mine(header: QuantusHeader, commitment: [u8; 32], target_be: &[u8; 32], max_steps: u64) -> Option<QuantusSeal> {
    let pre_hash = header.pre_hash();
    let mut nonce = [0u8; NONCE_BYTES];
    nonce[..32].copy_from_slice(&commitment);
    for i in 0..max_steps {
        nonce[56..].copy_from_slice(&i.to_be_bytes());
        let h = nonce_hash(&pre_hash, &nonce);
        if nonce.iter().any(|&b| b != 0) && h[..32] <= target_be[..] {
            return Some(QuantusSeal { header, nonce });
        }
    }
    None
}

/// A dev header paying `rewards_preimage` (tests and z0-only dev mode).
pub fn test_header(seed: u8, rewards_preimage: [u8; 32]) -> QuantusHeader {
    QuantusHeader {
        parent_hash: [seed; 32],
        number: seed as u32,
        state_root: [seed ^ 0x11; 32],
        extrinsics_root: [seed ^ 0x22; 32],
        zk_tree_root: [0; 32],
        rewards_preimage,
    }
}

#[cfg(test)]
mod tests;

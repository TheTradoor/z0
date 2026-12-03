//! Quantus headers relayed into z0 blocks (docs/parent-anchoring.md, Q13).
//!
//! A relayed Quantus header is the unsealed header (`QuantusHeader`), its 64-byte QPoW nonce,
//! and a read proof (`state_getReadProof`) against the header's own `state_root` of two
//! `pallet_qpow` storage values written by that block's `on_finalize`:
//! - `QPoW::CurrentDifficulty` (U512): the difficulty the NEXT block must meet;
//! - `QPoW::LastBlockTime` (u64, ms): this block's timestamp (Quantus headers carry no time).
//!
//! A header is valid on top of a parent whose proven `CurrentDifficulty` is `d` when its nonce is
//! not zero and `nonce_hash(pre_hash, nonce) < U512::MAX / d` (qpow-math `is_valid_nonce`); its
//! block hash is the Poseidon header hash over the sealed digest
//! `[PreRuntime(pow_, rewards preimage), Seal(pow_, nonce)]`. Chain work is the sum of the
//! difficulties (pallet_qpow `verify_and_get_achieved_difficulty`: target-based work).

pub use primitive_types::U512;

use crate::header::{header_hash, QuantusHeader, POW_ENGINE_ID, QUANTUS_HEADER_BYTES};
use crate::trie::{read_proof, storage_value_key, ProofError};
use crate::{nonce_hash, NONCE_BYTES};

pub const MAX_PROOF_NODES: usize = 64;
pub const MAX_NODE_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QRelayError {
    Encoding,
    ZeroNonce,
    InsufficientWork,
    Proof(ProofError),
    /// The proof does not contain the difficulty or the block time.
    MissingState,
    BadState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayHeader {
    pub header: QuantusHeader,
    pub nonce: [u8; NONCE_BYTES],
    pub proof: Vec<Vec<u8>>,
}

/// What a valid relayed header establishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub hash: [u8; 32],
    pub parent: [u8; 32],
    pub number: u32,
    pub time_ms: u64,
    /// Difficulty the next block must meet.
    pub next_difficulty: U512,
}

/// `QPoW::CurrentDifficulty` and `QPoW::LastBlockTime` storage keys.
pub fn difficulty_key() -> [u8; 32] {
    storage_value_key("QPoW", "CurrentDifficulty")
}
pub fn last_block_time_key() -> [u8; 32] {
    storage_value_key("QPoW", "LastBlockTime")
}

impl RelayHeader {
    /// Header (164) | nonce (64) | u16 LE node count | per node: u32 LE length, bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.header.to_bytes().to_vec();
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.proof.len() as u16).to_le_bytes());
        for n in &self.proof {
            out.extend_from_slice(&(n.len() as u32).to_le_bytes());
            out.extend_from_slice(n);
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, QRelayError> {
        let header = QuantusHeader::from_bytes(b.get(..QUANTUS_HEADER_BYTES).ok_or(QRelayError::Encoding)?).ok_or(QRelayError::Encoding)?;
        let mut at = QUANTUS_HEADER_BYTES;
        let nonce = b.get(at..at + NONCE_BYTES).ok_or(QRelayError::Encoding)?.try_into().unwrap();
        at += NONCE_BYTES;
        let n = u16::from_le_bytes(b.get(at..at + 2).ok_or(QRelayError::Encoding)?.try_into().unwrap()) as usize;
        at += 2;
        if n > MAX_PROOF_NODES {
            return Err(QRelayError::Encoding);
        }
        let mut proof = Vec::with_capacity(n);
        for _ in 0..n {
            let len = u32::from_le_bytes(b.get(at..at + 4).ok_or(QRelayError::Encoding)?.try_into().unwrap()) as usize;
            at += 4;
            if len > MAX_NODE_BYTES {
                return Err(QRelayError::Encoding);
            }
            proof.push(b.get(at..at + len).ok_or(QRelayError::Encoding)?.to_vec());
            at += len;
        }
        if at != b.len() {
            return Err(QRelayError::Encoding);
        }
        Ok(Self { header, nonce, proof })
    }

    /// The block hash: Poseidon header hash over the sealed digest.
    pub fn hash(&self) -> [u8; 32] {
        sealed_hash(&self.header, &self.nonce)
    }
}

/// SCALE digest `[PreRuntime(pow_, preimage), Seal(pow_, nonce)]` and the header hash over it.
pub fn sealed_hash(h: &QuantusHeader, nonce: &[u8; NONCE_BYTES]) -> [u8; 32] {
    let mut digest = vec![0x08];
    digest.extend_from_slice(&h.unsealed_digest()[1..]);
    digest.push(0x05);
    digest.extend_from_slice(&POW_ENGINE_ID);
    digest.extend_from_slice(&[0x01, 0x01]);
    digest.extend_from_slice(nonce);
    header_hash(&h.parent_hash, h.number, &h.state_root, &h.extrinsics_root, &h.zk_tree_root, &digest)
}

/// qpow-math `is_valid_nonce`: nonce not zero and `nonce_hash < U512::MAX / difficulty`.
pub fn meets_difficulty(pre_hash: &[u8; 32], nonce: &[u8; NONCE_BYTES], difficulty: U512) -> bool {
    if difficulty.is_zero() || nonce.iter().all(|&b| b == 0) {
        return false;
    }
    U512::from_big_endian(&nonce_hash(pre_hash, nonce)) < U512::MAX / difficulty
}

/// Verify a relayed header on top of a parent whose next difficulty is `difficulty`.
pub fn verify(bytes: &[u8], difficulty: U512) -> Result<(RelayHeader, Verified), QRelayError> {
    let r = RelayHeader::from_bytes(bytes)?;
    if r.nonce.iter().all(|&b| b == 0) {
        return Err(QRelayError::ZeroNonce);
    }
    if !meets_difficulty(&r.header.pre_hash(), &r.nonce, difficulty) {
        return Err(QRelayError::InsufficientWork);
    }
    let root = r.header.state_root;
    let d = read_proof(&root, &r.proof, &difficulty_key()).map_err(QRelayError::Proof)?.ok_or(QRelayError::MissingState)?;
    let t = read_proof(&root, &r.proof, &last_block_time_key()).map_err(QRelayError::Proof)?.ok_or(QRelayError::MissingState)?;
    if d.len() != 64 || t.len() != 8 {
        return Err(QRelayError::BadState);
    }
    let next_difficulty = U512::from_little_endian(&d);
    if next_difficulty.is_zero() {
        return Err(QRelayError::BadState);
    }
    let v = Verified {
        hash: r.hash(),
        parent: r.header.parent_hash,
        number: r.header.number,
        time_ms: u64::from_le_bytes(t.try_into().unwrap()),
        next_difficulty,
    };
    Ok((r, v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_keys_match_sp_core() {
        // Printed by sp-core 39.0.0's twox_128 in the vector generator.
        assert_eq!(hex::encode(difficulty_key()), "f70798a3fbcee5a2d178b8c516e36ae559769e16105568cee9f916e870cb6e6f");
    }

    #[test]
    fn difficulty_rule_matches_qpow_math() {
        let h = crate::test_header(5, [7; 32]);
        let mut nonce = [0u8; 64];
        nonce[63] = 1;
        // Difficulty 1: every nonzero-nonce hash is below U512::MAX (unless it is MAX itself).
        assert!(meets_difficulty(&h.pre_hash(), &nonce, U512::one()));
        assert!(!meets_difficulty(&h.pre_hash(), &[0; 64], U512::one()));
        assert!(!meets_difficulty(&h.pre_hash(), &nonce, U512::MAX));
        let hv = U512::from_big_endian(&nonce_hash(&h.pre_hash(), &nonce));
        let just = U512::MAX / (hv + U512::one());
        assert_eq!(meets_difficulty(&h.pre_hash(), &nonce, just), hv < U512::MAX / just);
    }
}

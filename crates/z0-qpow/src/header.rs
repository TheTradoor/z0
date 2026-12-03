//! Quantus block header hash (qp-header @ Quantus-Network/chain 75fe2ccc, `Header::hash`),
//! re-implemented over raw fields so z0 can recompute a Quantus mining pre-hash and read who
//! the Quantus block pays.
//!
//! Felts, in order:
//! - parent_hash (4, lossy 8-byte limbs);
//! - number (1, low 32 bits);
//! - state_root (4);
//! - extrinsics_root (4);
//! - zk_tree_root (4);
//! - the SCALE digest zero-padded/truncated to 110 bytes (4 bytes per felt, injective).
//!
//! These are then hashed with `hash_to_bytes`.
//!
//! The mining pre-hash is this hash over the UNSEALED header, whose digest is exactly
//! `[PreRuntime(b"pow_", rewards_preimage[32])]`. The rewards preimage determines the wormhole
//! address the Quantus runtime mints the whole block reward to (pallet mining-rewards).

use qp_poseidon_core::serialization::{bytes_to_digest_lossy, bytes_to_felts};
use qp_poseidon_core::{hash_to_bytes, Goldilocks};

pub const DIGEST_LOGS_SIZE: usize = 110;
pub const POW_ENGINE_ID: [u8; 4] = *b"pow_";
pub const QUANTUS_HEADER_BYTES: usize = 32 + 4 + 32 + 32 + 32 + 32;

/// Hash of a Quantus header given its fields and SCALE-encoded digest.
pub fn header_hash(
    parent_hash: &[u8; 32],
    number: u32,
    state_root: &[u8; 32],
    extrinsics_root: &[u8; 32],
    zk_tree_root: &[u8; 32],
    digest_scale: &[u8],
) -> [u8; 32] {
    let mut felts: Vec<Goldilocks> = Vec::with_capacity(4 * 4 + 1 + 28);
    felts.extend(bytes_to_digest_lossy(parent_hash));
    felts.push(Goldilocks::new(number as u64));
    felts.extend(bytes_to_digest_lossy(state_root));
    felts.extend(bytes_to_digest_lossy(extrinsics_root));
    felts.extend(bytes_to_digest_lossy(zk_tree_root));
    let mut window = [0u8; DIGEST_LOGS_SIZE];
    let n = digest_scale.len().min(DIGEST_LOGS_SIZE);
    window[..n].copy_from_slice(&digest_scale[..n]);
    felts.extend(bytes_to_felts(&window));
    hash_to_bytes(&felts)
}

/// The unsealed Quantus header a QPoW miner worked on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuantusHeader {
    pub parent_hash: [u8; 32],
    pub number: u32,
    pub state_root: [u8; 32],
    pub extrinsics_root: [u8; 32],
    pub zk_tree_root: [u8; 32],
    /// The block author's rewards preimage (the node's `--rewards-inner-hash`).
    pub rewards_preimage: [u8; 32],
}

impl QuantusHeader {
    /// SCALE digest `[PreRuntime(b"pow_", rewards_preimage)]`: 39 bytes.
    pub fn unsealed_digest(&self) -> Vec<u8> {
        let mut d = Vec::with_capacity(39);
        d.push(0x04); // compact(1) items
        d.push(0x06); // DigestItem::PreRuntime
        d.extend_from_slice(&POW_ENGINE_ID);
        d.push(0x80); // compact(32)
        d.extend_from_slice(&self.rewards_preimage);
        d
    }

    /// The mining pre-hash (`mining_hash` in Quantus jobs).
    pub fn pre_hash(&self) -> [u8; 32] {
        header_hash(&self.parent_hash, self.number, &self.state_root, &self.extrinsics_root, &self.zk_tree_root, &self.unsealed_digest())
    }

    pub fn to_bytes(&self) -> [u8; QUANTUS_HEADER_BYTES] {
        let mut out = [0u8; QUANTUS_HEADER_BYTES];
        out[0..32].copy_from_slice(&self.parent_hash);
        out[32..36].copy_from_slice(&self.number.to_le_bytes());
        out[36..68].copy_from_slice(&self.state_root);
        out[68..100].copy_from_slice(&self.extrinsics_root);
        out[100..132].copy_from_slice(&self.zk_tree_root);
        out[132..164].copy_from_slice(&self.rewards_preimage);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != QUANTUS_HEADER_BYTES {
            return None;
        }
        Some(Self {
            parent_hash: b[0..32].try_into().ok()?,
            number: u32::from_le_bytes(b[32..36].try_into().ok()?),
            state_root: b[36..68].try_into().ok()?,
            extrinsics_root: b[68..100].try_into().ok()?,
            zk_tree_root: b[100..132].try_into().ok()?,
            rewards_preimage: b[132..164].try_into().ok()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// Upstream vector `poseidon_header_hash_is_stable` (real devnet block 4, sealed digest).
    #[test]
    fn matches_upstream_sealed_header_vector() {
        let preimage = [
            233, 182, 183, 107, 158, 1, 115, 19, 219, 126, 253, 86, 30, 208, 176, 70, 21, 45, 180, 229, 9, 62, 91, 4, 6,
            53, 245, 52, 48, 38, 123, 225,
        ];
        let mut seal = [0u8; 64];
        seal[61..].copy_from_slice(&[30, 77, 142]);
        let hdr = QuantusHeader {
            parent_hash: h("839b2d2ac0bf4aa71b18ad1ba5e2880b4ef06452cefacd255cfd76f6ad2c7966"),
            number: 4,
            state_root: h("1688817041c572d6c971681465f401f06d0fdcfaed61d28c06d42dc2d07816d5"),
            extrinsics_root: h("7c6cace2e91b6314e05410b91224c11f5dd4a4a2dbf0e39081fddbe4ac9ad252"),
            zk_tree_root: [0; 32],
            rewards_preimage: preimage,
        };
        // Sealed digest: compact(2) | PreRuntime(pow_, 32 bytes) | Seal(pow_, compact(64)=0x0101, 64 bytes).
        let mut digest = vec![0x08];
        digest.extend_from_slice(&hdr.unsealed_digest()[1..]);
        digest.push(0x05);
        digest.extend_from_slice(&POW_ENGINE_ID);
        digest.extend_from_slice(&[0x01, 0x01]);
        digest.extend_from_slice(&seal);
        assert_eq!(digest.len(), DIGEST_LOGS_SIZE);
        let got = header_hash(&hdr.parent_hash, hdr.number, &hdr.state_root, &hdr.extrinsics_root, &hdr.zk_tree_root, &digest);
        assert_eq!(hex::encode(got), "b7dbfd398bcef7d1c91821eb105c52e87dab78e822779bfd0dc7ab132d659a55");
        assert_eq!(QuantusHeader::from_bytes(&hdr.to_bytes()), Some(hdr.clone()));
        // Changing who gets paid changes the pre-hash the miner must work on.
        let mut other = hdr.clone();
        other.rewards_preimage[0] ^= 1;
        assert_ne!(other.pre_hash(), hdr.pre_hash());
    }
}

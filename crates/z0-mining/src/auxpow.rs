//! SHA256d merged-mining proof (AuxPoW) verification, parent-chain agnostic.
//!
//! Uses the standard merged-mining commitment (`fabe6d6d` marker and chain merkle tree) so standard
//! SHA256d pool software can merge-mine z0 with any Bitcoin-format parent (80-byte header,
//! SHA256d, legacy txid, SHA256d transaction merkle tree). The check never needs the parent
//! chain's own history or difficulty.
//!
//! Checks, all required:
//! 1. Bounded strict decoding of the witness.
//! 2. The coinbase is a non-witness serialized transaction whose first input has the null prevout
//!    and a 2..=100 byte scriptSig.
//! 3. SHA256d(coinbase) at index 0 with the coinbase branch gives the parent header merkle root.
//! 4. The chain merkle root (our aux hash at `chain_index` under the chain branch) appears in the
//!    scriptSig, byte-reversed, immediately after the ONLY `fabe6d6d` marker, followed by the tree
//!    size 2^depth and a nonce whose derived slot equals `chain_index` for our chain id.
//!    The marker is mandatory (no legacy markerless form) and unique.
//! 5. The parent header does not carry our chain id in its version.
//! 6. SHA256d(parent header) <= the child target derived by the validator.
//!
//! The parent block winning its own chain is NOT checked and NOT required: child shares are
//! judged only against the child target (docs/auxiliary-work-binding.md, "Separate work targets").

use crate::big::U320;
use crate::btc::{Tx, TxForm, WireError};
use crate::header::sha256d;

pub const MERGED_MINING_MARKER: [u8; 4] = [0xfa, 0xbe, 0x6d, 0x6d];
pub const MAX_COINBASE_BYTES: usize = 1_000_000;
pub const MAX_COINBASE_BRANCH: usize = 32;
pub const MAX_CHAIN_BRANCH: usize = 30;
pub const PARENT_HEADER_BYTES: usize = 80;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuxPow {
    /// Parent coinbase transaction, legacy (non-witness) serialization.
    pub coinbase_tx: Vec<u8>,
    /// Siblings from the coinbase txid (index 0) to the parent merkle root.
    pub coinbase_branch: Vec<[u8; 32]>,
    /// Siblings from our aux hash to the merged-mining chain root.
    pub chain_branch: Vec<[u8; 32]>,
    pub chain_index: u32,
    pub parent_header: [u8; PARENT_HEADER_BYTES],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuxPowError {
    Encoding,
    Limits,
    WitnessSerializedCoinbase,
    NotCoinbase,
    CoinbaseMerkleMismatch,
    MissingMarker,
    MultipleMarkers,
    MissingChainRoot,
    /// Native rule: the first occurrence of the chain root does not follow the marker.
    RootNotAfterMarker,
    MissingSizeAndNonce,
    WrongTreeSize,
    WrongChainIndex,
    ParentHasOurChainId,
    InsufficientWork,
}

impl AuxPow {
    /// u32 LE coinbase length | coinbase | u8 n | n x 32 | u8 m | m x 32 | u32 LE index | 80 bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.coinbase_tx.len() + 2 + 32 * 62 + 4 + 80);
        out.extend_from_slice(&(self.coinbase_tx.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.coinbase_tx);
        out.push(self.coinbase_branch.len() as u8);
        self.coinbase_branch.iter().for_each(|h| out.extend_from_slice(h));
        out.push(self.chain_branch.len() as u8);
        self.chain_branch.iter().for_each(|h| out.extend_from_slice(h));
        out.extend_from_slice(&self.chain_index.to_le_bytes());
        out.extend_from_slice(&self.parent_header);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AuxPowError> {
        let mut r = Reader { bytes, at: 0 };
        let len = u32::from_le_bytes(r.take(4)?.try_into().unwrap()) as usize;
        if len > MAX_COINBASE_BYTES {
            return Err(AuxPowError::Limits);
        }
        let coinbase_tx = r.take(len)?.to_vec();
        let n = r.take(1)?[0] as usize;
        if n > MAX_COINBASE_BRANCH {
            return Err(AuxPowError::Limits);
        }
        let coinbase_branch = (0..n).map(|_| r.take(32).map(|s| s.try_into().unwrap())).collect::<Result<_, _>>()?;
        let m = r.take(1)?[0] as usize;
        if m > MAX_CHAIN_BRANCH {
            return Err(AuxPowError::Limits);
        }
        let chain_branch = (0..m).map(|_| r.take(32).map(|s| s.try_into().unwrap())).collect::<Result<_, _>>()?;
        let chain_index = u32::from_le_bytes(r.take(4)?.try_into().unwrap());
        let parent_header = r.take(PARENT_HEADER_BYTES)?.try_into().unwrap();
        if r.at != bytes.len() {
            return Err(AuxPowError::Encoding);
        }
        Ok(Self { coinbase_tx, coinbase_branch, chain_branch, chain_index, parent_header })
    }

    /// Verify this witness seals `aux_hash` with SHA256d work at or below `target` for `chain_id`.
    pub fn check(&self, aux_hash: &[u8; 32], chain_id: u32, target: &U320) -> Result<(), AuxPowError> {
        self.check_with(aux_hash, chain_id, target, PowHash::Sha256d)
    }

    /// As `check`, with the parent chain's proof-of-work function.
    pub fn check_with(&self, aux_hash: &[u8; 32], chain_id: u32, target: &U320, pow: PowHash) -> Result<(), AuxPowError> {
        if self.coinbase_tx.len() > MAX_COINBASE_BYTES
            || self.coinbase_branch.len() > MAX_COINBASE_BRANCH
            || self.chain_branch.len() > MAX_CHAIN_BRANCH
        {
            return Err(AuxPowError::Limits);
        }
        let script = coinbase_script(&self.coinbase_tx)?;
        let txid = sha256d(&self.coinbase_tx);
        if merkle_root(txid, &self.coinbase_branch, 0) != self.parent_header[36..68] {
            return Err(AuxPowError::CoinbaseMerkleMismatch);
        }
        let depth = self.chain_branch.len() as u32;
        if u64::from(self.chain_index) >= 1u64 << depth {
            return Err(AuxPowError::WrongChainIndex);
        }
        let mut chain_root = merkle_root(*aux_hash, &self.chain_branch, self.chain_index);
        chain_root.reverse();
        let markers: Vec<usize> = find_all(script, &MERGED_MINING_MARKER);
        match markers.len() {
            0 => return Err(AuxPowError::MissingMarker),
            1 => {}
            _ => return Err(AuxPowError::MultipleMarkers),
        }
        let at = markers[0] + MERGED_MINING_MARKER.len();
        if script.get(at..at + 32) != Some(&chain_root[..]) {
            return Err(AuxPowError::MissingChainRoot);
        }
        let tail = script.get(at + 32..at + 40).ok_or(AuxPowError::MissingSizeAndNonce)?;
        let size = u32::from_le_bytes(tail[0..4].try_into().unwrap());
        let nonce = u32::from_le_bytes(tail[4..8].try_into().unwrap());
        if u64::from(size) != 1u64 << depth {
            return Err(AuxPowError::WrongTreeSize);
        }
        if self.chain_index != expected_chain_index(nonce, chain_id, depth) {
            return Err(AuxPowError::WrongChainIndex);
        }
        let parent_version = u32::from_le_bytes(self.parent_header[0..4].try_into().unwrap());
        if parent_version >> 16 == chain_id {
            return Err(AuxPowError::ParentHasOurChainId);
        }
        let pow = U320::from_le_bytes(&pow.hash(&self.parent_header));
        if pow > *target {
            return Err(AuxPowError::InsufficientWork);
        }
        Ok(())
    }

    /// A merge-mined header of another chain, judged as that chain judges it: Dogecoin's
    /// `CAuxPow::check` (dogecoin src/auxpow.cpp, master 138f7a85, read 2026-12-05) and the
    /// parent's work at `target`. Relayed headers use this, since a header their chain accepts
    /// and z0 refuses would stop the relayed view. z0's own seals use `check_with`.
    ///
    /// Against `check_with`: any first input (no outpoint or scriptSig length rule), any
    /// number of inputs and outputs, no coinbase branch cap, the marker optional when the
    /// root starts in the first 20 scriptSig bytes, and the root read at its FIRST occurrence.
    pub fn check_native(&self, aux_hash: &[u8; 32], chain_id: u32, target: &U320, pow: PowHash) -> Result<(), AuxPowError> {
        let parent_version = u32::from_le_bytes(self.parent_header[0..4].try_into().unwrap());
        if parent_version >> 16 == chain_id {
            return Err(AuxPowError::ParentHasOurChainId);
        }
        if self.chain_branch.len() > MAX_CHAIN_BRANCH {
            return Err(AuxPowError::Limits);
        }
        let depth = self.chain_branch.len() as u32;
        // The derived slot is below 2^depth, so a larger index can never match it.
        if u64::from(self.chain_index) >= 1u64 << depth {
            return Err(AuxPowError::WrongChainIndex);
        }
        let tx = Tx::from_bytes(&self.coinbase_tx, TxForm::Legacy).map_err(|e| match e {
            WireError::Witness => AuxPowError::WitnessSerializedCoinbase,
            _ => AuxPowError::Encoding,
        })?;
        if merkle_root(sha256d(&self.coinbase_tx), &self.coinbase_branch, 0) != self.parent_header[36..68] {
            return Err(AuxPowError::CoinbaseMerkleMismatch);
        }
        let script = &tx.inputs[0].script_sig[..];
        let mut chain_root = merkle_root(*aux_hash, &self.chain_branch, self.chain_index);
        chain_root.reverse();
        let at = find_all(script, &chain_root).first().copied().ok_or(AuxPowError::MissingChainRoot)?;
        match find_all(script, &MERGED_MINING_MARKER)[..] {
            // Pre-marker form: the root must start early, so that it is the only one.
            [] if at > 20 => return Err(AuxPowError::MissingMarker),
            [] => {}
            [marker] if marker + MERGED_MINING_MARKER.len() != at => return Err(AuxPowError::RootNotAfterMarker),
            [_] => {}
            _ => return Err(AuxPowError::MultipleMarkers),
        }
        let tail = script.get(at + 32..at + 40).ok_or(AuxPowError::MissingSizeAndNonce)?;
        let size = u32::from_le_bytes(tail[0..4].try_into().unwrap());
        let nonce = u32::from_le_bytes(tail[4..8].try_into().unwrap());
        if u64::from(size) != 1u64 << depth {
            return Err(AuxPowError::WrongTreeSize);
        }
        if self.chain_index != expected_chain_index(nonce, chain_id, depth) {
            return Err(AuxPowError::WrongChainIndex);
        }
        if U320::from_le_bytes(&pow.hash(&self.parent_header)) > *target {
            return Err(AuxPowError::InsufficientWork);
        }
        Ok(())
    }
}

/// Proof-of-work function of a Bitcoin-format parent header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowHash {
    /// SHA256d (Bitcoin, eCash, BCH, ...).
    Sha256d,
    /// scrypt(N=1024, r=1, p=1, 32) with password = salt = the 80-byte header (Litecoin and
    /// its merged-mining family; litecoin src/crypto/scrypt.cpp).
    Scrypt,
}

impl PowHash {
    pub fn hash(self, header: &[u8; PARENT_HEADER_BYTES]) -> [u8; 32] {
        match self {
            PowHash::Sha256d => sha256d(header),
            PowHash::Scrypt => scrypt_1024_1_1(header),
        }
    }
}

/// Litecoin's scrypt proof-of-work hash.
pub fn scrypt_1024_1_1(header: &[u8; PARENT_HEADER_BYTES]) -> [u8; 32] {
    let params = scrypt::Params::new(10, 1, 1, 32).expect("valid scrypt params");
    let mut out = [0u8; 32];
    scrypt::scrypt(header, header, &params, &mut out).expect("32-byte output");
    out
}

/// Slot of a chain in the merged-mining tree, derived from the tree nonce and the chain id.
pub fn expected_chain_index(nonce: u32, chain_id: u32, depth: u32) -> u32 {
    let mut rand = nonce;
    rand = rand.wrapping_mul(1_103_515_245).wrapping_add(12_345);
    rand = rand.wrapping_add(chain_id);
    rand = rand.wrapping_mul(1_103_515_245).wrapping_add(12_345);
    if depth >= 32 {
        rand
    } else {
        rand % (1u32 << depth)
    }
}

/// Bitcoin merkle branch evaluation over internal-order hashes.
pub fn merkle_root(leaf: [u8; 32], branch: &[[u8; 32]], mut index: u32) -> [u8; 32] {
    let mut hash = leaf;
    for sibling in branch {
        let mut buf = [0u8; 64];
        if index & 1 == 1 {
            buf[..32].copy_from_slice(sibling);
            buf[32..].copy_from_slice(&hash);
        } else {
            buf[..32].copy_from_slice(&hash);
            buf[32..].copy_from_slice(sibling);
        }
        hash = sha256d(&buf);
        index >>= 1;
    }
    hash
}

/// The first input's scriptSig of a legacy-serialized coinbase transaction.
pub fn coinbase_script_sig(tx: &[u8]) -> Result<&[u8], AuxPowError> {
    coinbase_script(tx)
}

/// The merged-mining commitment of a coinbase: (tree root in internal byte order, tree size,
/// nonce), read after the unique `fabe6d6d` marker (as `AuxPow::check_with` requires).
pub fn merged_mining_commitment(tx: &[u8]) -> Result<([u8; 32], u32, u32), AuxPowError> {
    let script = coinbase_script(tx)?;
    let markers = find_all(script, &MERGED_MINING_MARKER);
    if markers.len() != 1 {
        return Err(AuxPowError::MissingMarker);
    }
    let at = markers[0] + MERGED_MINING_MARKER.len();
    let mut root: [u8; 32] = script.get(at..at + 32).ok_or(AuxPowError::MissingChainRoot)?.try_into().unwrap();
    root.reverse();
    let tail = script.get(at + 32..at + 40).ok_or(AuxPowError::MissingSizeAndNonce)?;
    Ok((root, u32::from_le_bytes(tail[0..4].try_into().unwrap()), u32::from_le_bytes(tail[4..8].try_into().unwrap())))
}

fn coinbase_script(tx: &[u8]) -> Result<&[u8], AuxPowError> {
    let mut r = Reader { bytes: tx, at: 0 };
    r.take(4)?; // version
    let count = compact_size(&mut r)?;
    if count == 0 {
        // A zero input count here is the segwit marker byte.
        return Err(AuxPowError::WitnessSerializedCoinbase);
    }
    let prevout = r.take(36)?;
    if prevout[..32] != [0u8; 32] || prevout[32..] != [0xff; 4] {
        return Err(AuxPowError::NotCoinbase);
    }
    let len = compact_size(&mut r)?;
    if !(2..=100).contains(&len) {
        return Err(AuxPowError::NotCoinbase);
    }
    r.take(len as usize)
}

/// Outputs (value, scriptPubKey) of a legacy-serialized coinbase with exactly one input.
/// The whole transaction must be consumed and the value sum must not overflow.
pub fn coinbase_outputs(tx: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, AuxPowError> {
    coinbase_script(tx)?;
    let mut r = Reader { bytes: tx, at: 0 };
    r.take(4)?;
    if compact_size(&mut r)? != 1 {
        return Err(AuxPowError::NotCoinbase);
    }
    r.take(36)?;
    let len = compact_size(&mut r)? as usize;
    r.take(len)?;
    r.take(4)?; // sequence
    let n = compact_size(&mut r)?;
    if n == 0 || n > 10_000 {
        return Err(AuxPowError::Limits);
    }
    let mut outputs = Vec::with_capacity(n as usize);
    let mut total = 0u64;
    for _ in 0..n {
        let value = u64::from_le_bytes(r.take(8)?.try_into().unwrap());
        total = total.checked_add(value).ok_or(AuxPowError::Encoding)?;
        let len = compact_size(&mut r)? as usize;
        outputs.push((value, r.take(len)?.to_vec()));
    }
    r.take(4)?; // locktime
    if r.at != tx.len() {
        return Err(AuxPowError::Encoding);
    }
    Ok(outputs)
}

fn compact_size(r: &mut Reader<'_>) -> Result<u64, AuxPowError> {
    let first = r.take(1)?[0];
    let (value, min) = match first {
        0xfd => (u16::from_le_bytes(r.take(2)?.try_into().unwrap()) as u64, 0xfd),
        0xfe => (u32::from_le_bytes(r.take(4)?.try_into().unwrap()) as u64, 0x1_0000),
        0xff => (u64::from_le_bytes(r.take(8)?.try_into().unwrap()), 0x1_0000_0000),
        v => return Ok(v as u64),
    };
    if value < min {
        return Err(AuxPowError::Encoding);
    }
    Ok(value)
}

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    haystack.windows(needle.len()).enumerate().filter(|(_, w)| *w == needle).map(|(i, _)| i).collect()
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], AuxPowError> {
        let end = self.at.checked_add(n).ok_or(AuxPowError::Encoding)?;
        let out = self.bytes.get(self.at..end).ok_or(AuxPowError::Encoding)?;
        self.at = end;
        Ok(out)
    }
}

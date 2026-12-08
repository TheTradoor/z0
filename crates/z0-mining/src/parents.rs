//! Parent-chain library: which external chains z0 can be merged-mined with.
//!
//! Two layers:
//!
//! * Proof family (consensus): the work function and witness format a z0 node verifies. Each
//!   family has its own target schedule; adding one is a consensus change.
//! * Parent profile (pool side): how a pool builds a valid parent coinbase for one coin of a
//!   family. Adding a profile needs no consensus change.
//!
//! Upstream facts were read on 2026-11-24; sources are in docs/parent-chains.md.

use crate::auxpow::MERGED_MINING_MARKER;

/// Consensus-level proof families.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProofFamily {
    /// Merged-mining proof (AuxPoW) over an 80-byte Bitcoin-format parent header, SHA256d work.
    /// Implemented: `crate::auxpow`.
    Sha256dAuxPow,
    /// QPoW work (Poseidon2/Goldilocks over pre-hash || 64-byte nonce) with the z0
    /// commitment as the nonce's high 256 bits. Implemented: crate `z0-qpow` and `crate::chain`.
    QuantusQpow,
    /// Merged-mining proof (AuxPoW) over an 80-byte Bitcoin-format parent header, scrypt work
    /// (Litecoin). Implemented: `crate::auxpow` with `PowHash::Scrypt`.
    ScryptAuxPow,
}

impl ProofFamily {
    pub fn implemented(self) -> bool {
        matches!(self, ProofFamily::Sha256dAuxPow | ProofFamily::QuantusQpow | ProofFamily::ScryptAuxPow)
    }
}

/// How the parent coinbase must look for the parent chain itself to accept the block.
/// (z0 does not check these; they protect the pool's parent-chain revenue.)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinbaseRules {
    /// scriptSig must begin with the BIP34 height push.
    pub bip34_height: bool,
    /// Minimum serialized size of every transaction, coinbase included.
    pub min_tx_bytes: usize,
    /// Maximum coinbase scriptSig length.
    pub max_script_sig: usize,
    /// Transaction version to use.
    pub tx_version: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentProfile {
    /// Stable short identifier used in pool configuration.
    pub id: &'static str,
    pub name: &'static str,
    pub ticker: &'static str,
    pub family: ProofFamily,
    /// Only meaningful for `Sha256dAuxPow`.
    pub coinbase: Option<CoinbaseRules>,
    /// Operational requirements a pool must meet (not enforced by z0).
    pub pool_notes: &'static [&'static str],
}

pub const ECASH: ParentProfile = ParentProfile {
    id: "xec",
    name: "eCash",
    ticker: "XEC",
    family: ProofFamily::Sha256dAuxPow,
    coinbase: Some(CoinbaseRules { bip34_height: true, min_tx_bytes: 100, max_script_sig: 100, tx_version: 2 }),
    pool_notes: &[
        "Header: plain 80-byte Bitcoin header, SHA256d (src/primitives/block.{h,cpp}).",
        "Transactions: legacy serialization, no segwit; versions 1..2; every tx >= 100 bytes incl. coinbase.",
        "CTOR orders non-coinbase txs by txid; coinbase stays leaf 0; merkle identical to Bitcoin.",
        "Coinbase must pay the miner fund (32%) and the Avalanche staking reward winner (10%); policy, \
         but blocks without them get parked / not finalized.",
        "Mine to the RTT target from getblocktemplate (rtt.nexttarget), not just nBits, or parent blocks are parked.",
        "Avalanche finality: a parent block forking below the finalized tip is parked; parent PoW alone is not finality.",
    ],
};

pub const QUANTUS: ParentProfile = ParentProfile {
    id: "qtc",
    name: "Quantus",
    ticker: "QTC",
    family: ProofFamily::QuantusQpow,
    coinbase: None,
    pool_notes: &[
        "Work: qpow-math get_nonce_hash(pre_hash[32], nonce[64]) = Poseidon2 (Goldilocks) sponge, U512; valid iff hash < U512::MAX / difficulty.",
        "Consensus accepts any nonce except all-zero; z0 commitment goes in the high 256 bits, search in the low 256.",
        "Stock jobs carry no nonce prefix: needs our own job server/miner client (quantus-miner is Apache-2.0).",
        "Rewards go to the node's --rewards-inner-hash wormhole address, bound into the pre-hash.",
        "12 s blocks, per-block difficulty adjustment; fork choice by cumulative difficulty.",
    ],
};

pub const LITECOIN: ParentProfile = ParentProfile {
    id: "ltc",
    name: "Litecoin",
    ticker: "LTC",
    family: ProofFamily::ScryptAuxPow,
    coinbase: Some(CoinbaseRules { bip34_height: true, min_tx_bytes: 0, max_script_sig: 100, tx_version: 2 }),
    pool_notes: &[
        "Work: scrypt(N=1024, r=1, p=1) of the 80-byte header (litecoin src/crypto/scrypt.cpp).",
        "getblocktemplate needs {\"rules\": [\"mweb\", \"segwit\"]}; the node builds the MWEB HogEx (last tx) and the\n         `mweb` body follows the tx list in the block.",
        "Coinbase: BIP34 height; the template's default_witness_commitment as the last output; coinbase\n         witness = one 32-byte zero item. Merkle root over txids.",
        "Dogecoin and other scrypt children are SIBLINGS of z0 in the merged-mining tree, not parents.",
        "No mandatory protocol cut: the z0 treasury takes 100% of the coinbase (SOAP).",
    ],
};

/// Every known parent. Add new coins here.
pub const PARENTS: &[ParentProfile] = &[ECASH, QUANTUS, LITECOIN];

pub fn parent(id: &str) -> Option<&'static ParentProfile> {
    PARENTS.iter().find(|p| p.id == id)
}

/// Families a z0 node verifies today.
pub fn active_families() -> Vec<ProofFamily> {
    let mut v: Vec<ProofFamily> = PARENTS.iter().map(|p| p.family).filter(|f| f.implemented()).collect();
    v.dedup();
    v
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoinbaseError {
    NotSha256dParent,
    ScriptSigTooLong,
}

/// Script number push as `CScript() << n` (BIP34 height).
pub fn push_script_num(out: &mut Vec<u8>, n: i64) {
    if n == 0 {
        out.push(0x00);
        return;
    }
    if (1..=16).contains(&n) {
        out.push(0x50 + n as u8);
        return;
    }
    if n == -1 {
        out.push(0x4f);
        return;
    }
    let neg = n < 0;
    let mut abs = n.unsigned_abs();
    let mut bytes = Vec::new();
    while abs > 0 {
        bytes.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if bytes.last().unwrap() & 0x80 != 0 {
        bytes.push(if neg { 0x80 } else { 0x00 });
    } else if neg {
        *bytes.last_mut().unwrap() |= 0x80;
    }
    out.push(bytes.len() as u8);
    out.extend_from_slice(&bytes);
}

fn compact_size(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        _ => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
}

/// Build a parent coinbase that satisfies `profile`'s coinbase rules and carries the z0
/// merged-mining commitment (`marker || reversed root || size || nonce`) after the height push.
/// `outputs` are (value, scriptPubKey); the pool supplies miner-fund/staking outputs as required.
pub fn build_coinbase(
    profile: &ParentProfile,
    parent_height: i64,
    chain_root: [u8; 32],
    tree_size: u32,
    tree_nonce: u32,
    outputs: &[(u64, Vec<u8>)],
    extra: &[u8],
) -> Result<Vec<u8>, CoinbaseError> {
    let rules = match (&profile.family, &profile.coinbase) {
        (ProofFamily::Sha256dAuxPow | ProofFamily::ScryptAuxPow, Some(r)) => r,
        _ => return Err(CoinbaseError::NotSha256dParent),
    };
    let mut script = Vec::new();
    if rules.bip34_height {
        push_script_num(&mut script, parent_height);
    }
    script.extend_from_slice(&MERGED_MINING_MARKER);
    let mut reversed = chain_root;
    reversed.reverse();
    script.extend_from_slice(&reversed);
    script.extend_from_slice(&tree_size.to_le_bytes());
    script.extend_from_slice(&tree_nonce.to_le_bytes());
    script.extend_from_slice(extra);

    let assemble = |script: &[u8]| {
        let mut tx = Vec::new();
        tx.extend_from_slice(&rules.tx_version.to_le_bytes());
        tx.push(1);
        tx.extend_from_slice(&[0u8; 32]);
        tx.extend_from_slice(&[0xff; 4]);
        compact_size(&mut tx, script.len());
        tx.extend_from_slice(script);
        tx.extend_from_slice(&[0xff; 4]);
        compact_size(&mut tx, outputs.len());
        for (value, spk) in outputs {
            tx.extend_from_slice(&value.to_le_bytes());
            compact_size(&mut tx, spk.len());
            tx.extend_from_slice(spk);
        }
        tx.extend_from_slice(&0u32.to_le_bytes());
        tx
    };
    // Pad the scriptSig (after the commitment) up to the parent's minimum transaction size.
    let base = assemble(&script).len();
    if base < rules.min_tx_bytes {
        script.resize(script.len() + (rules.min_tx_bytes - base), 0);
    }
    if script.len() > rules.max_script_sig {
        return Err(CoinbaseError::ScriptSigTooLong);
    }
    Ok(assemble(&script))
}

//! Parent-header relay (docs/parent-anchoring.md 2.d (d1), rule R2).
//!
//! z0 blocks carry headers of the approved anchor chains, so every z0 node holds the same
//! light-client view of each chain and anchor freshness is a function of z0 chain data alone.
//!
//! * `RelayStore` caches every header that passed the chain-intrinsic checks: linkage, the
//!   exact difficulty bits of the chain's own rule, proof of work and the median-time-past rule.
//!   These depend only on the header's ancestry in its own chain, never on z0, so the cache is
//!   shared by all z0 branches.
//! * `BranchRelay` is the per-z0-block view: which relayed headers are in this z0 branch's
//!   history and the best (most-work, first-relayed on ties) tip of each chain. A header may be
//!   relayed only on top of the checkpoint or a header already relayed in the same branch.
//! * Per z0 block: the future-time limit against the z0 header time and `max_headers_per_block`.
//!
//! Not done: pruning below final checkpoints (d4).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::auxpow::{AuxPow, AuxPowError, PowHash, MAX_CHAIN_BRANCH, MAX_COINBASE_BRANCH, MAX_COINBASE_BYTES};
use crate::big::U320;
use crate::header::sha256d;
use crate::registry::{AncestorInfo, AnchorChain, AnchorParams, DifficultyRule, HeaderFormat, AUXPOW_VERSION_FLAG, DOGE_AUX_CHAIN_ID};
use crate::work::{median_time, work, FUTURE_LIMIT, MEDIAN_WINDOW};

/// Upper bound on one relayed header (80 bytes plus a Dogecoin AuxPoW).
pub const MAX_RELAY_HEADER_BYTES: usize = 80 + MAX_COINBASE_BYTES + 32 * (MAX_COINBASE_BRANCH + MAX_CHAIN_BRANCH) + 200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayError {
    UnknownChain(u8),
    Inactive(u8),
    NotImplemented(&'static str),
    DuplicateBatch(u8),
    TooManyHeaders(u8),
    Encoding,
    /// Already relayed in this z0 branch (or twice in this block).
    Duplicate,
    /// The parent is neither the checkpoint nor relayed in this z0 branch.
    UnknownPrev,
    WrongBits { got: u32, want: u32 },
    BadTarget,
    InsufficientWork,
    TimeNotAfterMedian,
    /// More than 7200 s after the z0 header time.
    TimeTooNew,
    /// A rule needs an ancestor that is neither relayed nor in the checkpoint history.
    MissingAncestor(u64),
    /// Dogecoin: non-legacy header without Dogecoin's chain id.
    ChainId,
    AuxPow(AuxPowError),
    /// Dogecoin: AuxPoW flag and AuxPoW data disagree.
    AuxPowFlag,
    /// Quantus: the read proof does not open the state root, or its values are malformed.
    BadState,
    /// Quantus: the block number does not follow its parent's.
    BadHeight,
}

// ---------- compact targets (Bitcoin `nBits`) ----------

/// `arith_uint256::SetCompact`; None for negative, zero or above-256-bit values (all invalid
/// in `CheckProofOfWork`).
pub fn compact_to_target(bits: u32) -> Option<U320> {
    let size = bits >> 24;
    let word = bits & 0x007f_ffff;
    if word != 0 && bits & 0x0080_0000 != 0 {
        return None;
    }
    let t = if size <= 3 { U320::from_u64((word >> (8 * (3 - size))) as u64) } else { U320::from_u64(word as u64).checked_shl(8 * (size - 3))? };
    if t.is_zero() || t.to_le_bytes().is_none() {
        return None;
    }
    // Overflow as SetCompact reports it: the word shifted past 256 bits.
    if word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32)) {
        return None;
    }
    Some(t)
}

/// `arith_uint256::GetCompact` of a positive target below 2^256.
pub fn target_to_compact(t: U320) -> u32 {
    let mut size = t.bits().div_ceil(8);
    let mut compact: u64 = if size <= 3 {
        t.limbs()[0] << (8 * (3 - size))
    } else {
        t.shr_floor(8 * (size - 3)).limbs()[0]
    };
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    (compact as u32) | (size << 24)
}

// ---------- header parsing ----------

/// A relayed or anchored header, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedHeader {
    /// Link hash (SHA256d of the 80 bytes), internal order.
    pub hash: [u8; 32],
    pub prev: [u8; 32],
    pub version: u32,
    pub time: u64,
    pub bits: u32,
    pub raw: [u8; 80],
    /// Dogecoin: the block's AuxPoW, when merge-mined.
    pub auxpow: Option<AuxPow>,
}

impl ParsedHeader {
    pub fn from_80(raw: [u8; 80]) -> Self {
        Self {
            hash: sha256d(&raw),
            prev: raw[4..36].try_into().unwrap(),
            version: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            time: u32::from_le_bytes(raw[68..72].try_into().unwrap()) as u64,
            bits: u32::from_le_bytes(raw[72..76].try_into().unwrap()),
            raw,
            auxpow: None,
        }
    }
}

/// DigiByte algorithm field (`version & BLOCK_VERSION_ALGO`; digibyte src/primitives/block.h,
/// DigiByte-Core/digibyte master, read 2026-11-30: SCRYPT 0<<8, SHA256D 2<<8, GROESTL 4<<8,
/// SKEIN 6<<8, QUBIT 8<<8, ODO 14<<8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DgbAlgo {
    Scrypt,
    Sha256d,
    Groestl,
    Skein,
    Qubit,
    Odocrypt,
}

pub const DGB_VERSION_ALGO_MASK: u32 = 15 << 8;

impl DgbAlgo {
    pub fn from_version(version: u32) -> Option<Self> {
        Some(match version & DGB_VERSION_ALGO_MASK {
            0x000 => DgbAlgo::Scrypt,
            0x200 => DgbAlgo::Sha256d,
            0x400 => DgbAlgo::Groestl,
            0x600 => DgbAlgo::Skein,
            0x800 => DgbAlgo::Qubit,
            0xe00 => DgbAlgo::Odocrypt,
            _ => return None,
        })
    }

    /// The version algo bits of this algo.
    pub fn version_bits(self) -> u32 {
        match self {
            DgbAlgo::Scrypt => 0x000,
            DgbAlgo::Sha256d => 0x200,
            DgbAlgo::Groestl => 0x400,
            DgbAlgo::Skein => 0x600,
            DgbAlgo::Qubit => 0x800,
            DgbAlgo::Odocrypt => 0xe00,
        }
    }

    /// The five algorithms active since Odo (`IsAlgoActive` after `algoSwapChangeTarget`), in
    /// DigiByte's algo-number order (SHA256D 0, SCRYPT 1, SKEIN 3, QUBIT 4, ODO 7).
    pub const ACTIVE: [DgbAlgo; 5] = [DgbAlgo::Sha256d, DgbAlgo::Scrypt, DgbAlgo::Skein, DgbAlgo::Qubit, DgbAlgo::Odocrypt];

    /// Work hash of a DigiByte header (`GetPoWAlgoHash`); Groestl (pre-Odo only) is refused.
    pub fn pow_hash(self, raw: &[u8; 80], odo_interval: u32) -> Result<[u8; 32], RelayError> {
        Ok(match self {
            DgbAlgo::Sha256d => PowHash::Sha256d.hash(raw),
            DgbAlgo::Scrypt => PowHash::Scrypt.hash(raw),
            DgbAlgo::Skein => crate::dgb::hash_skein(raw),
            DgbAlgo::Qubit => crate::dgb::hash_qubit(raw),
            DgbAlgo::Odocrypt => {
                let time = u32::from_le_bytes(raw[68..72].try_into().unwrap());
                crate::dgb::hash_odo(raw, crate::dgb::odo_key(time, odo_interval))
            }
            DgbAlgo::Groestl => return Err(RelayError::NotImplemented("DigiByte Groestl (inactive since Odo)")),
        })
    }
}

/// `base_uint::ApproxNthRoot` (digibyte src/arith_uint256.cpp), for DigiByte's chain work.
pub fn approx_nth_root(x: U320, n: u32) -> U320 {
    let len = x.bits() as i64;
    let shifts = (((len - 1) / n as i64) + 1 - (64 / n) as i64).max(0) as u32;
    let head = x.shr_floor(n * shifts).limbs()[0];
    let mut root = 0u64;
    for i in (0..64 / n).rev() {
        let next = root | (1u64 << i);
        let power = (1..n).fold(next, |p, _| p.wrapping_mul(next));
        if power <= head {
            root = next;
        }
    }
    U320::from_u64(root).checked_shl(shifts).unwrap_or(U320::ZERO)
}

/// Parse a header in the chain's relay encoding.
pub fn parse_header(format: HeaderFormat, bytes: &[u8]) -> Result<ParsedHeader, RelayError> {
    match format {
        HeaderFormat::Bitcoin80(_) | HeaderFormat::DgbMultiAlgo { .. } => {
            let raw: [u8; 80] = bytes.try_into().map_err(|_| RelayError::Encoding)?;
            Ok(ParsedHeader::from_80(raw))
        }
        HeaderFormat::DogeAuxPow => {
            let raw: [u8; 80] = bytes.get(..80).ok_or(RelayError::Encoding)?.try_into().unwrap();
            let mut h = ParsedHeader::from_80(raw);
            let rest = &bytes[80..];
            match (h.version & AUXPOW_VERSION_FLAG != 0, rest.is_empty()) {
                (false, true) => {}
                (true, false) => {
                    let (aux, used) = parse_namecoin_auxpow(rest).map_err(RelayError::AuxPow)?;
                    if used != rest.len() {
                        return Err(RelayError::Encoding);
                    }
                    h.auxpow = Some(aux);
                }
                _ => return Err(RelayError::AuxPowFlag),
            }
            Ok(h)
        }
        HeaderFormat::QuantusSubstrate => {
            // Linkage fields only (the work and the proof are checked in `validate_insert`).
            let r = z0_qpow::relay::RelayHeader::from_bytes(bytes).map_err(|_| RelayError::Encoding)?;
            Ok(ParsedHeader { hash: r.hash(), prev: r.header.parent_hash, version: r.header.number, time: 0, bits: 0, raw: [0; 80], auxpow: None })
        }
    }
}

/// Dogecoin/Namecoin AuxPoW in its native serialization (`CAuxPow`): the coinbase as a
/// `CMerkleTx` (legacy transaction, block hash, merkle branch, index 0), the chain merkle
/// branch and index, and the 80-byte parent header. Returns the z0 `AuxPow` and bytes used.
pub fn parse_namecoin_auxpow(bytes: &[u8]) -> Result<(AuxPow, usize), AuxPowError> {
    let mut at = 0usize;
    let take = |at: &mut usize, n: usize| -> Result<&[u8], AuxPowError> {
        let end = at.checked_add(n).ok_or(AuxPowError::Encoding)?;
        let s = bytes.get(*at..end).ok_or(AuxPowError::Encoding)?;
        *at = end;
        Ok(s)
    };
    let compact = |at: &mut usize| -> Result<u64, AuxPowError> {
        let first = take(at, 1)?[0];
        Ok(match first {
            0xfd => u16::from_le_bytes(take(at, 2)?.try_into().unwrap()) as u64,
            0xfe => u32::from_le_bytes(take(at, 4)?.try_into().unwrap()) as u64,
            0xff => u64::from_le_bytes(take(at, 8)?.try_into().unwrap()),
            v => v as u64,
        })
    };
    // Legacy transaction: version, inputs, outputs, locktime.
    let tx_start = at;
    take(&mut at, 4)?;
    let n_in = compact(&mut at)?;
    if n_in == 0 || n_in > 10_000 {
        return Err(AuxPowError::WitnessSerializedCoinbase);
    }
    for _ in 0..n_in {
        take(&mut at, 36)?;
        let l = compact(&mut at)? as usize;
        take(&mut at, l)?;
        take(&mut at, 4)?;
    }
    let n_out = compact(&mut at)?;
    if n_out > 10_000 {
        return Err(AuxPowError::Limits);
    }
    for _ in 0..n_out {
        take(&mut at, 8)?;
        let l = compact(&mut at)? as usize;
        take(&mut at, l)?;
    }
    take(&mut at, 4)?;
    let coinbase_tx = bytes[tx_start..at].to_vec();
    if coinbase_tx.len() > MAX_COINBASE_BYTES {
        return Err(AuxPowError::Limits);
    }
    take(&mut at, 32)?; // hashBlock (unused)
    let branch = |at: &mut usize, max: usize| -> Result<Vec<[u8; 32]>, AuxPowError> {
        let n = compact(at)? as usize;
        if n > max {
            return Err(AuxPowError::Limits);
        }
        (0..n).map(|_| take(at, 32).map(|s| s.try_into().unwrap())).collect()
    };
    let coinbase_branch = branch(&mut at, MAX_COINBASE_BRANCH)?;
    if take(&mut at, 4)? != [0u8; 4] {
        return Err(AuxPowError::NotCoinbase); // nIndex must be 0
    }
    let chain_branch = branch(&mut at, MAX_CHAIN_BRANCH)?;
    let chain_index = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap());
    let parent_header: [u8; 80] = take(&mut at, 80)?.try_into().unwrap();
    Ok((AuxPow { coinbase_tx, coinbase_branch, chain_branch, chain_index, parent_header }, at))
}

/// Inverse of `parse_namecoin_auxpow` (the pool's DOGE block serialization).
pub fn encode_namecoin_auxpow(a: &AuxPow, parent_block_hash: [u8; 32]) -> Vec<u8> {
    let mut out = a.coinbase_tx.clone();
    out.extend_from_slice(&parent_block_hash);
    let put_branch = |out: &mut Vec<u8>, b: &[[u8; 32]]| {
        out.push(b.len() as u8);
        b.iter().for_each(|h| out.extend_from_slice(h));
    };
    put_branch(&mut out, &a.coinbase_branch);
    out.extend_from_slice(&0u32.to_le_bytes());
    put_branch(&mut out, &a.chain_branch);
    out.extend_from_slice(&a.chain_index.to_le_bytes());
    out.extend_from_slice(&a.parent_header);
    out
}

// ---------- the store ----------

/// A header that passed the chain-intrinsic checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayNode {
    pub prev: [u8; 32],
    pub height: u64,
    pub time: u64,
    pub bits: u32,
    pub version: u32,
    /// Cumulative work from the checkpoint's cumulative work.
    pub work: U320,
    /// Quantus: the proven `CurrentDifficulty` after this block (big-endian U512).
    pub next_difficulty: Option<[u8; 64]>,
}

impl RelayNode {
    fn info(&self) -> AncestorInfo {
        AncestorInfo { height: self.height, time: self.time, bits: self.bits, version: self.version }
    }
}

#[derive(Clone, Debug, Default)]
pub struct RelayStore {
    nodes: HashMap<(u8, [u8; 32]), RelayNode>,
}

impl RelayStore {
    pub fn new(params: &AnchorParams) -> Self {
        let mut s = Self::default();
        for c in &params.chains {
            s.add_checkpoint(c);
        }
        s
    }

    /// Store the checkpoint of `c` (a registry entry added by an update), if not stored yet.
    pub fn add_checkpoint(&mut self, c: &AnchorChain) {
        let cp = &c.checkpoint;
        if self.nodes.contains_key(&(c.id, cp.hash)) {
            return;
        }
        self.nodes.insert(
                (c.id, cp.hash),
                RelayNode {
                    prev: [0; 32],
                    height: cp.height,
                    time: cp.time,
                    bits: cp.bits,
                    version: cp.version,
                    work: cp.cumulative_work,
                    next_difficulty: cp.next_difficulty,
                },
            );
    }

    pub fn get(&self, chain: u8, hash: &[u8; 32]) -> Option<&RelayNode> {
        self.nodes.get(&(chain, *hash))
    }

    /// Visit `from` and its ancestors, newest first: relayed headers down to the checkpoint,
    /// then the checkpoint history (by descending height). `visit` returns false to stop.
    fn walk(&self, chain: &AnchorChain, from: &[u8; 32], mut visit: impl FnMut(AncestorInfo) -> bool) {
        let cp = &chain.checkpoint;
        let mut cursor = *from;
        loop {
            let Some(n) = self.get(chain.id, &cursor) else { return };
            if !visit(n.info()) {
                return;
            }
            if n.height <= cp.height {
                break;
            }
            cursor = n.prev;
        }
        let mut history: Vec<&AncestorInfo> = cp.history.iter().filter(|a| a.height < cp.height).collect();
        history.sort_by(|a, b| b.height.cmp(&a.height));
        for a in history {
            if !visit(*a) {
                return;
            }
        }
    }

    /// The ancestor of `from` (inclusive) at `height`.
    pub fn ancestor(&self, chain: &AnchorChain, from: &[u8; 32], height: u64) -> Option<AncestorInfo> {
        let mut found = None;
        self.walk(chain, from, |a| {
            if a.height == height {
                found = Some(a);
            }
            a.height > height
        });
        found
    }

    /// Times of the block at `height` (an ancestor of `from`) and its 10 predecessors, for the
    /// median time past. Gaps end the list.
    fn times_at(&self, chain: &AnchorChain, from: &[u8; 32], height: u64) -> Vec<u64> {
        let mut out = Vec::with_capacity(MEDIAN_WINDOW);
        let mut want = height;
        self.walk(chain, from, |a| {
            if a.height > want {
                return true;
            }
            if a.height < want {
                return false; // a gap in the history
            }
            out.push(a.time);
            if out.len() == MEDIAN_WINDOW || want == 0 {
                return false;
            }
            want -= 1;
            true
        });
        out
    }

    /// Times of `prev` and up to 10 ancestors (for the median time past).
    fn past_times(&self, chain: &AnchorChain, prev: &[u8; 32]) -> Vec<u64> {
        match self.get(chain.id, prev) {
            Some(n) => self.times_at(chain, prev, n.height),
            None => vec![],
        }
    }

    /// The exact `bits` the chain's rule requires for a block with `version` and `time` after
    /// `prev` (`version` matters only for DigiByte, whose difficulty is per algorithm; `time`
    /// only for testnet minimum-difficulty blocks, and `None` means "not such a block").
    pub fn required_bits(&self, chain: &AnchorChain, prev: &[u8; 32], version: u32, time: Option<u64>) -> Result<u32, RelayError> {
        let p = self.get(chain.id, prev).ok_or(RelayError::UnknownPrev)?;
        let limit = |bits: u32| compact_to_target(bits).ok_or(RelayError::BadTarget);
        let current = || compact_to_target(p.bits).ok_or(RelayError::BadTarget);
        match chain.difficulty {
            DifficultyRule::Fixed { bits } => Ok(bits),
            DifficultyRule::Retarget { interval, timespan, pow_limit, litecoin } => {
                let next = p.height + 1;
                if interval == 0 || next % interval != 0 {
                    return Ok(p.bits);
                }
                let back = if litecoin && next != interval { interval } else { interval - 1 };
                let first = p.height.checked_sub(back).ok_or(RelayError::MissingAncestor(0))?;
                let first_time = self.ancestor(chain, prev, first).ok_or(RelayError::MissingAncestor(first))?.time;
                let actual = (p.time as i64 - first_time as i64).clamp(timespan as i64 / 4, timespan as i64 * 4) as u64;
                let lim = limit(pow_limit)?;
                let mut t = current()?;
                let shift = litecoin && t.bits() > lim.bits() - 1;
                if shift {
                    t = t.shr_floor(1);
                }
                t = t.checked_mul_u64(actual).ok_or(RelayError::BadTarget)?.div_floor(U320::from_u64(timespan));
                if shift {
                    t = t.checked_shl(1).ok_or(RelayError::BadTarget)?;
                }
                Ok(target_to_compact(t.min(lim)))
            }
            DifficultyRule::DigiShield { timespan, pow_limit, min_difficulty } => {
                // Dogecoin testnet: `pblock->GetBlockTime() > pindexLast->GetBlockTime() + 2 * spacing`.
                if let (Some(m), Some(t)) = (min_difficulty, time) {
                    if p.height >= m.from_height && t > p.time + m.after_seconds {
                        return Ok(pow_limit);
                    }
                }
                let first = p.height.checked_sub(1).ok_or(RelayError::MissingAncestor(0))?;
                let first_time = self.ancestor(chain, prev, first).ok_or(RelayError::MissingAncestor(first))?.time;
                let ts = timespan as i64;
                let actual = p.time as i64 - first_time as i64;
                // C++ integer division truncates toward zero, as Rust's does.
                let modulated = (ts + (actual - ts) / 8).clamp(ts - ts / 4, ts + ts / 2) as u64;
                let t = current()?.checked_mul_u64(modulated).ok_or(RelayError::BadTarget)?.div_floor(U320::from_u64(timespan));
                Ok(target_to_compact(t.min(limit(pow_limit)?)))
            }
            DifficultyRule::Asert { anchor_height, anchor_bits, anchor_parent_time, spacing, half_life, pow_limit } => {
                let d_h = p.height.checked_sub(anchor_height).ok_or(RelayError::MissingAncestor(anchor_height))?;
                let d_t = p.time as i128 - anchor_parent_time as i128;
                let lim = limit(pow_limit)?;
                let t = crate::work::asert(limit(anchor_bits)?, d_t, d_h, spacing, half_life, lim);
                Ok(target_to_compact(t))
            }
            DifficultyRule::MultiShield { pow_limit, averaging_interval, algo_spacing, max_adjust_up, max_adjust_down, local_adjust } => {
                let algo = DgbAlgo::from_version(version).ok_or(RelayError::NotImplemented("unknown DigiByte algo"))?;
                if !DgbAlgo::ACTIVE.contains(&algo) {
                    return Err(RelayError::NotImplemented("DigiByte algo inactive since Odo"));
                }
                self.multishield_v4(chain, prev, p, algo, MultiShieldParams { pow_limit, averaging_interval, algo_spacing, max_adjust_up, max_adjust_down, local_adjust })
            }
            DifficultyRule::QuantusStorageProof { .. } => Err(RelayError::NotImplemented("Quantus difficulty is proven per header, not computed")),
        }
    }

    /// DigiByte MultiShield V4 (`GetNextWorkRequiredV4`, digibyte src/pow.cpp, read
    /// 2026-11-30), the rule since height 1,430,000 (`workComputationChangeTarget`).
    fn multishield_v4(&self, chain: &AnchorChain, prev: &[u8; 32], last: &RelayNode, algo: DgbAlgo, m: MultiShieldParams) -> Result<u32, RelayError> {
        const NUM_ALGOS: u64 = 5;
        let lim = compact_to_target(m.pow_limit).ok_or(RelayError::BadTarget)?;
        let first_h = last.height.checked_sub(NUM_ALGOS * m.averaging_interval).ok_or(RelayError::MissingAncestor(0))?;
        let mut prev_algo = None;
        self.walk(chain, prev, |a| {
            if DgbAlgo::from_version(a.version) == Some(algo) {
                prev_algo = Some(a);
                return false;
            }
            true
        });
        let prev_algo = prev_algo.ok_or(RelayError::MissingAncestor(0))?;
        let mtp = |h: u64| -> Result<i64, RelayError> {
            let t = self.times_at(chain, prev, h);
            let need = (h + 1).min(MEDIAN_WINDOW as u64) as usize;
            if t.len() < need {
                return Err(RelayError::MissingAncestor(h - t.len() as u64));
            }
            Ok(median_time(&t) as i64)
        };
        let timespan = (m.averaging_interval * m.algo_spacing) as i64;
        let mut actual = mtp(last.height)? - mtp(first_h)?;
        actual = timespan + (actual - timespan) / 4;
        let min = timespan * (100 - m.max_adjust_up as i64) / 100;
        let max = timespan * (100 + m.max_adjust_down as i64) / 100;
        actual = actual.clamp(min, max);
        let mut t = compact_to_target(prev_algo.bits).ok_or(RelayError::BadTarget)?;
        t = t.checked_mul_u64(actual as u64).ok_or(RelayError::BadTarget)?.div_floor(U320::from_u64(timespan as u64));
        let adjustments = prev_algo.height as i64 + NUM_ALGOS as i64 - 1 - last.height as i64;
        if adjustments > 0 {
            for _ in 0..adjustments {
                t = t.checked_mul_u64(100).ok_or(RelayError::BadTarget)?.div_floor(U320::from_u64(100 + m.local_adjust));
            }
        } else {
            for _ in 0..-adjustments {
                t = t.checked_mul_u64(100 + m.local_adjust).ok_or(RelayError::BadTarget)?.div_floor(U320::from_u64(100));
                if t > lim {
                    t = lim;
                    break;
                }
            }
        }
        Ok(target_to_compact(t.min(lim)))
    }

    /// The work a header adds: `work(target)`, or for DigiByte its `GetBlockProof` since
    /// 1,430,000 (geometric mean of the next targets of the five active algos, scaled by 2^7).
    fn block_work(&self, chain: &AnchorChain, prev: &[u8; 32], target: U320) -> Result<U320, RelayError> {
        if !matches!(chain.difficulty, DifficultyRule::MultiShield { .. }) {
            return Ok(work(target));
        }
        let mut avg = U320::ONE;
        for algo in DgbAlgo::ACTIVE {
            let t = compact_to_target(self.required_bits(chain, prev, algo.version_bits(), None)?).ok_or(RelayError::BadTarget)?;
            avg = mul_mod256(avg, approx_nth_root(t, 5));
        }
        // (~avg / (avg + 1)) + 1 = floor(2^256 / (avg + 1)), then << 7 (mod 2^256).
        let w = work(avg.min(U320::pow2(256).checked_sub(U320::ONE).unwrap()));
        Ok(mul_mod256(w, U320::from_u64(128)))
    }

    /// Parse and validate a relay header of `chain` against its stored parent (the
    /// chain-intrinsic rules only), caching it on success. Nodes use it to admit headers from
    /// their feed before putting them in templates; it does not make them part of any branch.
    pub fn prevalidate(&mut self, chain: &AnchorChain, raw: &[u8]) -> Result<ParsedHeader, RelayError> {
        if let Some(why) = chain.unimplemented() {
            return Err(RelayError::NotImplemented(why));
        }
        let h = parse_header(chain.format, raw)?;
        self.validate_insert(chain, &h, raw)?;
        Ok(h)
    }

    /// Chain-intrinsic validation of `h` (raw relay bytes `raw`) on top of its (stored)
    /// parent; inserts it on success.
    fn validate_insert(&mut self, chain: &AnchorChain, h: &ParsedHeader, raw: &[u8]) -> Result<(), RelayError> {
        if self.get(chain.id, &h.hash).is_some() {
            return Ok(());
        }
        let parent = self.get(chain.id, &h.prev).ok_or(RelayError::UnknownPrev)?.clone();
        if chain.format == HeaderFormat::QuantusSubstrate {
            return self.validate_insert_quantus(chain, h, raw, &parent);
        }
        let want = self.required_bits(chain, &h.prev, h.version, Some(h.time))?;
        if h.bits != want {
            return Err(RelayError::WrongBits { got: h.bits, want });
        }
        let target = compact_to_target(h.bits).ok_or(RelayError::BadTarget)?;
        check_header_pow(chain.format, h, &target)?;
        let past = self.past_times(chain, &h.prev);
        if !past.is_empty() && h.time <= median_time(&past) {
            return Err(RelayError::TimeNotAfterMedian);
        }
        let added = self.block_work(chain, &h.prev, target)?;
        let node = RelayNode {
            prev: h.prev,
            height: parent.height + 1,
            time: h.time,
            bits: h.bits,
            version: h.version,
            work: parent.work.checked_add(added).ok_or(RelayError::BadTarget)?,
            next_difficulty: None,
        };
        self.nodes.insert((chain.id, h.hash), node);
        Ok(())
    }

    /// Quantus: the header's work meets the parent's proven difficulty, its number follows
    /// the parent's, its read proof opens its own state root, and time does not go back. The
    /// chain work adds the difficulty met (Quantus's target-based work).
    fn validate_insert_quantus(&mut self, chain: &AnchorChain, h: &ParsedHeader, raw: &[u8], parent: &RelayNode) -> Result<(), RelayError> {
        use z0_qpow::relay::{verify, QRelayError, U512};
        let d = U512::from_big_endian(&parent.next_difficulty.ok_or(RelayError::BadTarget)?);
        let (_, v) = verify(raw, d).map_err(|e| match e {
            QRelayError::InsufficientWork | QRelayError::ZeroNonce => RelayError::InsufficientWork,
            QRelayError::Encoding => RelayError::Encoding,
            _ => RelayError::BadState,
        })?;
        if v.number as u64 != parent.height + 1 {
            return Err(RelayError::BadHeight);
        }
        let time = v.time_ms / 1000;
        if time < parent.time {
            return Err(RelayError::TimeNotAfterMedian);
        }
        let added = if d.bits() > 256 { U320::pow2(256) } else { U320::from_le_bytes(&d.to_little_endian()[..32].try_into().unwrap()) };
        let node = RelayNode {
            prev: h.prev,
            height: v.number as u64,
            time,
            bits: 0,
            version: 0,
            work: parent.work.checked_add(added).ok_or(RelayError::BadTarget)?,
            next_difficulty: Some(v.next_difficulty.to_big_endian()),
        };
        self.nodes.insert((chain.id, h.hash), node);
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct MultiShieldParams {
    pow_limit: u32,
    averaging_interval: u64,
    algo_spacing: u64,
    max_adjust_up: u64,
    max_adjust_down: u64,
    local_adjust: u64,
}

/// a * b mod 2^256 (arith_uint256 multiplication).
fn mul_mod256(a: U320, b: U320) -> U320 {
    let (x, y) = (a.limbs(), b.limbs());
    let mut out = [0u64; 4];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 - i {
            let t = out[i + j] as u128 + x[i] as u128 * y[j] as u128 + carry;
            out[i + j] = t as u64;
            carry = t >> 64;
        }
    }
    let mut le = [0u8; 32];
    for (i, l) in out.iter().enumerate() {
        le[8 * i..8 * i + 8].copy_from_slice(&l.to_le_bytes());
    }
    U320::from_le_bytes(&le)
}

/// Proof of work of a relayed header at `target` (its own chain's rules).
pub fn check_header_pow(format: HeaderFormat, h: &ParsedHeader, target: &U320) -> Result<(), RelayError> {
    let meets = |hash: [u8; 32]| if U320::from_le_bytes(&hash) <= *target { Ok(()) } else { Err(RelayError::InsufficientWork) };
    match format {
        HeaderFormat::Bitcoin80(pow) => meets(pow.hash(&h.raw)),
        HeaderFormat::DogeAuxPow => {
            // Dogecoin `CheckAuxPowProofOfWork`: non-legacy blocks carry chain id 0x62
            // (fStrictChainId); merge-mined blocks are judged by their AuxPoW parent's scrypt.
            let legacy = h.version == 1 || (h.version == 2 && h.version >> 16 == 0);
            if !legacy && h.version >> 16 != DOGE_AUX_CHAIN_ID {
                return Err(RelayError::ChainId);
            }
            match &h.auxpow {
                None => meets(PowHash::Scrypt.hash(&h.raw)),
                Some(a) => a.check_with(&h.hash, DOGE_AUX_CHAIN_ID, target, PowHash::Scrypt).map_err(|e| match e {
                    AuxPowError::InsufficientWork => RelayError::InsufficientWork,
                    e => RelayError::AuxPow(e),
                }),
            }
        }
        HeaderFormat::DgbMultiAlgo { odo_interval } => {
            let algo = DgbAlgo::from_version(h.version).ok_or(RelayError::NotImplemented("unknown DigiByte algo"))?;
            meets(algo.pow_hash(&h.raw, odo_interval)?)
        }
        HeaderFormat::QuantusSubstrate => Err(RelayError::NotImplemented("Quantus work is checked with its proven difficulty")),
    }
}

// ---------- relay batches (wire) ----------

/// Headers of one chain relayed in one z0 block, parent first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayBatch {
    pub chain: u8,
    pub headers: Vec<Vec<u8>>,
}

pub fn encode_batches(batches: &[RelayBatch], out: &mut Vec<u8>) {
    out.push(batches.len() as u8);
    for b in batches {
        out.push(b.chain);
        out.extend_from_slice(&(b.headers.len() as u16).to_le_bytes());
        for h in &b.headers {
            out.extend_from_slice(&(h.len() as u32).to_le_bytes());
            out.extend_from_slice(h);
        }
    }
}

pub fn decode_batches(bytes: &[u8], at: &mut usize) -> Option<Vec<RelayBatch>> {
    let take = |at: &mut usize, n: usize| -> Option<&[u8]> {
        let s = bytes.get(*at..at.checked_add(n)?)?;
        *at += n;
        Some(s)
    };
    let n = take(at, 1)?[0];
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let chain = take(at, 1)?[0];
        let count = u16::from_le_bytes(take(at, 2)?.try_into().ok()?);
        let mut headers = Vec::with_capacity(count.min(1024) as usize);
        for _ in 0..count {
            let len = u32::from_le_bytes(take(at, 4)?.try_into().ok()?) as usize;
            if len > MAX_RELAY_HEADER_BYTES {
                return None;
            }
            headers.push(take(at, len)?.to_vec());
        }
        if headers.is_empty() {
            return None;
        }
        out.push(RelayBatch { chain, headers });
    }
    Some(out)
}

// ---------- per-branch view ----------

/// Flatten the layered set every this many layers (bounds membership lookups).
const MAX_LAYERS: u32 = 32;

#[derive(Debug)]
struct Layer {
    parent: Option<Arc<Layer>>,
    added: HashSet<(u8, [u8; 32])>,
    depth: u32,
}

impl Layer {
    fn contains(&self, key: &(u8, [u8; 32])) -> bool {
        let mut l = self;
        loop {
            if l.added.contains(key) {
                return true;
            }
            match &l.parent {
                Some(p) => l = p,
                None => return false,
            }
        }
    }

    fn all(&self) -> HashSet<(u8, [u8; 32])> {
        let mut out = self.parent.as_ref().map(|p| p.all()).unwrap_or_default();
        out.extend(self.added.iter().copied());
        out
    }
}

/// The relay as seen by one z0 block (its branch's history).
#[derive(Clone, Debug)]
pub struct BranchRelay {
    /// Best tip per registry entry (same order as `AnchorParams::chains`).
    tips: Vec<[u8; 32]>,
    set: Arc<Layer>,
}

impl BranchRelay {
    pub fn genesis(params: &AnchorParams) -> Self {
        Self {
            tips: params.chains.iter().map(|c| c.checkpoint.hash).collect(),
            set: Arc::new(Layer { parent: None, added: HashSet::new(), depth: 0 }),
        }
    }

    /// Relayed in this branch, or the chain's checkpoint.
    pub fn contains(&self, chain: &AnchorChain, hash: &[u8; 32]) -> bool {
        *hash == chain.checkpoint.hash || self.set.contains(&(chain.id, *hash))
    }

    /// Best relayed tip of registry entry `index` (`chain`): its checkpoint until relayed, also
    /// for an entry added by a registry update after this view was made.
    pub fn tip(&self, index: usize, chain: &AnchorChain) -> [u8; 32] {
        self.tips.get(index).copied().unwrap_or(chain.checkpoint.hash)
    }

    /// Apply the relay section of a z0 block at `z0_height` with header time `z0_time`.
    pub fn apply(
        &self,
        params: &AnchorParams,
        store: &mut RelayStore,
        z0_height: u64,
        z0_time: u64,
        batches: &[RelayBatch],
    ) -> Result<Self, RelayError> {
        if batches.is_empty() {
            return Ok(self.clone());
        }
        let mut added: HashSet<(u8, [u8; 32])> = HashSet::new();
        let mut tips = self.tips.clone();
        // Entries added by registry updates start at their checkpoint.
        for c in params.chains.iter().skip(tips.len()) {
            tips.push(c.checkpoint.hash);
        }
        let mut seen_chains = HashSet::new();
        for batch in batches {
            let index = params.index(batch.chain).ok_or(RelayError::UnknownChain(batch.chain))?;
            let chain = &params.chains[index];
            if !seen_chains.insert(batch.chain) {
                return Err(RelayError::DuplicateBatch(batch.chain));
            }
            if !chain.active_at(z0_height) {
                return Err(RelayError::Inactive(batch.chain));
            }
            if let Some(why) = chain.unimplemented() {
                return Err(RelayError::NotImplemented(why));
            }
            if batch.headers.len() > chain.max_headers_per_block as usize {
                return Err(RelayError::TooManyHeaders(batch.chain));
            }
            for raw in &batch.headers {
                let h = parse_header(chain.format, raw)?;
                let key = (chain.id, h.hash);
                if self.contains(chain, &h.hash) || added.contains(&key) {
                    return Err(RelayError::Duplicate);
                }
                if !(self.contains(chain, &h.prev) || added.contains(&(chain.id, h.prev))) {
                    return Err(RelayError::UnknownPrev);
                }
                if h.time > z0_time.saturating_add(FUTURE_LIMIT) {
                    return Err(RelayError::TimeTooNew);
                }
                store.validate_insert(chain, &h, raw)?;
                // Quantus headers learn their time from their proof.
                if store.get(chain.id, &h.hash).expect("just inserted").time > z0_time.saturating_add(FUTURE_LIMIT) {
                    return Err(RelayError::TimeTooNew);
                }
                added.insert(key);
                let new = store.get(chain.id, &h.hash).expect("just inserted").work;
                let best = store.get(chain.id, &tips[index]).expect("tips are stored").work;
                if new > best {
                    tips[index] = h.hash;
                }
            }
        }
        let set = if self.set.depth + 1 >= MAX_LAYERS {
            let mut all = self.set.all();
            all.extend(added);
            Arc::new(Layer { parent: None, added: all, depth: 0 })
        } else {
            Arc::new(Layer { parent: Some(self.set.clone()), added, depth: self.set.depth + 1 })
        };
        Ok(Self { tips, set })
    }

    /// Blocks `hash` is below the best tip of entry `index` if it is on the best branch within
    /// `max_behind` blocks; None otherwise.
    pub fn depth_below_tip(&self, store: &RelayStore, chain: &AnchorChain, index: usize, hash: &[u8; 32], max_behind: u64) -> Option<u64> {
        let mut cursor = self.tip(index, chain);
        for k in 0..=max_behind {
            if cursor == *hash {
                return Some(k);
            }
            let n = store.get(chain.id, &cursor)?;
            if cursor == chain.checkpoint.hash {
                return None;
            }
            cursor = n.prev;
        }
        None
    }
}

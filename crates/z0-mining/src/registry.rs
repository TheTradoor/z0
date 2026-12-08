//! Approved anchor chains registry (docs/parent-anchoring.md 3.2; consensus data).
//!
//! One `AnchorChain` per approved external chain. A z0 seal must prove its work extends a recent,
//! healthy, real tip of an active anchor chain of its proof family; an AuxPoW seal's parent is
//! always such a chain (`anchor`). The
//! registry is network data: it is fixed per network profile and changed only by a release with
//! an activation height (adding a chain is a hard fork; deactivating one a soft fork).
//!
//! Anchoring is OFF unless a network sets `AnchorParams` (`Chain::set_anchoring`): the dev network
//! and every network.json without an `anchoring` block keep their exact pre-anchoring rules.
//!
//! Implementation status per header format (see the doc's "Implementation status"):
//! - `Bitcoin80` (SHA256d or scrypt; eCash, Litecoin, BC2-style chains): relay and anchors.
//! - `DogeAuxPow` (Dogecoin: 80-byte header, Namecoin AuxPoW when merge-mined): relay, parent
//!   and co-child anchors.
//! - `DgbMultiAlgo` (DigiByte): the five active algorithms (SHA256d, scrypt, Skein, Qubit,
//!   Odo; `crate::dgb`), MultiShield V4 per-algo difficulty and DigiByte's geometric-mean
//!   chain work, all verified against 300 consecutive real mainnet headers (design 3.4/Q4).
//!   Groestl (inactive since Odo) is refused, so checkpoints must be post-Odo.
//! - `QuantusSubstrate` (Q13): relayed headers carry a read proof (BlakeTwo256 state trie,
//!   `z0_qpow::trie`, verified against sp-trie-generated proofs) of the block's
//!   `QPoW::CurrentDifficulty` and `QPoW::LastBlockTime`; the next header's work is checked
//!   against the proven difficulty (`z0_qpow::relay`). QPoW seals anchor in the parent
//!   position (their Quantus header's `parent_hash`).

use crate::auxpow::PowHash;
use crate::big::U320;
use crate::parents::ProofFamily;
use crate::treasury::PPM;

/// Dogecoin's merged-mining chain id (`nAuxpowChainId`, chainparams.cpp, all networks).
pub const DOGE_AUX_CHAIN_ID: u32 = 0x62;
/// Dogecoin's AuxPoW version flag (`CPureBlockHeader::VERSION_AUXPOW`, 1 << 8).
pub const AUXPOW_VERSION_FLAG: u32 = 1 << 8;
/// Maximum registry entries (the anchor id is a u8).
pub const MAX_ANCHOR_CHAINS: usize = 64;

/// Where an anchor chain's block sits relative to the z0 seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Position {
    /// The AuxPoW parent header itself.
    Parent,
    /// Another chain's block in the same merged-mining tree as z0 (e.g. Dogecoin, chain id 0x62).
    CoChild { aux_chain_id: u32 },
}

/// Which positions an entry may be used in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Positions {
    pub parent: bool,
    pub cochild: Option<u32>,
}

impl Positions {
    pub fn allows(&self, p: Position) -> bool {
        match p {
            Position::Parent => self.parent,
            Position::CoChild { aux_chain_id } => self.cochild == Some(aux_chain_id),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderFormat {
    /// 80-byte Bitcoin-format header; link hash SHA256d, work hash per `PowHash`.
    Bitcoin80(PowHash),
    /// Dogecoin: 80-byte header followed, when `version & 0x100`, by its Namecoin AuxPoW in
    /// Dogecoin's own serialization. Work: scrypt of the header (plain) or of the AuxPoW parent.
    DogeAuxPow,
    /// DigiByte multi-algo 80-byte header (algo in version bits 8..11); `odo_interval` is the
    /// network's `nOdoShapechangeInterval` (mainnet 864,000 s).
    DgbMultiAlgo { odo_interval: u32 },
    /// Quantus (Substrate) header with QPoW seal. Not yet relayable.
    QuantusSubstrate,
}

/// The chain's own difficulty rule: the exact `bits` every header must carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DifficultyRule {
    /// Every header carries exactly `bits` (regtest `fPowNoRetargeting`).
    Fixed { bits: u32 },
    /// Bitcoin-style retarget every `interval` blocks, 4x clamp. `litecoin`: Litecoin's
    /// look-back (one block further except the first period) and its 1-bit overflow shift.
    Retarget { interval: u64, timespan: u64, pow_limit: u32, litecoin: bool },
    /// Dogecoin DigiShield v3 (per block; heights >= 145,000 on mainnet). `min_difficulty`:
    /// testnet's rule (dogecoin src/dogecoin.cpp `AllowDigishieldMinDifficultyForBlock`): from
    /// `from_height` (157,500), a block more than `after_seconds` (2 x 60 s) after its parent
    /// may use the pow limit.
    DigiShield { timespan: u64, pow_limit: u32, min_difficulty: Option<MinDifficulty> },
    /// aserti3-2d (eCash): reference block `anchor_height` with `anchor_bits`, whose parent has
    /// time `anchor_parent_time`.
    Asert { anchor_height: u64, anchor_bits: u32, anchor_parent_time: u64, spacing: u64, half_life: u64, pow_limit: u32 },
    /// DigiByte MultiShield V4 (per algo; mainnet: pow limit 0x1e0fffff, averaging interval 10,
    /// algo spacing 75 s = 5 algos x 15 s, max adjust up 8%, down 16%, local adjust 4%).
    MultiShield { pow_limit: u32, averaging_interval: u64, algo_spacing: u64, max_adjust_up: u64, max_adjust_down: u64, local_adjust: u64 },
    /// Quantus `pallet_qpow::CurrentDifficulty` read from storage proofs; the health floor is
    /// `min_difficulty` (pallet_qpow's own minimum is 2^17).
    QuantusStorageProof { min_difficulty: u64 },
}

/// Testnet minimum-difficulty blocks (DigiShield chains).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinDifficulty {
    pub from_height: u64,
    pub after_seconds: u64,
}

/// A header known below the checkpoint, for rules that look back (MTP, retarget, DigiShield).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AncestorInfo {
    pub height: u64,
    pub time: u64,
    pub bits: u32,
    /// Block version (DigiByte: carries the algo).
    pub version: u32,
}

/// Where the relay of a chain starts. `hash` is the link hash in internal byte order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayCheckpoint {
    pub hash: [u8; 32],
    pub height: u64,
    pub time: u64,
    pub bits: u32,
    /// The checkpoint block's version (DigiByte: its algo).
    pub version: u32,
    /// Quantus: `CurrentDifficulty` in the checkpoint block's state (U512, big-endian), the
    /// difficulty its child must meet.
    pub next_difficulty: Option<[u8; 64]>,
    pub cumulative_work: U320,
    /// Ancestors below the checkpoint (any order), as far back as the rule needs: the 10 before
    /// it for the median time past, the period start for a retarget rule, and for DigiByte the
    /// 60 blocks below it plus the last block of every algo.
    pub history: Vec<AncestorInfo>,
}

/// Minimum subsidy of the anchor chain's coinbase at a height: max(initial >> (height /
/// halving_interval), tail). The treasury output must carry its share of at least this (Q9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subsidy {
    pub initial: u64,
    pub halving_interval: u64,
    pub tail: u64,
}

impl Subsidy {
    pub fn at(&self, height: u64) -> u64 {
        let halvings = height.checked_div(self.halving_interval).unwrap_or(0);
        let base = if halvings >= 64 { 0 } else { self.initial >> halvings };
        base.max(self.tail)
    }
}

/// A protocol cut that must be visibly paid first (eCash: miner fund 32%, treasury 58%).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReducedRate {
    pub marker_script: Vec<u8>,
    pub marker_min_ppm: u64,
    pub treasury_ppm: u64,
}

/// Per-anchor treasury rule (R5): the anchor coinbase pays `script` at least `share_ppm` of
/// max(coinbase total, subsidy at the anchored height).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorTreasury {
    pub script: Vec<u8>,
    pub share_ppm: u64,
    pub reduced: Option<ReducedRate>,
    pub subsidy: Option<Subsidy>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorChain {
    /// Index used in seals and relay batches; unique in the registry.
    pub id: u8,
    pub name: String,
    pub ticker: String,
    /// Proof families this chain anchors (DigiByte: SHA256d and Scrypt).
    pub families: Vec<ProofFamily>,
    pub positions: Positions,
    /// First z0 height whose blocks may relay its headers or anchor to it.
    pub activation: u64,
    /// First z0 height that may no longer (soft fork).
    pub deactivation: Option<u64>,
    pub format: HeaderFormat,
    pub difficulty: DifficultyRule,
    pub checkpoint: RelayCheckpoint,
    /// An anchor may be at most this many blocks below the relayed best tip.
    pub freshness_n: u64,
    /// The anchor's time may be at most this many seconds before the z0 header time.
    pub max_tip_age: u64,
    /// Health floor: the required target at the anchor must be at most this (difficulty floor).
    pub floor_target: U320,
    pub max_headers_per_block: u32,
    pub treasury: AnchorTreasury,
    /// The coinbase scriptSig starts with the BIP34 height push, which must be anchor + 1.
    pub bip34: bool,
}

impl AnchorChain {
    pub fn active_at(&self, height: u64) -> bool {
        height >= self.activation && self.deactivation.is_none_or(|d| height < d)
    }

    /// Why this chain cannot be relayed or anchored yet, if so. Every current format is
    /// implemented.
    pub fn unimplemented(&self) -> Option<&'static str> {
        None
    }
}

/// network.json `anchoring` (docs/parent-anchoring.md): the registry plus when anchors become
/// mandatory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorParams {
    pub chains: Vec<AnchorChain>,
    /// From this z0 height every seal must carry anchors of its family, all valid.
    /// Before it, anchors and relay headers are optional (but checked when present).
    pub required_from: u64,
    /// Dev only: QPoW seals are exempt from the anchor requirement.
    pub dev_qpow_unanchored: bool,
}

impl AnchorParams {
    pub fn chain(&self, id: u8) -> Option<&AnchorChain> {
        self.chains.iter().find(|c| c.id == id)
    }

    pub fn index(&self, id: u8) -> Option<usize> {
        self.chains.iter().position(|c| c.id == id)
    }

    pub fn validate(&self, z0_aux_chain_id: u32) -> Result<(), &'static str> {
        if self.chains.len() > MAX_ANCHOR_CHAINS {
            return Err("anchoring: too many registry entries");
        }
        for (i, c) in self.chains.iter().enumerate() {
            if self.chains[..i].iter().any(|d| d.id == c.id) {
                return Err("anchoring: duplicate chain id");
            }
            if c.families.is_empty() {
                return Err("anchoring: a chain must anchor at least one family");
            }
            if !c.positions.parent && c.positions.cochild.is_none() {
                return Err("anchoring: a chain needs a position");
            }
            if c.positions.cochild == Some(z0_aux_chain_id) {
                return Err("anchoring: a co-child cannot use z0's aux chain id");
            }
            let fits = |f: ProofFamily| match (c.format, f) {
                (HeaderFormat::Bitcoin80(PowHash::Sha256d), ProofFamily::Sha256dAuxPow) => true,
                (HeaderFormat::Bitcoin80(PowHash::Scrypt) | HeaderFormat::DogeAuxPow, ProofFamily::ScryptAuxPow) => true,
                (HeaderFormat::DgbMultiAlgo { .. }, ProofFamily::Sha256dAuxPow | ProofFamily::ScryptAuxPow) => true,
                (HeaderFormat::QuantusSubstrate, ProofFamily::QuantusQpow) => true,
                _ => false,
            };
            if !c.families.iter().all(|&f| fits(f)) {
                return Err("anchoring: header format does not fit the chain's families");
            }
            if c.positions.cochild.is_some() && !matches!(c.format, HeaderFormat::DogeAuxPow | HeaderFormat::Bitcoin80(_)) {
                return Err("anchoring: co-child anchors need an 80-byte header format");
            }
            if c.deactivation.is_some_and(|d| d <= c.activation) {
                return Err("anchoring: deactivation must be above activation");
            }
            let t = &c.treasury;
            if t.script.is_empty() || t.share_ppm > PPM {
                return Err("anchoring: treasury script must be set and its share <= 100%");
            }
            if let Some(r) = &t.reduced {
                if r.marker_script.is_empty() || r.marker_script == t.script || r.marker_min_ppm + r.treasury_ppm > PPM {
                    return Err("anchoring: reduced rate needs a distinct marker and must fit within 100%");
                }
            }
            if c.floor_target.is_zero() || c.floor_target.to_le_bytes().is_none() || c.max_headers_per_block == 0 {
                return Err("anchoring: floor target and header cap must be set");
            }
            if c.freshness_n >= crate::relay::RELAY_WINDOW {
                return Err("anchoring: freshness must be below the relay window");
            }
            let reads = match c.difficulty {
                DifficultyRule::Retarget { interval, .. } => interval,
                DifficultyRule::MultiShield { averaging_interval, .. } => averaging_interval.saturating_mul(5),
                _ => 0,
            };
            if reads.saturating_add(crate::work::MEDIAN_WINDOW as u64) >= crate::relay::RELAY_LOOKBACK {
                return Err("anchoring: the difficulty rule reads further back than the relay keeps");
            }
            if matches!(c.format, HeaderFormat::DgbMultiAlgo { odo_interval: 0 }) {
                return Err("anchoring: DigiByte needs its Odo shapechange interval");
            }
            // DigiByte: MultiShield, or fixed bits (regtest, `fEasyPow`); MultiShield only for it.
            let dgb = matches!(c.format, HeaderFormat::DgbMultiAlgo { .. });
            match c.difficulty {
                DifficultyRule::MultiShield { .. } if !dgb => return Err("anchoring: MultiShield is DigiByte's rule"),
                DifficultyRule::MultiShield { .. } | DifficultyRule::Fixed { .. } => {}
                _ if dgb => return Err("anchoring: DigiByte uses MultiShield (or fixed regtest bits)"),
                _ => {}
            }
            let quantus = matches!(c.format, HeaderFormat::QuantusSubstrate);
            if quantus != matches!(c.difficulty, DifficultyRule::QuantusStorageProof { .. }) {
                return Err("anchoring: Quantus headers go with storage-proof difficulty, and only they");
            }
            if quantus {
                if c.checkpoint.next_difficulty.is_none_or(|d| d == [0; 64]) {
                    return Err("anchoring: a Quantus checkpoint needs its proven next difficulty");
                }
                continue; // `bits` and `floor_target` do not apply to Quantus
            }
            if crate::relay::compact_to_target(c.checkpoint.bits).is_none() {
                return Err("anchoring: checkpoint bits are not a valid target");
            }
        }
        Ok(())
    }
}

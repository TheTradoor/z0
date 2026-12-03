//! Note scanner: reward notes, spends of our notes, and received payment outputs.
//!
//! Every block's reward notes have public openings (`BlockBody::reward_openings`, same order as
//! `reward_outputs`). A note is ours when its opening's capability bytes equal our capability.
//! We record it only if the opening recomputes to the published commitment at the same index;
//! an opening that does not match (a lying node, a forged block) is ignored and counted.
//!
//! Payments (`getblocks {statements: true}`): every input nullifier is compared with the
//! nullifiers of our notes (known once the keys were unlocked: when we spend, or when
//! [`crate::receive`] runs), which marks the note spent and its pending send mined. Payment
//! outputs are encrypted to their recipient (ML-KEM envelope); finding ours needs the keys, so
//! the scanner only remembers the heights of blocks with payments (`undecrypted`) and
//! [`crate::receive`] trial-decrypts them when the wallet is unlocked.
//!
//! The scanner trusts the node for block validity and best-chain selection (node-backed
//! wallet). It tracks the ids of the last [`RETAINED_BLOCK_IDS`] blocks so a reorg reported by
//! the node rewinds notes above the fork point; a reorg deeper than that rescans from genesis.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use z0_ledger::issuance::{RewardOpening, RewardRole};
use z0_relation::PaymentStatement;

use crate::{is_mature_after, WalletError};

/// Block ids kept for reorg detection.
pub const RETAINED_BLOCK_IDS: usize = 1024;

/// A block as the scanner needs it (decoded from `getblocks`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanBlock {
    pub height: u64,
    pub id: [u8; 64],
    pub parent: [u8; 64],
    pub reward_outputs: Vec<[u8; 64]>,
    pub reward_openings: Vec<Vec<u8>>,
    /// Canonical payment statements in block order (empty if the node did not send them).
    pub payment_statements: Vec<Vec<u8>>,
    /// Stake transactions `(kind byte, canonical statement)` in block order (P6; empty if the
    /// node did not send them).
    pub stake_statements: Vec<(u8, Vec<u8>)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoteRole {
    Miner,
    Development,
    Staking,
    /// A payment output to us (received, or our own change).
    Payment,
    /// Emission v2 founders' reward note (reward origin, matures like every reward).
    Founder,
    /// Emission v2 genesis premine note to the launch reserve (reward origin).
    #[serde(rename = "launch-reserve")]
    LaunchReserve,
}

impl From<RewardRole> for NoteRole {
    fn from(r: RewardRole) -> Self {
        match r {
            RewardRole::Miner => Self::Miner,
            RewardRole::Development => Self::Development,
            RewardRole::Staking => Self::Staking,
            RewardRole::Founder => Self::Founder,
            RewardRole::LaunchReserve => Self::LaunchReserve,
        }
    }
}

/// One of our notes. For reward notes serial and blinding are public (they travel in the
/// opening) and are kept because spending the note needs them. For payment notes (`role:
/// payment`) `opening` holds the decrypted note opening (hex), from which the note is rebuilt
/// with the keys when it is spent; serial and blinding are then empty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub height: u64,
    /// Hex block id.
    pub block_id: String,
    /// Index of the note among the block's reward outputs, or (payment notes) the output index
    /// within its payment.
    pub index: u32,
    pub role: NoteRole,
    /// Atoms.
    pub amount: u64,
    /// Hex 64-byte note commitment.
    pub commitment: String,
    pub serial: String,
    pub blinding: String,
    /// Payment notes: the private note opening (hex). NOT public: it reveals the amount and
    /// blinding to whoever reads the wallet file (the file is 0600; see docs/wallet.md).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening: Option<String>,
    /// Height of the best-chain block that spent this note, once seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spent_height: Option<u64>,
    /// Which keys own the note when they are not the wallet's own: `claim:<bond>:<epoch>` for
    /// a staking claim (a fresh derived capability per claim, `crate::stake`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

impl Note {
    /// Whether the note has a reward origin (reward maturity applies, and spends claim
    /// `OriginKindClaim::Reward`). The genesis premine (`LaunchReserve`) is an ordinary origin:
    /// unlocked, spendable once final (genesis always is).
    pub fn is_reward(&self) -> bool {
        !matches!(self.role, NoteRole::Payment | NoteRole::LaunchReserve)
    }
}

/// A payment this wallet built, proved and submitted, until it is final or expires.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSpend {
    /// Mempool payment id (hex) as returned by `submitpayment`.
    pub id: String,
    /// Commitments of the spent notes (hex).
    pub inputs: Vec<String>,
    /// Their nullifiers (hex), as published in the statement.
    pub nullifiers: Vec<String>,
    /// Output commitments (hex).
    pub outputs: Vec<String>,
    /// Atoms to the recipient, fee and change.
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
    /// Recipient fingerprint (or contact label).
    pub to: String,
    pub reference_height: u64,
    /// The payment can be mined in blocks up to this height; after it, it can never be mined
    /// and the inputs are released.
    pub valid_until_height: u64,
    /// Unix seconds when it was submitted.
    pub created_unix: u64,
    /// Best-chain height that mined it, once seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mined_height: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRef {
    pub height: u64,
    /// Hex block id.
    pub id: String,
}

/// Scan cursor and found notes (the public part of the wallet file).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanState {
    /// Contiguous best-chain blocks last scanned, oldest first (at most `RETAINED_BLOCK_IDS`).
    pub recent: Vec<BlockRef>,
    pub notes: Vec<Note>,
    /// Heights of scanned blocks with payments whose outputs were not trial-decrypted yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undecrypted: Vec<u64>,
    /// Note commitment (hex) to its nullifier (hex), learned with the keys. Kept across rescans.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub nullifiers: BTreeMap<String, String>,
    /// Submitted payments not final yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<PendingSpend>,
    /// The node's finalized height at the last sync (payment notes are spendable once final).
    #[serde(default)]
    pub finalized: u64,
    /// The chain's reward maturity in blocks, learned at sync (0: the dev schedule's
    /// [`crate::REWARD_MATURITY`]; main and test: 20,160).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reward_maturity: u64,
    /// First height to scan (a restore's `--birthday`; 0 scans from genesis).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub birthday: u64,
    /// Note commitment (hex) -> subaddress index, for notes paid to a subaddress (index 0, the
    /// primary address, is not stored).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub address_of: BTreeMap<String, u32>,
    /// Payments this wallet sent, kept after they are final (outgoing history and sender
    /// payment proofs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sent: Vec<SentPayment>,
    /// Staking claim capabilities to look for (`stake::capability_digest` to note key). Kept
    /// across rescans.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub claim_watch: BTreeMap<String, String>,
    /// Outputs this wallet built itself outside payments (bond exits): commitment to opening.
    /// Kept across rescans.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub expected_outputs: BTreeMap<String, ExpectedOutput>,
}

/// One payment this wallet built and submitted: the recipient output's opening lets the sender
/// prove the payment later (`crate::payproof`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentPayment {
    /// Mempool payment id (hex).
    pub id: String,
    /// The recipient output's commitment (hex).
    pub commitment: String,
    /// The recipient output's note opening (hex). NOT public: it reveals this note's amount
    /// and blinding (but not its nullifier).
    pub opening: String,
    /// The recipient's capability (hex).
    pub recipient: String,
    /// Contact label or fingerprint.
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    /// Commitments of the spent notes (hex).
    pub inputs: Vec<String>,
    /// The change output(s) to ourselves (hex), not shown as incoming transfers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub change_outputs: Vec<String>,
    pub created_unix: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// An output whose opening this wallet already knows (it built it), e.g. a bond exit's note.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedOutput {
    pub amount: u64,
    /// Hex private note opening (as `Note::opening`).
    pub opening: String,
    /// Hex bond nullifier the exit publishes.
    pub bond_nullifier: String,
}

/// What one block contributed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockScan {
    pub new_notes: usize,
    /// Openings with our capability whose commitment did not match: ignored.
    pub forged: usize,
    /// Our notes this block spent.
    pub spent: usize,
    /// Reward openings for a commitment we already hold: not credited again.
    pub duplicate: usize,
}

/// Result of applying a block.
#[derive(Debug, PartialEq, Eq)]
pub enum Apply {
    Applied(BlockScan),
    /// The block does not extend our cursor (wrong height or parent): the chain changed.
    Mismatch,
}

/// Unspent notes at the scanned tip. `total = mature + immature`; `spendable` is the part of
/// `mature` not locked by a pending send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Balance {
    pub total: u64,
    pub mature: u64,
    pub immature: u64,
    pub miner: u64,
    pub development: u64,
    pub staking: u64,
    /// Emission v2 founders' reward notes.
    pub founder: u64,
    /// Emission v2 genesis premine (launch reserve) notes.
    pub launch_reserve: u64,
    /// Received payment outputs (including our own change).
    pub received: u64,
    /// Notes locked by a submitted payment that is not mined yet.
    pub pending_out: u64,
    pub spendable: u64,
    /// Tip height the maturity was computed at.
    pub tip: u64,
}

impl ScanState {
    /// Last scanned block, if any.
    pub fn cursor(&self) -> Option<&BlockRef> {
        self.recent.last()
    }

    /// Height of the next block to scan.
    pub fn next_height(&self) -> u64 {
        self.cursor().map_or(self.birthday, |c| c.height + 1)
    }

    /// Subaddress index a note was paid to (0: the primary address).
    pub fn address_index(&self, commitment: &str) -> u32 {
        self.address_of.get(commitment).copied().unwrap_or(0)
    }

    /// Oldest height we still hold an id for.
    pub fn oldest(&self) -> Option<u64> {
        self.recent.first().map(|r| r.height)
    }

    /// Id we recorded at `height`, if retained.
    pub fn id_at(&self, height: u64) -> Option<&str> {
        let first = self.oldest()?;
        let i = usize::try_from(height.checked_sub(first)?).ok()?;
        self.recent.get(i).map(|r| r.id.as_str())
    }

    /// Scan one block for notes paying `capability` on `chain_id`/`protocol_version`.
    pub fn apply(&mut self, b: &ScanBlock, capability: &[u8], chain_id: [u8; 32], protocol_version: u32) -> Apply {
        self.apply_addresses(b, &[(0, capability)], chain_id, protocol_version)
    }

    /// As [`apply`](Self::apply), for reward notes paying any of `addresses` (index,
    /// capability bytes); notes to a subaddress are recorded in `address_of`.
    pub fn apply_addresses(&mut self, b: &ScanBlock, addresses: &[(u32, &[u8])], chain_id: [u8; 32], protocol_version: u32) -> Apply {
        if b.height != self.next_height() {
            return Apply::Mismatch;
        }
        if let Some(c) = self.cursor() {
            if c.id != hex::encode(b.parent) {
                return Apply::Mismatch;
            }
        }
        let mut out = BlockScan::default();
        let block_id = hex::encode(b.id);
        for (i, raw) in b.reward_openings.iter().enumerate() {
            let Ok(o) = RewardOpening::from_bytes(raw) else { continue };
            let Some(&(index, _)) = addresses.iter().find(|(_, c)| *c == o.capability.as_slice()) else {
                continue;
            };
            let published = b.reward_outputs.get(i);
            match o.commitment(chain_id, protocol_version) {
                Ok(c) if Some(&c) == published && self.notes.iter().any(|n| n.commitment == hex::encode(c)) => {
                    // Same commitment as a note we already hold (in this or an earlier block):
                    // one opening, one spendable note. Credit it once (burning-bug class).
                    out.duplicate += 1;
                }
                Ok(c) if Some(&c) == published => {
                    out.new_notes += 1;
                    if index != 0 {
                        self.address_of.insert(hex::encode(c), index);
                    }
                    self.notes.push(Note {
                        height: b.height,
                        block_id: block_id.clone(),
                        index: i as u32,
                        role: o.role.into(),
                        amount: o.amount,
                        commitment: hex::encode(c),
                        serial: hex::encode(o.serial),
                        blinding: hex::encode(o.blinding),
                        opening: None,
                        spent_height: None,
                        key: None,
                    });
                }
                _ => out.forged += 1,
            }
        }
        self.apply_stake(b, &block_id, chain_id, protocol_version, &mut out);
        for raw in &b.payment_statements {
            let Ok(s) = PaymentStatement::from_bytes(raw) else { continue };
            for nf in s.input_nullifiers.iter().map(hex::encode) {
                for p in self.pending.iter_mut().filter(|p| p.nullifiers.contains(&nf)) {
                    p.mined_height.get_or_insert(b.height);
                }
                for n in self.notes.iter_mut().filter(|n| n.spent_height.is_none()) {
                    if self.nullifiers.get(&n.commitment) == Some(&nf) {
                        n.spent_height = Some(b.height);
                        out.spent += 1;
                    }
                }
            }
        }
        if !b.payment_statements.is_empty() {
            self.undecrypted.push(b.height);
        }
        self.recent.push(BlockRef { height: b.height, id: block_id });
        if self.recent.len() > RETAINED_BLOCK_IDS {
            let extra = self.recent.len() - RETAINED_BLOCK_IDS;
            self.recent.drain(..extra);
        }
        Apply::Applied(out)
    }

    /// Stake transactions of a block: bond creations and exits spend (our inputs, our bonds),
    /// attestations mint claim notes (ours when the claim capability is watched), and exits
    /// create the output note we built.
    fn apply_stake(&mut self, b: &ScanBlock, block_id: &str, chain_id: [u8; 32], protocol_version: u32, out: &mut BlockScan) {
        use z0_stake::{AttestationStatement, BondCreateStatement, BondExitStatement};
        let mut spent_now: Vec<String> = Vec::new();
        for (i, (kind, raw)) in b.stake_statements.iter().enumerate() {
            match kind {
                1 => {
                    if let Ok(s) = BondCreateStatement::from_bytes(raw) {
                        spent_now.extend(s.input_nullifiers.iter().map(hex::encode));
                    }
                }
                2 => {
                    let Ok(s) = BondExitStatement::from_bytes(raw) else { continue };
                    let nf = hex::encode(s.bond_nullifier);
                    spent_now.push(nf.clone());
                    let c = hex::encode(s.output.commitment);
                    if let Some(e) = self.expected_outputs.get(&c).filter(|e| e.bond_nullifier == nf) {
                        if !self.notes.iter().any(|n| n.commitment == c) {
                            out.new_notes += 1;
                            self.notes.push(Note {
                                height: b.height,
                                block_id: block_id.to_string(),
                                index: i as u32,
                                role: NoteRole::Payment,
                                amount: e.amount,
                                commitment: c,
                                serial: String::new(),
                                blinding: String::new(),
                                opening: Some(e.opening.clone()),
                                spent_height: None,
                                key: None,
                            });
                        }
                    }
                }
                3 => {
                    let Ok(s) = AttestationStatement::from_bytes(raw) else { continue };
                    let Some(key) = self.claim_watch.get(&crate::stake::capability_digest(&s.claim.capability)) else { continue };
                    let Ok(o) = RewardOpening::from_bytes(&s.claim.to_bytes().unwrap_or_default()) else { continue };
                    match (o.commitment(chain_id, protocol_version), s.claim_commitment()) {
                        (Ok(c), Ok(published)) if c == published => {
                            let c = hex::encode(c);
                            if !self.notes.iter().any(|n| n.commitment == c) {
                                out.new_notes += 1;
                                self.notes.push(Note {
                                    height: b.height,
                                    block_id: block_id.to_string(),
                                    index: i as u32,
                                    role: NoteRole::Staking,
                                    amount: o.amount,
                                    commitment: c,
                                    serial: hex::encode(o.serial),
                                    blinding: hex::encode(o.blinding),
                                    opening: None,
                                    spent_height: None,
                                    key: Some(key.clone()),
                                });
                            }
                        }
                        _ => out.forged += 1,
                    }
                }
                _ => {}
            }
        }
        for nf in spent_now {
            for p in self.pending.iter_mut().filter(|p| p.nullifiers.contains(&nf)) {
                p.mined_height.get_or_insert(b.height);
            }
            for n in self.notes.iter_mut().filter(|n| n.spent_height.is_none()) {
                if self.nullifiers.get(&n.commitment) == Some(&nf) {
                    n.spent_height = Some(b.height);
                    out.spent += 1;
                }
            }
        }
    }

    /// Forget everything above `height` (keep `height` itself). If `height` is older than the
    /// retained ids, reset completely (rescan from genesis). Returns blocks unwound.
    pub fn rewind_to(&mut self, height: u64) -> u64 {
        let before = self.next_height();
        match self.oldest() {
            Some(first) if height >= first => {
                let keep = usize::try_from(height - first + 1).unwrap_or(usize::MAX);
                self.recent.truncate(keep);
                self.notes.retain(|n| n.height <= height);
                for n in &mut self.notes {
                    if n.spent_height.is_some_and(|h| h > height) {
                        n.spent_height = None;
                    }
                }
                for p in &mut self.pending {
                    if p.mined_height.is_some_and(|h| h > height) {
                        p.mined_height = None;
                    }
                }
                self.undecrypted.retain(|h| *h <= height);
            }
            _ => self.reset(),
        }
        before - self.next_height()
    }

    /// Forget all blocks and notes (a rescan from genesis finds them again). Pending sends and
    /// learned nullifiers are kept; pending sends are no longer considered mined.
    pub fn reset(&mut self) {
        self.recent.clear();
        self.notes.clear();
        self.undecrypted.clear();
        for p in &mut self.pending {
            p.mined_height = None;
        }
    }

    /// Whether a not-yet-mined pending send spends this note.
    pub fn is_pending(&self, n: &Note) -> bool {
        self.pending.iter().any(|p| p.mined_height.is_none() && p.inputs.contains(&n.commitment))
    }

    /// The reward maturity this wallet applies (the chain's, learned at sync).
    pub fn maturity(&self) -> u64 {
        if self.reward_maturity == 0 {
            crate::REWARD_MATURITY
        } else {
            self.reward_maturity
        }
    }

    /// Whether `n` can be spent now: unspent, not locked by a pending send, final (its block at
    /// or below the node's finalized height, so a final anchor contains it) and, for rewards,
    /// mature at the scanned tip.
    pub fn is_spendable(&self, n: &Note) -> bool {
        let tip = self.cursor().map_or(0, |c| c.height);
        n.spent_height.is_none()
            && !self.is_pending(n)
            && n.height <= self.finalized
            && (!n.is_reward() || is_mature_after(n.height, tip, self.maturity()))
    }

    /// Drop pending sends that can no longer be mined (`tip >= valid_until_height` and not
    /// mined: their inputs are spendable again) and those mined at or below the finalized
    /// height (done). Returns (expired, completed).
    pub fn settle_pending(&mut self, tip: u64) -> (usize, usize) {
        let before = self.pending.len();
        let finalized = self.finalized;
        let mut expired = 0;
        self.pending.retain(|p| match p.mined_height {
            None if tip >= p.valid_until_height => {
                expired += 1;
                false
            }
            Some(h) if h <= finalized => false,
            _ => true,
        });
        (expired, before - self.pending.len() - expired)
    }

    /// Balance at the scanned tip (unspent notes only).
    pub fn balance(&self) -> Balance {
        let tip = self.cursor().map_or(0, |c| c.height);
        let mut b = Balance { tip, ..Balance::default() };
        for n in self.notes.iter().filter(|n| n.spent_height.is_none()) {
            b.total = b.total.saturating_add(n.amount);
            let mature = if n.is_reward() { is_mature_after(n.height, tip, self.maturity()) } else { n.height <= self.finalized };
            if mature {
                b.mature = b.mature.saturating_add(n.amount);
            } else {
                b.immature = b.immature.saturating_add(n.amount);
            }
            if self.is_pending(n) {
                b.pending_out = b.pending_out.saturating_add(n.amount);
            } else if self.is_spendable(n) {
                b.spendable = b.spendable.saturating_add(n.amount);
            }
            let role = match n.role {
                NoteRole::Miner => &mut b.miner,
                NoteRole::Development => &mut b.development,
                NoteRole::Staking => &mut b.staking,
                NoteRole::Payment => &mut b.received,
                NoteRole::Founder => &mut b.founder,
                NoteRole::LaunchReserve => &mut b.launch_reserve,
            };
            *role = role.saturating_add(n.amount);
        }
        b
    }
}

/// Parse a 64-byte hex id.
pub(crate) fn hex64(s: &str, what: &str) -> Result<[u8; 64], WalletError> {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| WalletError::Format(format!("{what}: expected 64-byte hex")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_ledger::issuance::SplitIssuance;
    use z0_relation::WalletKeys;

    const CHAIN: [u8; 32] = *b"z0-dev\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

    fn cap() -> Vec<u8> {
        WalletKeys::generate().unwrap().recipient_capability(CHAIN).unwrap().to_bytes()
    }

    fn id(tag: u64, height: u64) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[..8].copy_from_slice(&tag.to_be_bytes());
        b[8..16].copy_from_slice(&height.to_be_bytes());
        b
    }

    /// A block at `height` on branch `tag` paying `miner` (60%) and `dev` (10%) like consensus.
    fn block(tag: u64, height: u64, parent_tag: u64, miner: &[u8], dev: &[u8]) -> ScanBlock {
        let rule = SplitIssuance { chain_id: CHAIN, protocol_version: 1, development_capability: dev.to_vec() };
        let (outs, opens) = rule.rewards_for(height, 0, miner, &id(tag, height)).unwrap();
        let parent = if height == 0 { [0; 64] } else { id(parent_tag, height - 1) };
        ScanBlock { height, id: id(tag, height), parent, reward_outputs: outs, reward_openings: opens, payment_statements: vec![], stake_statements: vec![] }
    }

    fn chain(state: &mut ScanState, tag: u64, from: u64, to: u64, parent_tag: u64, miner: &[u8], dev: &[u8]) -> usize {
        let mut found = 0;
        for h in from..=to {
            let pt = if h == from { parent_tag } else { tag };
            match state.apply(&block(tag, h, pt, miner, dev), miner, CHAIN, 1) {
                Apply::Applied(s) => found += s.new_notes,
                Apply::Mismatch => panic!("mismatch at {h}"),
            }
        }
        found
    }

    #[test]
    fn own_vs_foreign_notes() {
        let (mine, other, dev) = (cap(), cap(), cap());
        let mut s = ScanState::default();
        // Genesis (no rewards), then blocks alternating our miner and a foreign one.
        assert_eq!(chain(&mut s, 1, 0, 0, 0, &mine, &dev), 0);
        for h in 1..=4u64 {
            let miner = if h % 2 == 0 { &mine } else { &other };
            let b = block(1, h, 1, miner, &dev);
            assert!(matches!(s.apply(&b, &mine, CHAIN, 1), Apply::Applied(_)));
        }
        assert_eq!(s.notes.len(), 2);
        assert!(s.notes.iter().all(|n| n.role == NoteRole::Miner && n.index == 0 && n.height % 2 == 0));
        let (miner_amt, _, dev_amt) = z0_ledger::issuance::block_split(2, 0).unwrap();
        assert_eq!(s.notes[0].amount, miner_amt);
        let bal = s.balance();
        assert_eq!(bal.total, 2 * miner_amt);
        assert_eq!(bal.miner, bal.total);
        assert_eq!(bal.immature, bal.total);
        assert_eq!(bal.mature, 0);
        assert_eq!(bal.tip, 4);
        // Scanning as the development fund finds the 10% notes.
        let mut d = ScanState::default();
        for h in 0..=2u64 {
            assert!(matches!(d.apply(&block(1, h, 1, &mine, &dev), &dev, CHAIN, 1), Apply::Applied(_)));
        }
        assert_eq!(d.balance().development, 2 * dev_amt);
        assert_eq!(d.notes[0].index, 1);
    }

    #[test]
    fn forged_opening_is_ignored() {
        let (mine, dev) = (cap(), cap());
        let mut s = ScanState::default();
        chain(&mut s, 1, 0, 0, 0, &mine, &dev);
        // A block claiming a bigger amount for us: the opening no longer matches its commitment.
        let mut b = block(1, 1, 1, &mine, &dev);
        let mut o = RewardOpening::from_bytes(&b.reward_openings[0]).unwrap();
        o.amount *= 100;
        b.reward_openings[0] = o.to_bytes();
        match s.apply(&b, &mine, CHAIN, 1) {
            Apply::Applied(r) => assert_eq!((r.new_notes, r.forged), (0, 1)),
            Apply::Mismatch => panic!(),
        }
        // An opening with no commitment at its index is ignored too.
        let mut b = block(1, 2, 1, &mine, &dev);
        b.reward_outputs.clear();
        match s.apply(&b, &mine, CHAIN, 1) {
            Apply::Applied(r) => assert_eq!((r.new_notes, r.forged), (0, 1)),
            Apply::Mismatch => panic!(),
        }
        // Garbage openings are skipped.
        let mut b = block(1, 3, 1, &mine, &dev);
        b.reward_openings[0] = vec![1, 2, 3];
        assert!(matches!(s.apply(&b, &mine, CHAIN, 1), Apply::Applied(BlockScan { new_notes: 0, forged: 0, spent: 0, duplicate: 0 })));
        assert!(s.notes.is_empty());
        // Wrong chain id: the commitment cannot match.
        let b = block(1, 4, 1, &mine, &dev);
        assert!(matches!(s.apply(&b, &mine, [9; 32], 1), Apply::Applied(BlockScan { new_notes: 0, forged: 1, spent: 0, duplicate: 0 })));
    }

    #[test]
    fn reorg_rewind() {
        let (mine, dev) = (cap(), cap());
        let mut s = ScanState::default();
        assert_eq!(chain(&mut s, 1, 0, 10, 1, &mine, &dev), 10);
        // A block from another branch does not extend the cursor.
        assert_eq!(s.apply(&block(2, 11, 2, &mine, &dev), &mine, CHAIN, 1), Apply::Mismatch);
        assert_eq!(s.apply(&block(1, 13, 1, &mine, &dev), &mine, CHAIN, 1), Apply::Mismatch);
        // Fork at 7: rewind keeps 0..=7, then branch 2 continues from it.
        assert_eq!(s.id_at(7), Some(hex::encode(id(1, 7)).as_str()));
        assert_eq!(s.rewind_to(7), 3);
        assert_eq!(s.next_height(), 8);
        assert_eq!(s.notes.len(), 7);
        assert_eq!(chain(&mut s, 2, 8, 12, 1, &mine, &dev), 5);
        assert_eq!(s.notes.len(), 12);
        assert_eq!(s.cursor().unwrap().id, hex::encode(id(2, 12)));
        // Older than anything retained: full reset.
        s.recent.drain(..5); // pretend ids below 5 were pruned
        assert_eq!(s.oldest(), Some(5));
        assert_eq!(s.rewind_to(3), 13);
        assert_eq!(s.next_height(), 0);
        assert!(s.notes.is_empty());
    }

    #[test]
    fn retention_is_bounded() {
        let mine = cap();
        let mut s = ScanState::default();
        for h in 0..(RETAINED_BLOCK_IDS as u64 + 10) {
            let b = ScanBlock { height: h, id: id(1, h), parent: if h == 0 { [0; 64] } else { id(1, h - 1) }, reward_outputs: vec![], reward_openings: vec![], payment_statements: vec![], stake_statements: vec![] };
            assert!(matches!(s.apply(&b, &mine, CHAIN, 1), Apply::Applied(_)));
        }
        assert_eq!(s.recent.len(), RETAINED_BLOCK_IDS);
        assert_eq!(s.oldest(), Some(10));
        assert_eq!(s.next_height(), RETAINED_BLOCK_IDS as u64 + 10);
    }

    #[test]
    fn balance_maturity_split() {
        let mut s = ScanState::default();
        let note = |height, role, amount| Note {
            height,
            block_id: String::new(),
            index: 0,
            role,
            amount,
            commitment: String::new(),
            serial: String::new(),
            blinding: String::new(),
            opening: None,
            spent_height: None,
            key: None,
        };
        s.notes = vec![note(1, NoteRole::Miner, 600), note(2, NoteRole::Miner, 60), note(3, NoteRole::Development, 10)];
        s.recent = vec![BlockRef { height: 10_082, id: String::new() }];
        let b = s.balance();
        // 1 + 10080 <= 10082 and 2 + 10080 <= 10082 are mature; 3 + 10080 > 10082 is not.
        assert_eq!((b.total, b.mature, b.immature), (670, 660, 10));
        assert_eq!((b.miner, b.development, b.staking), (660, 10, 0));
        // Emission v2 notes keep their own roles (and mature like rewards).
        s.notes.push(note(0, NoteRole::LaunchReserve, 5_000));
        s.notes.push(note(4, NoteRole::Founder, 7));
        let b = s.balance();
        assert_eq!((b.launch_reserve, b.founder, b.development), (5_000, 7, 10));
        assert_eq!(b.mature, 5_660);
        // The premine is an ordinary origin (unlocked); founders' notes are rewards.
        assert!(!note(0, NoteRole::LaunchReserve, 1).is_reward());
        assert!(note(0, NoteRole::Founder, 1).is_reward());
        assert_eq!(NoteRole::from(RewardRole::Founder), NoteRole::Founder);
        assert_eq!(NoteRole::from(RewardRole::LaunchReserve), NoteRole::LaunchReserve);
        assert_eq!(serde_json::to_string(&NoteRole::LaunchReserve).unwrap(), "\"launch-reserve\"");
    }

    /// Burning-bug class: a commitment we already hold is credited once, whether it repeats in
    /// the same block or comes back in a later one (the ledger refuses both, but the wallet trusts
    /// its node and must not double-count if a node or an older ledger lets them through).
    #[test]
    fn duplicate_reward_commitment_is_credited_once() {
        let (mine, dev) = (cap(), cap());
        let mut s = ScanState::default();
        chain(&mut s, 1, 0, 0, 0, &mine, &dev);
        // Same opening twice in one block.
        let mut b = block(1, 1, 1, &mine, &dev);
        b.reward_outputs.push(b.reward_outputs[0]);
        b.reward_openings.push(b.reward_openings[0].clone());
        match s.apply(&b, &mine, CHAIN, 1) {
            Apply::Applied(r) => assert_eq!((r.new_notes, r.duplicate), (1, 1)),
            Apply::Mismatch => panic!(),
        }
        assert_eq!(s.notes.len(), 1);
        let credited = s.balance().total;
        // The same opening again in the next block.
        let mut b2 = block(1, 2, 1, &mine, &dev);
        b2.reward_outputs[0] = b.reward_outputs[0];
        b2.reward_openings[0] = b.reward_openings[0].clone();
        match s.apply(&b2, &mine, CHAIN, 1) {
            Apply::Applied(r) => assert_eq!((r.new_notes, r.duplicate), (0, 1)),
            Apply::Mismatch => panic!(),
        }
        assert_eq!(s.notes.len(), 1);
        assert_eq!(s.balance().total, credited);
        // After a rewind below the first occurrence the note can be found again (once).
        s.rewind_to(0);
        assert!(s.notes.is_empty());
        assert!(matches!(s.apply(&b, &mine, CHAIN, 1), Apply::Applied(BlockScan { new_notes: 1, duplicate: 1, .. })));
        assert_eq!(s.notes.len(), 1);
    }
}

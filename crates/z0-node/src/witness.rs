//! What a wallet needs from its node to build a payment witness: eligible anchors, the note-tree
//! membership path of a commitment under an anchor, the origin record with its path in the
//! origin snapshot at a reference height r, and the exact `TransportContext` for (anchor, r).
//!
//! The ledger keeps only tree frontiers, so the node keeps the leaves of the best chain in order
//! ([`LeafIndex`], rebuilt from the stored block bodies on open and updated after every block or
//! reorg). Leaf i of the note tree and leaf i of the origin tree describe the same note (the
//! ledger appends both from one list: reward outputs first, then payment outputs in block order,
//! then the notes of stake transactions: bond commitments (with an unusable ordinary origin
//! record), exit outputs (ordinary) and claim notes (reward), in stake-section order).
//! Every path is checked against the root the ledger itself recorded before it is returned.
//!
//! Privacy: asking for the path of a commitment tells the node which note the wallet is about to
//! spend. That is acceptable only for the wallet's OWN node (local, authenticated RPC); a wallet
//! must not ask a third-party node. The RPC is read-only.

use std::collections::HashMap;

use z0_ledger::paths::{note_path, origin_path};
use z0_ledger::stake::stake_leaf;
use z0_ledger::{decode_block_body, BlockId, Ledger};
use z0_relation::{Digest64, TransportContext, OriginKindClaim, OriginRecord, PaymentStatement};

use crate::store::StoredBlock;

/// One leaf of the best chain's note and origin trees (the same index in both).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub commitment: Digest64,
    /// Height of the block that created the note.
    pub height: u64,
    /// Reward output (true) or payment output (false): the origin record's kind.
    pub reward: bool,
    /// Creation protocol version recorded in the origin record.
    pub creation_protocol: u32,
}

/// Best-chain leaves in ledger order, with the leaf count after every height.
#[derive(Default)]
pub struct LeafIndex {
    /// (block id, leaf count after that block), index = height.
    heights: Vec<(BlockId, usize)>,
    leaves: Vec<Leaf>,
    /// First leaf index of each commitment.
    by_commitment: HashMap<Digest64, usize>,
}

/// A note commitment's membership path under the anchor at `anchor_height`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotePath {
    pub leaf_index: u64,
    pub siblings: Vec<Digest64>,
    pub anchor_height: u64,
    pub anchor: Digest64,
    pub note_count: u64,
}

/// An origin record (as its public fields) with its path in the origin snapshot at
/// `reference_height`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginPath {
    pub index: u64,
    pub leaf: Leaf,
    /// The chain's note version: a field of every origin record.
    pub note_version: u16,
    pub validation_tag: [u8; 32],
    pub siblings: Vec<Digest64>,
    pub reference_height: u64,
    pub origin_count: u64,
    pub origin_root: Digest64,
}

/// An eligible anchor at the tip: a final note root within the anchor window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub height: u64,
    pub root: Digest64,
    pub note_count: u64,
}

impl LeafIndex {
    /// Bring the index to the ledger's best chain: drop heights whose block left the best chain,
    /// then append the leaves of every new best-chain block from its stored body.
    /// `load` returns a stored block by id (z0d reads it from the block store on disk).
    pub fn update(&mut self, ledger: &Ledger, load: impl Fn(&BlockId) -> Option<StoredBlock>) -> Result<(), String> {
        let tip = ledger.tip_height() as usize;
        let mut keep = self.heights.len().min(tip + 1);
        while keep > 0 && ledger.block_at(keep as u64 - 1) != Some(self.heights[keep - 1].0) {
            keep -= 1;
        }
        self.heights.truncate(keep);
        let count = self.heights.last().map_or(0, |h| h.1);
        for leaf in self.leaves.drain(count..) {
            if self.by_commitment.get(&leaf.commitment).is_some_and(|i| *i >= count) {
                self.by_commitment.remove(&leaf.commitment);
            }
        }
        let params = ledger.params();
        for h in keep..=tip {
            let id = ledger.block_at(h as u64).ok_or("best chain shorter than its tip")?;
            if h == 0 {
                // Emission v2: the genesis premine notes (none on the dev rule), ordinary origins
                // (the premine is unlocked: no reward maturity).
                for c in &ledger.genesis_body().reward_outputs {
                    self.by_commitment.entry(*c).or_insert(self.leaves.len());
                    self.leaves.push(Leaf { commitment: *c, height: 0, reward: false, creation_protocol: params.protocol_version });
                }
            } else {
                let stored = load(&id).ok_or("best-chain block missing from the store")?;
                let (body, stake) = decode_block_body(&stored.body).ok_or("stored body does not decode")?;
                let mut add = |commitment: Digest64, reward, creation_protocol| {
                    self.by_commitment.entry(commitment).or_insert(self.leaves.len());
                    self.leaves.push(Leaf { commitment, height: h as u64, reward, creation_protocol });
                };
                for c in &body.reward_outputs {
                    add(*c, true, params.protocol_version);
                }
                for tx in &body.payments {
                    let s = PaymentStatement::from_bytes(&tx.statement).map_err(|_| "connected payment statement does not decode")?;
                    for o in &s.outputs {
                        add(o.commitment, false, s.protocol_version);
                    }
                }
                for tx in &stake {
                    if let Some((commitment, reward, protocol)) = stake_leaf(tx).map_err(|_| "connected stake statement does not decode")? {
                        add(commitment, reward, protocol);
                    }
                }
            }
            self.heights.push((id, self.leaves.len()));
        }
        if self.leaves.len() as u64 != ledger.note_count() {
            return Err(format!("leaf index has {} leaves, ledger {}", self.leaves.len(), ledger.note_count()));
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Leaf index of `commitment` on the best chain.
    pub fn find(&self, commitment: &Digest64) -> Option<usize> {
        self.by_commitment.get(commitment).copied()
    }

    /// Leaf count after the best-chain block at `height`.
    pub fn count_at(&self, height: u64) -> Option<usize> {
        self.heights.get(usize::try_from(height).ok()?).map(|h| h.1)
    }

    pub fn note_path(&self, ledger: &Ledger, commitment: &Digest64, anchor_height: u64) -> Result<NotePath, String> {
        let anchor = ledger.note_root_at(anchor_height).ok_or("anchor height above the tip")?;
        let count = self.count_at(anchor_height).ok_or("anchor height above the tip")?;
        let index = self.find(commitment).ok_or("unknown note commitment on the best chain")?;
        if index >= count {
            return Err("note is not in the tree at that anchor height (created later)".into());
        }
        let chain = ledger.params().chain_id;
        let commitments: Vec<Digest64> = self.leaves[..count].iter().map(|l| l.commitment).collect();
        let (root, siblings) = note_path(&chain, &commitments, index).ok_or("index out of range")?;
        if root != anchor {
            return Err("internal: rebuilt note root differs from the ledger's".into());
        }
        Ok(NotePath { leaf_index: index as u64, siblings, anchor_height, anchor, note_count: count as u64 })
    }

    pub fn origin_path(&self, ledger: &Ledger, commitment: &Digest64, reference_height: u64) -> Result<OriginPath, String> {
        let (origin_count, origin_root) = ledger.origin_snapshot_at(reference_height).ok_or("reference height above the tip")?;
        let index = self.find(commitment).ok_or("unknown note commitment on the best chain")?;
        if index as u64 >= origin_count {
            return Err("note is not in the origin snapshot at that reference height".into());
        }
        let p = ledger.params();
        let note_version = ledger.note_version();
        let records: Vec<Digest64> =
            self.leaves[..origin_count as usize].iter().map(|l| leaf_record(&p.chain_id, &p.validation_tag, note_version, l).commitment()).collect();
        let (root, siblings) = origin_path(&p.chain_id, &records, index).ok_or("index out of range")?;
        if root != origin_root {
            return Err("internal: rebuilt origin root differs from the ledger's".into());
        }
        Ok(OriginPath {
            index: index as u64,
            leaf: self.leaves[index].clone(),
            note_version,
            validation_tag: p.validation_tag,
            siblings,
            reference_height,
            origin_count,
            origin_root,
        })
    }
}

/// The origin record the ledger appended for `leaf` on a chain with this note version.
pub fn leaf_record(chain: &[u8; 32], tag: &[u8; 32], note_version: u16, leaf: &Leaf) -> OriginRecord {
    let kind = if leaf.reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
    OriginRecord::new(*chain, leaf.commitment, note_version, leaf.creation_protocol, *tag, leaf.height, kind)
}

/// Anchors a payment proven now (reference height `reference` <= tip) can use if it is mined on
/// top of the current tip: note roots at heights `<= min(branch final height, reference)` and
/// within `anchor_window` of the tip (`Ledger::is_eligible_anchor_at`). Newest first, at most `max`.
pub fn eligible_anchors(ledger: &Ledger, index: &LeafIndex, reference: u64, max: usize) -> Vec<Anchor> {
    let tip = ledger.tip_height();
    if reference > tip {
        return Vec::new();
    }
    let high = ledger.branch_final_height(tip).min(reference);
    let low = tip.saturating_sub(ledger.params().anchor_window);
    let mut out = Vec::new();
    let mut h = high;
    while h >= low && out.len() < max {
        if let (Some(root), Some(count)) = (ledger.note_root_at(h), index.count_at(h)) {
            out.push(Anchor { height: h, root, note_count: count as u64 });
        }
        if h == 0 {
            break;
        }
        h -= 1;
    }
    out
}

/// The exact context a payment with `anchor` proven at reference height `reference` is verified
/// against when it is admitted on top of the current tip (`Ledger::context_at`). Refuses a
/// reference outside the payment window or an anchor that is not eligible for it.
pub fn payment_context(ledger: &Ledger, anchor: Digest64, reference: u64) -> Result<TransportContext, String> {
    let tip = ledger.tip_height();
    if !ledger.reference_in_window(tip, reference) {
        return Err(format!("reference height {reference} is outside the payment window of the tip {tip}"));
    }
    if !ledger.is_eligible_anchor_at(&anchor, tip, reference) {
        return Err("anchor is not eligible for that reference height at the tip".into());
    }
    ledger.context_at(anchor, reference).ok_or_else(|| "reference height above the tip".into())
}

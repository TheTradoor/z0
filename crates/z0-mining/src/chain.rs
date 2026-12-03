//! Header chain and fork choice over the ledger.
//!
//! `submit` validates, in order:
//! 1. known parent, version, family, height;
//! 2. timestamp: strictly after the upper median of up to 11 predecessors; more than
//!    `future_limit` ahead of local UTC (900 s on main and test, 7200 s on dev) is DEFERRED,
//!    not invalid;
//! 3. the target equals the family's ASERT value derived from the parent, never the candidate's
//!    claim;
//! 4. body root and header commitment;
//! 5. the seal, which must be of the header's family, against that target;
//! 6. the treasury rule: the parent block pays the z0 treasury all of its miner revenue (SOAP, 100%;
//!    see `treasury`).
//!
//! Then the ledger stores the block, and connects it if it extends the tip.
//!
//! Proof families (both at launch): SHA256d AuxPoW (eCash and other
//! Bitcoin-format parents) and Quantus QPoW. Each family has its own target schedule; see `work`.
//!
//! Fork choice: `work::chain_score`, the product over
//! families of (base + cumulative family work). A side branch replaces the tip only with a
//! STRICTLY higher score (ties keep the tip), only through the ledger's full re-validation, and
//! never across finalized history. With one family this is exactly the cumulative-work rule.
//!
//! Parent anchoring (docs/parent-anchoring.md; OFF unless `set_anchoring`): after step 6, the
//! block's relay section is applied to its branch's relay view (R2, `relay`) and the seal's
//! anchors are checked (R1, R3-R5, `anchor`). The relay section and anchor declarations are
//! bound into the body root. Without anchoring, blocks and their bytes carry none of this.
//!
//! Open: header and seal persistence across restarts (the ledger journal stores bodies only),
//! orphan block handling, peer networking.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::Arc;

use z0_ledger::{
    Accepted, BlockBody, BlockId, ChainParams, Ledger, LedgerError, PaymentProofVerifier, RewardPolicy, StakeProofVerifier,
    StakeTx,
};
use z0_qpow::{QuantusSeal, SealError};

use crate::anchor::{anchor_digest, check_anchors, AnchorCtx, AnchorError, BlockSeal};
use crate::auxpow::{AuxPow, AuxPowError, PowHash};
use crate::big::U320;
use crate::header::{body_root_anchored, ChildHeader, HEADER_VERSION};
use crate::governance::{ChainSpecCodec, Registry, RegistryRules};
use crate::registry::AnchorParams;
use z0_ledger::governance::{GovernanceParams, GovernanceReject, GovernanceState};
use crate::relay::{BranchRelay, RelayBatch, RelayNode, RelayStore};
use crate::parents::ProofFamily;
use crate::treasury::{self, TreasuryError};
use crate::work::{
    chain_score, check_time, cmp_score, expected_target, family_spacing_at, work, FamilyState, TimeCheck, WorkParams, MEDIAN_WINDOW,
};

/// A block's proof of work, one variant per proof family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seal {
    /// SHA256d AuxPoW (eCash and other SHA256d parents).
    AuxPow(AuxPow),
    Qpow(QuantusSeal),
    /// Scrypt AuxPoW (Litecoin parent; Dogecoin and others are sibling children).
    ScryptAuxPow(AuxPow),
}

impl Seal {
    pub fn family(&self) -> ProofFamily {
        match self {
            Seal::AuxPow(_) => ProofFamily::Sha256dAuxPow,
            Seal::Qpow(_) => ProofFamily::QuantusQpow,
            Seal::ScryptAuxPow(_) => ProofFamily::ScryptAuxPow,
        }
    }

    /// Wire form: tag byte (0 AuxPoW, 1 QPoW) followed by the family's own encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Seal::AuxPow(a) => [vec![0u8], a.to_bytes()].concat(),
            Seal::Qpow(q) => [vec![1u8], q.to_bytes().to_vec()].concat(),
            Seal::ScryptAuxPow(a) => [vec![2u8], a.to_bytes()].concat(),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes.split_first()? {
            (0, rest) => AuxPow::from_bytes(rest).ok().map(Seal::AuxPow),
            (1, rest) => QuantusSeal::from_bytes(rest).map(Seal::Qpow),
            (2, rest) => AuxPow::from_bytes(rest).ok().map(Seal::ScryptAuxPow),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainError {
    UnknownParent,
    BadVersion,
    /// Header family byte is not an active family of this network.
    BadFamily,
    /// Seal belongs to a different family than the header declares.
    SealFamilyMismatch,
    BadHeight,
    TimeNotAfterMedian,
    /// Local quarantine: retry when the local clock catches up. Not a consensus invalidity.
    Deferred,
    WrongTarget,
    BodyRootMismatch,
    HeaderCommitmentMismatch,
    AuxPow(AuxPowError),
    Qpow(SealError),
    /// Parent block does not pay the z0 treasury its share.
    Treasury(TreasuryError),
    /// Parent anchoring: relay section or anchor rule failed.
    Anchor(AnchorError),
    Ledger(LedgerError),
    WorkOverflow,
    /// A registry update in the block was refused (`z0_ledger::governance`).
    Governance(GovernanceReject),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Submitted {
    /// Extended the tip.
    Extended,
    /// Valid header on a side branch with no higher score than the tip (stored).
    SideBranch,
    /// Side branch had a strictly higher score; the ledger reorganized to it.
    Reorganized,
    /// Side branch scored higher but failed full validation; tip unchanged.
    ReorgRejected(LedgerError),
}

#[derive(Clone, Debug)]
struct HeaderNode {
    parent: BlockId,
    height: u64,
    time: u64,
    /// Each family's schedule in the ancestry, this block inclusive (block counts, last
    /// height, ASERT anchor and ideal schedule).
    families: Vec<FamilyState>,
    /// Cumulative work of each family, this block inclusive.
    family_work: Vec<U320>,
    score: Vec<u64>,
    /// Parent-relay view after this block (anchoring only).
    relay: Option<Arc<BranchRelay>>,
    /// Registry updates of this branch, this block inclusive.
    gov: Arc<GovernanceState>,
}

pub struct Chain {
    ledger: Ledger,
    work: WorkParams,
    bases: Vec<U320>,
    headers: HashMap<BlockId, HeaderNode>,
    /// Parent anchoring: the registry and the shared store of validated relayed headers.
    anchoring: Option<(AnchorParams, RelayStore)>,
    /// Genesis registry and update payload rules (`set_governance`); `None`: no updates.
    rules: Option<Arc<RegistryRules>>,
}

impl Chain {
    pub fn new(
        ledger_params: ChainParams,
        work_params: WorkParams,
        verifier: Box<dyn PaymentProofVerifier>,
        rewards: Box<dyn RewardPolicy>,
    ) -> Result<Self, &'static str> {
        work_params.validate()?;
        let genesis = Self::genesis_header(&work_params);
        let ledger = Ledger::new(ledger_params, genesis.commitment(), verifier, rewards);
        let n = work_params.families.len();
        let bases: Vec<U320> = work_params.families.iter().map(|f| work(f.initial_target)).collect();
        let zero = vec![U320::ZERO; n];
        let mut headers = HashMap::new();
        headers.insert(
            ledger.genesis_id(),
            HeaderNode {
                parent: [0; 64],
                height: 0,
                time: work_params.genesis_time,
                families: vec![FamilyState::default(); n],
                score: chain_score(&zero, &bases),
                family_work: zero,
                relay: None,
                gov: Arc::new(GovernanceState::default()),
            },
        );
        Ok(Self { ledger, work: work_params, bases, headers, anchoring: None, rules: None })
    }

    /// Emission v2 genesis (`Ledger::set_genesis_emission`): the profile's supply and the
    /// premine notes in the genesis block. Only before the first block; the genesis header is
    /// kept under the new genesis id. Returns the new genesis id.
    pub fn set_genesis_emission(
        &mut self,
        emission: &'static z0_ledger::z0_core::EmissionParams,
        outputs: Vec<z0_relation::Digest64>,
        openings: Vec<Vec<u8>>,
    ) -> Result<BlockId, LedgerError> {
        if self.headers.len() != 1 {
            return Err(LedgerError::Rewards("the genesis emission is set before the first block".into()));
        }
        let old = self.ledger.genesis_id();
        let id = self.ledger.set_genesis_emission(emission, outputs, openings)?;
        let genesis = self.headers.remove(&old).expect("genesis header");
        self.headers.insert(id, genesis);
        Ok(id)
    }

    /// The genesis header commitment (the ledger's genesis `header_commitment`), which seeds
    /// the emission v2 premine notes.
    pub fn genesis_commitment(work: &WorkParams) -> [u8; 64] {
        Self::genesis_header(work).commitment()
    }

    /// Turn on parent anchoring with this registry. Only before the first block (a network's
    /// rules are fixed from genesis; activation heights stage the entries).
    pub fn set_anchoring(&mut self, params: AnchorParams) -> Result<(), &'static str> {
        if self.headers.len() != 1 || self.anchoring.is_some() {
            return Err("anchoring is set once, before the first block");
        }
        params.validate(self.work.aux_chain_id)?;
        let genesis = self.ledger.genesis_id();
        self.headers.get_mut(&genesis).expect("genesis").relay = Some(Arc::new(BranchRelay::genesis(&params)));
        let store = RelayStore::new(&params);
        self.anchoring = Some((params, store));
        Ok(())
    }

    pub fn anchoring(&self) -> Option<&AnchorParams> {
        self.anchoring.as_ref().map(|(p, _)| p)
    }

    /// Owner-signed registry updates (docs/governance.md): the genesis key set and, for
    /// add-chain updates, the node's chain spec format. After `set_anchoring` (the genesis
    /// registry is copied) and before the first block.
    pub fn set_governance(&mut self, params: GovernanceParams, codec: Option<Arc<dyn ChainSpecCodec>>) -> Result<(), LedgerError> {
        if self.headers.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        let rules = RegistryRules {
            treasury: self.work.treasury.clone(),
            anchoring: self.anchoring().cloned(),
            aux_chain_id: self.work.aux_chain_id,
            codec,
        };
        self.ledger.set_governance(params, Box::new(rules.clone()))?;
        self.rules = Some(Arc::new(rules));
        Ok(())
    }

    /// Registry updates of the branch ending at `id`.
    pub fn governance(&self, id: &BlockId) -> Option<&GovernanceState> {
        self.headers.get(id).map(|n| n.gov.as_ref())
    }

    /// The registry in force for a block at `height` on the branch ending at `id` (genesis
    /// values without governance).
    pub fn registry_at(&self, id: &BlockId, height: u64) -> Option<Registry<'_>> {
        let node = self.headers.get(id)?;
        Some(match &self.rules {
            Some(rules) => rules.at(&node.gov, height),
            None => Registry {
                treasury: std::borrow::Cow::Borrowed(&self.work.treasury),
                anchoring: self.anchoring().map(std::borrow::Cow::Borrowed),
            },
        })
    }

    /// The registry in force for the next block on the tip.
    pub fn tip_registry(&self) -> Registry<'_> {
        let tip = self.ledger.tip_id();
        self.registry_at(&tip, self.headers[&tip].height + 1).expect("the tip has a header")
    }

    /// Anchor registry for the block after `id`.
    fn anchors_after(&self, id: &BlockId) -> Option<std::borrow::Cow<'_, AnchorParams>> {
        let node = self.headers.get(id)?;
        match &self.rules {
            Some(rules) => rules.at(&node.gov, node.height + 1).anchoring,
            None => self.anchoring().map(std::borrow::Cow::Borrowed),
        }
    }

    /// The parent-relay view after block `id` (anchoring only).
    pub fn relay_view(&self, id: &BlockId) -> Option<&BranchRelay> {
        self.headers.get(id)?.relay.as_deref()
    }

    /// A validated relayed header (or checkpoint) of anchor chain `chain`.
    pub fn relay_node(&self, chain: u8, hash: &[u8; 32]) -> Option<&RelayNode> {
        self.anchoring.as_ref()?.1.get(chain, hash)
    }

    /// Best relayed tip of anchor chain `chain` after block `id`: (hash, node).
    pub fn relay_tip(&self, id: &BlockId, chain: u8) -> Option<([u8; 32], &RelayNode)> {
        let params = self.anchors_after(id)?;
        let store = &self.anchoring.as_ref()?.1;
        let index = params.index(chain)?;
        let tip = self.relay_view(id)?.tip(index, &params.chains[index]);
        Some((tip, store.get(chain, &tip)?))
    }

    /// The exact bits anchor chain `chain` requires for a block with `version` on `prev`
    /// (relayed or checkpoint; `version` selects the DigiByte algo).
    pub fn relay_required_bits(&self, chain: u8, prev: &[u8; 32], version: u32) -> Option<u32> {
        let params = self.anchors_after(&self.ledger.tip_id())?;
        let store = &self.anchoring.as_ref()?.1;
        store.required_bits(params.chain(chain)?, prev, version, None).ok()
    }

    /// Admit a relay header of `chain` from a node's feed: parse it and check the chain-intrinsic
    /// rules (parent known, exact bits, work, median time). Returns its link hash.
    pub fn prevalidate_relay(&mut self, chain: u8, raw: &[u8]) -> Result<[u8; 32], AnchorError> {
        let entry = self
            .anchors_after(&self.ledger.tip_id())
            .ok_or(AnchorError::NotEnabled)?
            .chain(chain)
            .ok_or(AnchorError::UnknownChain(chain))?
            .clone();
        let store = &mut self.anchoring.as_mut().ok_or(AnchorError::NotEnabled)?.1;
        store.add_checkpoint(&entry);
        Ok(store.prevalidate(&entry, raw)?.hash)
    }

    /// Order `candidates` (raw relay headers of `chain`) into a batch extending the relay view
    /// of block `id`: only headers not yet relayed there whose parent is relayed or earlier in
    /// the batch, at most the chain's per-block cap. Validity is not checked (submission does).
    pub fn plan_relay(&self, id: &BlockId, chain: u8, candidates: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let Some(params) = self.anchors_after(id) else { return vec![] };
        let (Some(entry), Some(view)) = (params.chain(chain), self.relay_view(id)) else { return vec![] };
        let parsed: Vec<(usize, crate::relay::ParsedHeader)> = candidates
            .iter()
            .enumerate()
            .filter_map(|(i, raw)| crate::relay::parse_header(entry.format, raw).ok().map(|h| (i, h)))
            .filter(|(_, h)| !view.contains(entry, &h.hash))
            .collect();
        let mut known: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
        let mut out = Vec::new();
        let mut progress = true;
        while progress && out.len() < entry.max_headers_per_block as usize {
            progress = false;
            for (i, h) in &parsed {
                if out.len() >= entry.max_headers_per_block as usize {
                    break;
                }
                if !known.contains(&h.hash) && (view.contains(entry, &h.prev) || known.contains(&h.prev)) {
                    known.insert(h.hash);
                    out.push(candidates[*i].clone());
                    progress = true;
                }
            }
        }
        out
    }

    /// The genesis header: no work, empty body, genesis time, family 0's initial target recorded.
    pub fn genesis_header(work: &WorkParams) -> ChildHeader {
        let empty = BlockBody { header_commitment: [0; 64], reward_outputs: vec![], payments: vec![], reward_openings: vec![] };
        ChildHeader {
            version: HEADER_VERSION,
            family: 0,
            parent: [0; 64],
            height: 0,
            body_root: crate::header::body_root(&empty),
            time: work.genesis_time,
            target: work.families[0].initial_target.to_le_bytes().unwrap(),
        }
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Verify stake transactions with `verifier` (default: refused). Only before any block.
    pub fn set_stake_verifier(&mut self, verifier: Box<dyn StakeProofVerifier>) -> Result<(), LedgerError> {
        self.ledger.set_stake_verifier(verifier)
    }

    /// Staking-checkpoint finality (S2a), before the first block (see `Ledger::set_finality`).
    pub fn set_finality(&mut self, params: z0_ledger::finality::FinalityParams) -> Result<(), LedgerError> {
        self.ledger.set_finality(params)
    }

    /// The chain's note version, before the first block and the genesis emission (see
    /// `Ledger::set_note_version`).
    pub fn set_note_version(&mut self, version: u16) -> Result<(), LedgerError> {
        self.ledger.set_note_version(version)
    }

    /// Consensus size limits, before the first block (see `Ledger::set_block_limits`).
    pub fn set_block_limits(&mut self, limits: z0_ledger::BlockLimits) -> Result<(), LedgerError> {
        self.ledger.set_block_limits(limits)
    }

    /// Operator tool: forget the invalid mark of block `id` (see `Ledger::reconsider_block`).
    pub fn reconsider_block(&mut self, id: &BlockId) -> bool {
        self.ledger.reconsider_block(id)
    }

    /// Operator tool: forget every invalid mark (see `Ledger::reconsider_all`).
    pub fn reconsider_all(&mut self) -> usize {
        self.ledger.reconsider_all()
    }

    /// Depth rule for anchor finality, before the first block (see `Ledger::set_finality_depth`).
    pub fn set_finality_depth(&mut self, depth: Option<u64>) -> Result<(), LedgerError> {
        self.ledger.set_finality_depth(depth)
    }

    /// Address registry rules, before the first block (see `Ledger::set_registry`).
    pub fn set_registry(&mut self, params: z0_ledger::RegistryParams) -> Result<(), LedgerError> {
        self.ledger.set_registry(params)
    }

    /// Payment proof suites (AG-1), before the first block (see `Ledger::set_payment_suites`).
    pub fn set_payment_suites(&mut self, suites: Vec<z0_ledger::PaymentSuite>) -> Result<(), LedgerError> {
        self.ledger.set_payment_suites(suites)
    }

    /// Stake proof suites >= 2 (AG-1), before the first block (see `Ledger::set_stake_suites`).
    pub fn set_stake_suites(&mut self, suites: Vec<z0_ledger::StakeSuite>) -> Result<(), LedgerError> {
        self.ledger.set_stake_suites(suites)
    }

    pub fn work_params(&self) -> &WorkParams {
        &self.work
    }

    fn total(work: &[U320]) -> U320 {
        work.iter().fold(U320::ZERO, |a, w| a.checked_add(*w).expect("checked on insert"))
    }

    /// Total raw work of the tip (all families summed); informational, not the fork-choice score.
    pub fn tip_work(&self) -> U320 {
        Self::total(&self.headers[&self.ledger.tip_id()].family_work)
    }

    /// Per-family block counts of the tip.
    pub fn tip_family_blocks(&self) -> Vec<u64> {
        self.headers[&self.ledger.tip_id()].families.iter().map(|f| f.blocks).collect()
    }

    /// Families active at the tip (a block among the last `ACTIVE_WINDOW` blocks), 0..=3.
    pub fn tip_active_families(&self) -> u64 {
        let tip = &self.headers[&self.ledger.tip_id()];
        tip.families.iter().filter(|f| f.blocks > 0 && tip.height - f.last_height < crate::work::ACTIVE_WINDOW).count() as u64
    }

    /// Spacing in force for the next block of each family on the tip, in seconds.
    pub fn tip_family_spacing(&self) -> Vec<u64> {
        let tip = &self.headers[&self.ledger.tip_id()];
        (0..tip.families.len()).map(|f| family_spacing_at(&self.work, &tip.families, tip.height, f)).collect()
    }

    pub fn cumulative_work(&self, id: &BlockId) -> Option<U320> {
        self.headers.get(id).map(|n| Self::total(&n.family_work))
    }

    /// Index of `family` in this network's active families.
    pub fn family_index(&self, family: ProofFamily) -> Option<usize> {
        self.work.families.iter().position(|f| f.family == family)
    }

    /// Finality comes from the checkpoint layer (not defined yet); this only forwards it.
    pub fn finalize(&mut self, height: u64) -> Result<(), LedgerError> {
        self.ledger.finalize(height)
    }

    /// Up to 11 predecessor times of a candidate whose parent is `parent`.
    fn predecessor_times(&self, parent: &BlockId) -> Vec<u64> {
        let mut times = Vec::with_capacity(MEDIAN_WINDOW);
        let mut cursor = Some(*parent);
        while let Some(id) = cursor {
            if times.len() == MEDIAN_WINDOW {
                break;
            }
            let Some(node) = self.headers.get(&id) else { break };
            times.push(node.time);
            cursor = (node.height > 0).then_some(node.parent);
        }
        times
    }

    /// Header for a candidate block of family index `family` extending `parent`, at `time`.
    pub fn template(&self, parent: &BlockId, family: usize, body: &BlockBody, time: u64) -> Result<ChildHeader, ChainError> {
        self.template_full(parent, family, body, &[], time)
    }

    /// As `template`, with a stake section bound into the body root.
    pub fn template_full(&self, parent: &BlockId, family: usize, body: &BlockBody, stake: &[StakeTx], time: u64) -> Result<ChildHeader, ChainError> {
        self.template_anchored(parent, family, body, stake, &[], &[], time)
    }

    /// As `template_full`, binding a parent-anchoring section: the relay batches and the anchor
    /// declarations `(kind, chain)` (kind 0 parent, 1 co-child) the seal will carry.
    #[allow(clippy::too_many_arguments)]
    pub fn template_anchored(
        &self,
        parent: &BlockId,
        family: usize,
        body: &BlockBody,
        stake: &[StakeTx],
        relay: &[RelayBatch],
        declared: &[(u8, u8)],
        time: u64,
    ) -> Result<ChildHeader, ChainError> {
        let digest = anchor_digest(relay, declared);
        if digest.is_some() && self.anchoring.is_none() {
            return Err(ChainError::Anchor(AnchorError::NotEnabled));
        }
        let node = self.headers.get(parent).ok_or(ChainError::UnknownParent)?;
        if family >= self.work.families.len() {
            return Err(ChainError::BadFamily);
        }
        let target = expected_target(&self.work, family, &node.families, node.time);
        Ok(ChildHeader {
            version: HEADER_VERSION,
            family: family as u8,
            parent: *parent,
            height: node.height + 1,
            body_root: body_root_anchored(body, stake, digest.as_ref()),
            time,
            target: target.to_le_bytes().unwrap(),
        })
    }

    pub fn submit(
        &mut self,
        header: &ChildHeader,
        seal: &Seal,
        body: BlockBody,
        local_utc: u64,
    ) -> Result<(BlockId, Submitted), ChainError> {
        self.submit_full(header, seal, body, vec![], local_utc)
    }

    /// As `submit`, for a block with a stake section.
    /// Fork choice with staking-checkpoint finality (finality design section 2.4): never below the
    /// final height (the ledger refuses it), then the highest justified checkpoint, then the
    /// most work. Justification is only known after connecting a branch, so a side branch that
    /// has more work or carries votes is connected on trial and kept only if
    /// `(justified slot, score)` beats that of the old tip; otherwise the old tip is restored.
    fn finality_fork_choice(&mut self, id: BlockId, higher: bool) -> Submitted {
        if !higher && !self.ledger.branch_carries_votes(&id) {
            return Submitted::SideBranch;
        }
        let old_tip = self.ledger.tip_id();
        let old = (self.ledger.justified_slot().unwrap_or(0), self.headers[&old_tip].score.clone());
        if let Err(e) = self.ledger.reorganize_to(id) {
            return if higher { Submitted::ReorgRejected(e) } else { Submitted::SideBranch };
        }
        let new = (self.ledger.justified_slot().unwrap_or(0), self.headers[&id].score.clone());
        let better = match new.0.cmp(&old.0) {
            Ordering::Equal => cmp_score(&new.1, &old.1) == Ordering::Greater,
            o => o == Ordering::Greater,
        };
        if better {
            return Submitted::Reorganized;
        }
        // The old tip was valid a moment ago, so switching back fails only on a bug. A peer can
        // trigger this path, so it never aborts the node: `reorganize_to` leaves a fully
        // validated active branch on failure (the new one, or a prefix of it), and the ledger
        // does not mark the old blocks invalid for a refusal that is not their fault.
        match self.ledger.reorganize_to(old_tip) {
            Ok(()) => Submitted::SideBranch,
            Err(_) if self.ledger.tip_id() == id => Submitted::Reorganized,
            Err(e) => Submitted::ReorgRejected(e),
        }
    }

    pub fn submit_full(
        &mut self,
        header: &ChildHeader,
        seal: &Seal,
        body: BlockBody,
        stake: Vec<StakeTx>,
        local_utc: u64,
    ) -> Result<(BlockId, Submitted), ChainError> {
        self.submit_block(header, &BlockSeal { seal: seal.clone(), anchors: None }, body, stake, local_utc)
    }

    /// As `submit_full`, for a block seal that may carry a parent-anchoring section.
    pub fn submit_block(
        &mut self,
        header: &ChildHeader,
        block_seal: &BlockSeal,
        body: BlockBody,
        stake: Vec<StakeTx>,
        local_utc: u64,
    ) -> Result<(BlockId, Submitted), ChainError> {
        let seal = &block_seal.seal;
        let section = block_seal.anchors.as_ref();
        if section.is_some() && self.anchoring.is_none() {
            return Err(ChainError::Anchor(AnchorError::NotEnabled));
        }
        let parent = self.headers.get(&header.parent).ok_or(ChainError::UnknownParent)?.clone();
        if header.version != HEADER_VERSION {
            return Err(ChainError::BadVersion);
        }
        let fam = header.family as usize;
        let family = self.work.families.get(fam).ok_or(ChainError::BadFamily)?.family;
        if seal.family() != family {
            return Err(ChainError::SealFamilyMismatch);
        }
        if parent.height.checked_add(1) != Some(header.height) {
            return Err(ChainError::BadHeight);
        }
        match check_time(header.time, &self.predecessor_times(&header.parent), local_utc, self.work.future_limit) {
            TimeCheck::Ok => {}
            TimeCheck::NotAfterMedian => return Err(ChainError::TimeNotAfterMedian),
            TimeCheck::Deferred => return Err(ChainError::Deferred),
        }
        let target = expected_target(&self.work, fam, &parent.families, parent.time);
        if header.target_value() != target {
            return Err(ChainError::WrongTarget);
        }
        if header.body_root != body_root_anchored(&body, &stake, section.and_then(|s| s.digest()).as_ref()) {
            return Err(ChainError::BodyRootMismatch);
        }
        if body.header_commitment != header.commitment() {
            return Err(ChainError::HeaderCommitmentMismatch);
        }
        let commitment = header.aux_hash();
        match seal {
            Seal::AuxPow(a) => a.check(&commitment, self.work.aux_chain_id, &target).map_err(ChainError::AuxPow)?,
            Seal::Qpow(q) => q.check(&commitment, &target.to_be_bytes().unwrap()).map_err(ChainError::Qpow)?,
            Seal::ScryptAuxPow(a) => {
                a.check_with(&commitment, self.work.aux_chain_id, &target, PowHash::Scrypt).map_err(ChainError::AuxPow)?
            }
        }
        // The registry in force at this height on the parent's branch (genesis plus applied
        // registry updates; an update of this block activates `delay` blocks later at the
        // earliest), then this block's own updates for its children.
        let registry = match &self.rules {
            Some(rules) => rules.at(&parent.gov, header.height),
            None => Registry {
                treasury: std::borrow::Cow::Borrowed(&self.work.treasury),
                anchoring: self.anchoring.as_ref().map(|(p, _)| std::borrow::Cow::Borrowed(p)),
            },
        };
        let treasury_params = registry.treasury.into_owned();
        let anchor_params = registry.anchoring.map(std::borrow::Cow::into_owned);
        let gov = if stake.iter().any(|t| t.kind == z0_ledger::StakeKind::RegistryUpdate) {
            Arc::new(self.ledger.governance_after(&parent.gov, header.height, &stake).map_err(ChainError::Governance)?)
        } else {
            parent.gov.clone()
        };
        // Parent anchoring: relay section (R2), then the anchors (R1, R3-R5).
        let mut parent_anchored = false;
        let relay = match (&mut self.anchoring, anchor_params.as_ref()) {
            (Some((_, store)), Some(params)) => {
                for c in &params.chains {
                    store.add_checkpoint(c);
                }
                let before = parent.relay.as_ref().expect("every node has a relay view under anchoring");
                let (batches, anchors) = section.map(|s| (&s.relay[..], &s.anchors[..])).unwrap_or((&[], &[]));
                let view = before.apply(params, store, header.height, header.time, batches).map_err(|e| ChainError::Anchor(AnchorError::Relay(e)))?;
                let ctx = AnchorCtx { params, store, branch: &view, header, aux_chain_id: self.work.aux_chain_id };
                parent_anchored = check_anchors(&ctx, seal, anchors).map_err(ChainError::Anchor)?;
                Some(if batches.is_empty() { before.clone() } else { Arc::new(view) })
            }
            _ => None,
        };
        // The network-wide SOAP rule, unless a parent-position anchor passed: then the parent
        // IS a registry chain and its per-chain treasury rule (R5) already governed this
        // coinbase (one treasury script per chain). Without anchoring: always.
        if !parent_anchored {
            match seal {
                Seal::AuxPow(a) => treasury::check_sha256d(&treasury_params, a),
                Seal::Qpow(q) => treasury::check_quantus(&treasury_params, q),
                Seal::ScryptAuxPow(a) => treasury::check_sha256d(&treasury_params, a),
            }
            .map_err(ChainError::Treasury)?;
        }

        let mut family_work = parent.family_work.clone();
        family_work[fam] = family_work[fam].checked_add(work(target)).ok_or(ChainError::WorkOverflow)?;
        if family_work.iter().try_fold(U320::ZERO, |a, w| a.checked_add(*w)).is_none() {
            return Err(ChainError::WorkOverflow);
        }
        let mut families = parent.families.clone();
        families[fam] = families[fam].after_block(parent.height, parent.time, family_spacing_at(&self.work, &parent.families, parent.height, fam));
        let score = chain_score(&family_work, &self.bases);

        // Compare against the tip before the ledger possibly moves it.
        let higher = cmp_score(&score, &self.headers[&self.ledger.tip_id()].score) == Ordering::Greater;
        let (id, accepted) = self.ledger.accept_block_full(header.parent, body, stake).map_err(ChainError::Ledger)?;
        self.headers.insert(
            id,
            HeaderNode { parent: header.parent, height: header.height, time: header.time, families, family_work, score, relay, gov },
        );
        let outcome = match accepted {
            Accepted::Connected => Submitted::Extended,
            Accepted::StoredSideBranch if self.ledger.finality_params().is_some() => self.finality_fork_choice(id, higher),
            Accepted::StoredSideBranch => {
                if higher {
                    match self.ledger.reorganize_to(id) {
                        Ok(()) => Submitted::Reorganized,
                        Err(e) => Submitted::ReorgRejected(e),
                    }
                } else {
                    Submitted::SideBranch
                }
            }
        };
        Ok((id, outcome))
    }
}

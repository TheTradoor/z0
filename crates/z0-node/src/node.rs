//! The node: chain + store, templates and submission.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use z0_ledger::issuance::{EmissionIssuance, SplitIssuance};
use z0_ledger::{
    block_id_full, decode_block_body, encode_block_body, encode_body, BlockBody, BlockId, ChainParams, PaymentProofVerifier,
    PaymentTx, RewardPolicy, StakeTx,
};
use z0_mining::header::ChildHeader;
use z0_mining::parents::ProofFamily;
use z0_mining::relay::RelayBatch;
use z0_mining::{BlockSeal, Chain, ChainError, Submitted};
use z0_relation::TransportContext;

use crate::mempool::{Checked, Mempool, MempoolLimits, PaymentId, PaymentRefusal};
use crate::params::NetworkParams;
use crate::stake_gate::Deferring;
use crate::staking::{StakePool, StakePoolLimits, StakeRefusal};
use crate::store::{BlockReader, BlockRef, BlockStore, StoreError, StoredBlock};
use crate::witness::LeafIndex;

/// Payments are refused until a payment proof verifier is configured (network.json
/// `payment_suites`).
struct NoPaymentsYet;
impl PaymentProofVerifier for NoPaymentsYet {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("this dev node has no payment proof verifier configured".into())
    }
}

/// Whether `text` starts like a z0 address: a known prefix (`z0`, `z0t`, `z0dev`, `z0dev`)
/// followed by the Bech32 separator `1`, in either case.
pub fn is_address_text(text: &str) -> bool {
    let t = text.trim_start().to_ascii_lowercase();
    z0_address::KNOWN_HRPS.iter().any(|hrp| t.starts_with(&format!("{hrp}1")))
}

use crate::votes::{apply_finality, VotePool};

/// One verifier shared by the ledger (block connection) and the mempool (admission).
struct SharedVerifier(Arc<dyn PaymentProofVerifier>);
impl PaymentProofVerifier for SharedVerifier {
    fn verify(&self, statement: &[u8], proof: &[u8], context: &TransportContext) -> Result<(), String> {
        self.0.verify(statement, proof, context)
    }
}

/// A configured payment suite beyond suite 1 (network.json `payment_suites`).
#[derive(Clone)]
pub struct NodeSuite {
    pub suite: u16,
    pub name: String,
    /// `pa2-d2` / `pa2-v1` / `pa2-d2-pqzk` / `pa2-v1-pqzk`.
    pub kind: String,
    /// Pinned SHA3-512 of the suite's key manifest (lowercase hex).
    pub manifest_sha3_512: String,
    /// Proof parameter set the keys were made for (a wallet's prover must match it).
    pub params_id: String,
    pub protocol_version: u32,
    pub activation_height: u64,
    pub sunset_height: Option<u64>,
    pub verifier: Arc<dyn PaymentProofVerifier>,
}

impl NodeSuite {
    pub fn active_at(&self, height: u64) -> bool {
        self.activation_height <= height && self.sunset_height.is_none_or(|s| height < s)
    }
}

/// The payment-air suite verifier, pinned keys per shape: the upstream build (`pa2-d2` /
/// `pa2-v1`) or the zero-knowledge build (`pa2-d2-pqzk` / `pa2-v1-pqzk`).
macro_rules! payment_air_suite {
    ($krate:ident, $name:ident, $load:ident, $feature:literal) => {
        struct $name($krate::suite::SuiteVerifier);

        impl PaymentProofVerifier for $name {
            fn verify(&self, statement: &[u8], proof: &[u8], context: &TransportContext) -> Result<(), String> {
                self.0.verify(statement, proof, context)
            }
        }

        /// `maturity`: the profile's reward maturity; the key manifest's (`maturity` line,
        /// absent = 10,080) must equal it, so a main node needs main keys. Refusing to start
        /// beats refusing every reward spend later.
        ///
        /// `note_version`: the network's note version; the key manifest's (`note 3` line,
        /// absent = 2) must equal it for the same reason: keys for the other note version
        /// refuse every payment.
        fn $load(pins: &crate::params::PaymentSuitePins, dir: &Path, maturity: u64, note_version: u16) -> Result<Arc<dyn PaymentProofVerifier>, NodeError> {
            if $krate::PARAMS_ID != crate::params::payment_kind_params_id(&pins.kind).unwrap_or_default() {
                return Err(NodeError::Params(format!(
                    "payment_suites[suite {}]: this z0d's `{}` build proves params `{}`, kind `{}` needs `{}`; refusing to start",
                    pins.suite, $feature, $krate::PARAMS_ID, pins.kind, crate::params::payment_kind_params_id(&pins.kind).unwrap_or_default()
                )));
            }
            let mode = if pins.kind.starts_with("pa2-d2") { $krate::payment::KeyMode::D2 } else { $krate::payment::KeyMode::V1 };
            let keys = dir.join(&pins.keys);
            let v = $krate::suite::SuiteVerifier::load(&keys, &pins.manifest_sha3_512, mode, 20)
                .map_err(|e| NodeError::Params(format!("payment_suites[suite {}] {}: {e}; refusing to start", pins.suite, keys.display())))?;
            if v.maturity != maturity {
                return Err(NodeError::Params(format!(
                    "payment_suites[suite {}]: the key manifest is for reward maturity {}, this network needs {} (a main manifest starts with `maturity {maturity}`; the dev one has no such line); refusing to start",
                    pins.suite, v.maturity, maturity
                )));
            }
            if v.note_version != note_version {
                return Err(NodeError::Params(format!(
                    "payment_suites[suite {}]: the key manifest is for note version {}, this network has note version {note_version} (a manifest for note version 3 has the line `note 3`); refusing to start",
                    pins.suite, v.note_version
                )));
            }
            Ok(Arc::new($name(v)))
        }
    };
}

#[cfg(feature = "payment-air")]
payment_air_suite!(payment_air, PaymentAirVerifier, upstream_suite_verifier, "payment-air");
#[cfg(feature = "pqzk")]
payment_air_suite!(payment_air_zk, PaymentAirZkVerifier, pqzk_suite_verifier, "pqzk");

#[cfg(not(feature = "payment-air"))]
fn upstream_suite_verifier(pins: &crate::params::PaymentSuitePins, _: &Path, _: u64, _: u16) -> Result<Arc<dyn PaymentProofVerifier>, NodeError> {
    Err(NodeError::Params(format!(
        "network.json configures payment suite {} ({}) but this z0d was built without the `payment-air` feature; refusing to start",
        pins.suite, pins.kind
    )))
}

#[cfg(not(feature = "pqzk"))]
fn pqzk_suite_verifier(pins: &crate::params::PaymentSuitePins, _: &Path, _: u64, _: u16) -> Result<Arc<dyn PaymentProofVerifier>, NodeError> {
    Err(NodeError::Params(format!(
        "network.json configures payment suite {} ({}) but this z0d was built without the `pqzk` feature; refusing to start",
        pins.suite, pins.kind
    )))
}

/// The verifier of a checked suite: the zero-knowledge build for the `-pqzk` kinds.
fn suite_verifier(pins: &crate::params::PaymentSuitePins, dir: &Path, maturity: u64, note_version: u16) -> Result<Arc<dyn PaymentProofVerifier>, NodeError> {
    if crate::params::payment_kind_params_id(&pins.kind) == Some(crate::params::PQZK_PARAMS_ID) {
        pqzk_suite_verifier(pins, dir, maturity, note_version)
    } else {
        upstream_suite_verifier(pins, dir, maturity, note_version)
    }
}

/// Suites of network.json `payment_suites` (checked, keys loaded and pinned).
fn configured_suites(params: &NetworkParams, dir: &Path) -> Result<Vec<NodeSuite>, NodeError> {
    let chain_pv = params.chain().protocol_version;
    let mut out: Vec<NodeSuite> = vec![];
    for pins in &params.payment_suites {
        pins.check().map_err(NodeError::Params)?;
        let pv = pins.protocol_version.unwrap_or(chain_pv);
        if out.iter().any(|s| s.suite == pins.suite && s.protocol_version == pv) {
            return Err(NodeError::Params(format!("payment_suites: suite {} listed twice", pins.suite)));
        }
        out.push(NodeSuite {
            suite: pins.suite,
            name: pins.name.clone(),
            kind: pins.kind.clone(),
            manifest_sha3_512: pins.manifest_sha3_512.trim().to_ascii_lowercase(),
            params_id: pins.params_id.clone(),
            protocol_version: pv,
            activation_height: pins.activation_height,
            sunset_height: pins.sunset_height,
            verifier: suite_verifier(pins, dir, params.emission().reward_maturity_blocks, params.note_version())?,
        });
    }
    Ok(out)
}

/// The legacy OpenVM `payments` pins of network.json. This z0d has no OpenVM verifier, so it
/// refuses to start when they are set.
fn configured_verifier(params: &NetworkParams, _: &Path) -> Result<Option<Arc<dyn PaymentProofVerifier>>, NodeError> {
    match params.payments {
        None => Ok(None),
        // Refusing to start beats silently rejecting blocks with payments that peers accept.
        Some(_) => Err(NodeError::Params(
            "network.json configures `payments` but this z0d has no OpenVM verifier; refusing to start".into(),
        )),
    }
}

/// The consensus issuance rule of a network: 60/30/10 on dev, emission v2 (founders'
/// reward and genesis premine on top) on main and test.
pub enum Issuance {
    Dev(SplitIssuance),
    V2(EmissionIssuance),
}

impl Issuance {
    pub fn for_params(params: &NetworkParams) -> Result<Self, NodeError> {
        let c = params.chain();
        let split = SplitIssuance {
            chain_id: c.chain_id,
            protocol_version: c.protocol_version,
            development_capability: params.development_capability_bytes().map_err(NodeError::Params)?,
        };
        Ok(match params.v2_capabilities().map_err(NodeError::Params)? {
            None => Self::Dev(split),
            Some((launch_reserve, founders)) => Self::V2(EmissionIssuance { split, emission: params.emission(), founders, launch_reserve }),
        })
    }

    /// Template notes for a block at `height` (see `SplitIssuance` / `EmissionIssuance`).
    pub fn rewards_for_budget_with_fees(
        &self,
        height: u64,
        budget: &z0_ledger::z0_core::BlockBudget,
        fees: u64,
        miner: &[u8],
        seed: &[u8],
    ) -> Result<(Vec<z0_relation::Digest64>, Vec<Vec<u8>>), String> {
        match self {
            Self::Dev(r) => r.rewards_for_budget_with_fees(height, budget, fees, miner, seed),
            Self::V2(r) => r.rewards_for_budget_with_fees(height, budget, fees, miner, seed),
        }
    }

    pub fn into_policy(self) -> Box<dyn RewardPolicy> {
        match self {
            Self::Dev(r) => Box::new(r),
            Self::V2(r) => Box::new(r),
        }
    }
}

fn issuance(params: &NetworkParams) -> Result<Issuance, NodeError> {
    Issuance::for_params(params)
}

/// The chain (ledger and work rules) a network.json defines, before any block: emission v2
/// networks get their genesis premine here (seeded by the genesis header commitment, so every
/// node builds the same notes). Payments are refused (no verifier); suites, finality and
/// anchoring do not change the genesis.
pub fn genesis_chain(
    params: &NetworkParams,
    chain_params: ChainParams,
    verifier: Box<dyn PaymentProofVerifier>,
    rewards: Box<dyn RewardPolicy>,
) -> Result<Chain, NodeError> {
    let mut chain = Chain::new(chain_params, params.work(), verifier, rewards).map_err(|e| NodeError::Params(e.to_string()))?;
    // Note version and address registry (network.json; absent = version 2 and no registry).
    // Before the genesis emission: its notes have the chain's note version.
    if let Some(v) = params.note_version {
        chain.set_note_version(v).map_err(|e| NodeError::Params(format!("note_version: {e:?}")))?;
    }
    if let Some(r) = &params.registry {
        chain.set_registry(r.params()).map_err(|e| NodeError::Params(format!("registry: {e:?}")))?;
    }
    chain.set_block_limits(crate::profile::block_limits(params)).map_err(|e| NodeError::Params(format!("block limits: {e:?}")))?;
    // Anchor eligibility uses the depth rule on each block's own branch (consensus), the same
    // depth the node finalizes by.
    chain.set_finality_depth(params.finality_depth).map_err(|e| NodeError::Params(format!("finality depth: {e:?}")))?;
    if let Issuance::V2(r) = issuance(params)? {
        let seed = Chain::genesis_commitment(chain.work_params());
        let (outputs, openings) = r.genesis_rewards(&seed).map_err(NodeError::Params)?;
        // A note version 3 chain carries the premine opening without its capability.
        let openings = chain.ledger().compact_reward_openings(openings);
        chain.set_genesis_emission(r.emission, outputs, openings).map_err(|e| NodeError::Params(format!("genesis emission: {e:?}")))?;
    }
    Ok(chain)
}

/// The genesis block id of a network.json (what `z0d genesis` prints).
pub fn genesis_id(params: &NetworkParams) -> Result<BlockId, NodeError> {
    let rewards = issuance(params)?.into_policy();
    Ok(genesis_chain(params, params.chain(), Box::new(NoPaymentsYet), rewards)?.ledger().genesis_id())
}

#[derive(Debug)]
pub enum NodeError {
    Store(StoreError),
    /// A stored block failed validation on replay (corruption or changed rules).
    Replay { index: usize, error: ChainError },
    Params(String),
    BadEncoding(&'static str),
    Rejected(ChainError),
    /// A disk write failed after the chain accepted a block; restart to resync from disk.
    Poisoned,
}

impl From<StoreError> for NodeError {
    fn from(e: StoreError) -> Self {
        NodeError::Store(e)
    }
}

/// A block template for one proof family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateInfo {
    pub family: ProofFamily,
    pub height: u64,
    pub header: ChildHeader,
    pub body: BlockBody,
    /// Stake transactions of the block (bound into `header.body_root`).
    pub stake: Vec<StakeTx>,
    /// The seal commitment (child header aux hash).
    pub commitment: [u8; 32],
    /// Big-endian target of this family for the block.
    pub target_be: [u8; 32],
    /// Parent anchoring: relayed headers bound into the header (the seal must carry them).
    pub relay: Vec<RelayBatch>,
    /// Parent anchoring: declared anchors (kind 0 parent / 1 co-child, registry id).
    pub declared: Vec<(u8, u8)>,
}

impl TemplateInfo {
    /// Canonical body bytes for `submitblock`, including the stake section.
    pub fn body_bytes(&self) -> Vec<u8> {
        encode_block_body(&self.body, &self.stake)
    }
}

pub struct Node {
    params: NetworkParams,
    chain: Chain,
    store: BlockStore,
    last_time: u64,
    poisoned: bool,
    /// Every stored block by id: its height and where it lives in the block store. Bodies stay
    /// on disk and are read back through `reader`.
    blocks: HashMap<BlockId, (u64, BlockRef)>,
    reader: Arc<BlockReader>,
    /// Suite 1 verifier. `None`: suite-1 payments refused (no verifier configured).
    verifier: Option<Arc<dyn PaymentProofVerifier>>,
    /// Payment suites >= 2 (network.json `payment_suites`).
    suites: Vec<NodeSuite>,
    /// Stake suites >= 2 (network.json `stake_suites`), as registered in the ledger.
    stake_suites: Vec<crate::stake_suites::NodeStakeSuite>,
    mempool: Mempool,
    /// Admitted stake transactions (`staking`).
    stake_pool: StakePool,
    /// Admitted finality votes (`votes`).
    vote_pool: VotePool,
    /// Best-chain note/origin leaves for wallet witness paths (`witness`).
    leaves: LeafIndex,
    /// Set if the leaf index ever disagrees with the ledger; witness RPCs then refuse.
    leaves_error: Option<String>,
    /// Parent anchoring: admitted relay headers per anchor chain (the node's header feed,
    /// `submitparentheaders`), offered to templates until relayed on the tip.
    relay_pool: HashMap<u8, Vec<Vec<u8>>>,
}

pub struct OpenReport {
    pub replayed: usize,
    pub truncated_tail: bool,
}

impl Node {
    /// Open the node in `dir` (creating a dev `network.json` and `blocks.z0` on first start;
    /// an existing `genesis.json` or `network.json` wins) and
    /// replay every stored block through full validation.
    pub fn open(dir: &Path, now: u64) -> Result<(Self, OpenReport), NodeError> {
        Self::open_with(dir, NetworkParams::dev(now))
    }

    /// Open the node of an initialised data directory (`genesis.json` or `network.json`). It
    /// never creates parameters: z0d uses it for main and test, whose genesis values come only
    /// from `z0d genesis`.
    pub fn open_existing(dir: &Path) -> Result<(Self, OpenReport), NodeError> {
        let params = NetworkParams::load(dir)
            .map_err(|e| NodeError::Params(e.to_string()))?
            .ok_or_else(|| NodeError::Params(format!("{} holds no genesis.json and no network.json", dir.display())))?;
        Self::open_with(dir, params)
    }

    /// As `open`, creating `network.json` from `initial` if it does not exist yet.
    /// Payments are enabled only if network.json has `payments` pins (not supported by this z0d).
    pub fn open_with(dir: &Path, initial: NetworkParams) -> Result<(Self, OpenReport), NodeError> {
        let params = Self::load_params(dir, initial)?;
        let verifier = configured_verifier(&params, dir)?;
        let (chain, rewards) = (params.chain(), issuance(&params)?.into_policy());
        Self::open_parts(dir, params, chain, verifier, rewards)
    }

    /// As `open_with`, with payments verified by `verifier` instead of network.json pins (for
    /// embedding and tests; the verifier must pin its own key/program material).
    pub fn open_with_verifier(
        dir: &Path,
        initial: NetworkParams,
        verifier: Arc<dyn PaymentProofVerifier>,
    ) -> Result<(Self, OpenReport), NodeError> {
        let params = Self::load_params(dir, initial)?;
        let (chain, rewards) = (params.chain(), issuance(&params)?.into_policy());
        Self::open_parts(dir, params, chain, Some(verifier), rewards)
    }

    /// TEST HOOK (feature `test-hooks`, never in z0d): open with overridden ledger chain
    /// parameters and reward policy, so a test can rebuild a fixture's ledger state
    /// (its chain id / validation tag and synthetic reward notes) under real PoW headers.
    /// The payment verifier still comes from network.json pins.
    #[cfg(feature = "test-hooks")]
    pub fn open_test_fixture(
        dir: &Path,
        initial: NetworkParams,
        chain: ChainParams,
        rewards: Box<dyn RewardPolicy>,
    ) -> Result<(Self, OpenReport), NodeError> {
        let params = Self::load_params(dir, initial)?;
        let verifier = configured_verifier(&params, dir)?;
        Self::open_parts(dir, params, chain, verifier, rewards)
    }

    fn load_params(dir: &Path, initial: NetworkParams) -> Result<NetworkParams, NodeError> {
        std::fs::create_dir_all(dir).map_err(|e| NodeError::Store(StoreError::Io(e)))?;
        let params = NetworkParams::load_or_create_with(dir, initial).map_err(|e| NodeError::Params(e.to_string()))?;
        // Every consensus value a profile fixes must be the profile's (main, test, and dev
        // networks with mainnet rules).
        for w in crate::profile::check(&params).map_err(NodeError::Params)? {
            eprintln!("z0d: {w}");
        }
        crate::profile::check_packages(&params).map_err(NodeError::Params)?;
        params.check_protocol().map_err(NodeError::Params)?;
        Ok(params)
    }

    fn open_parts(
        dir: &Path,
        params: NetworkParams,
        chain_params: ChainParams,
        verifier: Option<Arc<dyn PaymentProofVerifier>>,
        rewards: Box<dyn RewardPolicy>,
    ) -> Result<(Self, OpenReport), NodeError> {
        let ledger_verifier: Box<dyn PaymentProofVerifier> = match &verifier {
            Some(v) => Box::new(SharedVerifier(v.clone())),
            None => Box::new(NoPaymentsYet),
        };
        let suites = configured_suites(&params, dir)?;
        let protocol_version = chain_params.protocol_version;
        let mut chain = genesis_chain(&params, chain_params, ledger_verifier, rewards)?;
        if !suites.is_empty() {
            // Suite 1 keeps the verifier above, active from genesis; the others as configured.
            let suite1: Box<dyn PaymentProofVerifier> = match &verifier {
                Some(v) => Box::new(SharedVerifier(v.clone())),
                None => Box::new(NoPaymentsYet),
            };
            let mut registry = vec![z0_ledger::PaymentSuite {
                suite: z0_ledger::DEFAULT_PROOF_SUITE,
                protocol_version,
                activation_height: 0,
                sunset_height: None,
                verifier: suite1,
            }];
            for s in &suites {
                registry.push(z0_ledger::PaymentSuite {
                    suite: s.suite,
                    protocol_version: s.protocol_version,
                    activation_height: s.activation_height,
                    sunset_height: s.sunset_height,
                    verifier: Box::new(SharedVerifier(s.verifier.clone())),
                });
            }
            chain.set_payment_suites(registry).map_err(|e| NodeError::Params(format!("{e:?}")))?;
        }
        // Every stake verifier is wrapped so that admission verifies proofs outside the node
        // lock (`stake_gate`); block connection verifies inline.
        if let Some(stake) = crate::stake_verifier::configured_stake_verifier(&params, dir)? {
            chain.set_stake_verifier(Box::new(Deferring::new(stake))).map_err(|e| NodeError::Params(format!("{e:?}")))?;
        }
        // Stake suites >= 2 (network.json `stake_suites`); suite 1 is the verifier above.
        let (mut stake_registry, stake_suites) = crate::stake_suites::configured_stake_suites(&params, dir)?;
        for s in stake_registry.iter_mut() {
            let inner = std::mem::replace(&mut s.verifier, Box::new(z0_ledger::NoStakeVerifier));
            s.verifier = Box::new(Deferring::new(inner));
        }
        if !stake_registry.is_empty() {
            chain.set_stake_suites(stake_registry).map_err(|e| NodeError::Params(format!("stake_suites: {e:?}")))?;
        }
        if let Some(f) = &params.finality {
            chain.set_finality(f.params()).map_err(|e| NodeError::Params(format!("finality: {e:?}")))?;
        }
        // Parent anchoring (network.json `anchoring`; absent = off, exact pre-anchoring rules).
        if let Some(a) = &params.anchoring {
            // Only dev networks may leave checkpoints unset or exempt QPoW from anchors.
            let dev = crate::profile::Profile::of(&params).map_err(NodeError::Params)? == crate::profile::Profile::Dev;
            let registry = a.params(dev).map_err(NodeError::Params)?;
            chain.set_anchoring(registry).map_err(|e| NodeError::Params(format!("anchoring: {e}")))?;
        }
        // Owner-signed registry updates (network.json `governance`; absent = none).
        if let Some(g) = &params.governance {
            let dev = crate::profile::Profile::of(&params).map_err(NodeError::Params)? == crate::profile::Profile::Dev;
            let codec: Arc<dyn z0_mining::governance::ChainSpecCodec> = Arc::new(crate::anchoring::PinsCodec { dev });
            chain.set_governance(g.params().map_err(NodeError::Params)?, Some(codec)).map_err(|e| NodeError::Params(format!("governance: {e:?}")))?;
        }
        let mut last_time = params.genesis_time;
        let mut by_id = HashMap::new();
        // Streamed: one stored block in memory at a time.
        let (store, truncated_tail) = BlockStore::open_with(&dir.join("blocks.z0"), |r, b| {
            let index = by_id.len();
            let header = ChildHeader::from_bytes(&b.header).ok_or(NodeError::BadEncoding("stored header"))?;
            let seal = BlockSeal::from_bytes(&b.seal).ok_or(NodeError::BadEncoding("stored seal"))?;
            let (body, stake) = decode_block_body(&b.body).ok_or(NodeError::BadEncoding("stored body"))?;
            // Replay uses the block's own time as "local time": the future-time quarantine is
            // a local policy that already passed when the block was first accepted.
            let (id, _) = chain.submit_block(&header, &seal, body, stake, header.time).map_err(|error| NodeError::Replay { index, error })?;
            // Same finality rule as when the block was first accepted.
            apply_finality(&mut chain, params.finality_depth);
            last_time = last_time.max(header.time);
            by_id.insert(id, (header.height, r));
            Ok::<(), NodeError>(())
        })?;
        let replayed = by_id.len();
        let mempool_limits = MempoolLimits::for_block_limits(chain.ledger().block_limits());
        let reader = store.reader();
        let mut node = Self {
            params,
            chain,
            store,
            last_time,
            poisoned: false,
            blocks: by_id,
            reader,
            verifier,
            suites,
            stake_suites,
            mempool: Mempool::new(mempool_limits),
            stake_pool: StakePool::new(StakePoolLimits::default()),
            vote_pool: VotePool::default(),
            leaves: LeafIndex::default(),
            leaves_error: None,
            relay_pool: HashMap::new(),
        };
        node.update_leaves();
        Ok((node, OpenReport { replayed, truncated_tail }))
    }

    pub fn params(&self) -> &NetworkParams {
        &self.params
    }

    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    pub fn height(&self) -> u64 {
        self.chain.ledger().tip_height()
    }

    /// The miner's capability bytes for `payout`: a z0 address (`z0dev1...`, `z0t1...`, `z0...`,
    /// decoded with the wallet's codec and checked for this chain), a hex
    /// `RecipientCapability`, or on dev networks any other label (mapped to a deterministic,
    /// NOT private, dev capability). Text with an address prefix is never treated as a label:
    /// a mistyped address is refused instead of paying a label.
    pub fn payout_capability(&self, payout: &str) -> Result<Vec<u8>, NodeError> {
        let chain_id = self.params.chain().chain_id;
        // A reward note has the version of the capability it pays, and the chain creates notes
        // of one version only.
        let version = self.params.note_version();
        let for_this_chain = |b: Vec<u8>| match z0_relation::RecipientCapability::from_bytes(&b, chain_id) {
            Ok(c) if c.version() == version => Ok(b),
            Ok(c) => Err(NodeError::Params(format!("payout is a version {} capability; this network pays version {version} capabilities", c.version()))),
            Err(e) => Err(NodeError::Params(format!("payout capability: {e:?}"))),
        };
        if is_address_text(payout) {
            return for_this_chain(z0_address::decode(payout, chain_id).map_err(|e| NodeError::Params(format!("payout address: {e}")))?);
        }
        if let Ok(b) = hex::decode(payout) {
            if z0_relation::RecipientCapability::from_bytes(&b, chain_id).is_ok() {
                return for_this_chain(b);
            }
        }
        if self.params.is_dev() {
            return Ok(crate::params::dev_capability_for(chain_id, payout, version));
        }
        Err(NodeError::Params("payout must be a hex recipient capability for this network".into()))
    }

    /// Template for `family` on the current tip: 60% to `payout`, 10% to development (30%
    /// staking is issued only when earned; staking is not enabled yet), of the subsidy clipped
    /// to the capacity left under the issuance cap. Zero shares get no note.
    /// Admitted payments that are still valid on the tip are included (fee descending).
    pub fn template(&self, family: ProofFamily, payout: &str, now: u64) -> Result<TemplateInfo, NodeError> {
        self.template_anchored(family, payout, &[], now)
    }

    /// As `template`, with parent anchoring: the template relays the admitted headers of every
    /// anchor chain that extend the tip's relay view (lazy relay), and binds `declared`, the
    /// anchors the pool's seal will carry ((kind 0 parent / 1 co-child, registry id)).
    pub fn template_anchored(&self, family: ProofFamily, payout: &str, declared: &[(u8, u8)], now: u64) -> Result<TemplateInfo, NodeError> {
        let height = self.height() + 1;
        let tip = self.chain.ledger().tip_id();
        // Epoch staking model: the open staking budgets are reserved before the subsidy is clipped.
        let budget = self.chain.ledger().next_block_budget().map_err(NodeError::Params)?;
        let miner = self.payout_capability(payout)?;
        // Fees go to the miner: pick the transactions first, then pay share + their fees.
        let (payments, stake) = self.select_txs();
        let fees = self.chain.ledger().miner_fees(&payments, &stake);
        let (reward_outputs, reward_openings) = issuance(&self.params)?
            .rewards_for_budget_with_fees(height, &budget, fees, &miner, &tip)
            .map_err(NodeError::Params)?;
        // A note version 3 chain carries compact openings: fixed recipients implied, the miner
        // by handle when its address is registered (about 0.3 KB per block instead of 7.5 KB).
        let rewards = (reward_outputs, self.chain.ledger().compact_reward_openings(reward_openings));
        self.template_parts(family, rewards, payments, stake, declared, now)
    }

    /// Parent anchoring: admit headers of anchor chain `chain` from this node's header feed
    /// (`submitparentheaders`). Each is checked against its own chain's rules (known parent,
    /// exact bits, work, median time) before it is offered to templates. Returns
    /// (accepted, refusals).
    pub fn submit_parent_headers(&mut self, chain: u8, headers: Vec<Vec<u8>>) -> (usize, Vec<String>) {
        const MAX_POOLED: usize = 4096;
        let mut accepted = 0;
        let mut refused = Vec::new();
        for raw in headers {
            match self.chain.prevalidate_relay(chain, &raw) {
                Ok(_) => {
                    let pool = self.relay_pool.entry(chain).or_default();
                    if !pool.contains(&raw) {
                        if pool.len() >= MAX_POOLED {
                            pool.remove(0);
                        }
                        pool.push(raw);
                    }
                    accepted += 1;
                }
                Err(e) => refused.push(format!("{e:?}")),
            }
        }
        (accepted, refused)
    }

    /// Pooled (admitted, not yet relayed on the tip) headers of anchor chain `chain`.
    pub fn pooled_relay_headers(&self, chain: u8) -> usize {
        self.relay_pool.get(&chain).map_or(0, Vec::len)
    }

    /// Drop pooled relay headers the tip's branch already relayed.
    fn prune_relay_pool(&mut self) {
        let (Some(params), Some(view)) = (self.chain.anchoring(), self.chain.relay_view(&self.chain.ledger().tip_id())) else { return };
        for (id, pool) in self.relay_pool.iter_mut() {
            let Some(entry) = params.chain(*id) else { continue };
            pool.retain(|raw| z0_mining::relay::parse_header(entry.format, raw).is_ok_and(|h| !view.contains(entry, &h.hash)));
        }
    }

    /// Relay batches for a template on the current tip (anchoring only).
    fn relay_batches(&self) -> Vec<RelayBatch> {
        let Some(params) = self.chain.anchoring() else { return vec![] };
        let tip = self.chain.ledger().tip_id();
        let height = self.height() + 1;
        params
            .chains
            .iter()
            .filter(|c| c.active_at(height) && c.unimplemented().is_none())
            .filter_map(|c| {
                let pool = self.relay_pool.get(&c.id)?;
                let headers = self.chain.plan_relay(&tip, c.id, pool);
                (!headers.is_empty()).then_some(RelayBatch { chain: c.id, headers })
            })
            .collect()
    }

    /// Mempool payments and stake transactions for the next block (fee descending).
    fn select_txs(&self) -> (Vec<z0_ledger::PaymentTx>, Vec<z0_ledger::stake::StakeTx>) {
        let payments = self.mempool.select(self.chain.ledger());
        let taken = payments
            .iter()
            .filter_map(|p| z0_relation::PaymentStatement::from_bytes(&p.statement).ok())
            .flat_map(|s| s.input_nullifiers)
            .collect();
        let stake = self.stake_pool.select_with(self.chain.ledger(), &taken, self.vote_pool.batches());
        fit_block_bytes(self.chain.ledger().block_limits(), payments, stake)
    }

    /// TEST HOOK (feature `test-hooks`): a template with the given reward outputs and
    /// openings instead of the issuance rule's (only valid under a matching test reward policy).
    #[cfg(feature = "test-hooks")]
    pub fn template_with_rewards(
        &self,
        family: ProofFamily,
        reward_outputs: Vec<z0_relation::Digest64>,
        reward_openings: Vec<Vec<u8>>,
        now: u64,
    ) -> Result<TemplateInfo, NodeError> {
        self.template_with(family, (reward_outputs, reward_openings), now)
    }

    fn template_with(
        &self,
        family: ProofFamily,
        (reward_outputs, reward_openings): (Vec<z0_relation::Digest64>, Vec<Vec<u8>>),
        now: u64,
    ) -> Result<TemplateInfo, NodeError> {
        let (payments, stake) = self.select_txs();
        self.template_parts(family, (reward_outputs, reward_openings), payments, stake, &[], now)
    }

    fn template_parts(
        &self,
        family: ProofFamily,
        (reward_outputs, reward_openings): (Vec<z0_relation::Digest64>, Vec<Vec<u8>>),
        payments: Vec<z0_ledger::PaymentTx>,
        stake: Vec<z0_ledger::stake::StakeTx>,
        declared: &[(u8, u8)],
        now: u64,
    ) -> Result<TemplateInfo, NodeError> {
        let index = self.chain.family_index(family).ok_or(NodeError::Rejected(ChainError::BadFamily))?;
        let height = self.height() + 1;
        let tip = self.chain.ledger().tip_id();
        let mut body = BlockBody { header_commitment: [0; 64], reward_outputs, payments, reward_openings };
        let time = now.max(self.last_time + 1);
        let relay = self.relay_batches();
        let header = self.chain.template_anchored(&tip, index, &body, &stake, &relay, declared, time).map_err(NodeError::Rejected)?;
        body.header_commitment = header.commitment();
        let commitment = header.aux_hash();
        let target_be = header.target_value().to_be_bytes().expect("target < 2^256");
        Ok(TemplateInfo { family, height, header, body, stake, commitment, target_be, relay, declared: declared.to_vec() })
    }

    /// Validate and store a block. Only accepted blocks are written to disk.
    pub fn submit(&mut self, header: &[u8], seal: &[u8], body: &[u8], now: u64) -> Result<Submitted, NodeError> {
        if self.poisoned {
            return Err(NodeError::Poisoned);
        }
        let h = ChildHeader::from_bytes(header).ok_or(NodeError::BadEncoding("header"))?;
        let s = BlockSeal::from_bytes(seal).ok_or(NodeError::BadEncoding("seal"))?;
        let (b, stake) = decode_block_body(body).ok_or(NodeError::BadEncoding("body"))?;
        let (id, outcome) = self.chain.submit_block(&h, &s, b, stake, now).map_err(NodeError::Rejected)?;
        let stored = StoredBlock { header: header.to_vec(), seal: seal.to_vec(), body: body.to_vec() };
        let at = self
            .store
            .append(&stored)
            .map_err(|e| {
                self.poisoned = true;
                NodeError::Store(e)
            })?;
        drop(stored);
        self.last_time = self.last_time.max(h.time);
        self.blocks.insert(id, (h.height, at));
        apply_finality(&mut self.chain, self.params.finality_depth);
        // Drop mined, expired and re-organized-away payments.
        self.mempool.prune(self.chain.ledger());
        self.stake_pool.prune(self.chain.ledger());
        self.vote_pool.prune(self.chain.ledger());
        self.update_leaves();
        self.prune_relay_pool();
        Ok(outcome)
    }

    fn update_leaves(&mut self) {
        if self.leaves_error.is_none() {
            let (blocks, reader) = (&self.blocks, &self.reader);
            if let Err(e) = self.leaves.update(self.chain.ledger(), |id| blocks.get(id).and_then(|(_, r)| reader.read(*r).ok())) {
                eprintln!("z0d: wallet witness index disabled: {e}");
                self.leaves_error = Some(e);
            }
        }
    }

    /// The best-chain leaf index behind the wallet witness RPCs, or why it is unavailable.
    pub fn leaves(&self) -> Result<&LeafIndex, String> {
        match &self.leaves_error {
            None => Ok(&self.leaves),
            Some(e) => Err(format!("witness index unavailable: {e}")),
        }
    }

    /// Whether this node verifies (and so accepts) private payments.
    pub fn payments_enabled(&self) -> bool {
        self.verifier.is_some() || !self.suites.is_empty()
    }

    /// Whether suite 1 (the `payments` pins) has a verifier.
    pub fn suite1_enabled(&self) -> bool {
        self.verifier.is_some()
    }

    /// Configured payment suites beyond suite 1.
    pub fn payment_suites(&self) -> &[NodeSuite] {
        &self.suites
    }

    /// Configured stake suites beyond suite 1.
    pub fn stake_suites(&self) -> &[crate::stake_suites::NodeStakeSuite] {
        &self.stake_suites
    }

    /// The verifier for a payment of `suite` included in the next block, if any.
    fn suite_verifier_next(&self, suite: u16) -> Option<Arc<dyn PaymentProofVerifier>> {
        if suite == z0_ledger::DEFAULT_PROOF_SUITE {
            return self.verifier.clone();
        }
        let next = self.height() + 1;
        let pv = self.chain.ledger().params().protocol_version;
        self.suites.iter().find(|s| s.suite == suite && s.protocol_version == pv && s.active_at(next)).map(|s| s.verifier.clone())
    }

    pub fn mempool(&self) -> &Mempool {
        &self.mempool
    }

    /// Set the mempool's minimum relay fee rate in atoms per MiB of statement and proof
    /// (default 0, the wallet's default `zero` fee tier).
    pub fn set_min_relay_fee(&mut self, atoms_per_mib: u64) {
        self.mempool.set_min_fee_per_mib(atoms_per_mib);
    }

    /// Keep an admitted payment out of templates while it is on the Dandelion stem (`true`), or
    /// release it once fluffed. False if it is no longer in the mempool.
    pub fn set_payment_embargo(&mut self, id: &PaymentId, on: bool) -> bool {
        self.mempool.set_embargoed(id, on)
    }

    /// Whether this node verifies (and so accepts) stake transactions.
    pub fn stake_enabled(&self) -> bool {
        self.chain.ledger().stake_enabled()
    }

    /// The stake proof verifier in use: `openvm` (P2 bond/stake guests, network.json
    /// `staking_proofs`), `dev-native` (P1 transports, NOT private) or `none`.
    pub fn stake_verifier_name(&self) -> &'static str {
        if self.stake_enabled() {
            crate::stake_verifier::verifier_name(&self.params)
        } else {
            "none"
        }
    }

    pub fn stake_pool(&self) -> &StakePool {
        &self.stake_pool
    }

    /// Keep a pooled stake transaction out of templates while it is on the Dandelion stem
    /// (`true`), or release it once fluffed. False if it is no longer pooled.
    pub fn set_stake_embargo(&mut self, id: &z0_relation::Digest64, on: bool) -> bool {
        self.stake_pool.set_embargoed(id, on) || self.vote_pool.set_embargoed(id, on)
    }

    /// Admit a stake transaction (full ledger check against the next block, proof included).
    /// This verifies the proof under the caller's lock: z0d admits through the free function
    /// [`submit_stake`], which verifies it outside the lock. Single finality votes (kind 5 with
    /// one entry) go to the vote pool.
    pub fn submit_stake(&mut self, tx: StakeTx) -> Result<(z0_relation::Digest64, z0_ledger::StakeSummary), StakeRefusal> {
        if tx.kind == z0_ledger::StakeKind::VoteBatch {
            return self.vote_pool.admit(self.chain.ledger(), &tx);
        }
        let mempool = &self.mempool;
        self.stake_pool.admit(self.chain.ledger(), tx, |n| mempool.spends(n))
    }

    /// A pooled stake transaction or vote by id.
    pub fn pooled_stake(&self, id: &z0_relation::Digest64) -> Option<StakeTx> {
        self.stake_pool.get(id).cloned().or_else(|| self.vote_pool.get(id))
    }

    pub fn vote_pool(&self) -> &VotePool {
        &self.vote_pool
    }

    /// The pooled vote of key `index` for `link` that is still valid on the tip: (id, weight).
    /// A voter re-submitting a vote it already made gets this instead of a refusal.
    pub fn pooled_vote(&self, link: &z0_ledger::finality::VoteLink, index: u32) -> Option<(z0_relation::Digest64, u64)> {
        let (id, batch) = self.vote_pool.pooled_vote(link, index)?;
        let weight = self.chain.ledger().check_vote(&batch).ok()?;
        Some((id, weight))
    }

    pub fn finalized_height(&self) -> u64 {
        self.chain.ledger().finalized_height()
    }

    /// Operator tool (RPC `reconsiderblock`): forget the invalid mark of block `id`, or of
    /// every block with `None`, so the block is validated again when a peer offers it. Returns
    /// how many marks were cleared.
    pub fn reconsider(&mut self, id: Option<&z0_relation::Digest64>) -> usize {
        match id {
            Some(id) => usize::from(self.chain.reconsider_block(id)),
            None => self.chain.reconsider_all(),
        }
    }

    /// Admission steps 1-7 against the tip (see `mempool`). Cheap; run under the node lock.
    /// `reference_height` defaults to the tip.
    #[allow(clippy::type_complexity)]
    pub fn payment_precheck(
        &self,
        statement: Vec<u8>,
        proof: Vec<u8>,
        reference_height: Option<u64>,
        proof_suite: u16,
    ) -> Result<(Checked, Arc<dyn PaymentProofVerifier>), PaymentRefusal> {
        if !self.payments_enabled() {
            return Err(PaymentRefusal::Disabled);
        }
        let verifier = self.suite_verifier_next(proof_suite).ok_or(PaymentRefusal::UnknownProofSuite)?;
        let tx = PaymentTx { statement, proof, reference_height: reference_height.unwrap_or_else(|| self.height()), proof_suite };
        Ok((self.mempool.precheck(self.chain.ledger(), tx)?, verifier))
    }

    /// Admission step 8 for a payment whose proof verified against `checked.context`.
    pub fn payment_insert(&mut self, checked: Checked) -> Result<PaymentId, PaymentRefusal> {
        if self.suite_verifier_next(checked.tx.proof_suite).is_none() {
            return Err(PaymentRefusal::Disabled);
        }
        self.mempool.insert(self.chain.ledger(), checked)
    }

    /// Whether the block with this header and body is already stored (or is genesis).
    pub fn knows(&self, header: &[u8], body: &[u8]) -> bool {
        block_id_of(header, body).is_some_and(|id| self.has_block(&id))
    }

    pub fn has_block(&self, id: &BlockId) -> bool {
        self.blocks.contains_key(id) || *id == self.chain.ledger().genesis_id()
    }

    /// Height of `id` if it is on the best chain.
    fn best_height(&self, id: &BlockId) -> Option<u64> {
        let h = if *id == self.chain.ledger().genesis_id() { 0 } else { self.blocks.get(id)?.0 };
        (self.chain.ledger().block_at(h) == Some(*id)).then_some(h)
    }

    /// Best-chain block ids, dense near the tip and exponentially sparser back to genesis.
    pub fn locator(&self) -> Vec<BlockId> {
        let mut out = Vec::new();
        let (mut h, mut step) = (self.height(), 1u64);
        loop {
            if let Some(id) = self.chain.ledger().block_at(h) {
                out.push(id);
            }
            if h == 0 {
                break;
            }
            if out.len() >= 10 {
                step *= 2;
            }
            h = h.saturating_sub(step);
        }
        out
    }

    /// Where up to `max` best-chain blocks after the first `locator` entry we share (genesis if
    /// none) are stored, stopping before `max_bytes` stored bytes (always at least one block).
    /// The flag is true when the byte bound cut the answer short. Cheap (no block is read):
    /// read them with [`Node::block_reader`] after releasing the node lock.
    pub fn refs_after(&self, locator: &[BlockId], max: usize, max_bytes: usize) -> (Vec<BlockRef>, bool) {
        let start = locator.iter().find_map(|id| self.best_height(id)).unwrap_or(0);
        self.best_refs(start + 1, max, max_bytes)
    }

    /// Where the best-chain blocks `from..` (at most `max`, clipped at the tip; genesis has no
    /// record and is skipped) are stored, bounded by `max_bytes` as [`Node::refs_after`].
    pub fn best_refs(&self, from: u64, max: usize, max_bytes: usize) -> (Vec<BlockRef>, bool) {
        let mut out = Vec::new();
        let mut bytes = 0u64;
        for h in (from.max(1)..=self.height()).take(max) {
            let Some((_, r)) = self.chain.ledger().block_at(h).and_then(|id| self.blocks.get(&id)) else { continue };
            if !out.is_empty() && bytes + r.len > max_bytes as u64 {
                return (out, true);
            }
            bytes += r.len;
            out.push(*r);
        }
        (out, false)
    }

    /// The lock-free reader of the block store.
    pub fn block_reader(&self) -> Arc<BlockReader> {
        self.reader.clone()
    }

    fn read(&self, r: &BlockRef) -> Option<StoredBlock> {
        match self.reader.read(*r) {
            Ok(b) => Some(b),
            Err(e) => {
                eprintln!("z0d: block store read failed: {e}");
                None
            }
        }
    }

    /// As [`Node::refs_after`], reading the blocks (under the caller's lock: tests and tools).
    pub fn blocks_after_bounded(&self, locator: &[BlockId], max: usize, max_bytes: usize) -> (Vec<StoredBlock>, bool) {
        let (refs, more) = self.refs_after(locator, max, max_bytes);
        (refs.iter().filter_map(|r| self.read(r)).collect(), more)
    }

    /// Up to `max` best-chain blocks after the first `locator` entry we share (genesis if none).
    pub fn blocks_after(&self, locator: &[BlockId], max: usize) -> Vec<StoredBlock> {
        self.blocks_after_bounded(locator, max, usize::MAX).0
    }

    /// The best-chain block at `height` with its stored bytes, read from disk (`None` for
    /// genesis, which has no stored record, and for heights above the tip).
    pub fn best_block_at(&self, height: u64) -> Option<(BlockId, StoredBlock)> {
        let id = self.chain.ledger().block_at(height)?;
        let (_, r) = self.blocks.get(&id)?;
        self.read(r).map(|b| (id, b))
    }

    /// The id of the best-chain block at `height` and where it is stored (not genesis). Cheap:
    /// read it with [`Node::block_reader`] after releasing the node lock.
    pub fn best_ref_at(&self, height: u64) -> Option<(BlockId, BlockRef)> {
        let id = self.chain.ledger().block_at(height)?;
        self.blocks.get(&id).map(|(_, r)| (id, *r))
    }

    /// The id of the best-chain block at `height` if it has a stored record (not genesis).
    pub fn best_block_id_at(&self, height: u64) -> Option<BlockId> {
        let id = self.chain.ledger().block_at(height)?;
        self.blocks.contains_key(&id).then_some(id)
    }

    /// Canonical encodings used on the wire.
    pub fn encode_body(body: &BlockBody) -> Vec<u8> {
        encode_body(body)
    }
}

/// Admit a private payment: cheap checks under the node lock, proof verification WITHOUT the
/// lock (it can take seconds), then insertion after re-checking against the then-current tip.
/// Returns the id and the context the proof was verified against (`parent_height` = the
/// reference height).
pub fn submit_payment(
    node: &Mutex<Node>,
    statement: Vec<u8>,
    proof: Vec<u8>,
    reference_height: Option<u64>,
    proof_suite: u16,
) -> Result<(PaymentId, TransportContext), PaymentRefusal> {
    let (checked, verifier) = node.lock().unwrap().payment_precheck(statement, proof, reference_height, proof_suite)?;
    verifier.verify(&checked.tx.statement, &checked.tx.proof, &checked.context).map_err(PaymentRefusal::Proof)?;
    let context = checked.context.clone();
    let id = node.lock().unwrap().payment_insert(checked)?;
    Ok((id, context))
}

/// Admission rounds of [`submit_stake`] before a transaction whose context keeps changing is
/// refused (evidence carries two proofs, so it may take one round more than the others).
const STAKE_ADMISSION_ROUNDS: usize = 4;

/// Admit a stake transaction with its proof verified WITHOUT the node lock: every
/// cheap check runs under the lock, the deferred proof verifications run after releasing it,
/// then the admission repeats and takes the verified proofs as checked (`stake_gate`).
/// Finality votes (kind 5, signatures only) are admitted in the first round.
pub fn submit_stake(node: &Mutex<Node>, tx: StakeTx) -> Result<(z0_relation::Digest64, z0_ledger::StakeSummary), StakeRefusal> {
    for _ in 0..STAKE_ADMISSION_ROUNDS {
        let (result, jobs) = {
            let mut n = node.lock().unwrap();
            crate::stake_gate::collect(|| n.submit_stake(tx.clone()))
        };
        if jobs.is_empty() {
            return result;
        }
        for job in &jobs {
            job.run().map_err(|e| StakeRefusal::Invalid(z0_ledger::StakeReject::Proof(e)))?;
        }
    }
    Err(StakeRefusal::ChainChanged)
}

/// The ledger id of the block with this header and body (`None` if either does not decode).
/// Needs no node state: decode outside the node lock.
pub fn block_id_of(header: &[u8], body: &[u8]) -> Option<BlockId> {
    let h = ChildHeader::from_bytes(header)?;
    let (b, stake) = decode_block_body(body)?;
    Some(block_id_full(&h.parent, h.height, &b, &stake))
}

/// Room left in a template for the header commitment and the rewards (at most
/// `MAX_BLOCK_REWARD_OUTPUTS` outputs and openings of `MAX_REWARD_OPENING_BYTES`).
pub const TEMPLATE_REWARD_RESERVE: usize =
    64 + 4 + 64 * z0_ledger::MAX_BLOCK_REWARD_OUTPUTS + 4 + z0_ledger::MAX_BLOCK_REWARD_OUTPUTS * (4 + z0_ledger::issuance::MAX_REWARD_OPENING_BYTES);

/// Keep, in order, the payments and then the stake transactions that fit the consensus block
/// byte limit, leaving [`TEMPLATE_REWARD_RESERVE`] for the rewards. A transaction that does not
/// fit is skipped; a smaller one after it may still fit.
pub fn fit_block_bytes(
    limits: &z0_ledger::BlockLimits,
    payments: Vec<z0_ledger::PaymentTx>,
    stake: Vec<z0_ledger::stake::StakeTx>,
) -> (Vec<z0_ledger::PaymentTx>, Vec<z0_ledger::stake::StakeTx>) {
    let Some(max) = limits.max_block_bytes else { return (payments, stake) };
    let body = |p: Vec<z0_ledger::PaymentTx>| BlockBody { header_commitment: [0; 64], reward_outputs: vec![], payments: p, reward_openings: vec![] };
    let base = z0_ledger::encode_block_body(&body(vec![]), &[]).len();
    let budget = max.saturating_sub(TEMPLATE_REWARD_RESERVE);
    let mut used = base;
    let mut kept_p = Vec::new();
    for p in payments {
        let size = z0_ledger::encode_block_body(&body(vec![p.clone()]), &[]).len() - base;
        if used + size <= budget {
            used += size;
            kept_p.push(p);
        }
    }
    let mut kept_s = Vec::new();
    for s in stake {
        // Counted with its own stake-section framing: a few bytes over, never under.
        let size = z0_ledger::encode_block_body(&body(vec![]), std::slice::from_ref(&s)).len() - base;
        if used + size <= budget {
            used += size;
            kept_s.push(s);
        }
    }
    (kept_p, kept_s)
}

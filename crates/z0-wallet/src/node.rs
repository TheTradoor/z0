//! Talking to z0d: the RPC transport, response parsing and `sync`.
//!
//! The wallet is node-backed: it trusts its own node (local, authenticated by the RPC bearer
//! token) for block validity and the best chain, and checks only what it can on its own (chain
//! id, block linkage, each of its notes recomputing to the published commitment). In light
//! mode ([`crate::light`]) the node is a public one (`z0d --public-rpc`, over https): the same
//! calls without a token, with failover across a list of nodes.

use std::path::Path;
use std::time::Duration;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::scan::{hex64, Apply, ScanBlock};
use crate::{Wallet, WalletError};

/// Blocks requested per `getblocks` call (the node's maximum).
pub const BATCH: u64 = 500;
/// Chain changes tolerated during one sync before giving up.
const MAX_RESTARTS: u32 = 16;

/// A JSON-RPC transport to z0d: returns the `result` member or the node's `error`.
pub trait NodeRpc {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError>;

    /// Whether the node is a third party (a public node, [`crate::light`]): the wallet then
    /// hides the notes it is about to spend among decoys when it asks for their witness paths.
    /// False for the user's own node. Wrappers must forward it.
    fn third_party(&self) -> bool {
        false
    }
}

/// How one request to a node failed.
#[derive(Debug)]
pub enum CallFailure {
    /// The node was not reached, timed out, refused the request for load (HTTP 429, 502, 503,
    /// 504) or for its token (401), or did not answer like z0d: another node may do.
    Unreachable(String),
    /// The node answered with an error of its own (`{"error": ...}`).
    Answer(WalletError),
}

/// Overall timeout of `submitpayment` (it uploads a hex proof the node verifies before it
/// answers) and, on the user's own node, of every call.
pub const SUBMIT_TIMEOUT: Duration = Duration::from_secs(900);
/// Overall timeout of every other call to a public node (so a stuck one is left quickly).
pub const PUBLIC_CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Largest answer read from a public node (a `getblocks` answer is at most 16 MiB of
/// statements, hex-encoded, plus the blocks).
pub const PUBLIC_MAX_RESPONSE: u64 = 96 * 1024 * 1024;

/// Blocking HTTP(S) client for z0d's RPC (`Authorization: Bearer <token>` when there is a token).
pub struct HttpNode {
    url: String,
    token: Zeroizing<String>,
    agent: ureq::Agent,
    call_timeout: Duration,
    max_response: u64,
}

impl HttpNode {
    pub fn new(url: &str, token: &str) -> Self {
        // Long overall timeout: `submitpayment` uploads a ~130 MB hex proof and the node
        // verifies it before answering.
        let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(10)).timeout(SUBMIT_TIMEOUT).build();
        let url = if url.contains("://") { url.to_string() } else { format!("http://{url}") };
        Self { url, token: Zeroizing::new(token.trim().to_string()), agent, call_timeout: SUBMIT_TIMEOUT, max_response: u64::MAX }
    }

    /// A client for a public node's light-wallet RPC (`z0d --public-rpc`, usually behind
    /// https): no token, [`PUBLIC_CALL_TIMEOUT`] per call (except submissions), answers
    /// bounded by [`PUBLIC_MAX_RESPONSE`].
    pub fn public(url: &str) -> Self {
        let mut n = Self::new(url, "");
        n.call_timeout = PUBLIC_CALL_TIMEOUT;
        n.max_response = PUBLIC_MAX_RESPONSE;
        n
    }

    /// Read the token from z0d's `rpc-token` file.
    pub fn from_token_file(url: &str, token_file: &Path) -> Result<Self, WalletError> {
        let token = Zeroizing::new(std::fs::read_to_string(token_file)?);
        Ok(Self::new(url, &token))
    }

    /// The node's URL (with its scheme).
    pub fn url(&self) -> &str {
        &self.url
    }

    /// One request, telling a node that could not serve it ([`CallFailure::Unreachable`]) from
    /// the node's own error ([`CallFailure::Answer`]).
    pub fn request(&mut self, method: &str, params: Value) -> Result<Value, CallFailure> {
        let timeout = if method.starts_with("submit") { SUBMIT_TIMEOUT } else { self.call_timeout };
        let mut req = self.agent.post(&self.url).timeout(timeout);
        if !self.token.is_empty() {
            let auth = Zeroizing::new(format!("Bearer {}", &*self.token));
            req = req.set("Authorization", &auth);
        }
        let read = |r: ureq::Response, max: u64| -> Result<Value, String> {
            let mut body = Vec::new();
            std::io::Read::read_to_end(&mut std::io::Read::take(r.into_reader(), max.saturating_add(1)), &mut body).map_err(|e| e.to_string())?;
            if body.len() as u64 > max {
                return Err("answer too large".into());
            }
            serde_json::from_slice(&body).map_err(|e| e.to_string())
        };
        let v: Value = match req.send_json(json!({"method": method, "params": params})) {
            Ok(r) => read(r, self.max_response).map_err(|e| CallFailure::Unreachable(format!("bad response: {e}")))?,
            Err(ureq::Error::Status(401, _)) => return Err(CallFailure::Unreachable("unauthorized (check the RPC token file)".into())),
            Err(ureq::Error::Status(code @ (429 | 502 | 503 | 504), r)) => {
                let why = read(r, 64 * 1024).ok().and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string)).unwrap_or_default();
                return Err(CallFailure::Unreachable(format!("{} is busy (HTTP {code}{}{why})", self.url, if why.is_empty() { "" } else { ": " })));
            }
            Err(ureq::Error::Status(code, r)) => read(r, self.max_response.min(64 * 1024 * 1024)).map_err(|_| CallFailure::Unreachable(format!("HTTP {code}")))?,
            Err(ureq::Error::Transport(t)) => return Err(CallFailure::Unreachable(format!("cannot reach {}: {}", self.url, t.kind()))),
        };
        if v.get("error").is_none() && v.get("result").is_none() {
            return Err(CallFailure::Unreachable(format!("{} did not answer like z0d", self.url)));
        }
        unwrap_response(v).map_err(CallFailure::Answer)
    }
}

/// Unwrap a z0d response envelope `{"result": ...}` / `{"error": ...}`.
pub fn unwrap_response(v: Value) -> Result<Value, WalletError> {
    if let Some(e) = v.get("error") {
        return Err(WalletError::Node(e.as_str().map_or_else(|| e.to_string(), str::to_string)));
    }
    v.get("result").cloned().ok_or_else(|| WalletError::Node("response without result".into()))
}

impl NodeRpc for HttpNode {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        self.request(method, params).map_err(|f| match f {
            CallFailure::Unreachable(m) => WalletError::Node(m),
            CallFailure::Answer(e) => e,
        })
    }
}

impl<T: NodeRpc + ?Sized> NodeRpc for Box<T> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        (**self).call(method, params)
    }

    fn third_party(&self) -> bool {
        (**self).third_party()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    pub network: String,
    pub chain_id: [u8; 32],
    pub protocol_version: u32,
    pub height: u64,
    /// Whether the node verifies (accepts) private payments. False on older nodes.
    pub payments: bool,
    /// 0 on nodes without finality.
    pub finalized_height: u64,
    pub payment_window: u64,
    pub anchor_window: u64,
    /// The chain's validation tag, if the node reports it.
    pub validation_tag: Option<[u8; 32]>,
    /// The chain's note version (2 on nodes that do not report it; 3: subaddress tags, burns
    /// and the address registry).
    pub note_version: u16,
    /// Atoms burned per registered address; `None`: this chain has no address registry.
    pub registry_burn: Option<u64>,
    /// First height that may carry registrations (with `registry_burn`).
    pub registry_activation: u64,
}

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a Value, WalletError> {
    v.get(k).ok_or_else(|| WalletError::Format(format!("node response: missing {k}")))
}

fn u64_field(v: &Value, k: &str) -> Result<u64, WalletError> {
    field(v, k)?.as_u64().ok_or_else(|| WalletError::Format(format!("node response: {k} is not a number")))
}

fn str_field<'a>(v: &'a Value, k: &str) -> Result<&'a str, WalletError> {
    field(v, k)?.as_str().ok_or_else(|| WalletError::Format(format!("node response: {k} is not a string")))
}

pub fn node_info(rpc: &mut dyn NodeRpc) -> Result<NodeInfo, WalletError> {
    let v = rpc.call("getinfo", json!({}))?;
    let chain_id = hex::decode(str_field(&v, "chain_id")?)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| WalletError::Format("node response: chain_id".into()))?;
    let opt_u64 = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
    Ok(NodeInfo {
        network: str_field(&v, "network")?.to_string(),
        chain_id,
        protocol_version: u32::try_from(u64_field(&v, "protocol_version")?).map_err(|_| WalletError::Format("protocol_version".into()))?,
        height: u64_field(&v, "height")?,
        payments: v.get("payments").and_then(Value::as_bool).unwrap_or(false),
        finalized_height: opt_u64("finalized_height"),
        payment_window: opt_u64("payment_window"),
        anchor_window: opt_u64("anchor_window"),
        validation_tag: v.get("validation_tag").and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).and_then(|b| b.try_into().ok()),
        note_version: v.get("note_version").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(2),
        registry_burn: v.get("registry").and_then(|r| r.get("burn")).and_then(Value::as_u64),
        registry_activation: v.get("registry").and_then(|r| r.get("activation_height")).and_then(Value::as_u64).unwrap_or(0),
    })
}

/// What a new wallet for the node's chain needs to know: the note version (`getinfo`) and, on a
/// note version 3 chain, the kind of the newest payment-air suite that accepts the next block
/// when its owner key binding is not `SHA3-512(pk)` (a `pa2-d2...` kind: the binding then comes
/// from `pa2-prover binding --kind <kind>`, [`crate::prover::owner_binding`]).
pub fn capability_form(rpc: &mut dyn NodeRpc) -> Result<(u16, Option<String>), WalletError> {
    let info = node_info(rpc)?;
    if info.note_version != 3 {
        return Ok((info.note_version, None));
    }
    let suites = rpc.call("getpaymentsuites", json!({})).unwrap_or(Value::Null);
    let kind = suites
        .get("suites")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|s| s.get("active_next").and_then(Value::as_bool) == Some(true))
        .max_by_key(|s| s.get("suite").and_then(Value::as_u64).unwrap_or(0))
        .and_then(|s| s.get("kind").and_then(Value::as_str))
        .filter(|k| k.starts_with("pa2-d2"))
        .map(str::to_string);
    Ok((3, kind))
}

/// On a note version 3 chain whose payment suite is a `pa2-d2...` kind, give `wallet` the d2
/// owner binder of the payment-air prover `pa2_prover` (`None`: the `Z0_PA2_PROVER`
/// environment variable). A wallet with a d2-bound capability needs it for its staking claims
/// ([`crate::stake::ClaimForm::D2`]). Returns whether the wallet has a binder.
pub fn attach_owner_binder(wallet: &mut crate::Wallet, rpc: &mut dyn NodeRpc, pa2_prover: Option<&std::path::Path>) -> Result<bool, WalletError> {
    if wallet.owner_binder().is_some() {
        return Ok(true);
    }
    let Some(exe) = pa2_prover.map(std::path::Path::to_path_buf).or_else(|| std::env::var_os("Z0_PA2_PROVER").map(std::path::PathBuf::from)) else {
        return Ok(false);
    };
    let (_, kind) = capability_form(rpc)?;
    let Some(kind) = kind else { return Ok(false) };
    wallet.set_owner_binder(crate::OwnerBinder::prover(exe, kind));
    Ok(true)
}

/// Parse one `getblocks` result: (node tip height, blocks).
pub fn parse_blocks(v: &Value) -> Result<(u64, Vec<ScanBlock>), WalletError> {
    let tip_height = u64_field(v, "tip_height")?;
    let list = field(v, "blocks")?.as_array().ok_or_else(|| WalletError::Format("blocks is not an array".into()))?;
    let hex_list = |b: &Value, k: &str| -> Result<Vec<Vec<u8>>, WalletError> {
        field(b, k)?
            .as_array()
            .ok_or_else(|| WalletError::Format(format!("{k} is not an array")))?
            .iter()
            .map(|x| x.as_str().and_then(|s| hex::decode(s).ok()).ok_or_else(|| WalletError::Format(format!("{k}: bad hex"))))
            .collect()
    };
    let mut out = Vec::with_capacity(list.len());
    for b in list {
        let reward_outputs = hex_list(b, "reward_outputs")?
            .into_iter()
            .map(|o| o.try_into().map_err(|_| WalletError::Format("reward output: expected 64 bytes".into())))
            .collect::<Result<Vec<[u8; 64]>, _>>()?;
        out.push(ScanBlock {
            height: u64_field(b, "height")?,
            id: hex64(str_field(b, "id")?, "id")?,
            parent: hex64(str_field(b, "parent")?, "parent")?,
            reward_outputs,
            reward_openings: hex_list(b, "reward_openings")?,
            // Absent on nodes without the `statements` option.
            payment_statements: if b.get("payment_statements").is_some_and(Value::is_array) { hex_list(b, "payment_statements")? } else { Vec::new() },
            stake_statements: match b.get("stake_statements").and_then(Value::as_array) {
                None => Vec::new(),
                Some(list) => list
                    .iter()
                    .map(|t| {
                        let kind = match t.get("kind").and_then(Value::as_str) {
                            Some("bond_create") => 1,
                            Some("bond_exit") => 2,
                            Some("attestation") => 3,
                            Some("evidence") => 4,
                            _ => 0,
                        };
                        let raw = t.get("statement").and_then(Value::as_str).and_then(|s| hex::decode(s).ok()).ok_or_else(|| WalletError::Format("stake statement: bad hex".into()))?;
                        Ok((kind, raw))
                    })
                    .collect::<Result<Vec<_>, WalletError>>()?,
            },
        });
    }
    Ok((tip_height, out))
}

/// Best-chain blocks `from..` (at most `count`), with their payment statements.
pub fn get_blocks(rpc: &mut dyn NodeRpc, from: u64, count: u64) -> Result<(u64, Vec<ScanBlock>), WalletError> {
    get_blocks_with(rpc, from, count, true)
}

fn get_blocks_with(rpc: &mut dyn NodeRpc, from: u64, count: u64, statements: bool) -> Result<(u64, Vec<ScanBlock>), WalletError> {
    let (tip, blocks) = parse_blocks(&rpc.call("getblocks", json!({"from": from, "count": count, "statements": statements}))?)?;
    // The node must answer exactly the window asked for, in order.
    for (i, b) in blocks.iter().enumerate() {
        if b.height != from + i as u64 {
            return Err(WalletError::Format("getblocks returned blocks out of order".into()));
        }
    }
    Ok((tip, blocks))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Node tip height at the end of the sync.
    pub tip_height: u64,
    pub scanned_blocks: u64,
    pub new_notes: usize,
    /// Openings with our capability that did not match their commitment (ignored).
    pub forged_ignored: usize,
    /// Blocks unwound because the node's best chain changed.
    pub rewound_blocks: u64,
    /// Our notes seen spent in the scanned blocks.
    pub spent_notes: usize,
    /// Pending sends that expired unmined (their notes are spendable again).
    pub expired_pending: usize,
    /// Pending sends now mined at or below the finalized height (done).
    pub completed_pending: usize,
}

/// Rewind the scan state to the highest block it shares with the node's best chain.
fn rewind_to_common(wallet: &mut Wallet, rpc: &mut dyn NodeRpc, report: &mut SyncReport) -> Result<(), WalletError> {
    let Some(cursor) = wallet.scan().cursor().cloned() else { return Ok(()) };
    let oldest = wallet.scan().oldest().unwrap_or(0);
    let mut hi = cursor.height;
    loop {
        let lo = hi.saturating_sub(BATCH - 1).max(oldest);
        let (_, blocks) = get_blocks_with(rpc, lo, hi - lo + 1, false)?;
        let common = blocks.iter().filter(|b| wallet.scan().id_at(b.height) == Some(hex::encode(b.id).as_str())).map(|b| b.height).max();
        match common {
            Some(h) if h == cursor.height => return Ok(()),
            Some(h) => {
                report.rewound_blocks += wallet.scan_mut().rewind_to(h);
                return Ok(());
            }
            None if lo == oldest => {
                // Nothing retained is on the node's chain: rescan from genesis.
                report.rewound_blocks += wallet.scan().next_height();
                wallet.scan_mut().reset();
                return Ok(());
            }
            None => hi = lo - 1,
        }
    }
}

/// Bring the wallet's scan state up to the node's best tip. The caller saves the wallet.
pub fn sync(wallet: &mut Wallet, rpc: &mut dyn NodeRpc) -> Result<SyncReport, WalletError> {
    let info = node_info(rpc)?;
    if info.chain_id != wallet.chain_id() || info.protocol_version != wallet.protocol_version() {
        return Err(WalletError::WrongChain {
            wallet: format!("{} (protocol {})", wallet.network(), wallet.protocol_version()),
            node: format!("{} (protocol {})", info.network, info.protocol_version),
        });
    }
    // Reward maturity follows the chain's emission profile (10,080 dev, 20,160 main and test).
    let chain_timing = crate::ChainTiming::from_node(rpc);
    let mut report = SyncReport { tip_height: info.height, ..SyncReport::default() };
    let (chain_id, pv) = (wallet.chain_id(), wallet.protocol_version());
    // Rewards may pay the primary address or any subaddress (coinbase openings are public).
    let owned: Vec<(u32, Vec<u8>)> = std::iter::once(0)
        .chain(wallet.addresses().iter().map(|a| a.index))
        // A note version 3 wallet has one capability (its subaddresses are tags).
        .filter(|i| *i == 0 || !wallet.is_tagged())
        .filter_map(|i| wallet.address_capability(i).map(|c| (i, c)))
        .collect();
    let addresses: Vec<(u32, &[u8])> = owned.iter().map(|(i, c)| (*i, c.as_slice())).collect();
    let mut restarts = 0;
    'outer: loop {
        rewind_to_common(wallet, rpc, &mut report)?;
        loop {
            let from = wallet.scan().next_height();
            let (tip, blocks) = get_blocks(rpc, from, BATCH)?;
            report.tip_height = tip;
            if blocks.is_empty() {
                if from > tip {
                    break 'outer;
                }
                return Err(WalletError::Node(format!("node returned no block at height {from} below its tip {tip}")));
            }
            for b in &blocks {
                match wallet.scan_mut().apply_addresses(b, &addresses, chain_id, pv) {
                    Apply::Applied(s) => {
                        report.scanned_blocks += 1;
                        report.new_notes += s.new_notes;
                        report.forged_ignored += s.forged;
                        report.spent_notes += s.spent;
                    }
                    Apply::Mismatch => {
                        restarts += 1;
                        if restarts > MAX_RESTARTS {
                            return Err(WalletError::Node("best chain keeps changing during sync; try again".into()));
                        }
                        continue 'outer;
                    }
                }
            }
        }
    }
    let scanned_tip = wallet.scan().cursor().map_or(0, |c| c.height);
    let scan = wallet.scan_mut();
    scan.finalized = info.finalized_height.min(scanned_tip);
    scan.reward_maturity = chain_timing.reward_maturity;
    let (expired, completed) = scan.settle_pending(scanned_tip);
    report.expired_pending = expired;
    report.completed_pending = completed;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KdfParams;
    use z0_ledger::issuance::SplitIssuance;

    /// An in-memory "node" whose best chain the test can replace.
    struct FakeNode {
        chain_id: [u8; 32],
        blocks: Vec<ScanBlock>,
    }

    impl NodeRpc for FakeNode {
        fn call(&mut self, method: &str, p: Value) -> Result<Value, WalletError> {
            match method {
                "getinfo" => Ok(json!({"network": "z0-dev", "chain_id": hex::encode(self.chain_id), "protocol_version": 1, "height": self.blocks.len() - 1})),
                "getblocks" => {
                    let (from, count) = (p["from"].as_u64().unwrap() as usize, p["count"].as_u64().unwrap() as usize);
                    let list: Vec<Value> = self
                        .blocks
                        .iter()
                        .skip(from)
                        .take(count)
                        .map(|b| {
                            json!({"height": b.height, "id": hex::encode(b.id), "parent": hex::encode(b.parent),
                                "reward_outputs": b.reward_outputs.iter().map(hex::encode).collect::<Vec<_>>(),
                                "reward_openings": b.reward_openings.iter().map(hex::encode).collect::<Vec<_>>()})
                        })
                        .collect();
                    Ok(json!({"tip_height": self.blocks.len() - 1, "blocks": list}))
                }
                _ => Err(WalletError::Node("unknown method".into())),
            }
        }
    }

    fn build(chain_id: [u8; 32], branch: u8, base: &[ScanBlock], to: u64, miner: &[u8], dev: &[u8]) -> Vec<ScanBlock> {
        let rule = SplitIssuance { chain_id, protocol_version: 1, development_capability: dev.to_vec() };
        let mut out = base.to_vec();
        for h in out.len() as u64..=to {
            let mut id = [branch; 64];
            id[..8].copy_from_slice(&h.to_be_bytes());
            let parent = out.last().map_or([0; 64], |b| b.id);
            let (o, op) = rule.rewards_for(h, 0, miner, &id).unwrap();
            out.push(ScanBlock { height: h, id, parent, reward_outputs: o, reward_openings: op, payment_statements: vec![], stake_statements: vec![] });
        }
        out
    }

    #[test]
    fn sync_follows_reorgs() {
        let mut w = Wallet::create("z0-dev", b"passphrase!", KdfParams::insecure_for_tests()).unwrap();
        let other = Wallet::create("z0-dev", b"passphrase!", KdfParams::insecure_for_tests()).unwrap();
        let chain_id = w.chain_id();
        let (me, them) = (w.capability().to_vec(), other.capability().to_vec());
        // Branch A: 1200 blocks paying us (spans several batches).
        let a = build(chain_id, 1, &[], 1200, &me, &them);
        let mut node = FakeNode { chain_id, blocks: a.clone() };
        let r = sync(&mut w, &mut node).unwrap();
        assert_eq!((r.tip_height, r.scanned_blocks, r.new_notes, r.rewound_blocks), (1200, 1201, 1200, 0));
        // Nothing new: no-op.
        assert_eq!(sync(&mut w, &mut node).unwrap().scanned_blocks, 0);
        // Branch B forks after 1100 and pays someone else: notes above 1100 disappear.
        node.blocks = build(chain_id, 2, &a[..=1100], 1210, &them, &them);
        let r = sync(&mut w, &mut node).unwrap();
        assert_eq!(r.rewound_blocks, 100);
        assert_eq!(r.new_notes, 0);
        assert_eq!(w.scan().notes.len(), 1100);
        assert_eq!(w.balance().tip, 1210);
        // A shorter, different chain from genesis: full rescan.
        node.blocks = build(chain_id, 3, &[], 5, &me, &them);
        let r = sync(&mut w, &mut node).unwrap();
        assert_eq!(r.new_notes, 5);
        assert_eq!(w.scan().notes.len(), 5);
        assert_eq!(w.balance().tip, 5);
        // Wrong chain refused.
        let mut wrong = FakeNode { chain_id: [9; 32], blocks: node.blocks.clone() };
        assert!(matches!(sync(&mut w, &mut wrong), Err(WalletError::WrongChain { .. })));
    }
}

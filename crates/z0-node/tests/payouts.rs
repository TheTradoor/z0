//! Miner payouts, reward accounts and the fee floor through the node: template, mempool, RPC
//! and replay from disk, on a dev network with mainnet rules.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use z0_ledger::issuance::{RewardOpening, RewardRole, MAX_MINER_OUTPUTS, MIN_MINER_OUTPUT_ATOMS};
use z0_ledger::PaymentProofVerifier;
use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted};
use z0_node::anchoring::{approved_registry, AnchoringPins};
use z0_node::node::TemplateInfo;
use z0_node::params::{dev_capability_for, FeeFloorPins, RewardAccountPins};
use z0_node::profile::{self, rules, GenesisOptions, Profile};
use z0_node::{rpc, NetworkParams, Node, NodeError};
use z0_relation::{output_encryption_context, AttachmentEntry, PaymentAttachment, PaymentOutput, PaymentStatement, RecipientCapability, TransportContext, WalletKeys};
use z0_wallet::rewards::{claim_rewards, reward_account, RewardAccount, RewardAccountState};
use z0_wallet::{CapabilityForm, KdfParams, NodeRpc, Wallet, WalletError};

const Z0: u64 = 100_000_000;

struct ContextBound;
fn proof_for(statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.test-proof");
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    h.finalize().to_vec()
}
impl PaymentProofVerifier for ContextBound {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        (p == proof_for(s, c).as_slice()).then_some(()).ok_or_else(|| "proof not bound to this context".into())
    }
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-payouts-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// A dev network with mainnet rules (emission v2, note version 3, the registry, the fee floor
/// and reward accounts), Dogecoin anchors only and QPoW without Quantus anchors.
fn params() -> NetworkParams {
    let mut chain = [0u8; 32];
    chain[..6].copy_from_slice(b"z0-dev");
    let mut o = GenesisOptions {
        genesis_time: rpc::now() - 3600,
        premine: hex::encode(dev_capability_for(chain, "test-wallet", rules::NOTE_VERSION)),
        anchoring: Some(AnchoringPins { required_from: 0, dev_qpow_unanchored: true, chains: approved_registry(0) }),
        dev_options: ["no-quantus-anchor", "no-proof-suites", "regtest-parents"].iter().map(|s| s.to_string()).collect(),
        ..GenesisOptions::default()
    };
    o.anchoring.as_mut().unwrap().chains.retain(|c| c.id == z0_node::anchoring::ID_DOGE);
    profile::genesis_params(Profile::Dev, &o).unwrap()
}

struct Net {
    dir: PathBuf,
    params: NetworkParams,
    node: Option<Mutex<Node>>,
    keys: Vec<u8>,
    next: u16,
}

impl Net {
    fn open(tag: &str, params: NetworkParams) -> Self {
        let dir = dir(tag);
        let node = Some(Mutex::new(Node::open_with_verifier(&dir, params.clone(), Arc::new(ContextBound)).unwrap().0));
        Self { dir, params, node, keys: WalletKeys::generate().unwrap().recipient_key().public_key().to_vec(), next: 0 }
    }

    fn node(&self) -> &Mutex<Node> {
        self.node.as_ref().unwrap()
    }

    /// Close the node and replay its blocks from disk: the same tip and state.
    fn reopen(&mut self) -> usize {
        let state = |n: &Mutex<Node>| {
            let n = n.lock().unwrap();
            (n.chain().ledger().tip_id(), n.chain().ledger().state_digest())
        };
        let before = state(self.node());
        self.node = None;
        let (node, report) = Node::open_with_verifier(&self.dir, self.params.clone(), Arc::new(ContextBound)).unwrap();
        self.node = Some(Mutex::new(node));
        assert!(state(self.node()) == before);
        report.replayed
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let r = rpc::handle(self.node(), &json!({"method": method, "params": params}));
        match r.get("error") {
            Some(e) => Err(e.as_str().unwrap().to_string()),
            None => Ok(r["result"].clone()),
        }
    }

    fn chain_id(&self) -> [u8; 32] {
        self.params.chain().chain_id
    }

    /// The hex capability, long address and short address of a payout name.
    fn who(&self, name: &str) -> (String, String, String) {
        let cap = self.node().lock().unwrap().payout_capability(name).unwrap();
        let long = z0_address::encode(&cap, self.chain_id()).unwrap();
        let short = z0_address::short::ShortAddress::of_capability(&self.chain_id(), &cap).encode(&self.chain_id());
        (hex::encode(cap), long, short)
    }

    fn time(&self) -> u64 {
        self.params.genesis_time + 30 * (self.node().lock().unwrap().height() + 1)
    }

    /// A payment of `fee` with one input and one output and these attachment entries.
    fn payment(&mut self, fee: u64, entries: Vec<AttachmentEntry>) -> Result<Value, String> {
        self.next += 1;
        let n = self.next;
        let (statement, proof) = {
            let node = self.node().lock().unwrap();
            let ledger = node.chain().ledger();
            let c = ledger.params().clone();
            let anchor = ledger.note_root_at(0).unwrap();
            let mut commitment = [0xC0; 64];
            commitment[..2].copy_from_slice(&n.to_be_bytes());
            let mut nullifier = [0; 64];
            nullifier[..2].copy_from_slice(&n.to_be_bytes());
            let ctx = output_encryption_context(c.chain_id, c.protocol_version, c.validation_tag, 0, &commitment).unwrap();
            let attachment = if entries.is_empty() { Vec::new() } else { PaymentAttachment::new(c.chain_id, entries).unwrap().to_bytes() };
            let s = PaymentStatement {
                chain_id: c.chain_id,
                protocol_version: c.protocol_version,
                validation_tag: c.validation_tag,
                anchor,
                input_nullifiers: vec![nullifier],
                outputs: vec![PaymentOutput { commitment, envelope: z0_crypto::seal(&self.keys, &ctx, &[7u8; 410]).unwrap() }],
                native_fee: z0_core::Amount::from_atomic(fee),
                attachment: Some(attachment),
            }
            .canonical_bytes()
            .unwrap();
            let p = proof_for(&s, &ledger.expected_context(anchor));
            (s, p)
        };
        self.call("submitpayment", json!({"statement_hex": hex::encode(statement), "proof_hex": hex::encode(proof)}))
    }

    /// Register the addresses of these payout names, each with its own payment.
    fn register(&mut self, names: &[String]) {
        let floor = self.params.fee_floor.map_or(0, |f| f.base + 2 * f.per_item);
        for name in names {
            let cap = self.node().lock().unwrap().payout_capability(name).unwrap();
            let cap = RecipientCapability::from_bytes(&cap, self.chain_id()).unwrap();
            self.payment(rules::REGISTRY_BURN + floor, vec![AttachmentEntry::Registration(cap)]).unwrap();
        }
    }

    fn mine(&self, t: &TemplateInfo) -> Submitted {
        let time = self.time();
        let seal = Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(t.height as u8, TreasuryParams::dev().quantus_rewards_preimage), t.commitment, &t.target_be, 1 << 24).expect("qpow seal"));
        self.node().lock().unwrap().submit(&t.header.to_bytes(), &seal.to_bytes(), &t.body_bytes(), time).unwrap()
    }

    fn template(&self, payout: &str, payouts: &[(String, u64)], credits: &[(String, u64)]) -> Result<TemplateInfo, NodeError> {
        let time = self.time();
        self.node().lock().unwrap().template_payouts(ProofFamily::QuantusQpow, payout, payouts, credits, &[], time)
    }

    /// Mine a block that pays the whole miner amount to `payout`.
    fn block(&self, payout: &str) {
        assert_eq!(self.mine(&self.template(payout, &[], &[]).unwrap()), Submitted::Extended);
    }

    /// Role and amount of every reward note of a body, in block order.
    fn notes(&self, t: &TemplateInfo) -> Vec<(RewardRole, u64)> {
        let full = self.node().lock().unwrap().chain().ledger().expand_reward_openings(&t.body.reward_openings).unwrap();
        full.iter().map(|b| RewardOpening::from_bytes(b).unwrap()).map(|o| (o.role, o.amount)).collect()
    }

    fn miner_amount(&self, payout: &str) -> u64 {
        let t = self.template(payout, &[], &[]).unwrap();
        self.notes(&t).iter().filter(|(r, _)| *r == RewardRole::Miner).map(|(_, a)| a).sum()
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn refusal(r: Result<TemplateInfo, NodeError>) -> String {
    match r {
        Err(NodeError::Params(e)) => e,
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("template built"),
    }
}

fn names(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix}{i}")).collect()
}

#[test]
fn payouts_in_the_template_and_their_refusals() {
    // A dev network that leaves the reward accounts out.
    let mut p = params();
    p.reward_accounts = None;
    let mut net = Net::open("split", p);
    let (pool, pool_long, _) = net.who("pool");
    let (m1, m1_long, m1_short) = net.who("m1");
    let (m2, m2_long, _) = net.who("m2");
    let (m3, _, m3_short) = net.who("m3");
    let (stranger, stranger_long, stranger_short) = net.who("stranger");

    // Nobody is registered: the pool's own address gets the whole amount, which registers it
    // for free, and the payout waits.
    let t = net.template(&pool, &[(m1.clone(), Z0)], &[]).unwrap();
    assert_eq!((t.skipped.len(), &t.skipped[0].to, t.skipped[0].atoms), (1, &m1, Z0));
    assert!(t.skipped[0].reason.contains("pool address is not registered"), "{:?}", t.skipped);
    assert_eq!(net.notes(&t).iter().filter(|(r, _)| *r == RewardRole::Miner).count(), 1);
    net.register(&["pool".into(), "m1".into(), "m2".into(), "m3".into()]);
    net.block(&pool);
    assert_eq!(net.call("getmempool", json!({})).unwrap()["count"], 0);

    let amount = net.miner_amount(&pool);
    let pay = |list: &[(&String, u64)]| list.iter().map(|(to, atoms)| ((*to).clone(), *atoms)).collect::<Vec<_>>();

    // An address outside the registry, in any form: left out as a payout, its atoms to the
    // rest. As the rest a long address takes everything, a short one is refused.
    for to in [&stranger, &stranger_long, &stranger_short] {
        let t = net.template(&pool, &pay(&[(to, Z0), (&m1, Z0)]), &[]).unwrap();
        assert_eq!(t.skipped.iter().map(|s| (&s.to, s.atoms, s.credit)).collect::<Vec<_>>(), [(to, Z0, false)]);
        assert!(t.skipped[0].reason.contains("not a registered address"));
        let mut miners: Vec<u64> = net.notes(&t).iter().filter(|(r, _)| *r == RewardRole::Miner).map(|(_, a)| *a).collect();
        miners.sort();
        assert_eq!(miners, vec![Z0, amount - Z0], "{to}");
    }
    for to in [&stranger, &stranger_long] {
        let t = net.template(to, &pay(&[(&m1, Z0)]), &[]).unwrap();
        assert_eq!(t.skipped.len(), 1);
        assert_eq!(net.notes(&t).iter().filter(|(r, _)| *r == RewardRole::Miner).map(|(_, a)| *a).collect::<Vec<_>>(), [amount]);
    }
    let e = refusal(net.template(&stranger_short, &pay(&[(&m1, Z0)]), &[]));
    assert!(e.contains("not a registered address: give the long address"), "{e}");
    // A short address with a subaddress tag.
    let cap = hex::decode(&m1).unwrap();
    let tagged = z0_address::short::ShortAddress::of_capability(&net.chain_id(), &cap).with_tag([1, 2, 3, 4]).encode(&net.chain_id());
    assert!(refusal(net.template(&pool, &[(tagged.clone(), Z0)], &[])).contains("subaddress tag"));
    assert!(refusal(net.template(&tagged, &[], &[])).contains("subaddress tag"));
    // Amounts: 0, below the minimum, more than the block pays, a rest below the minimum.
    refusal(net.template(&pool, &pay(&[(&m1, 0)]), &[]));
    refusal(net.template(&pool, &pay(&[(&m1, MIN_MINER_OUTPUT_ATOMS - 1)]), &[]));
    refusal(net.template(&pool, &pay(&[(&m1, amount + 1)]), &[]));
    refusal(net.template(&pool, &pay(&[(&m1, amount - 1)]), &[]));
    refusal(net.template(&pool, &pay(&[(&m1, amount - MIN_MINER_OUTPUT_ATOMS + 1)]), &[]));
    // One recipient twice, under two forms of its address, or as payout and rest.
    refusal(net.template(&pool, &pay(&[(&m1, Z0), (&m1_short, Z0)]), &[]));
    refusal(net.template(&pool, &pay(&[(&pool_long, Z0)]), &[]));
    // Credits need reward accounts.
    assert!(refusal(net.template(&pool, &[], &pay(&[(&m1, Z0)]))).contains("no reward accounts"));

    // Every address form pays; the rest goes to `payout`.
    let t = net.template(&pool_long, &pay(&[(&m1_short, Z0), (&m2_long, 2 * Z0), (&m3, MIN_MINER_OUTPUT_ATOMS)]), &[]).unwrap();
    let notes = net.notes(&t);
    let mut miners: Vec<u64> = notes.iter().filter(|(r, _)| *r == RewardRole::Miner).map(|(_, a)| *a).collect();
    miners.sort();
    assert_eq!(miners, vec![MIN_MINER_OUTPUT_ATOMS, Z0, 2 * Z0, amount - 3 * Z0 - MIN_MINER_OUTPUT_ATOMS]);
    assert_eq!(notes.len(), 7);
    // Every miner note is named by its handle.
    assert_eq!(t.body.reward_openings.iter().filter(|o| o.len() == z0_ledger::issuance::HANDLE_REWARD_OPENING_BYTES).count(), 4);
    assert_eq!(net.mine(&t), Submitted::Extended);

    // The whole amount in payouts: no note for `payout`.
    let t = net.template(&pool, &pay(&[(&m1, amount - Z0), (&m2, Z0)]), &[]).unwrap();
    assert_eq!(net.notes(&t).len(), 5);
    assert_eq!(net.mine(&t), Submitted::Extended);

    // The same through RPC.
    let r = net.call("getblocktemplate", json!({"family": "qpow", "payout": pool, "payouts": [{"to": m3_short, "atoms": Z0}, {"to": m1_long, "atoms": Z0}]})).unwrap();
    assert!(r["body_hex"].is_string(), "{r}");
    assert_eq!(r["skipped"], json!([]));
    let r = net.call("getblocktemplate", json!({"family": "qpow", "payout": pool, "payouts": [{"to": stranger_short, "atoms": Z0}]})).unwrap();
    assert_eq!((&r["skipped"][0]["to"], &r["skipped"][0]["atoms"], &r["skipped"][0]["credit"]), (&json!(stranger_short), &json!(Z0), &json!(false)), "{r}");
    assert!(r["skipped"][0]["reason"].as_str().unwrap().contains("give the long address"), "{r}");
    let e = net.call("getblocktemplate", json!({"family": "qpow", "payout": pool, "payouts": [{"to": m1, "atoms": "1"}]})).unwrap_err();
    assert!(e.contains("atoms"), "{e}");
    let many: Vec<Value> = (0..MAX_MINER_OUTPUTS + 1).map(|_| json!({"to": m1, "atoms": Z0})).collect();
    assert!(net.call("getblocktemplate", json!({"family": "qpow", "payout": pool, "payouts": many})).is_err());

    assert_eq!(net.reopen(), 3);
}

#[test]
fn the_most_miner_notes_are_mined_served_and_replayed() {
    let mut net = Net::open("many", params());
    let miners = names("w", MAX_MINER_OUTPUTS);
    let (pool, _, _) = net.who(&miners[0]);
    // 32 registrations per block.
    for part in miners.chunks(rules::REGISTRY.max_per_block as usize) {
        net.register(part);
        net.block(&pool);
    }
    assert_eq!(net.call("getmempool", json!({})).unwrap()["count"], 0);
    let amount = net.miner_amount(&pool);
    let payouts: Vec<(String, u64)> = miners[1..].iter().enumerate().map(|(i, m)| (net.who(m).2, MIN_MINER_OUTPUT_ATOMS + i as u64)).collect();
    let paid: u64 = payouts.iter().map(|(_, a)| a).sum();
    let t = net.template(&pool, &payouts, &[]).unwrap();
    let notes = net.notes(&t);
    assert_eq!(notes.iter().filter(|(r, _)| *r == RewardRole::Miner).count(), MAX_MINER_OUTPUTS);
    assert!(notes.contains(&(RewardRole::Miner, amount - paid)));
    assert_eq!(t.body.reward_outputs.len(), MAX_MINER_OUTPUTS + 3);
    // 256 paid miners and the pool fill the block. One more recipient, not registered, is
    // left out.
    let (extra, _, _) = net.who("extra");
    let mut more = payouts.clone();
    more.push((extra, MIN_MINER_OUTPUT_ATOMS));
    assert_eq!(net.template(&pool, &more, &[]).unwrap().skipped.len(), 1);
    assert_eq!(net.mine(&t), Submitted::Extended);
    let height = net.node().lock().unwrap().height();
    let blocks = net.call("getblocks", json!({"from": height, "count": 1})).unwrap();
    assert_eq!(blocks["blocks"][0]["reward_openings"].as_array().unwrap().len(), MAX_MINER_OUTPUTS + 3);
    net.block(&pool);
    assert_eq!(net.reopen() as u64, height + 1);
}

#[test]
fn credits_and_claims_through_the_node() {
    let mut p = params();
    p.reward_accounts = Some(RewardAccountPins { maturity_blocks: 3 });
    let mut net = Net::open("accounts", p);
    let (pool, _, _) = net.who("pool");
    let (_, m1_long, m1_short) = net.who("m1");
    let (m2, _, _) = net.who("m2");
    let (m3, _, _) = net.who("m3");
    let (stranger, _, _) = net.who("stranger");
    net.register(&["pool".into(), "m1".into(), "m2".into(), "m3".into()]);
    net.block(&pool);
    assert_eq!(net.call("getinfo", json!({})).unwrap()["reward_accounts"]["maturity_blocks"], 3);

    // A credit to an address outside the registry is left out. Refused: an empty account's claim.
    let skipped = net.template(&pool, &[], &[(stranger.clone(), Z0)]).unwrap().skipped;
    assert_eq!((skipped.len(), skipped[0].credit), (1, true));
    assert!(net.call("claimrewards", json!({"address": m1_short})).unwrap_err().contains("empty"));
    assert!(net.call("getrewardaccount", json!({"address": stranger})).unwrap_err().contains("not a registered address"));

    // A recipient gets a note or a credit in one block, not both.
    refusal(net.template(&pool, &[(m2.clone(), Z0)], &[(m2.clone(), Z0)]));
    refusal(net.template(&pool, &[], &[(pool.clone(), Z0)]));
    refusal(net.template(&pool, &[], &[(m1_short.clone(), MIN_MINER_OUTPUT_ATOMS - 1)]));
    // Block 2: a note to m3, credits to m1 and m2, the rest to the pool.
    let amount = net.miner_amount(&pool);
    let issued = net.call("getsupply", json!({})).unwrap()["issued"].as_u64().unwrap();
    let t = net.template(&pool, &[(m3.clone(), Z0)], &[(m1_short.clone(), 2 * Z0), (m2.clone(), 3 * Z0)]).unwrap();
    let mut miners: Vec<u64> = net.notes(&t).iter().filter(|(r, _)| *r == RewardRole::Miner).map(|(_, a)| *a).collect();
    miners.sort();
    assert_eq!(miners, vec![Z0, amount - 6 * Z0]);
    assert_eq!(net.mine(&t), Submitted::Extended);
    // A credit is issued in the block that pays it.
    let block: u64 = net.notes(&t).iter().map(|(_, a)| a).sum::<u64>() + 5 * Z0;
    assert_eq!(net.call("getsupply", json!({})).unwrap()["issued"].as_u64().unwrap(), issued + block);
    // Block 3: a second credit to m1, through RPC.
    let r = net.call("getblocktemplate", json!({"family": "qpow", "payout": pool, "payouts": [{"to": m1_long, "atoms": Z0, "credit": true}]})).unwrap();
    assert!(r["body_hex"].is_string(), "{r}");
    let t = net.template(&pool, &[], &[(m1_long.clone(), Z0)]).unwrap();
    assert_eq!(net.mine(&t), Submitted::Extended);

    let account = net.call("getrewardaccount", json!({"address": m1_short})).unwrap();
    assert_eq!((account["total"].as_u64(), account["claimable"].as_u64(), account["credits"].as_array().unwrap().len()), (Some(3 * Z0), Some(0), 2));
    assert_eq!((account["credits"][0]["height"].as_u64(), account["credits"][0]["atoms"].as_u64()), (Some(2), Some(2 * Z0)));
    // Asked early: nothing is mature, so the next blocks carry no claim.
    let asked = net.call("claimrewards", json!({"address": m1_long})).unwrap();
    assert_eq!((asked["requested"].as_bool(), asked["claimable"].as_u64()), (Some(true), Some(0)));
    let t = net.template(&pool, &[], &[]).unwrap();
    assert_eq!(t.body.reward_outputs.len(), 4);
    assert_eq!(net.mine(&t), Submitted::Extended);

    // Block 5: the credit of block 2 is 3 blocks old. The claim takes it and leaves the other.
    let issued = net.call("getsupply", json!({})).unwrap()["issued"].as_u64().unwrap();
    let t = net.template(&pool, &[], &[]).unwrap();
    assert_eq!(t.body.reward_outputs.len(), 5);
    let notes = net.notes(&t);
    assert_eq!(notes[4], (RewardRole::Claim, 2 * Z0));
    assert_eq!(net.mine(&t), Submitted::Extended);
    // A claim issues nothing.
    let block: u64 = notes[..4].iter().map(|(_, a)| a).sum();
    assert_eq!(net.call("getsupply", json!({})).unwrap()["issued"].as_u64().unwrap(), issued + block);
    let served = net.call("getblocks", json!({"from": 5, "count": 1})).unwrap();
    assert_eq!((served["blocks"][0]["reward_claims"].as_u64(), served["blocks"][0]["reward_openings"].as_array().unwrap().len()), (Some(1), 5));
    let account = net.call("getrewardaccount", json!({"address": m1_short})).unwrap();
    assert_eq!((account["total"].as_u64(), account["claimable"].as_u64(), account["credits"][0]["height"].as_u64()), (Some(Z0), Some(Z0), Some(3)));
    // The claim note is in the note tree with an ordinary origin.
    let origin = net.call("getoriginpath", json!({"commitment": hex::encode(t.body.reward_outputs[4])})).unwrap();
    assert_eq!((origin["height"].as_u64(), origin["kind"].as_str()), (Some(5), Some("ordinary")));

    // Block 6: the request is still open and the second credit is mature.
    let t = net.template(&pool, &[], &[]).unwrap();
    assert_eq!(net.notes(&t)[4], (RewardRole::Claim, Z0));
    assert_eq!(net.mine(&t), Submitted::Extended);
    assert!(net.call("claimrewards", json!({"address": m1_short})).unwrap_err().contains("empty"));
    // m2 never asked: its credit stays.
    assert_eq!(net.call("getrewardaccount", json!({"address": m2})).unwrap()["claimable"].as_u64(), Some(3 * Z0));
    let t = net.template(&pool, &[], &[]).unwrap();
    assert_eq!(t.body.reward_outputs.len(), 4);

    assert_eq!(net.reopen(), 6);
    assert_eq!(net.call("getrewardaccount", json!({"address": m2})).unwrap()["total"].as_u64(), Some(3 * Z0));
}

#[test]
fn fee_floor_through_mempool_template_and_replay() {
    let mut p = params();
    p.fee_floor = Some(FeeFloorPins { base: rules::FEE_FLOOR.base, per_item: rules::FEE_FLOOR.per_item });
    let mut net = Net::open("floor", p);
    let (pool, _, _) = net.who("pool");
    let info = net.call("getinfo", json!({})).unwrap();
    assert_eq!((info["fee_floor"]["base"].as_u64(), info["fee_floor"]["per_item"].as_u64()), (Some(100_000), Some(100_000)));
    // One input and one output: 0.001 + 2 * 0.001 Z0.
    let floor = 300_000;
    let amount = net.miner_amount(&pool);

    let e = net.payment(floor - 1, vec![]).unwrap_err();
    assert!(e.contains("FeeBelowFloor"), "{e}");
    assert!(net.payment(0, vec![]).is_err());
    net.payment(floor, vec![]).unwrap();
    net.payment(floor + 7, vec![]).unwrap();
    // A registration pays its burn on top of the floor.
    let cap = RecipientCapability::from_bytes(&hex::decode(&pool).unwrap(), net.chain_id()).unwrap();
    assert!(net.payment(rules::REGISTRY_BURN + floor - 1, vec![AttachmentEntry::Registration(cap.clone())]).is_err());
    net.payment(rules::REGISTRY_BURN + floor + 5, vec![AttachmentEntry::Registration(cap)]).unwrap();
    assert_eq!(net.call("getmempool", json!({})).unwrap()["count"], 3);

    // The miner gets the fees above the floors and the registration burn.
    let t = net.template(&pool, &[], &[]).unwrap();
    assert_eq!(t.body.payments.len(), 3);
    assert_eq!(net.notes(&t)[0], (RewardRole::Miner, amount + 12));
    assert_eq!(net.mine(&t), Submitted::Extended);
    assert_eq!(net.node().lock().unwrap().chain().ledger().total_fees(), 12);

    // The floors left circulation: one record of the block's sum.
    let burns = net.call("getburns", json!({})).unwrap();
    assert_eq!((burns["fees"].as_u64(), burns["registrations"].as_u64(), burns["burned"].as_u64()), (Some(3 * floor), Some(rules::REGISTRY_BURN), Some(3 * floor + rules::REGISTRY_BURN)));
    let fee_records: Vec<&Value> = burns["burns"].as_array().unwrap().iter().filter(|b| b["kind"] == "fee").collect();
    assert_eq!((fee_records.len(), fee_records[0]["amount"].as_u64(), fee_records[0]["height"].as_u64()), (1, Some(3 * floor), Some(1)));
    let supply = net.call("getsupply", json!({})).unwrap();
    assert_eq!(supply["burned"].as_u64(), Some(3 * floor + rules::REGISTRY_BURN));
    assert_eq!(supply["circulating"].as_u64(), Some(supply["issued"].as_u64().unwrap() - 3 * floor - rules::REGISTRY_BURN));

    // A block without payments burns nothing more.
    net.block(&pool);
    assert_eq!(net.call("getburns", json!({})).unwrap()["fees"].as_u64(), Some(3 * floor));
    assert_eq!(net.reopen(), 2);
    assert_eq!(net.call("getburns", json!({})).unwrap()["burned"].as_u64(), Some(3 * floor + rules::REGISTRY_BURN));
}

/// network.json `fee_floor` and `reward_accounts`: `z0d genesis --network dev` writes the
/// profile's values; a dev network may leave them out or set its own, and they are part of its
/// genesis state.
#[test]
fn dev_networks_take_both_rules_from_network_json() {
    let profile_rules = params();
    assert_eq!((profile_rules.fee_floor, profile_rules.reward_accounts), (Some(rules::FEE_FLOOR_PINS), Some(rules::reward_account_pins(profile_rules.emission()))));
    let mut plain = profile_rules.clone();
    (plain.fee_floor, plain.reward_accounts) = (None, None);
    assert!(profile::check(&plain).is_ok());
    let text = serde_json::to_string(&plain).unwrap();
    assert!(!text.contains("fee_floor") && !text.contains("reward_accounts"));
    let mut p = plain.clone();
    p.fee_floor = Some(FeeFloorPins { base: 1, per_item: 2 });
    p.reward_accounts = Some(RewardAccountPins { maturity_blocks: 10 });
    assert!(profile::check(&p).is_ok());
    let back: NetworkParams = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
    assert_eq!((back.fee_floor, back.reward_accounts), (p.fee_floor, p.reward_accounts));
    let digest = |p: &NetworkParams| Net::open("rules", p.clone()).node().lock().unwrap().chain().ledger().state_digest();
    assert!(digest(&p) != digest(&plain));
    assert!(digest(&p) != digest(&profile_rules));
    // A floor that could overflow is refused at start.
    p.fee_floor = Some(FeeFloorPins { base: u64::MAX, per_item: u64::MAX });
    assert!(Node::open_with_verifier(&dir("overflow"), p, Arc::new(ContextBound)).is_err());
}

/// The node through `rpc::handle`, as a wallet's node.
struct InProcess<'a>(&'a Net);

impl NodeRpc for InProcess<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        self.0.call(method, params).map_err(WalletError::Node)
    }
}

#[test]
fn a_wallet_sees_its_reward_account_and_claims_it() {
    let mut p = params();
    p.reward_accounts = Some(RewardAccountPins { maturity_blocks: 2 });
    let mut net = Net::open("wallet", p);
    let (pool, _, _) = net.who("pool");
    let pass = b"correct horse battery";
    let (mut w, _) = Wallet::create_with_phrase_as(&net.params.network, pass, KdfParams::insecure_for_tests(), CapabilityForm::V3(None)).unwrap();
    assert_eq!(w.chain_id(), net.chain_id());
    let keys = w.unlock(pass).unwrap();
    assert_eq!(reward_account(&w, &mut InProcess(&net)).unwrap(), RewardAccountState::Unregistered);

    // The pool and the wallet registered in block 1, the wallet credited in blocks 2 and 3.
    net.register(&["pool".into()]);
    let floor = net.params.fee_floor.map_or(0, |f| f.base + 2 * f.per_item);
    let cap = RecipientCapability::from_bytes(w.capability(), net.chain_id()).unwrap();
    net.payment(rules::REGISTRY_BURN + floor, vec![AttachmentEntry::Registration(cap)]).unwrap();
    net.block(&pool);
    let me = w.capability_hex().to_string();
    for atoms in [2 * Z0, Z0] {
        let t = net.template(&pool, &[], &[(me.clone(), atoms)]).unwrap();
        assert_eq!(net.mine(&t), Submitted::Extended);
    }
    // Claimable is what a claim in the next block takes: the credit of block 2 in block 4.
    let account = RewardAccount { maturity_blocks: 2, total: 3 * Z0, claimable: 2 * Z0, credits: vec![(2, 2 * Z0), (3, Z0)] };
    assert_eq!(reward_account(&w, &mut InProcess(&net)).unwrap(), RewardAccountState::Account(account));

    // Asked once, claimed as the credits mature: block 4 takes the first, block 5 the second.
    assert_eq!(claim_rewards(&w, &mut InProcess(&net)).unwrap(), 2 * Z0);
    net.block(&pool);
    net.block(&pool);
    z0_wallet::sync(&mut w, &mut InProcess(&net)).unwrap();
    z0_wallet::receive(&mut w, &keys, &mut InProcess(&net)).unwrap();
    let mut claimed: Vec<(u64, u64)> = w.scan().notes.iter().filter(|n| !n.is_reward()).map(|n| (n.height, n.amount)).collect();
    claimed.sort();
    assert_eq!(claimed, vec![(4, 2 * Z0), (5, Z0)]);
    assert!(w.scan().notes.iter().all(|n| n.role == z0_wallet::NoteRole::Payment));
    let empty = RewardAccount { maturity_blocks: 2, ..RewardAccount::default() };
    assert_eq!(reward_account(&w, &mut InProcess(&net)).unwrap(), RewardAccountState::Account(empty));
    assert!(claim_rewards(&w, &mut InProcess(&net)).unwrap_err().to_string().contains("empty"));
}

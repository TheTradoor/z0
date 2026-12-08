//! Stake transactions relayed between two z0d nodes inside the encrypted channel, with
//! Dandelion stem (own submissions) and fluff, and full admission at every hop (dev-native stake
//! verifier, NOT private; fake PoW at the easiest SHA256d target).
//!
//! Node B is a copy of node A's block store (replayed on open), so the test does not have to
//! sync ~10k blocks over the network.

#[path = "../../z0-ledger/tests/stake_fixtures/mod.rs"]
mod stake_fixtures;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use stake_fixtures::*;
use z0_ledger::{StakeKind, StakeTx};
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::dandelion::DandelionParams;
use z0_node::node::TemplateInfo;
use z0_node::p2p::{Msg, Network, PeerConn};
use z0_node::staking::stake_id;
use z0_node::transport::Identity;
use z0_node::{rpc, NetworkParams, Node};

const T0: u64 = 1_900_000_000;

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 255;
    p.dev_stake_native = true;
    p
}

fn net_of(n: &Node) -> Net {
    let c = n.params().chain();
    Net { chain: c.chain_id, protocol: c.protocol_version, tag: c.validation_tag }
}

fn dir(tag: &str) -> PathBuf {
    let base = if Path::new("/dev/shm").is_dir() { PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
    let d = base.join(format!("z0node-stakerelay-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn open_node(d: &Path) -> Node {
    let p = params();
    let rewards = Box::new(MintRewards { chain: p.chain().chain_id, protocol: p.chain().protocol_version });
    Node::open_test_fixture(d, p.clone(), p.chain(), rewards).unwrap().0
}

/// The network clock: past every fixture block time (blocks are 600 s apart from T0).
fn wall() -> u64 {
    T0 + 600 * 100_000
}

fn seal_for(t: &TemplateInfo) -> Seal {
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script.clone();
    Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }))
}

fn mine(node: &Mutex<Node>, coins: &[&Coin]) -> TemplateInfo {
    let mut n = node.lock().unwrap();
    let time = T0 + 600 * (n.height() + 1);
    let c = net_of(&n);
    let outs = coins.iter().map(|x| x.commitment(c.chain, c.protocol)).collect();
    let opens = coins.iter().map(|x| x.opening.to_bytes()).collect();
    let t = n.template_with_rewards(ProofFamily::Sha256dAuxPow, outs, opens, time).unwrap();
    let seal = seal_for(&t);
    assert_eq!(n.submit(&t.header.to_bytes(), &seal.to_bytes(), &t.body_bytes(), time).unwrap(), Submitted::Extended);
    t
}

/// A bond creation spending `coin`, proven against `node`'s tip.
fn create(node: &Mutex<Node>, bond: &Bond, coin: &Coin) -> StakeTx {
    let n = node.lock().unwrap();
    let c = net_of(&n);
    let l = n.chain().ledger();
    let r = n.height();
    let a = l.branch_final_height(r).min(r);
    let commitment = coin.commitment(c.chain, c.protocol);
    let p = n.leaves().unwrap().note_path(l, &commitment, a).unwrap();
    let o = n.leaves().unwrap().origin_path(l, &commitment, r).unwrap();
    let context = l.bond_create_context(l.note_root_at(a).unwrap(), r).unwrap();
    let input = Input { coin, leaf_index: p.leaf_index, siblings: p.siblings, origin_height: o.leaf.height, origin_index: o.index, origin_siblings: o.siblings };
    bond_create(&c, bond, &[input], &context, FEE)
}

fn submit(node: &Arc<Mutex<Node>>, net: &Network, tx: &StakeTx) -> Result<Value, String> {
    let r = rpc::handle_with(
        node,
        &json!({"method": "submitbond", "params": {"statement_hex": hex::encode(&tx.statement), "proof_hex": hex::encode(&tx.proof), "reference_height": tx.reference_height}}),
        Some(net),
    );
    match r.get("error") {
        Some(e) => Err(e.to_string()),
        None => Ok(r["result"].clone()),
    }
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !cond() {
        assert!(Instant::now() < deadline, "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn pooled(n: &Arc<Mutex<Node>>, tx: &StakeTx) -> bool {
    n.lock().unwrap().stake_pool().get(&stake_id(tx)).is_some()
}

/// Whether the next template of `n` would carry `tx`.
fn in_template(n: &Arc<Mutex<Node>>, tx: &StakeTx) -> bool {
    let n = n.lock().unwrap();
    let t = n.template(ProofFamily::Sha256dAuxPow, "relay", T0 + 600 * (n.height() + 1)).unwrap();
    t.stake.contains(tx)
}

#[test]
fn stake_transactions_relay_by_stem_and_fluff_with_admission_at_every_hop() {
    // Chain with four mature coins (reward origin at height 1, maturity 10080).
    let da = dir("a");
    let a_node = Mutex::new(open_node(&da));
    let c = net_of(&a_node.lock().unwrap());
    let coins: Vec<Coin> = (0..4).map(|i| Coin::new(c.chain, 0x20 + i, D1000 + FEE)).collect();
    mine(&a_node, &coins.iter().collect::<Vec<_>>());
    while a_node.lock().unwrap().height() < 10_080 {
        mine(&a_node, &[]);
    }
    drop(a_node);
    // B replays a copy of A's block store.
    let db = dir("b");
    std::fs::create_dir_all(&db).unwrap();
    for e in std::fs::read_dir(&da).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), db.join(e.file_name())).unwrap();
        }
    }
    let a = Arc::new(Mutex::new(open_node(&da)));
    let b = Arc::new(Mutex::new(open_node(&db)));
    assert_eq!(a.lock().unwrap().chain().ledger().tip_id(), b.lock().unwrap().chain().ledger().tip_id());

    let net_a = Network::new(a.clone(), wall);
    let net_b = Network::new(b.clone(), wall);
    // Short embargo so the stem node's own timer fires within the test; B never fluffs a
    // received stem payment on its own (probability 0), but has no outbound peer to stem to.
    let quick = DandelionParams { embargo_base: Duration::from_millis(1500), embargo_mean_extra: Duration::from_millis(100), fluff_probability: 0.0, ..Default::default() };
    net_a.set_dandelion(quick);
    net_b.set_dandelion(quick);
    let addr_b = net_b.listen("127.0.0.1:0").unwrap();
    net_a.connect(addr_b).unwrap(); // A -> B outbound: A's stem relay is B.
    wait_for("both peers registered", || net_a.peer_count() == 1 && net_b.peer_count() == 1);

    // 1. STEM: A's own bond creation goes to B only (NewStemStake). A holds it embargoed (pooled,
    //    out of its templates); B admits it, has no outbound peer, and fluffs it.
    let b0 = Bond { seed: 0x40, denomination: D1000, creation_epoch: 7, term: 30 };
    let t0 = create(&a, &b0, &coins[0]);
    let r = submit(&a, &net_a, &t0).unwrap();
    assert_eq!(r["kind"], json!("bond_create"));
    assert!(net_a.is_stake_embargoed(&stake_id(&t0)), "A put its own transaction on the stem");
    assert!(pooled(&a, &t0) && !in_template(&a, &t0), "embargoed: pooled but not mined by the stem node");
    wait_for("B admits the stem transaction", || pooled(&b, &t0));
    assert!(in_template(&b, &t0), "B ended the stem (fluffed) and mines it");
    // A did not see a fluff (B never sends it back to the peer it came from): A's embargo timer
    // fires and A fluffs it itself.
    wait_for("A's embargo to end", || !net_a.is_stake_embargoed(&stake_id(&t0)));
    assert!(in_template(&a, &t0));

    // 2. FLUFF: B's own transaction. B has no outbound peer, so it is fluffed at once (NewStake)
    //    and A admits and pools it, unembargoed.
    let b1 = Bond { seed: 0x50, denomination: D1000, creation_epoch: 7, term: 30 };
    let t1 = create(&b, &b1, &coins[1]);
    submit(&b, &net_b, &t1).unwrap();
    assert!(!net_b.is_stake_embargoed(&stake_id(&t1)));
    wait_for("A admits the fluffed transaction", || pooled(&a, &t1));
    assert!(in_template(&a, &t1) && !net_a.is_stake_embargoed(&stake_id(&t1)));

    // 3. Admission at every hop: a hand-driven peer sends B a conflicting creation (same input
    //    coin as t0) and a garbage one; neither is pooled nor relayed, and B keeps the peer.
    let conflicting = create(&b, &Bond { seed: 0x60, denomination: D1000, creation_epoch: 7, term: 30 }, &coins[0]);
    let garbage = StakeTx { kind: StakeKind::BondCreate, statement: vec![1, 2, 3], proof: vec![4], reference_height: 10_080, proof_suite: z0_ledger::DEFAULT_STAKE_PROOF_SUITE };
    let mut raw = PeerConn::dial(addr_b, &Identity::generate().unwrap(), None).unwrap();
    for tx in [&conflicting, &garbage] {
        raw.send(&Msg::NewStemStake { kind: tx.kind as u8, statement: tx.statement.clone(), proof: tx.proof.clone(), reference_height: tx.reference_height, proof_suite: tx.proof_suite }).unwrap();
    }
    // A third, valid one from the raw peer proves the connection stayed up and is relayed to A.
    let t2 = create(&b, &Bond { seed: 0x70, denomination: D1000, creation_epoch: 7, term: 30 }, &coins[2]);
    raw.send(&Msg::NewStake { kind: t2.kind as u8, statement: t2.statement.clone(), proof: t2.proof.clone(), reference_height: t2.reference_height, proof_suite: t2.proof_suite }).unwrap();
    wait_for("the valid fluffed transaction to reach A through B", || pooled(&a, &t2));
    assert!(!pooled(&b, &conflicting) && !pooled(&a, &conflicting));
    assert_eq!(b.lock().unwrap().stake_pool().len(), 3);
    // A malformed stake message (unknown kind) does disconnect.
    raw.send(&Msg::NewStake { kind: 99, statement: vec![0], proof: vec![0], reference_height: 0, proof_suite: 1 }).unwrap();
    raw.stream().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut closed = false;
    for _ in 0..20 {
        if let Err(e) = raw.recv() {
            closed = !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut);
            break;
        }
    }
    assert!(closed, "malformed stake message closes the connection");

    // 4. Mined on A with a fourth transaction only A holds, so B verifies that proof when the
    //    block arrives (outside its node lock); both pools are pruned once B has the block.
    let t3 = create(&a, &Bond { seed: 0x80, denomination: D1000, creation_epoch: 7, term: 30 }, &coins[3]);
    z0_node::node::submit_stake(&a, t3.clone()).unwrap();
    assert!(!pooled(&b, &t3));
    let n = mine_arc(&a);
    assert_eq!(n.stake.len(), 4);
    let block = {
        let n = a.lock().unwrap();
        let h = n.height();
        n.blocks_after_bounded(&[n.chain().ledger().block_at(h - 1).unwrap()], 1, 1 << 30).0.remove(0)
    };
    net_a.relay(&block, None);
    wait_for("B to prune the mined transactions", || b.lock().unwrap().stake_pool().is_empty());
    wait_for("B to connect the block", || b.lock().unwrap().chain().ledger().tip_id() == a.lock().unwrap().chain().ledger().tip_id());
    drop((net_a, net_b));
    let _ = std::fs::remove_dir_all(&da);
    let _ = std::fs::remove_dir_all(&db);
}

fn mine_arc(n: &Arc<Mutex<Node>>) -> TemplateInfo {
    mine(n, &[])
}

//! Depth is not finality: without a final stake checkpoint a node follows the chain with the
//! most work however deep the fork, so two halves of a split network come back together and a
//! node that was away on its own branch rejoins. Dev network without stake checkpoints, two
//! proof families in turn at easy targets (a run of one family weighs little), real peer
//! connections.
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Reorg, Seal, Submitted, U320};
use z0_node::p2p::{Network, BATCH};
use z0_node::store::StoredBlock;
use z0_node::{rpc, NetworkParams, Node};

const DEPTH: u64 = 20;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(1_700_000_000);
    p.qpow_target_bits = 244;
    p.sha256d_target_bits = 255;
    assert_eq!(p.finality_depth, Some(DEPTH));
    p
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0reorg-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn node(tag: &str) -> (Arc<Mutex<Node>>, Network, PathBuf) {
    let d = dir(tag);
    let n = Arc::new(Mutex::new(Node::open_with(&d, params()).unwrap().0));
    let net = Network::new(n.clone(), now);
    (n, net, d)
}

/// Mine one block on the tip of `n`; `salt` tells the miners of two branches apart.
fn mine(n: &Arc<Mutex<Node>>, salt: u8) -> StoredBlock {
    let mut node = n.lock().unwrap();
    let time = 1_700_000_000 + 30 * (node.height() + 1) + salt as u64;
    let qpow = node.height() % 2 == 0;
    let family = if qpow { ProofFamily::QuantusQpow } else { ProofFamily::Sha256dAuxPow };
    let t = node.template(family, &format!("m{salt}"), time).unwrap();
    let seal = if qpow {
        let header = z0_qpow::test_header(salt, TreasuryParams::dev().quantus_rewards_preimage);
        Seal::Qpow(z0_qpow::mine(header, t.commitment, &t.target_be, 1 << 24).unwrap())
    } else {
        let script = TreasuryParams::dev().sha256d_script.clone();
        let target = U320::from_le_bytes(&t.header.target);
        Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
            build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
        }))
    };
    let b = StoredBlock { header: t.header.to_bytes().to_vec(), seal: seal.to_bytes(), body: Node::encode_body(&t.body) };
    assert_eq!(node.submit(&b.header, &b.seal, &b.body, now()).unwrap(), Submitted::Extended);
    b
}

fn give(n: &Arc<Mutex<Node>>, b: &StoredBlock) -> Submitted {
    n.lock().unwrap().submit(&b.header, &b.seal, &b.body, now()).unwrap()
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !cond() {
        assert!(Instant::now() < deadline, "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn tip(n: &Arc<Mutex<Node>>) -> (u64, [u8; 64]) {
    let n = n.lock().unwrap();
    (n.height(), n.chain().ledger().tip_id())
}

fn finality(n: &Arc<Mutex<Node>>) -> serde_json::Value {
    rpc::handle(n, &json!({"method": "getfinality"}))["result"].clone()
}

/// Two halves of the network mine apart for longer than the depth hint, then meet. Both end
/// on the heavier chain; with a local lock at depth 20 they would stay apart for good.
#[test]
fn two_partitions_heal_onto_the_heavier_chain() {
    let (a, net_a, dir_a) = node("pa");
    let (b, net_b, _) = node("pb");
    for _ in 0..5 {
        let block = mine(&a, 1);
        assert_eq!(give(&b, &block), Submitted::Extended);
    }
    let fork = tip(&a);
    // The split: 30 blocks on one side, 25 on the other.
    for _ in 0..30 {
        mine(&a, 1);
    }
    let side: Vec<StoredBlock> = (0..25).map(|_| mine(&b, 2)).collect();
    let old_a = tip(&a);
    assert_eq!((old_a.0, tip(&b).0), (35, 30));

    // Nothing is final by depth, and the RPC says so.
    let f = finality(&a);
    assert_eq!((f["mode"].as_str(), f["finalized_height"].as_u64(), f["depth_hint_height"].as_u64()), (Some("none"), Some(0), Some(35 - DEPTH)));
    assert_eq!(a.lock().unwrap().finalized_height(), 0);

    // The lighter side's blocks reach the heavier side: they fork 30 below its tip, so they
    // are taken by header only. The tip stays, nothing is written, nothing is refused.
    let stored = std::fs::metadata(dir_a.join("blocks.z0")).unwrap().len();
    for block in &side {
        assert_eq!(give(&a, block), Submitted::SideBranch);
    }
    {
        let n = a.lock().unwrap();
        let id = z0_node::node::block_id_of(&side[24].header, &side[24].body).unwrap();
        assert!(n.chain().is_detached(&id) && !n.has_block(&id));
        assert_eq!(n.chain().detached_len(), 25);
        assert_eq!(n.reorg_stats().count, 0);
    }
    assert_eq!(tip(&a), old_a);
    assert_eq!(std::fs::metadata(dir_a.join("blocks.z0")).unwrap().len(), stored);

    // The other side grows heavier and the halves connect.
    for _ in 0..15 {
        mine(&b, 2);
    }
    let best = tip(&b);
    assert_eq!(best.0, 45);
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    net_b.connect(addr_a).unwrap();
    wait_for("the 35-block side to move to the 45-block chain", || tip(&a) == best);
    assert_eq!(tip(&b), best);

    // The reorganization went 30 blocks deep: reported, counted as deep, still not final.
    let stats = a.lock().unwrap().reorg_stats();
    assert_eq!((stats.count, stats.deep_count, stats.deepest), (1, 1, 30));
    assert_eq!(stats.last, Some(Reorg { fork_height: fork.0, depth: 30 }));
    let f = finality(&a);
    assert_eq!((f["reorg"]["deep_count"].as_u64(), f["reorg"]["last"]["depth"].as_u64(), f["finalized_height"].as_u64()), (Some(1), Some(30), Some(0)));
    assert_eq!(f["reorg"]["detached_headers"].as_u64(), Some(0));

    // Both sides keep building one chain.
    let next = mine(&b, 2);
    net_b.relay(&next, None);
    wait_for("the next block to reach the other side", || tip(&a).0 == 46 && tip(&a) == tip(&b));

    // A restart replays the stored blocks, both branches, to the same tip.
    let copy = dir("pa-copy");
    std::fs::create_dir_all(&copy).unwrap();
    std::fs::copy(dir_a.join("blocks.z0"), copy.join("blocks.z0")).unwrap();
    let (again, report) = Node::open_with(&copy, params()).unwrap();
    assert_eq!(report.replayed, 35 + 41);
    assert_eq!((again.height(), again.chain().ledger().tip_id(), again.finalized_height()), (46, tip(&a).1, 0));
}

/// A node that mined alone on its own branch while it was cut off comes back after a
/// restart and finds the network more than one batch of blocks ahead on another branch.
#[test]
fn an_offline_node_rejoins_a_chain_that_moved_on() {
    let (a, net_a, _) = node("oa");
    let dir_c = dir("oc");
    let c = Arc::new(Mutex::new(Node::open_with(&dir_c, params()).unwrap().0));
    for _ in 0..3 {
        let block = mine(&a, 1);
        assert_eq!(give(&c, &block), Submitted::Extended);
    }
    // Cut off: 25 blocks of its own, deeper than the depth hint. Then it stops.
    for _ in 0..25 {
        mine(&c, 3);
    }
    let lonely = tip(&c);
    drop(c);

    // The network meanwhile: more than one sync batch past the fork.
    let ahead = BATCH as u64 + 40;
    for _ in 0..ahead {
        mine(&a, 1);
    }
    let best = tip(&a);
    assert_eq!(best.0, 3 + ahead);

    // Back online: replay, still on its own branch, nothing final.
    let (reopened, report) = Node::open_with(&dir_c, params()).unwrap();
    assert_eq!((report.replayed, reopened.finalized_height()), (28, 0));
    let c = Arc::new(Mutex::new(reopened));
    assert_eq!(tip(&c), lonely);
    let net_c = Network::new(c.clone(), now);
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    net_c.connect(addr_a).unwrap();
    wait_for("the returning node to reach the network's chain", || tip(&c) == best);
    let stats = c.lock().unwrap().reorg_stats();
    assert_eq!((stats.count, stats.deep_count, stats.last), (1, 1, Some(Reorg { fork_height: 3, depth: 25 })));
    assert_eq!(c.lock().unwrap().chain().detached_len(), 0);

    // The network did not move: the returning node's branch was lighter.
    assert_eq!(tip(&a), best);
    assert_eq!(a.lock().unwrap().reorg_stats().count, 0);
}

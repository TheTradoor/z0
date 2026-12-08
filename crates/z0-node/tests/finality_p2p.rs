//! Finality S2a over real P2P (dev-native stake verifier, NOT private; fake PoW): three z0d
//! nodes with N = 1 (a checkpoint every block), one voter per node. Votes travel as single-vote
//! stake transactions (Dandelion stem to the outbound peer, then fluff) and are mined by node A.
//! Checkpoints become final two blocks behind the tip. A partition then isolates C (1/3 of the
//! weight): A and B keep finalizing, C cannot finalize its own heavier branch, and after the
//! partition heals C switches to the justified branch.
//!
//! Nodes B and C are copies of A's block store at 14399 (replayed on open).

#[path = "../../z0-ledger/tests/stake_fixtures/mod.rs"]
mod stake_fixtures;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use stake_fixtures::*;
use z0_ledger::finality::{key_id, VoteLink, VoteSigner};
use z0_ledger::StakeTx;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::dandelion::DandelionParams;
use z0_node::node::TemplateInfo;
use z0_node::p2p::Network;
use z0_node::params::FinalityPins;
use z0_node::{rpc, NetworkParams, Node};
use z0_relation::Digest64;
use z0_stake::TransportAttestationContext;
use zeroize::Zeroizing;

const T0: u64 = 1_900_000_000;
const L: u64 = 1440;
const A: u64 = 10 * L;
const P0: u64 = A / 60;

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 255;
    p.dev_stake_native = true;
    p.finality = Some(FinalityPins { checkpoint_interval: 1, ..FinalityPins::dev(A) });
    p
}

fn net_of(n: &Node) -> Net {
    let c = n.params().chain();
    Net { chain: c.chain_id, protocol: c.protocol_version, tag: c.validation_tag }
}

fn dir(tag: &str) -> PathBuf {
    let base = if Path::new("/dev/shm").is_dir() { PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
    let d = base.join(format!("z0node-finp2p-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn open_node(d: &Path) -> Node {
    let p = params();
    let rewards = Box::new(MintRewards { chain: p.chain().chain_id, protocol: p.chain().protocol_version });
    Node::open_test_fixture(d, p.clone(), p.chain(), rewards).unwrap().0
}

fn wall() -> u64 {
    T0 + 600 * 100_000
}

/// Mine one block on `node`; `salt` shifts its time so two nodes mine different blocks.
fn mine_salted(node: &Mutex<Node>, salt: u64) -> TemplateInfo {
    let mut n = node.lock().unwrap();
    let time = T0 + 600 * (n.height() + 1) + salt;
    let t = n.template_with_rewards(ProofFamily::Sha256dAuxPow, vec![], vec![], time).unwrap();
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script.clone();
    let seal = Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }));
    assert_eq!(n.submit(&t.header.to_bytes(), &seal.to_bytes(), &t.body_bytes(), time).unwrap(), Submitted::Extended);
    t
}

fn mine(node: &Mutex<Node>, coins: &[&Coin]) {
    let mut n = node.lock().unwrap();
    let time = T0 + 600 * (n.height() + 1);
    let c = net_of(&n);
    let outs = coins.iter().map(|x| x.commitment(c.chain, c.protocol)).collect();
    let opens = coins.iter().map(|x| x.opening.to_bytes()).collect();
    let t = n.template_with_rewards(ProofFamily::Sha256dAuxPow, outs, opens, time).unwrap();
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script.clone();
    let seal = Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }));
    assert_eq!(n.submit(&t.header.to_bytes(), &seal.to_bytes(), &t.body_bytes(), time).unwrap(), Submitted::Extended);
}

fn mine_to(node: &Mutex<Node>, h: u64) {
    while node.lock().unwrap().height() < h {
        mine(node, &[]);
    }
}

fn call(node: &Mutex<Node>, method: &str, params: Value, net: Option<&Network>) -> Result<Value, String> {
    let r = rpc::handle_with(node, &json!({"method": method, "params": params}), net);
    match r.get("error") {
        Some(e) => Err(e.as_str().unwrap_or_default().to_string()),
        None => Ok(r["result"].clone()),
    }
}

fn note_path(n: &Node, c: &Digest64, anchor_height: u64) -> (u64, Vec<Digest64>) {
    let p = n.leaves().unwrap().note_path(n.chain().ledger(), c, anchor_height).unwrap();
    (p.leaf_index, p.siblings)
}

fn create(node: &Mutex<Node>, bond: &Bond, coin: &Coin) -> StakeTx {
    let n = node.lock().unwrap();
    let c = net_of(&n);
    let l = n.chain().ledger();
    let r = n.height();
    let a = l.branch_final_height(r).min(r);
    let commitment = coin.commitment(c.chain, c.protocol);
    let (leaf_index, siblings) = note_path(&n, &commitment, a);
    let o = n.leaves().unwrap().origin_path(l, &commitment, r).unwrap();
    let context = l.bond_create_context(l.note_root_at(a).unwrap(), r).unwrap();
    let input = Input { coin, leaf_index, siblings, origin_height: o.leaf.height, origin_index: o.index, origin_siblings: o.siblings };
    bond_create(&c, bond, &[input], &context, FEE)
}

fn bond(i: usize) -> Bond {
    Bond { seed: 0x40 + 0x10 * i as u8, denomination: D1000, creation_epoch: 7, term: 30 }
}

fn signer(i: usize) -> VoteSigner {
    VoteSigner::from_seed(&Zeroizing::new([0x80 + 4 * i as u8; 32]))
}

fn register_rpc(node: &Mutex<Node>, i: usize, period: u64) {
    let tx = {
        let n = node.lock().unwrap();
        let c = net_of(&n);
        let ctx: TransportAttestationContext = n.chain().ledger().attestation_context().unwrap();
        let (leaf_index, siblings) = note_path(&n, &bond(i).commitment(&c), ctx.epoch * L);
        register(&c, &bond(i), leaf_index, siblings, &ctx, 0x80 + 4 * i as u8, period).0
    };
    call(node, "submitattestation", json!({"statement_hex": hex::encode(&tx.statement), "proof_hex": hex::encode(&tx.proof)}), None).unwrap();
}

/// Voter `i` signs its node's current target and submits it there (relayed over P2P).
fn vote(node: &Mutex<Node>, net: &Network, i: usize) -> Option<VoteLink> {
    let t = call(node, "getvotetarget", json!({}), None).unwrap();
    let link = VoteLink::from_bytes(&hex::decode(t["link_hex"].as_str()?).unwrap()).unwrap();
    let keys = call(node, "getvotekeys", json!({"period": link.period}), None).unwrap();
    let id = hex::encode(key_id(&signer(i).public_key()));
    let index = keys["keys"].as_array().unwrap().iter().find(|k| k["key_id"] == json!(id))?["index"].as_u64().unwrap();
    let chain = node.lock().unwrap().params().chain().chain_id;
    let sig = signer(i).sign(&chain, &link).unwrap();
    call(node, "submitvote", json!({"link_hex": hex::encode(link.to_bytes()), "key_index": index, "signature_hex": hex::encode(sig)}), Some(net)).unwrap();
    Some(link)
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !cond() {
        assert!(Instant::now() < deadline, "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A TCP relay in front of `target`: every accepted connection is piped to it; `cut()` closes
/// every piped connection (a network partition without touching the nodes).
struct Proxy {
    addr: std::net::SocketAddr,
    conns: Arc<Mutex<Vec<std::net::TcpStream>>>,
}

impl Proxy {
    fn start(target: std::net::SocketAddr) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let conns: Arc<Mutex<Vec<std::net::TcpStream>>> = Arc::new(Mutex::new(vec![]));
        let c = conns.clone();
        std::thread::spawn(move || {
            for inbound in listener.incoming() {
                let Ok(inbound) = inbound else { continue };
                let Ok(outbound) = std::net::TcpStream::connect(target) else { continue };
                for (mut from, mut to) in [(inbound.try_clone().unwrap(), outbound.try_clone().unwrap()), (outbound.try_clone().unwrap(), inbound.try_clone().unwrap())] {
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut from, &mut to);
                        let _ = to.shutdown(std::net::Shutdown::Both);
                    });
                }
                c.lock().unwrap().extend([inbound, outbound]);
            }
        });
        Self { addr, conns }
    }

    fn cut(&self) {
        for s in self.conns.lock().unwrap().drain(..) {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

fn tip(n: &Arc<Mutex<Node>>) -> u64 {
    n.lock().unwrap().height()
}

fn final_slot(n: &Arc<Mutex<Node>>) -> u64 {
    n.lock().unwrap().chain().ledger().final_slot().unwrap_or(0)
}

fn justified(n: &Arc<Mutex<Node>>) -> u64 {
    n.lock().unwrap().chain().ledger().justified_slot().unwrap_or(0)
}

/// Relay A's newest block to its peers.
fn relay_tip(a: &Arc<Mutex<Node>>, net: &Network) {
    let block = {
        let n = a.lock().unwrap();
        let h = n.height();
        n.blocks_after_bounded(&[n.chain().ledger().block_at(h - 1).unwrap()], 1, 1 << 30).0.remove(0)
    };
    net.relay(&block, None);
}

#[test]
fn votes_over_p2p_n1_finality_and_a_partition() {
    // Chain on A: three 1k bonds, registered for periods 240 and 241 before 14400.
    let da = dir("a");
    {
        let a = Mutex::new(open_node(&da));
        let c = net_of(&a.lock().unwrap());
        let coins: Vec<Coin> = (0..3).map(|i| Coin::new(c.chain, 0x20 + i as u8, D1000 + FEE)).collect();
        mine(&a, &coins.iter().collect::<Vec<_>>());
        mine_to(&a, 10_080);
        for i in 0..3 {
            let tx = create(&a, &bond(i), &coins[i]);
            call(&a, "submitbond", json!({"statement_hex": hex::encode(&tx.statement), "proof_hex": hex::encode(&tx.proof), "reference_height": tx.reference_height}), None).unwrap();
        }
        mine(&a, &[]);
        mine_to(&a, A - 101);
        for i in 0..3 {
            register_rpc(&a, i, P0);
            register_rpc(&a, i, P0 + 1);
        }
        mine(&a, &[]);
        assert_eq!(a.lock().unwrap().chain().ledger().vote_keys(P0 + 1).len(), 3);
        mine_to(&a, A + 1);
    }
    let copy = |tag: &str| {
        let d = dir(tag);
        std::fs::create_dir_all(&d).unwrap();
        for e in std::fs::read_dir(&da).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_file() {
                std::fs::copy(e.path(), d.join(e.file_name())).unwrap();
            }
        }
        d
    };
    let (db, dc) = (copy("b"), copy("c"));
    let a = Arc::new(Mutex::new(open_node(&da)));
    let b = Arc::new(Mutex::new(open_node(&db)));
    let c = Arc::new(Mutex::new(open_node(&dc)));
    let (net_a, net_b, net_c) = (Network::new(a.clone(), wall), Network::new(b.clone(), wall), Network::new(c.clone(), wall));
    let stem = DandelionParams { fluff_probability: 0.0, ..Default::default() };
    for n in [&net_a, &net_b, &net_c] {
        n.set_dandelion(stem);
    }
    let addr_a = net_a.listen("127.0.0.1:0").unwrap();
    net_b.connect(addr_a).unwrap(); // B -> A: B's stem relay is A
    let proxy = Proxy::start(addr_a); // C reaches A through a relay the test can cut
    net_c.connect(proxy.addr).unwrap();
    wait_for("three peers", || net_a.peer_count() == 2 && net_b.peer_count() == 1 && net_c.peer_count() == 1);
    let nodes = [(&a, &net_a), (&b, &net_b), (&c, &net_c)];

    // 1. N = 1 with all three voters. B's and C's votes take the stem to A, which (no outbound
    //    peer) fluffs them; A's own vote is fluffed at once and reaches C through the network.
    for round in 0..8 {
        let h = tip(&a);
        for (i, (n, net)) in nodes.iter().enumerate() {
            wait_for("node at A's height", || tip(n) == h);
            vote(n, net, i).expect("a target and a registered key");
        }
        wait_for("A pools the three votes", || a.lock().unwrap().vote_pool().len() == 3);
        if round == 0 {
            wait_for("A's vote reaches C over P2P", || c.lock().unwrap().vote_pool().len() >= 1);
        }
        mine_salted(&a, 0);
        relay_tip(&a, &net_a);
        wait_for("B and C follow", || tip(&b) == tip(&a) && tip(&c) == tip(&a));
    }
    let h = tip(&a);
    assert_eq!((justified(&a), final_slot(&a)), (h - 1, h - 2), "N = 1: final two blocks behind the tip");
    for n in [&b, &c] {
        assert_eq!(final_slot(n), h - 2);
        assert_eq!(n.lock().unwrap().finalized_height(), h - 2);
    }

    // 2. Partition: C (1/3 of the weight) is cut off.
    let fork = h;
    proxy.cut();
    wait_for("partition", || net_c.peer_count() == 0 && net_a.peer_count() == 1);
    for _ in 0..5 {
        let h = tip(&a);
        wait_for("B at A's height", || tip(&b) == h);
        vote(&a, &net_a, 0).unwrap();
        vote(&b, &net_b, 1).unwrap();
        wait_for("A pools two votes", || a.lock().unwrap().vote_pool().len() == 2);
        mine_salted(&a, 0);
        relay_tip(&a, &net_a);
    }
    assert_eq!(final_slot(&a), tip(&a) - 2, "2/3 still finalizes");
    for _ in 0..8 {
        vote(&c, &net_c, 2);
        mine_salted(&c, 13);
    }
    assert!(tip(&c) > tip(&a), "C's branch is longer");
    assert_eq!(final_slot(&c), fork - 2, "1/3 cannot finalize anything new");
    assert_eq!(justified(&c), fork - 1);

    // 3. Heal: C reconnects and gets A's branch. It has less work but a higher justified
    //    checkpoint, so C switches to it; finality agrees again.
    net_c.connect(proxy.addr).unwrap();
    wait_for("reconnected", || net_c.peer_count() == 1);
    let h = tip(&a);
    wait_for("B at A's height", || tip(&b) == h);
    vote(&a, &net_a, 0).unwrap();
    vote(&b, &net_b, 1).unwrap();
    wait_for("A pools two votes", || a.lock().unwrap().vote_pool().len() == 2);
    mine_salted(&a, 0);
    relay_tip(&a, &net_a);
    wait_for("C on A's branch", || c.lock().unwrap().chain().ledger().tip_id() == a.lock().unwrap().chain().ledger().tip_id());
    assert_eq!(final_slot(&c), final_slot(&a));
    assert!(final_slot(&c) > fork, "C now holds A's later final checkpoint");
    drop((net_a, net_b, net_c));
    for d in [&da, &db, &dc] {
        let _ = std::fs::remove_dir_all(d);
    }
}

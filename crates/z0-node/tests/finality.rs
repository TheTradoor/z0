//! Staking-checkpoint finality S2a on z0d (dev-native stake verifier, NOT private; fake PoW at the
//! easiest SHA256d target): three 1k bonds register hourly session keys through RPC, vote through
//! `submitvote` (merged into one batch per link by the template), and finalize checkpoints. Two
//! nodes (the second a replay of the first's data directory) show: checkpoint finality, no
//! finality by depth during a stall, no reorg below the final checkpoint even for a heavier
//! branch, the justified-first fork choice, vote evidence, a restart replay and the conflicting
//! finality alarm.
//!
//! Runs ~14.5k blocks, on tmpfs where available (nodes B and C replay copies of A's store).
//! Not covered here: P2P relay of votes (same code path as stake relay, `stake_relay.rs`).

#[path = "../../z0-ledger/tests/stake_fixtures/mod.rs"]
mod stake_fixtures;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{json, Value};
use stake_fixtures::*;
use z0_ledger::finality::{VoteEvidence, VoteLink, VoteSigner};
use z0_ledger::StakeTx;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::params::FinalityPins;
use z0_node::{rpc, NetworkParams, Node};
use z0_relation::Digest64;
use z0_stake::TransportAttestationContext;
use zeroize::Zeroizing;

const T0: u64 = 1_900_000_000;
const L: u64 = 1440;
const A: u64 = 10 * L; // activation 14400
const ROOT: u64 = A / 10;
const P0: u64 = A / 60;

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 255;
    p.dev_stake_native = true;
    p.finality = Some(FinalityPins::dev(A));
    p
}

fn net(n: &Node) -> Net {
    let c = n.params().chain();
    Net { chain: c.chain_id, protocol: c.protocol_version, tag: c.validation_tag }
}

fn dir(tag: &str) -> PathBuf {
    let base = if Path::new("/dev/shm").is_dir() { PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
    let d = base.join(format!("z0node-finality-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn open_node(d: &Path) -> Node {
    let p = params();
    let rewards = Box::new(MintRewards { chain: p.chain().chain_id, protocol: p.chain().protocol_version });
    Node::open_test_fixture(d, p.clone(), p.chain(), rewards).unwrap().0
}

struct Mined {
    header: Vec<u8>,
    seal: Vec<u8>,
    body: Vec<u8>,
    stake: Vec<StakeTx>,
    time: u64,
}

/// Mine one block on `node` (pool stake transactions and votes included). `salt` changes the
/// block time so that two nodes mine different blocks at one height.
fn mine_salted(node: &Mutex<Node>, coins: &[&Coin], salt: u64) -> (Mined, Submitted) {
    let mut n = node.lock().unwrap();
    let time = T0 + 600 * (n.height() + 1) + salt;
    let c = net(&n);
    let outs = coins.iter().map(|x| x.commitment(c.chain, c.protocol)).collect();
    let opens = coins.iter().map(|x| x.opening.to_bytes()).collect();
    let t = n.template_with_rewards(ProofFamily::Sha256dAuxPow, outs, opens, time).unwrap();
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script.clone();
    let seal = Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }));
    let m = Mined { header: t.header.to_bytes().to_vec(), seal: seal.to_bytes(), body: t.body_bytes(), stake: t.stake.clone(), time };
    let r = n.submit(&m.header, &m.seal, &m.body, time).unwrap();
    (m, r)
}

fn mine(node: &Mutex<Node>, coins: &[&Coin]) -> Mined {
    let (m, r) = mine_salted(node, coins, 0);
    assert_eq!(r, Submitted::Extended);
    m
}

fn mine_to(node: &Mutex<Node>, height: u64) {
    while node.lock().unwrap().height() < height {
        mine(node, &[]);
    }
}

fn call(node: &Mutex<Node>, method: &str, params: Value) -> Result<Value, String> {
    let r = rpc::handle(node, &json!({"method": method, "params": params}));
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
    let c = net(&n);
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

/// The attestation context from `getstakinginfo` (as a voter reads it).
fn rpc_context(node: &Mutex<Node>) -> TransportAttestationContext {
    let info = call(node, "getstakinginfo", json!({})).unwrap();
    let c = &info["attestation_context"];
    let h64 = |v: &Value| -> [u8; 64] { hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap() };
    let h32 = |v: &Value| -> [u8; 32] { hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap() };
    TransportAttestationContext {
        chain_id: h32(&c["chain_id"]),
        protocol_version: c["protocol_version"].as_u64().unwrap() as u32,
        validation_tag: h32(&c["validation_tag"]),
        snapshot_anchor: h64(&c["snapshot_anchor"]),
        epoch: c["epoch"].as_u64().unwrap(),
        checkpoint_id: h64(&c["checkpoint_id"]),
        reward_budget: z0_core::Amount::from_atomic(c["reward_budget"].as_u64().unwrap()),
        eligible_weight: z0_core::Amount::from_atomic(c["eligible_weight"].as_u64().unwrap()),
    }
}

fn bond(i: usize) -> Bond {
    Bond { seed: 0x40 + 0x10 * i as u8, denomination: D1000, creation_epoch: 7, term: 30 }
}

fn fresh(i: usize) -> u8 {
    0x80 + 4 * i as u8
}

fn signer(i: usize) -> VoteSigner {
    VoteSigner::from_seed(&Zeroizing::new([fresh(i); 32]))
}

/// Register bond `i` for key period `period` through `submitattestation` (the session-key duty).
fn register_rpc(node: &Mutex<Node>, i: usize, period: u64) -> StakeTx {
    let ctx = rpc_context(node);
    let tx = {
        let n = node.lock().unwrap();
        let c = net(&n);
        let (leaf_index, siblings) = note_path(&n, &bond(i).commitment(&c), ctx.epoch * L);
        register(&c, &bond(i), leaf_index, siblings, &ctx, fresh(i), period).0
    };
    call(node, "submitattestation", json!({"statement_hex": hex::encode(&tx.statement), "proof_hex": hex::encode(&tx.proof)})).unwrap();
    tx
}

/// Voter `i` reads the target and its key index over RPC, signs and submits.
fn vote_rpc(node: &Mutex<Node>, i: usize) -> Result<Value, String> {
    let t = call(node, "getvotetarget", json!({}))?;
    let link = VoteLink::from_bytes(&hex::decode(t["link_hex"].as_str().ok_or("no target")?).unwrap()).unwrap();
    let keys = call(node, "getvotekeys", json!({"period": link.period}))?;
    let id = hex::encode(z0_ledger::finality::key_id(&signer(i).public_key()));
    let index = keys["keys"].as_array().unwrap().iter().find(|k| k["key_id"] == json!(id)).ok_or("not registered")?["index"].as_u64().unwrap();
    let chain = node.lock().unwrap().params().chain().chain_id;
    let sig = signer(i).sign(&chain, &link).unwrap();
    call(node, "submitvote", json!({"link_hex": hex::encode(link.to_bytes()), "key_index": index, "signature_hex": hex::encode(sig)}))
}

fn fin(node: &Mutex<Node>) -> Value {
    call(node, "getfinality", json!({})).unwrap()
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

#[test]
fn checkpoint_finality_on_z0d() {
    let d = dir("a");
    let node = Mutex::new(open_node(&d));
    let c = net(&node.lock().unwrap());
    let coins: Vec<Coin> = (0..3).map(|i| Coin::new(c.chain, 0x20 + i as u8, D1000 + FEE)).collect();
    assert_eq!(fin(&node)["enabled"], json!(true));

    // Bonds at 10081 (active from epoch 9). Registrations for key period 240 (14400..14460)
    // at 14300 and for 241 at 14350: both before 14400, since the first 60 blocks of epoch 10
    // carry no attestations.
    mine(&node, &coins.iter().collect::<Vec<_>>());
    mine_to(&node, 10_080);
    for i in 0..3 {
        let tx = create(&node, &bond(i), &coins[i]);
        call(&node, "submitbond", json!({"statement_hex": hex::encode(&tx.statement), "proof_hex": hex::encode(&tx.proof), "reference_height": tx.reference_height})).unwrap();
    }
    assert_eq!(mine(&node, &[]).stake.len(), 3);
    mine_to(&node, A - 101);
    assert_eq!(fin(&node)["registration"][0]["period"], json!(P0), "the first period that can vote");
    for i in 0..3 {
        register_rpc(&node, i, P0);
    }
    assert_eq!(mine(&node, &[]).stake.len(), 3);
    mine_to(&node, A - 51);
    let regs241: Vec<StakeTx> = (0..3).map(|i| register_rpc(&node, i, P0 + 1)).collect();
    assert_eq!(mine(&node, &[]).stake.len(), 3);
    assert_eq!(call(&node, "getvotekeys", json!({"period": P0})).unwrap()["keys"].as_array().unwrap().len(), 3);
    mine_to(&node, A - 1);
    let c_dir = dir("c");
    copy_dir(&d, &c_dir); // node C: the chain up to 14399
    assert_eq!(fin(&node)["checkpoint_final_height"], Value::Null);
    assert!(call(&node, "getvotetarget", json!({})).unwrap().is_null(), "the next block is the root");

    mine_to(&node, A + 10);
    let b_dir = dir("b");
    copy_dir(&d, &b_dir); // node B: the chain up to 14410

    // Two votes through RPC, merged by the template into ONE batch: the root becomes final,
    // ahead of the depth rule (tip - 20 = 14391).
    vote_rpc(&node, 0).unwrap();
    let v1 = vote_rpc(&node, 1).unwrap();
    assert_eq!(v1.get("already_pending"), None);
    // Re-submitting is idempotent: the pooled vote comes back, not a refusal.
    let again = vote_rpc(&node, 1).unwrap();
    assert_eq!((again["already_pending"].as_bool(), &again["id"], &again["weight"]), (Some(true), &v1["id"], &v1["weight"]));
    let m = mine(&node, &[]);
    assert_eq!(m.stake.len(), 1, "one batch for one link");
    let f = fin(&node);
    assert_eq!((f["final_slot"].as_u64(), f["checkpoint_final_height"].as_u64()), (Some(ROOT), Some(A)));
    assert_eq!((f["mode"].as_str(), f["finalized_height"].as_u64()), (Some("checkpoint"), Some(A)));
    assert!(node.lock().unwrap().vote_pool().is_empty(), "mined votes leave the pool");
    let cp = call(&node, "getcheckpoint", json!({"slot": ROOT + 1})).unwrap();
    assert_eq!((cp["justified"].as_bool(), cp["links"][0]["weight"].as_u64(), cp["links"][0]["quorum"].as_bool()), (Some(true), Some(2 * D1000), Some(true)));
    assert_eq!(call(&node, "getinfo", json!({})).unwrap()["finality"]["final_slot"], json!(ROOT));

    // Node B (replayed from disk at 14410) mines a heavier branch without votes from 14410:
    // it forks above the final checkpoint, but A keeps its tip because its branch has the
    // higher justified checkpoint (1441 against the root), whatever the work.
    let node_b = Mutex::new(open_node(&b_dir));
    assert_eq!(node_b.lock().unwrap().height(), A + 10);
    for _ in 0..5 {
        let (m, _) = mine_salted(&node_b, &[], 7);
        let r = node.lock().unwrap().submit(&m.header, &m.seal, &m.body, m.time).unwrap();
        assert_eq!(r, Submitted::SideBranch, "more work, less justification: a side branch");
    }
    assert_eq!(node.lock().unwrap().height(), A + 11);

    // Node C forks BELOW the final checkpoint (at 14399): refused, twelve blocks deep.
    let node_c = Mutex::new(open_node(&c_dir));
    for _ in 0..3 {
        let (m, _) = mine_salted(&node_c, &[], 11);
        assert!(node.lock().unwrap().submit(&m.header, &m.seal, &m.body, m.time).is_err(), "below the final checkpoint");
    }

    // Stall: no votes for later slots. Nothing becomes final by depth, and the RPC says so.
    mine_to(&node, A + 60);
    let f = fin(&node);
    assert_eq!((f["mode"].as_str(), f["finalized_height"].as_u64()), (Some("stalled"), Some(A)));
    assert_eq!((f["finality_lag"].as_u64(), f["stall_blocks"].as_u64(), f["depth_hint_height"].as_u64()), (Some(60), Some(40), Some(A + 40)));
    assert_eq!(node.lock().unwrap().finalized_height(), A);

    // Votes resume with the period-241 keys: 1441 -> 1446 (the newest target), then the
    // direct child link 1446 -> 1447 by two of three keys finalizes 1446 (bond 2 offline).
    for i in 0..3 {
        vote_rpc(&node, i).unwrap();
    }
    mine(&node, &[]);
    assert_eq!(fin(&node)["justified_slot"], json!(ROOT + 6));
    mine_to(&node, A + 71);
    for i in 0..2 {
        vote_rpc(&node, i).unwrap();
    }
    mine(&node, &[]);
    let f = fin(&node);
    assert_eq!((f["final_slot"].as_u64(), f["justified_slot"].as_u64()), (Some(ROOT + 6), Some(ROOT + 7)));
    assert_eq!((f["mode"].as_str(), f["finalized_height"].as_u64()), (Some("checkpoint"), Some(A + 60)));

    // Evidence: voter 2 signs two targets for slot 1448 (a double vote); anyone may submit.
    mine_to(&node, A + 81);
    let l8 = {
        let n = node.lock().unwrap();
        let l = n.chain().ledger();
        VoteLink { sig_suite: 1, period: P0 + 1, source_slot: ROOT + 7, source_id: l.slot_checkpoint_id(ROOT + 7).unwrap(), target_slot: ROOT + 8, target_id: l.slot_checkpoint_id(ROOT + 8).unwrap() }
    };
    let other = VoteLink { target_id: [0xEE; 64], ..l8 };
    let ev = VoteEvidence { first: (l8, signer(2).sign(&c.chain, &l8).unwrap()), second: (other, signer(2).sign(&c.chain, &other).unwrap()), registration: regs241[2].statement.clone(), second_registration: None };
    let tx = ev.to_tx(vec![]);
    call(&node, "submitvoteevidence", json!({"statement_hex": hex::encode(&tx.statement), "proof_hex": ""})).unwrap();
    mine(&node, &[]);
    let keys = call(&node, "getvotekeys", json!({"period": P0 + 1})).unwrap();
    assert_eq!(keys["keys"][2]["ejected"], json!(true));
    assert!(vote_rpc(&node, 2).unwrap_err().contains("KeyEjected"));

    // Restart: the replay reaches the same finality state.
    let before = fin(&node);
    drop(node);
    let node = Mutex::new(open_node(&d));
    let after = fin(&node);
    for k in ["final_slot", "justified_slot", "finalized_height", "checkpoint_final_height", "tip_height"] {
        assert_eq!(after[k], before[k], "{k} after restart");
    }
    assert_eq!(after["conflict"], Value::Null);

    // The same keys also finalize C's own root (they vote on both sides). C's vote block is
    // refused by A, but A reads the votes: a quorum for another final checkpoint at slot 1440.
    mine_to(&node_c, A + 10);
    for i in 0..3 {
        vote_rpc(&node_c, i).unwrap();
    }
    let (theirs, _) = mine_salted(&node_c, &[], 0);
    let c_root = node_c.lock().unwrap().chain().ledger().slot_checkpoint_id(ROOT).unwrap();
    assert_eq!(fin(&node_c)["final_slot"], json!(ROOT));
    let held = node.lock().unwrap().height();
    assert!(node.lock().unwrap().submit(&theirs.header, &theirs.seal, &theirs.body, theirs.time).is_err());
    let f = fin(&node);
    assert_eq!((f["mode"].as_str(), f["conflict"]["kind"].as_str(), f["conflict"]["slot"].as_u64()), (Some("conflict"), Some("final"), Some(ROOT)));
    assert_eq!(f["conflict"]["theirs"], json!(hex::encode(c_root)));
    assert_eq!(f["conflict"]["weight"], json!(3 * D1000));
    assert_eq!((f["final_slot"].as_u64(), f["finalized_height"].as_u64()), (Some(ROOT + 6), Some(A + 60)), "the first final one is kept");
    let stall = call(&node, "getstallreport", json!({})).unwrap();
    assert_eq!((stall["stalled"].as_bool(), &stall["finality_conflict"]), (Some(true), &f["conflict"]));
    assert!(stall["reasons"].to_string().contains("FINALITY CONFLICT"), "{stall}");

    // It follows neither side: no block of A's own branch, no template.
    let (m, _) = mine_salted(&node_b, &[], 13);
    let e = node.lock().unwrap().submit(&m.header, &m.seal, &m.body, m.time).unwrap_err();
    assert!(matches!(e, z0_node::NodeError::FinalityConflict), "{e:?}");
    assert!(node.lock().unwrap().template_with_rewards(ProofFamily::Sha256dAuxPow, vec![], vec![], T0 + 600 * (held + 1)).is_err());
    assert_eq!(node.lock().unwrap().height(), held);

    // The alarm survives a restart; the operator clears it by removing the file.
    drop(node);
    let node = Mutex::new(open_node(&d));
    assert_eq!(fin(&node)["conflict"], f["conflict"]);
    drop(node);
    std::fs::remove_file(d.join(z0_node::conflict::CONFLICT_FILE)).unwrap();
    let node = Mutex::new(open_node(&d));
    let f = fin(&node);
    assert!(f["conflict"].is_null() && f["mode"] != json!("conflict"), "{f}");
    drop(node);
    for p in [&d, &b_dir, &c_dir] {
        std::fs::remove_dir_all(p).ok();
    }
}

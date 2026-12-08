//! Staking end to end on z0d (dev-native stake verifier, NOT private; fake PoW at the easiest
//! SHA256d target). One bond is created, attests, claims, equivocates and is slashed; another
//! attests and exits at unlock + 7; unclaimed budget expires; the node restarts and replays.
//!
//! Runs ~66k blocks (epochs are 1440 blocks and the unlock is 46 epochs out), on tmpfs where
//! available.

#[path = "../../z0-ledger/tests/stake_fixtures/mod.rs"]
mod stake_fixtures;

use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::{json, Value};
use stake_fixtures::*;
use z0_core::unverified_reward_blocks_remaining;
use z0_ledger::StakeTx;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::node::TemplateInfo;
use z0_node::{rpc, NetworkParams, Node};
use z0_relation::Digest64;
use z0_stake::TransportAttestationContext;

const T0: u64 = 1_900_000_000;
const L: u64 = 1440;

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 255;
    p.dev_stake_native = true;
    p
}

fn net(n: &Node) -> Net {
    let c = n.params().chain();
    Net { chain: c.chain_id, protocol: c.protocol_version, tag: c.validation_tag }
}

fn dir(tag: &str) -> PathBuf {
    let base = if std::path::Path::new("/dev/shm").is_dir() { PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
    let d = base.join(format!("z0node-staking-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn open_node(d: &PathBuf) -> Node {
    let p = params();
    let rewards = Box::new(MintRewards { chain: p.chain().chain_id, protocol: p.chain().protocol_version });
    Node::open_test_fixture(d, p.clone(), p.chain(), rewards).unwrap().0
}

fn seal_for(t: &TemplateInfo) -> Seal {
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script.clone();
    Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }))
}

/// Mine one block (pool stake transactions included) with `coins` as its reward notes.
/// Blocks are 600 s apart so the SHA256d target stays at the easiest value.
fn mine(node: &Mutex<Node>, coins: &[&Coin]) -> TemplateInfo {
    let mut n = node.lock().unwrap();
    let time = T0 + 600 * (n.height() + 1);
    let c = net(&n);
    let outs = coins.iter().map(|x| x.commitment(c.chain, c.protocol)).collect();
    let opens = coins.iter().map(|x| x.opening.to_bytes()).collect();
    let t = n.template_with_rewards(ProofFamily::Sha256dAuxPow, outs, opens, time).unwrap();
    let seal = seal_for(&t);
    assert_eq!(n.submit(&t.header.to_bytes(), &seal.to_bytes(), &t.body_bytes(), time).unwrap(), Submitted::Extended);
    t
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

fn submit(node: &Mutex<Node>, method: &str, tx: &StakeTx) -> Result<Value, String> {
    let mut p = json!({"statement_hex": hex::encode(&tx.statement), "proof_hex": hex::encode(&tx.proof)});
    if method == "submitbond" || method == "submitexit" {
        p["reference_height"] = json!(tx.reference_height);
    }
    call(node, method, p)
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

fn exit(node: &Mutex<Node>, bond: &Bond) -> StakeTx {
    let n = node.lock().unwrap();
    let c = net(&n);
    let l = n.chain().ledger();
    let r = n.height();
    let a = l.branch_final_height(r).min(r);
    let (leaf_index, siblings) = note_path(&n, &bond.commitment(&c), a);
    let context = l.bond_exit_context(l.note_root_at(a).unwrap(), r).unwrap();
    bond_exit(&c, bond, leaf_index, siblings, &context, FEE).0
}

/// The attestation context from `getstakinginfo` (as a staker would read it).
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

fn attest_tx(node: &Mutex<Node>, bond: &Bond, ctx: &TransportAttestationContext, fresh: u8) -> (StakeTx, z0_stake::AttestationStatement) {
    let n = node.lock().unwrap();
    let c = net(&n);
    let (leaf_index, siblings) = note_path(&n, &bond.commitment(&c), ctx.epoch * L);
    attest(&c, bond, leaf_index, siblings, ctx, fresh)
}

#[test]
fn staking_end_to_end_on_z0d() {
    let d = dir("e2e");
    let node = Mutex::new(open_node(&d));
    let c = net(&node.lock().unwrap());
    let (ca, cb) = (Coin::new(c.chain, 0x20, D1000 + FEE), Coin::new(c.chain, 0x21, D1000 + FEE));
    let a = Bond { seed: 0x40, denomination: D1000, creation_epoch: 7, term: 30 };
    let b = Bond { seed: 0x50, denomination: D1000, creation_epoch: 7, term: 30 };
    assert_eq!(call(&node, "getstakinginfo", json!({})).unwrap()["enabled"], json!(true));

    // 1. Create two bonds once the minted coins are mature (reward origin at height 1).
    mine(&node, &[&ca, &cb]);
    mine_to(&node, 10_080);
    let r = submit(&node, "submitbond", &create(&node, &a, &ca)).unwrap();
    assert_eq!(r["kind"], json!("bond_create"));
    submit(&node, "submitbond", &create(&node, &b, &cb)).unwrap();
    assert!(submit(&node, "submitbond", &create(&node, &a, &ca)).unwrap_err().contains("conflicts"));
    assert_eq!(mine(&node, &[]).stake.len(), 2);
    let bond = call(&node, "getbond", json!({"commitment": hex::encode(a.commitment(&c))})).unwrap();
    assert_eq!((bond["activation_epoch"].as_u64(), bond["unlock_epoch"].as_u64(), bond["status"].as_str()), (Some(9), Some(39), Some("pending")));

    // 2. Mine past activation; the window of epoch 9 opens at 9*1440 + 60.
    mine_to(&node, 9 * L + 58);
    assert_eq!(call(&node, "getstakinginfo", json!({})).unwrap()["attestation_context"], Value::Null);
    mine(&node, &[]);
    let info = call(&node, "getstakinginfo", json!({})).unwrap();
    assert_eq!(info["eligible_weight"], json!(2 * D1000));
    let ctx9 = rpc_context(&node);
    assert_eq!(ctx9.epoch, 9);

    // 3. Attest and claim in epoch 9 (paid from B_8).
    let (ta, sa) = attest_tx(&node, &a, &ctx9, 0x80);
    let r = submit(&node, "submitattestation", &ta).unwrap();
    let claim = r["claim_amount"].as_u64().unwrap();
    assert_eq!(u128::from(claim), u128::from(ctx9.reward_budget.atomic()) * u128::from(D1000) / u128::from(2 * D1000));
    let issued = node.lock().unwrap().chain().ledger().total_issued();
    let t = mine(&node, &[]);
    assert_eq!(t.stake.len(), 1);
    let claim_height = t.height;
    assert_eq!(node.lock().unwrap().chain().ledger().total_issued(), issued + claim);
    let getinfo = call(&node, "getinfo", json!({})).unwrap();
    assert_eq!(getinfo["staking"]["tallies"][0], json!({"epoch": 9, "count": 1, "weight": D1000}));
    let info = call(&node, "getstakinginfo", json!({})).unwrap();
    assert_eq!(info["tallies"][0], json!({"epoch": 9, "count": 1, "weight": D1000, "eligible_weight": 2 * D1000}));
    assert_eq!(info["epoch_blocks"], json!(L));
    let block = call(&node, "getblockinfo", json!({"height": claim_height})).unwrap();
    assert_eq!(block["stake"][0]["kind"], json!("attestation"));
    assert_eq!(block["stake"][0]["proof_suite"], json!(z0_ledger::DEFAULT_STAKE_PROOF_SUITE));

    // 4. The claim note is a reward-class note: it matures 10080 blocks after its block.
    let origin = call(&node, "getoriginpath", json!({"commitment": hex::encode(claim_commitment(&sa))})).unwrap();
    assert_eq!((origin["kind"].as_str(), origin["height"].as_u64()), (Some("reward"), Some(claim_height)));
    assert_eq!(unverified_reward_blocks_remaining(claim_height + 10_078, claim_height), Ok(1));
    assert_eq!(unverified_reward_blocks_remaining(claim_height + 10_079, claim_height), Ok(0));

    // 5. A double attestation is refused (pool and block).
    let (twice, _) = attest_tx(&node, &a, &ctx9, 0x84);
    assert!(submit(&node, "submitattestation", &twice).unwrap_err().contains("VoteNullifierUsed"));

    // 6. B attests, then equivocates on a fork checkpoint; the evidence slashes it.
    let (tb, _) = attest_tx(&node, &b, &ctx9, 0x88);
    submit(&node, "submitattestation", &tb).unwrap();
    mine(&node, &[]);
    let mut fork = ctx9.clone();
    fork.checkpoint_id = [0xEE; 64];
    let (tb_fork, _) = attest_tx(&node, &b, &fork, 0x8C);
    assert!(submit(&node, "submitattestation", &tb_fork).unwrap_err().contains("WrongCheckpoint"));
    let r = call(
        &node,
        "submitevidence",
        json!({
            "first_statement_hex": hex::encode(&tb.statement), "first_proof_hex": hex::encode(&tb.proof),
            "second_statement_hex": hex::encode(&tb_fork.statement), "second_proof_hex": hex::encode(&tb_fork.proof),
        }),
    )
    .unwrap();
    assert_eq!(r["kind"], json!("evidence"));
    mine(&node, &[]);
    {
        let n = node.lock().unwrap();
        let l = n.chain().ledger();
        assert!(l.is_slashed(&b.exit_tag(&c)));
        assert_eq!((l.eligible_weight(9), l.eligible_weight(10)), (2 * D1000, D1000));
    }
    let e9 = call(&node, "getepochinfo", json!({"epoch": 9})).unwrap();
    assert_eq!((e9["eligible_weight"].clone(), e9["tally"]["weight"].clone()), (json!(2 * D1000), json!(2 * D1000)));
    assert_eq!((e9["first_height"].clone(), e9["participation_ppm"].clone()), (json!(9 * L), json!(1_000_000)));
    assert_eq!(call(&node, "getepochinfo", json!({"epoch": 10})).unwrap()["eligible_weight"], json!(D1000));

    // 7. Unclaimed budget expires: nobody attests in epoch 10, so B_9 is never issued.
    mine_to(&node, 11 * L - 1);
    let issued = node.lock().unwrap().chain().ledger().total_issued();
    let open: Vec<u64> = call(&node, "getstakinginfo", json!({})).unwrap()["open_epochs"].as_array().unwrap().iter().map(|e| e["epoch"].as_u64().unwrap()).collect();
    assert_eq!(open, vec![9, 10]);
    mine(&node, &[]);
    let info = call(&node, "getstakinginfo", json!({})).unwrap();
    let open: Vec<u64> = info["open_epochs"].as_array().unwrap().iter().map(|e| e["epoch"].as_u64().unwrap()).collect();
    assert_eq!(open, vec![10, 11]);
    assert_eq!(info["total_issued"].as_u64(), Some(issued), "B_9 expired unissued");

    // 8. Exits: A at unlock + 7 = epoch 46; B is forfeited forever.
    mine_to(&node, 46 * L - 1);
    let bond = call(&node, "getbond", json!({"commitment": hex::encode(a.commitment(&c))})).unwrap();
    assert_eq!(bond["status"], json!("exitable"));
    assert!(submit(&node, "submitexit", &exit(&node, &b)).unwrap_err().contains("ExitTagSlashed"));
    submit(&node, "submitexit", &exit(&node, &a)).unwrap();
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    assert!(submit(&node, "submitexit", &exit(&node, &a)).unwrap_err().contains("NullifierSpent"));

    // 9. Restart: full replay reproduces every piece of staking state.
    let (digest, tally, slashes) = {
        let n = node.lock().unwrap();
        let l = n.chain().ledger();
        (l.state_digest(), l.tallies(), l.slashes().to_vec())
    };
    drop(node);
    let n = open_node(&d);
    let l = n.chain().ledger();
    assert_eq!((l.state_digest(), l.tallies(), l.slashes().to_vec()), (digest, tally, slashes));
    assert_eq!(l.bonds().len(), 2);
    drop(n);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn stake_rpcs_refuse_without_the_dev_opt_in() {
    let d = dir("off");
    let mut p = params();
    p.dev_stake_native = false;
    let node = Mutex::new(Node::open_with(&d, p).unwrap().0);
    assert_eq!(call(&node, "getstakinginfo", json!({})).unwrap()["enabled"], json!(false));
    let e = call(&node, "submitattestation", json!({"statement_hex": "00", "proof_hex": ""})).unwrap_err();
    assert!(e.contains("not enabled"), "{e}");
    drop(node);
    let _ = std::fs::remove_dir_all(&d);
    // A non-dev network refuses to start with the dev-native verifier.
    let d = dir("prod");
    let mut p = params();
    p.network = "z0-main".into();
    assert!(Node::open_with(&d, p).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

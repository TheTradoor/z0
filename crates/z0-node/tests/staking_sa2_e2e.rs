//! Stake proof suite 2 (`SA2-V1`, stake-air) end to end on z0d (features `stake-air` and
//! `test-hooks`): a unproven chain whose ONLY stake verifier is suite 2 (no dev-native, no OpenVM
//! pins). One bond is created, attests + claims, registers an hourly session key (finality S2a),
//! votes and finalizes a checkpoint, and exits at unlock + 7. Every stake transaction carries a
//! stake-air proof made by the wallet's sa2 backend (`z0_wallet::sa2_prover`, running the
//! `sa2-prover` process over the private transport) and is submitted with `proof_suite = 2`;
//! z0d verifies it against the key manifest pinned in network.json `stake_suites` (mempool
//! admission and block connection; the restart replay reproduces the state). Unproven transports, wrong suites and a
//! registration proof offered for another period are refused.
//!
//! Ignored by default (it needs the prover build and the key package):
//!   Z0_SA2_PROVER=<stake-air>/target/release/sa2-prover
//!   Z0_SA2_KEYS=/path/to/dev-suites/sa2-v1          (manifest.txt + vk_*.bin)
//!   Z0_SA2_CACHE=<dir for proving keys>                   (optional; default under the test dir)
//!   cargo test --release -p z0-node --features stake-air,test-hooks --test staking_sa2_e2e -- --include-ignored --nocapture
//!
//! The same file with the zero-knowledge suite (kind `sa2-pqzk`; the pqzk `sa2-prover` from
//! stake-air/pqzk and a dev-parameter `sa2-pqzk` key package):
//!   cargo test --release -p z0-node --features pqzk,test-hooks --test staking_sa2_pqzk_e2e -- --include-ignored --nocapture
//! `Z0_SA2_KIND` picks the kind when both features are on (default: `sa2-v1` with `stake-air`).
//! Five CPU proofs of ~15-40 s (plus one keygen per program on first use) and ~66k fake-PoW
//! blocks. Peak memory is one proof (~3.5 GB, in the prover process).

#[path = "../../z0-ledger/tests/stake_fixtures/mod.rs"]
mod stake_fixtures;

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;
use std::time::Instant;

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use stake_fixtures::*;
use z0_ledger::finality::{VoteLink, VoteSigner};
use z0_ledger::StakeTx;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::node::TemplateInfo;
use z0_node::params::FinalityPins;
use z0_node::stake_suites::StakeSuitePins;
use z0_node::{rpc, NetworkParams, Node};
use z0_relation::Digest64;
use z0_stake::{session_key_duty_id, TransportAttestationContext};
use z0_wallet::sa2_prover::{check_stake_suite, prove_sa2, Sa2Config};
use zeroize::Zeroizing;

const T0: u64 = 1_900_000_000;
const L: u64 = 1440;
/// Finality activation (epoch 10); key period P0 = A / 60, checkpoint slot ROOT = A / 10.
const A: u64 = 10 * L;
const P0: u64 = A / 60;
const ROOT: u64 = A / 10;
const SUITE: u16 = 2;

fn var(name: &str) -> PathBuf {
    PathBuf::from(std::env::var(name).unwrap_or_else(|_| panic!("set {name} (see the module docs)")))
}

fn keys_dir() -> PathBuf {
    var("Z0_SA2_KEYS")
}

fn manifest_pin() -> String {
    let m = std::fs::read(keys_dir().join("manifest.txt")).expect("manifest.txt in Z0_SA2_KEYS");
    Sha3_512::digest(&m).iter().map(|b| format!("{b:02x}")).collect()
}

/// The suite kind under test: `Z0_SA2_KIND`, else `sa2-v1` with the `stake-air` feature and
/// `sa2-pqzk` without it; and its parameter set.
fn kind() -> (String, String) {
    let k = std::env::var("Z0_SA2_KIND").unwrap_or_else(|_| if cfg!(feature = "stake-air") { "sa2-v1" } else { "sa2-pqzk" }.into());
    let params = z0_node::stake_suites::stake_kind_params_id(&k).unwrap_or_else(|| panic!("Z0_SA2_KIND {k}: not a stake kind"));
    (k, params.into())
}

fn suite_pins() -> StakeSuitePins {
    let (kind, params_id) = kind();
    StakeSuitePins {
        suite: SUITE,
        name: kind.to_ascii_uppercase(),
        kind,
        protocol_version: None,
        activation_height: 0,
        sunset_height: None,
        keys: keys_dir().display().to_string(),
        manifest_sha3_512: manifest_pin(),
        params_id,
    }
}

fn params() -> NetworkParams {
    let mut p = NetworkParams::dev(T0);
    p.sha256d_target_bits = 255;
    p.stake_suites = vec![suite_pins()];
    p.finality = Some(FinalityPins::dev(A));
    p
}

fn net(n: &Node) -> Net {
    let c = n.params().chain();
    Net { chain: c.chain_id, protocol: c.protocol_version, tag: c.validation_tag }
}

fn dir(tag: &str) -> PathBuf {
    let base = if Path::new("/dev/shm").is_dir() { PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
    let d = base.join(format!("z0node-staking-sa2-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn open_node(d: &Path) -> Node {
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

/// The node as the wallet's `NodeRpc` (for `check_stake_suite`).
struct Rpc<'a>(&'a Mutex<Node>);
impl z0_wallet::NodeRpc for Rpc<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, z0_wallet::WalletError> {
        call(self.0, method, params).map_err(z0_wallet::WalletError::Node)
    }
}

fn submit(node: &Mutex<Node>, method: &str, tx: &StakeTx) -> Result<Value, String> {
    let mut p = json!({"statement_hex": hex::encode(&tx.statement), "proof_hex": hex::encode(&tx.proof)});
    if method == "submitbond" || method == "submitexit" {
        p["reference_height"] = json!(tx.reference_height);
    }
    if tx.proof_suite != 1 {
        p["proof_suite"] = json!(tx.proof_suite);
    }
    call(node, method, p)
}

fn refused(r: Result<Value, String>, what: &str) -> String {
    let e = r.expect_err(what);
    eprintln!("{what}: refused: {e}");
    e
}

fn note_path(n: &Node, c: &Digest64, anchor_height: u64) -> (u64, Vec<Digest64>) {
    let p = n.leaves().unwrap().note_path(n.chain().ledger(), c, anchor_height).unwrap();
    (p.leaf_index, p.siblings)
}

fn sa2(work: &Path) -> Sa2Config {
    Sa2Config {
        exe: var("Z0_SA2_PROVER"),
        suite: SUITE,
        keys: keys_dir(),
        manifest_sha3_512: manifest_pin(),
        cache: std::env::var("Z0_SA2_CACHE").map(PathBuf::from).unwrap_or_else(|_| work.join("pk-cache")),
        nice: Some(10),
        work_dir: Some(work.to_path_buf()),
    }
}

/// Replace the transport in `tx.proof` by a stake-air proof (the wallet's sa2 backend).
fn prove(cfg: &Sa2Config, tx: &StakeTx, duty: Option<&[u8; 32]>, what: &str) -> StakeTx {
    let started = Instant::now();
    let proof = prove_sa2(cfg, &tx.proof, duty, &mut |_| {}, &AtomicBool::new(false)).unwrap_or_else(|e| panic!("{what}: {e}"));
    eprintln!("{what}: proved in {:.1} s, {} bytes", started.elapsed().as_secs_f64(), proof.len());
    StakeTx { proof, proof_suite: SUITE, ..tx.clone() }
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

const FRESH: u8 = 0x80;

#[test]
#[ignore = "stake-air CPU proofs and ~66k blocks (see module docs)"]
fn bond_attest_register_vote_exit_with_sa2_proofs() {
    let d = dir("e2e");
    std::fs::create_dir_all(&d).unwrap();
    let work = dir("work");
    std::fs::create_dir_all(&work).unwrap();
    let cfg = sa2(&work);
    let node = Mutex::new(open_node(&d));
    let c = net(&node.lock().unwrap());
    let info = call(&node, "getstakinginfo", json!({})).unwrap();
    assert_eq!(info["enabled"], json!(true), "suite 2 alone enables staking");
    let suites = call(&node, "getstakesuites", json!({})).unwrap();
    assert_eq!((suites["suites"][0]["suite"].as_u64(), suites["suites"][0]["active_next"].as_bool()), (Some(SUITE as u64), Some(true)));
    // the wallet's pre-proving check: same kind, manifest and parameter set, active
    check_stake_suite(&cfg, &mut Rpc(&node)).unwrap();

    let coin = Coin::new(c.chain, 0x20, D1000 + FEE);
    let a = Bond { seed: 0x40, denomination: D1000, creation_epoch: 7, term: 30 };

    // 1. Bond creation (create1 program).
    mine(&node, &[&coin]);
    mine_to(&node, 10_080);
    let unproven = create(&node, &a, &coin);
    refused(submit(&node, "submitbond", &StakeTx { proof_suite: SUITE, ..unproven.clone() }), "unproven transport as suite 2");
    let created = prove(&cfg, &unproven, None, "bond create");
    // suite 1 has no verifier on this chain; suite 9 does not exist
    refused(submit(&node, "submitbond", &StakeTx { proof_suite: 1, ..created.clone() }), "sa2 proof as suite 1");
    assert!(refused(submit(&node, "submitbond", &StakeTx { proof_suite: 9, ..created.clone() }), "suite 9").contains("UnknownProofSuite"));
    refused(submit(&node, "submitbond", &StakeTx { reference_height: created.reference_height - 1, ..created.clone() }), "other reference height");
    let r = submit(&node, "submitbond", &created).unwrap();
    assert_eq!(r["kind"], json!("bond_create"));
    let m = mine(&node, &[]);
    assert_eq!((m.stake.len(), m.stake[0].proof_suite), (1, SUITE), "the block carries the suite-2 transaction");
    let bond = call(&node, "getbond", json!({"commitment": hex::encode(a.commitment(&c))})).unwrap();
    assert_eq!((bond["activation_epoch"].as_u64(), bond["unlock_epoch"].as_u64()), (Some(9), Some(39)));

    // 2. Checkpoint attestation + claim in epoch 9 (attest program, checkpoint duty).
    mine_to(&node, 9 * L + 59);
    let ctx9 = rpc_context(&node);
    assert_eq!(ctx9.epoch, 9);
    let unproven = {
        let n = node.lock().unwrap();
        let (leaf_index, siblings) = note_path(&n, &a.commitment(&c), ctx9.epoch * L);
        attest(&c, &a, leaf_index, siblings, &ctx9, FRESH).0
    };
    let att = prove(&cfg, &unproven, None, "attestation + claim");
    let mut bad = att.clone();
    let at = bad.proof.len() / 2;
    bad.proof[at] ^= 1;
    refused(submit(&node, "submitattestation", &bad), "flipped proof byte");
    refused(submit(&node, "submitattestation", &StakeTx { proof: created.proof.clone(), ..att.clone() }), "bond proof as attestation");
    let issued = node.lock().unwrap().chain().ledger().total_issued();
    let r = submit(&node, "submitattestation", &att).unwrap();
    let claim = r["claim_amount"].as_u64().unwrap();
    assert!(claim > 0);
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    assert_eq!(node.lock().unwrap().chain().ledger().total_issued(), issued + claim);

    // 3. Session-key registration for key period P0 (attest program, duty session_key_duty_id(P0)).
    mine_to(&node, A - 101);
    let ctx = rpc_context(&node);
    let (unproven, unproven_next) = {
        let n = node.lock().unwrap();
        let (leaf_index, siblings) = note_path(&n, &a.commitment(&c), ctx.epoch * L);
        (register(&c, &a, leaf_index, siblings.clone(), &ctx, FRESH, P0).0, register(&c, &a, leaf_index, siblings, &ctx, FRESH, P0 + 1).0)
    };
    let duty = session_key_duty_id(P0);
    let reg = prove(&cfg, &unproven, Some(&duty), "session-key registration");
    // a registration proven as the checkpoint duty is refused by the prover itself (statement
    // duty differs), and the P0 proof does not verify for P0 + 1's statement
    assert!(prove_sa2(&cfg, &unproven.proof, None, &mut |_| {}, &AtomicBool::new(false)).unwrap_err().to_string().contains("wrong duty"));
    refused(submit(&node, "submitattestation", &StakeTx { proof: reg.proof.clone(), proof_suite: SUITE, ..unproven_next.clone() }), "P0 proof for the P0 + 1 statement");
    submit(&node, "submitattestation", &reg).unwrap();
    let m = mine(&node, &[]);
    assert_eq!(m.stake.len(), 1);
    let keys = call(&node, "getvotekeys", json!({"period": P0})).unwrap();
    assert_eq!(keys["keys"].as_array().unwrap().len(), 1, "the session key is registered");

    // 4. Vote with the session key: the root becomes final (one bond holds all the weight).
    mine_to(&node, A + 10);
    let t = call(&node, "getvotetarget", json!({})).unwrap();
    let link = VoteLink::from_bytes(&hex::decode(t["link_hex"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(link.period, P0);
    let signer = VoteSigner::from_seed(&Zeroizing::new([FRESH; 32]));
    let sig = signer.sign(&c.chain, &link).unwrap();
    call(&node, "submitvote", json!({"link_hex": hex::encode(link.to_bytes()), "key_index": keys["keys"][0]["index"], "signature_hex": hex::encode(sig)})).unwrap();
    mine(&node, &[]);
    let f = call(&node, "getfinality", json!({})).unwrap();
    assert_eq!((f["final_slot"].as_u64(), f["checkpoint_final_height"].as_u64()), (Some(ROOT), Some(A)), "{f}");

    // 5. Exit at unlock + 7 = epoch 46 (exit program).
    mine_to(&node, 46 * L - 1);
    let unproven = exit(&node, &a);
    let ex = prove(&cfg, &unproven, None, "bond exit");
    refused(submit(&node, "submitexit", &StakeTx { proof: created.proof.clone(), ..ex.clone() }), "create proof as exit");
    submit(&node, "submitexit", &ex).unwrap();
    assert_eq!(mine(&node, &[]).stake.len(), 1);
    assert!(refused(submit(&node, "submitexit", &ex), "repeat exit").contains("NullifierSpent"));

    // 6. Restart: the replay rebuilds the state and finality from the stored blocks.
    let digest = node.lock().unwrap().chain().ledger().state_digest();
    let fin = call(&node, "getfinality", json!({})).unwrap();
    drop(node);
    let started = Instant::now();
    let n = open_node(&d);
    eprintln!("replay: {:.1} s", started.elapsed().as_secs_f64());
    assert_eq!(n.chain().ledger().state_digest(), digest);
    let node = Mutex::new(n);
    assert_eq!(call(&node, "getfinality", json!({})).unwrap()["final_slot"], fin["final_slot"]);
    drop(node);
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&work);
}

/// Configuration refusals (no proofs needed; runs by default under the features).
#[test]
fn stake_suites_configuration_is_checked() {
    let k = dir("cfg-keys");
    std::fs::create_dir_all(&k).unwrap();
    std::fs::write(k.join("manifest.txt"), b"attest 00 vk_attest.bin\n").unwrap();
    let pins = |f: &dyn Fn(&mut StakeSuitePins)| {
        let (kind, params_id) = kind();
        let mut s = StakeSuitePins {
            suite: 2,
            name: kind.to_ascii_uppercase(),
            kind,
            protocol_version: None,
            activation_height: 0,
            sunset_height: None,
            keys: k.display().to_string(),
            manifest_sha3_512: "00".repeat(64),
            params_id,
        };
        f(&mut s);
        s
    };
    let open = |s: StakeSuitePins, tag: &str| {
        let mut p = NetworkParams::dev(T0);
        p.stake_suites = vec![s];
        let d = dir(tag);
        let e = Node::open_with(&d, p).err().map(|e| format!("{e:?}"));
        let _ = std::fs::remove_dir_all(&d);
        e.expect("refused")
    };
    assert!(open(pins(&|_| {}), "cfg-a").contains("manifest digest differs"));
    assert!(open(pins(&|s| s.suite = 1), "cfg-b").contains("reserved"));
    assert!(open(pins(&|s| s.kind = "sa9".into()), "cfg-c").contains("unknown kind"));
    assert!(open(pins(&|s| s.params_id = "pq128".into()), "cfg-d").contains("params_id"));
    assert!(open(pins(&|s| s.sunset_height = Some(0)), "cfg-e").contains("sunset_height"));
    let _ = std::fs::remove_dir_all(&k);
}

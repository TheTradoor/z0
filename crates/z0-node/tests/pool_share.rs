//! `getpoolshare` on a dev network with DigiByte, Litecoin and Dogecoin anchors: rows for a QPoW
//! block, a SHA256d block on a DigiByte parent and a Scrypt block on a Litecoin parent with a
//! Dogecoin co-child, the pool filter, and scripts/pool-share.sh on those rows with recorded
//! parent-node answers.
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{json, Value};
use z0_mining::anchor::{AnchorProof, AnchorSection, BlockSeal};
use z0_mining::auxpow::{expected_chain_index, merkle_root, AuxPow, PowHash};
use z0_mining::header::sha256d;
use z0_mining::parents::{push_script_num, ProofFamily};
use z0_mining::registry::DOGE_AUX_CHAIN_ID;
use z0_mining::relay::compact_to_target;
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::anchoring::*;
use z0_node::{rpc, Node};

fn t0() -> u64 {
    static T: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *T.get_or_init(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() - 3000)
}
const REG: u32 = 0x207f_ffff;
const DGB_VERSION: u32 = 0x2000_0202;
const DGB_SCRIPT: [u8; 22] = [0, 20, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D, 0x5D];
const LTC_SCRIPT: [u8; 22] = [0, 20, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C, 0x6C];

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-poolshare-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn grind(h: &mut [u8; 80], pow: PowHash, target: &U320) {
    for n in 0u32.. {
        h[76..80].copy_from_slice(&n.to_le_bytes());
        if U320::from_le_bytes(&pow.hash(h)) <= *target {
            return;
        }
    }
}

fn header80(version: u32, prev: [u8; 32], merkle: [u8; 32], time: u64) -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&version.to_le_bytes());
    h[4..36].copy_from_slice(&prev);
    h[36..68].copy_from_slice(&merkle);
    h[68..72].copy_from_slice(&(time as u32).to_le_bytes());
    h[72..76].copy_from_slice(&REG.to_le_bytes());
    h
}

fn checkpoint(version: u32) -> [u8; 80] {
    header80(version, [0; 32], [2; 32], t0() - 3600)
}

fn display(h: [u8; 32]) -> String {
    let mut d = h;
    d.reverse();
    hex::encode(d)
}

/// DigiByte (SHA256d algo, fixed bits, treasury `DGB_SCRIPT` at 60%), Litecoin (`LTC_SCRIPT`)
/// and Dogecoin (treasury the dev script) with regtest bits; QPoW unanchored.
fn params() -> z0_node::NetworkParams {
    let mut p = z0_node::NetworkParams::dev(t0());
    p.sha256d_target_bits = 250;
    p.scrypt_target_bits = Some(250);
    let mut chains = approved_registry(0);
    for c in &mut chains {
        c.checkpoint.time = t0() - 3600;
        c.checkpoint.bits = format!("{REG:08x}");
        c.checkpoint.chainwork = "100".into();
        c.floor_bits = format!("{REG:08x}");
        c.checkpoint.next_difficulty = Some("020000".into());
        c.checkpoint.hash = display(sha256d(&checkpoint(0)));
    }
    for i in [0, 1, 3] {
        chains[i].difficulty = DifficultyPins::Fixed { bits: format!("{REG:08x}") };
    }
    chains[3].checkpoint.height = 7000;
    chains[3].treasury = TreasuryPins {
        address: None,
        address_kind: None,
        script_hex: Some(hex::encode(LTC_SCRIPT)),
        share_ppm: 1_000_000,
        reduced: None,
        subsidy: Some(SubsidyPins { initial: 0, halving_interval: 0, tail: 100 }),
    };
    chains[0].checkpoint.hash = display(sha256d(&checkpoint(DGB_VERSION)));
    chains[0].checkpoint.height = 9000;
    chains[0].treasury = TreasuryPins {
        address: None,
        address_kind: None,
        script_hex: Some(hex::encode(DGB_SCRIPT)),
        share_ppm: 600_000,
        reduced: None,
        subsidy: Some(SubsidyPins { initial: 0, halving_interval: 0, tail: 100 }),
    };
    chains[1].checkpoint.hash = display(sha256d(&checkpoint(0x0062_0004)));
    chains[1].checkpoint.height = 5000;
    chains[1].treasury = TreasuryPins {
        address: None,
        address_kind: None,
        script_hex: Some(hex::encode(TreasuryParams::dev().sha256d_script)),
        share_ppm: 1_000_000,
        reduced: None,
        subsidy: Some(SubsidyPins { initial: 0, halving_interval: 0, tail: 100 }),
    };
    p.anchoring = Some(AnchoringPins { required_from: 2, dev_qpow_unanchored: true, chains });
    p
}

fn coinbase(height: u64, mm: Option<([u8; 32], u32, u32)>, outputs: &[(u64, &[u8])]) -> Vec<u8> {
    let mut script = Vec::new();
    push_script_num(&mut script, height as i64);
    if let Some((root, size, nonce)) = mm {
        script.extend_from_slice(&[0xfa, 0xbe, 0x6d, 0x6d]);
        let mut r = root;
        r.reverse();
        script.extend_from_slice(&r);
        script.extend_from_slice(&size.to_le_bytes());
        script.extend_from_slice(&nonce.to_le_bytes());
    }
    let mut tx = vec![1, 0, 0, 0, 1];
    tx.extend_from_slice(&[0u8; 32]);
    tx.extend_from_slice(&[0xff; 4]);
    tx.push(script.len() as u8);
    tx.extend_from_slice(&script);
    tx.extend_from_slice(&[0xff; 4]);
    tx.push(outputs.len() as u8);
    for (value, spk) in outputs {
        tx.extend_from_slice(&value.to_le_bytes());
        tx.push(spk.len() as u8);
        tx.extend_from_slice(spk);
    }
    tx.extend_from_slice(&[0; 4]);
    tx
}

/// Worked headers of a chain after `prev`; returns them and the new tip.
fn feed(version: u32, mut prev: [u8; 32], pow: PowHash, n: u8) -> (Vec<String>, [u8; 32]) {
    let t = compact_to_target(REG).unwrap();
    let mut out = Vec::new();
    for k in 0..n {
        let mut h = header80(version, prev, [k + 9; 32], t0() - 300 + 60 * u64::from(k));
        grind(&mut h, pow, &t);
        prev = sha256d(&h);
        out.push(hex::encode(h));
    }
    (out, prev)
}

/// A Dogecoin co-child seal under a Litecoin parent on `ltc_prev` paying the LTC treasury 100.
fn cochild_seal(aux: [u8; 32], target: &U320, ltc_prev: [u8; 32], doge_prev: [u8; 32], h: u64, time: u64) -> (Seal, Vec<AnchorProof>, [u8; 80], [u8; 80]) {
    let dev = TreasuryParams::dev().sha256d_script;
    let doge_cb = coinbase(h, None, &[(100, &dev)]);
    let doge_hdr = header80(0x0062_0104, doge_prev, sha256d(&doge_cb), time);
    let doge_hash = sha256d(&doge_hdr);
    let depth = 2;
    let nonce = (0u32..).find(|&n| expected_chain_index(n, 0x7A30, depth) != expected_chain_index(n, DOGE_AUX_CHAIN_ID, depth)).unwrap();
    let (zi, di) = (expected_chain_index(nonce, 0x7A30, depth), expected_chain_index(nonce, DOGE_AUX_CHAIN_ID, depth));
    let mut leaves = [[0u8; 32]; 4];
    leaves[zi as usize] = aux;
    leaves[di as usize] = doge_hash;
    let pair = |a: [u8; 32], b: [u8; 32]| sha256d(&[a, b].concat());
    let upper = [pair(leaves[0], leaves[1]), pair(leaves[2], leaves[3])];
    let branch = |i: u32| vec![leaves[(i ^ 1) as usize], upper[((i >> 1) ^ 1) as usize]];
    let root = merkle_root(aux, &branch(zi), zi);
    let parent_cb = coinbase(7004, Some((root, 4, nonce)), &[(100, &LTC_SCRIPT)]);
    let mut parent = header80(0x2000_0000, ltc_prev, sha256d(&parent_cb), time);
    grind(&mut parent, PowHash::Scrypt, target);
    let seal = Seal::ScryptAuxPow(AuxPow { coinbase_tx: parent_cb, coinbase_branch: vec![], chain_branch: branch(zi), chain_index: zi, parent_header: parent });
    let proof = AnchorProof::CoChild { chain: ID_DOGE, child_header: doge_hdr, chain_index: di, chain_branch: branch(di), child_coinbase: doge_cb, coinbase_branch: vec![] };
    (seal, vec![AnchorProof::Parent { chain: ID_LTC }, proof], parent, doge_hdr)
}

struct Mined {
    qpow_hash: String,
    dgb_hash: String,
    scrypt_parent: String,
    doge_hash: String,
}

fn mine_three(node: &Mutex<Node>) -> Mined {
    let call = |m: &str, p: Value| rpc::handle(node, &json!({"method": m, "params": p}));
    let (dgb_feed, dgb_tip) = feed(DGB_VERSION, sha256d(&checkpoint(DGB_VERSION)), PowHash::Sha256d, 3);
    let (doge_feed, doge_tip) = feed(0x0062_0004, sha256d(&checkpoint(0x0062_0004)), PowHash::Scrypt, 3);
    assert_eq!(call("submitparentheaders", json!({"chain": ID_DGB, "headers_hex": dgb_feed}))["result"]["accepted"], 3);
    assert_eq!(call("submitparentheaders", json!({"chain": ID_DOGE, "headers_hex": doge_feed}))["result"]["accepted"], 3);
    let (ltc_feed, ltc_tip) = feed(0x2000_0000, sha256d(&checkpoint(0)), PowHash::Scrypt, 3);
    assert_eq!(call("submitparentheaders", json!({"chain": ID_LTC, "headers_hex": ltc_feed}))["result"]["accepted"], 3);

    // 1: QPoW by pool A, carrying the relay.
    let time = t0() + 60;
    let t = node.lock().unwrap().template(ProofFamily::QuantusQpow, "poolA", time).unwrap();
    let q = z0_qpow::mine(z0_qpow::test_header(1, TreasuryParams::dev().quantus_rewards_preimage), t.commitment, &t.target_be, 1 << 24).unwrap();
    let qpow_hash = hex::encode(z0_qpow::relay::sealed_hash(&q.header, &q.nonce));
    let section = AnchorSection { relay: t.relay.clone(), anchors: vec![] };
    let bs = BlockSeal { seal: Seal::Qpow(q), anchors: (!section.is_empty()).then_some(section) };
    assert_eq!(node.lock().unwrap().submit(&t.header.to_bytes(), &bs.to_bytes(), &t.body_bytes(), time).unwrap(), Submitted::Extended);

    // 2: SHA256d by pool A on a DigiByte parent paying 60 to the treasury and 40 elsewhere.
    let time = t0() + 120;
    let t = node.lock().unwrap().template_payouts(ProofFamily::Sha256dAuxPow, "poolA", &[], &[], &[(0, ID_DGB)], time).unwrap();
    let cb = coinbase(9004, Some((t.commitment, 1, 0)), &[(60, &DGB_SCRIPT), (40, &[0x51])]);
    let mut parent = header80(DGB_VERSION, dgb_tip, sha256d(&cb), time);
    grind(&mut parent, PowHash::Sha256d, &U320::from_le_bytes(&t.header.target));
    let aux = AuxPow { coinbase_tx: cb, coinbase_branch: vec![], chain_branch: vec![], chain_index: 0, parent_header: parent };
    let bs = BlockSeal { seal: Seal::AuxPow(aux), anchors: Some(AnchorSection { relay: t.relay.clone(), anchors: vec![AnchorProof::Parent { chain: ID_DGB }] }) };
    assert_eq!(node.lock().unwrap().submit(&t.header.to_bytes(), &bs.to_bytes(), &t.body_bytes(), time).unwrap(), Submitted::Extended);

    // 3: Scrypt by pool B on a Litecoin parent with a Dogecoin co-child.
    let time = t0() + 180;
    let t = node.lock().unwrap().template_payouts(ProofFamily::ScryptAuxPow, "poolB", &[], &[], &[(0, ID_LTC), (1, ID_DOGE)], time).unwrap();
    let (seal, anchors, scrypt_parent, doge_hdr) = cochild_seal(t.commitment, &U320::from_le_bytes(&t.header.target), ltc_tip, doge_tip, 5004, time);
    let bs = BlockSeal { seal, anchors: Some(AnchorSection { relay: t.relay.clone(), anchors }) };
    assert_eq!(node.lock().unwrap().submit(&t.header.to_bytes(), &bs.to_bytes(), &t.body_bytes(), time).unwrap(), Submitted::Extended);

    Mined { qpow_hash, dgb_hash: display(sha256d(&parent)), scrypt_parent: display(sha256d(&scrypt_parent)), doge_hash: display(sha256d(&doge_hdr)) }
}

fn address(node: &Mutex<Node>, label: &str) -> String {
    let n = node.lock().unwrap();
    z0_address::encode(&n.payout_capability(label).unwrap(), n.params().chain().chain_id).unwrap()
}

fn short(row: &Value) -> Value {
    json!([row["height"], row["family"], row["pool_address"], row["parent_chain"], row["position"], row["parent_hash"], row["parent_height"], row["treasury_amount"], row["amount_source"]])
}

#[test]
fn rows_for_each_family_and_the_pool_filter() {
    let d = dir("rows");
    let node = Mutex::new(Node::open_with(&d, params()).unwrap().0);
    let m = mine_three(&node);
    let call = |p: Value| {
        let r = rpc::handle(&node, &json!({"method": "getpoolshare", "params": p}));
        r.get("result").cloned().unwrap_or_else(|| panic!("{r}"))
    };
    let (a, b) = (address(&node, "poolA"), address(&node, "poolB"));
    let all = call(json!({"from_height": 1, "to_height": 3}));
    assert_eq!((&all["from_height"], &all["to_height"], &all["tip_height"], &all["next_height"]), (&json!(1), &json!(3), &json!(3), &Value::Null));
    let rows: Vec<Value> = all["rows"].as_array().unwrap().iter().map(short).collect();
    assert_eq!(
        rows,
        vec![
            json!([1, "qpow", a, "QTC", "parent", m.qpow_hash, 1, null, "from parent node"]),
            json!([2, "sha256d", a, "DGB", "parent", m.dgb_hash, 9004, 60, "coinbase"]),
            json!([3, "scrypt", b, "LTC", "parent", m.scrypt_parent, 7004, 100, "coinbase"]),
            json!([3, "scrypt", b, "DOGE", "cochild", m.doge_hash, 5004, 100, "coinbase"]),
        ]
    );
    for row in all["rows"].as_array().unwrap() {
        let h = row["height"].as_u64().unwrap();
        assert_eq!(row["z0_hash"], hex::encode(node.lock().unwrap().chain().ledger().block_at(h).unwrap()));
        assert_eq!(row["time"], t0() + 60 * h);
    }

    // Another pool's blocks are not counted.
    let only_a = call(json!({"from_height": 1, "to_height": 3, "pool": a}));
    assert_eq!(only_a["rows"].as_array().unwrap().iter().map(|r| r["height"].clone()).collect::<Vec<_>>(), [json!(1), json!(2)]);
    let only_b = call(json!({"pool": b}));
    assert_eq!(only_b["rows"].as_array().unwrap().iter().map(|r| r["height"].clone()).collect::<Vec<_>>(), [json!(3), json!(3)]);
    assert!(call(json!({"pool": address(&node, "nobody")}))["rows"].as_array().unwrap().is_empty());
    // Time window and paging.
    let late = call(json!({"from_time": t0() + 100, "to_time": t0() + 150}));
    assert_eq!(late["rows"].as_array().unwrap().len(), 1);
    assert_eq!(late["rows"][0]["height"], 2);
    let none = call(json!({"from_height": 5}));
    assert_eq!((&none["rows"], &none["next_height"]), (&json!([]), &Value::Null));
    let e = rpc::handle(&node, &json!({"method": "getpoolshare", "params": {"pool": "z0dev1nope"}}));
    assert!(e["error"].is_string(), "{e}");

    // docs/POOL-OPERATORS.md lists every row field.
    let doc = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/POOL-OPERATORS.md")).unwrap();
    let section: String = doc.lines().skip_while(|l| !l.contains("getpoolshare")).collect::<Vec<_>>().join("\n");
    for k in all["rows"][0].as_object().unwrap().keys().chain(all.as_object().unwrap().keys()) {
        assert!(section.contains(&format!("`{k}`")), "docs/POOL-OPERATORS.md does not document `{k}`");
    }
    for p in ["from_height", "to_height", "from_time", "to_time", "pool"] {
        assert!(section.contains(&format!("`{p}`")), "parameter `{p}` not documented");
    }
    let _ = std::fs::remove_dir_all(&d);
}

fn have(cmd: &str) -> bool {
    std::process::Command::new(cmd).arg("--version").output().is_ok_and(|o| o.status.success())
}

#[test]
fn the_script_sums_matured_parent_blocks_per_pool() {
    if !have("bash") || !have("python3") {
        eprintln!("bash or python3 missing: skipped");
        return;
    }
    let d = dir("script");
    let node = Mutex::new(Node::open_with(&d, params()).unwrap().0);
    let m = mine_three(&node);
    let rows = rpc::handle(&node, &json!({"method": "getpoolshare", "params": {}}))["result"].clone();
    // A fourth row for pool A: a DigiByte parent the DigiByte node does not know.
    let mut rows_v = rows["rows"].as_array().unwrap().clone();
    let mut orphan = rows_v[1].clone();
    orphan["parent_hash"] = json!("ee".repeat(32));
    orphan["treasury_amount"] = json!(5000);
    rows_v.push(orphan);
    let file = d.join("rows.json");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(&file, serde_json::to_string(&json!({"rows": rows_v})).unwrap()).unwrap();
    // Recorded answers: DGB parent matured, DOGE co-child too young, QTC finalized with a
    // reward of 2,000,000,000,000 from the amount hook.
    let replies = d.join("replies");
    std::fs::create_dir_all(&replies).unwrap();
    let put = |name: String, v: Value| std::fs::write(replies.join(name), v.to_string()).unwrap();
    put(format!("DGB-getblockheader-{}.json", m.dgb_hash), json!({"result": {"confirmations": 150, "height": 9004}, "error": null}));
    put(format!("DGB-getblockheader-{}.json", "ee".repeat(32)), json!({"result": null, "error": {"code": -5, "message": "Block not found"}}));
    put(format!("DOGE-getblockheader-{}.json", m.doge_hash), json!({"result": {"confirmations": 12, "height": 5004}, "error": null}));
    put(format!("LTC-getblockheader-{}.json", m.scrypt_parent), json!({"result": {"confirmations": 101, "height": 7004}, "error": null}));
    put("QTC-chain_getBlockHash-1.json".into(), json!({"result": format!("0x{}", m.qpow_hash)}));
    put("QTC-chain_getFinalizedHead.json".into(), json!({"result": "0xff"}));
    put("QTC-chain_getHeader-0xff.json".into(), json!({"result": {"number": "0x20"}}));
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/pool-share.sh");
    let out = std::process::Command::new("bash")
        .arg(&script)
        .args(["--rows", file.to_str().unwrap(), "--replies", replies.to_str().unwrap(), "--json", "--bps", "500"])
        .env("QTC_AMOUNT_CMD", "echo 2000000000000 #")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}\n{}", String::from_utf8_lossy(&out.stderr));
    let report: Value = serde_json::from_str(&text).unwrap();
    let (a, b) = (address(&node, "poolA"), address(&node, "poolB"));
    let status: Vec<Value> = report["rows"].as_array().unwrap().iter().map(|r| json!([r["height"], r["parent_chain"], r["status"]])).collect();
    assert_eq!(
        status,
        [json!([1, "QTC", "matured"]), json!([2, "DGB", "matured"]), json!([3, "LTC", "matured"]), json!([3, "DOGE", "waiting"]), json!([2, "DGB", "orphaned"])]
    );
    let totals = &report["pools"];
    assert_eq!(totals[&a]["DGB"], json!({"blocks": 1, "treasury": 60, "share": 3}));
    assert_eq!(totals[&a]["QTC"], json!({"blocks": 1, "treasury": 2_000_000_000_000u64, "share": 100_000_000_000u64}));
    assert_eq!(totals[&b]["LTC"], json!({"blocks": 1, "treasury": 100, "share": 5}));
    assert!(totals[&b].get("DOGE").is_none(), "{report}");
    assert_eq!(report["share_bps"], 500);
    // The status file for the explorer: one entry per parent block. A second run asks again
    // only the parent blocks not matured yet.
    let status_file = d.join("status.json");
    let run = |amount_cmd: &str| {
        let out = std::process::Command::new("bash")
            .arg(&script)
            .args(["--rows", file.to_str().unwrap(), "--replies", replies.to_str().unwrap(), "--status-out", status_file.to_str().unwrap()])
            .env("QTC_AMOUNT_CMD", amount_cmd)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_str::<Value>(&std::fs::read_to_string(&status_file).unwrap()).unwrap()
    };
    let s = run("echo 2000000000000 #");
    let p = &s["parents"];
    assert_eq!(p.as_object().unwrap().len(), 5, "{s}");
    assert_eq!(p[&m.scrypt_parent], json!({"chain": "LTC", "status": "matured", "confirmations": 101, "maturity": 100, "amount": 100}));
    assert_eq!(p[&m.dgb_hash], json!({"chain": "DGB", "status": "matured", "confirmations": 150, "maturity": 100, "amount": 60}));
    assert_eq!(p[&m.doge_hash], json!({"chain": "DOGE", "status": "waiting", "confirmations": 12, "maturity": 240, "amount": 100}));
    assert_eq!(p[&m.qpow_hash], json!({"chain": "QTC", "status": "matured", "finalized": true, "amount": 2_000_000_000_000u64}));
    assert_eq!(p["ee".repeat(32)]["status"], "orphaned");
    assert!(s["updated"].as_u64().unwrap() > 0 && s["share_bps"] == 0);
    std::fs::remove_file(replies.join(format!("DGB-getblockheader-{}.json", m.dgb_hash))).unwrap();
    put(format!("DOGE-getblockheader-{}.json", m.doge_hash), json!({"result": {"confirmations": 240, "height": 5004}, "error": null}));
    let s = run("false");
    assert_eq!(s["parents"][&m.dgb_hash]["status"], "matured", "kept from the earlier file");
    assert_eq!(s["parents"][&m.qpow_hash]["amount"], 2_000_000_000_000u64, "not asked again");
    assert_eq!(s["parents"][&m.doge_hash]["status"], "matured");
    put(format!("DGB-getblockheader-{}.json", m.dgb_hash), json!({"result": {"confirmations": 150, "height": 9004}, "error": null}));
    // 1 per mille instead of 5%, rounded down per pool and chain.
    let out = std::process::Command::new("bash")
        .arg(&script)
        .args(["--rows", file.to_str().unwrap(), "--replies", replies.to_str().unwrap(), "--json", "--bps", "10"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["pools"][&a]["DGB"]["share"], 0);
    assert_eq!(report["pools"][&a]["QTC"], json!({"blocks": 1, "treasury": 0, "share": 0, "pending_amount": 1}));
    let _ = std::fs::remove_dir_all(&d);
}

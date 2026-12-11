//! The operator's stall report (`getstallreport`, `z0d status`) and the header feed on real
//! Dogecoin bytes.
#[path = "../../z0-mining/tests/parent_fixtures/mod.rs"]
mod parent_fixtures;

use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::{json, Value};
use z0_mining::anchor::{AnchorSection, BlockSeal};
use z0_mining::auxpow::PowHash;
use z0_mining::header::sha256d;
use z0_mining::parents::ProofFamily;
use z0_mining::registry::HeaderFormat;
use z0_mining::relay::{canonical_header, compact_to_target};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, Submitted, U320};
use z0_node::anchoring::*;
use z0_node::{rpc, stall, Node};

fn t0() -> u64 {
    static T: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *T.get_or_init(|| rpc::now() - 3000)
}
const REG: u32 = 0x207f_ffff;

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-stall-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn display(h: [u8; 32]) -> String {
    let mut d = h;
    d.reverse();
    hex::encode(d)
}

fn header80(version: u32, prev: [u8; 32], merkle: [u8; 32], time: u64) -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&version.to_le_bytes());
    h[4..36].copy_from_slice(&prev);
    h[36..68].copy_from_slice(&merkle);
    h[68..72].copy_from_slice(&(time as u32).to_le_bytes());
    h[72..76].copy_from_slice(&REG.to_le_bytes());
    let t = compact_to_target(REG).unwrap();
    for n in 0u32.. {
        h[76..80].copy_from_slice(&n.to_le_bytes());
        if U320::from_le_bytes(&PowHash::Scrypt.hash(&h)) <= t {
            break;
        }
    }
    h
}

fn doge_checkpoint() -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&0x0062_0004u32.to_le_bytes());
    h[36..68].copy_from_slice(&[2; 32]);
    h
}

/// Dev network with the approved registry on regtest-style checkpoints.
fn params() -> z0_node::NetworkParams {
    let mut p = z0_node::NetworkParams::dev(t0());
    let mut chains = approved_registry(0);
    for c in &mut chains {
        c.checkpoint.hash = display(sha256d(&doge_checkpoint()));
        c.checkpoint.time = t0() - 3600;
        c.checkpoint.bits = format!("{REG:08x}");
        c.checkpoint.chainwork = "100".into();
        c.floor_bits = format!("{REG:08x}");
        c.checkpoint.next_difficulty = Some("020000".into());
    }
    chains[1].checkpoint.height = 5000;
    chains[1].difficulty = DifficultyPins::Fixed { bits: format!("{REG:08x}") };
    p.anchoring = Some(AnchoringPins { required_from: u64::MAX, dev_qpow_unanchored: true, chains });
    p
}

fn call(node: &Mutex<Node>, m: &str, p: Value) -> Value {
    rpc::handle(node, &json!({"method": m, "params": p}))["result"].clone()
}

/// Mine and submit one QPoW block at `time`; it carries whatever the template relays.
fn mine_qpow(node: &Mutex<Node>, time: u64) -> Submitted {
    let t = node.lock().unwrap().template(ProofFamily::QuantusQpow, "test", time).unwrap();
    let q = z0_qpow::mine(z0_qpow::test_header(1, TreasuryParams::dev().quantus_rewards_preimage), t.commitment, &t.target_be, 1 << 24).unwrap();
    let section = AnchorSection { relay: t.relay.clone(), anchors: vec![] };
    let bs = BlockSeal { seal: Seal::Qpow(q), anchors: (!section.is_empty()).then_some(section) };
    node.lock().unwrap().submit(&t.header.to_bytes(), &bs.to_bytes(), &t.body_bytes(), time).unwrap()
}

fn reasons(r: &Value) -> Vec<String> {
    r["reasons"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
}

#[test]
fn the_report_names_the_lane_the_anchor_and_the_last_refusals() {
    let (node, _) = Node::open_with(&dir("report"), params()).unwrap();
    let node = Mutex::new(node);
    let now = t0() + 100;

    // Nothing mined, nothing fed.
    let r = stall::report(&node.lock().unwrap(), Some((0, 0)), now);
    assert_eq!(r["stalled"], true);
    assert_eq!(r["lanes"].as_array().unwrap().len(), 3);
    assert_eq!(r["lanes"][2]["family"], "scrypt");
    assert_eq!(r["lanes"][2]["age"], Value::Null);
    assert_eq!(r["anchors"][1]["ticker"], "DOGE");
    assert_eq!(r["anchors"][1]["tip_height"], Value::Null);
    let why = reasons(&r);
    assert!(why.iter().any(|s| s.starts_with("node: no peers")), "{why:?}");
    assert!(why.iter().any(|s| s.starts_with("scrypt: no block yet")), "{why:?}");
    assert!(why.iter().any(|s| s.starts_with("DOGE: no header relayed yet")), "{why:?}");

    // A header whose parent the node does not have: the feed has a gap.
    let orphan = header80(0x0062_0004, [0xAB; 32], [1; 32], t0() - 100);
    let fed = call(&node, "submitparentheaders", json!({"chain": ID_DOGE, "headers_hex": [hex::encode(orphan)]}));
    assert_eq!(fed["accepted"], 0);
    let r = call(&node, "getstallreport", json!({}));
    assert_eq!(r["anchors"][1]["feed_last_refused"]["reason"], "Relay(UnknownPrev)");
    let why = reasons(&r);
    assert!(why.iter().any(|s| s.starts_with("DOGE: the feed's last header was refused (Relay(UnknownPrev))") && s.contains("oldest first")), "{why:?}");

    // The feed delivers; the next block relays it and the QPoW lane moves.
    let mut prev = sha256d(&doge_checkpoint());
    let mut feed = Vec::new();
    for k in 0..3u64 {
        let h = header80(0x0062_0004, prev, [k as u8 + 9; 32], t0() - 300 + 60 * k);
        prev = sha256d(&h);
        feed.push(hex::encode(h));
    }
    assert_eq!(call(&node, "submitparentheaders", json!({"chain": ID_DOGE, "headers_hex": feed}))["accepted"], 3);
    let r = stall::report(&node.lock().unwrap(), Some((1, 1)), now);
    assert_eq!(r["anchors"][1]["pooled_headers"], 3);
    assert!(!reasons(&r).iter().any(|s| s.starts_with("DOGE:")), "{:?}", reasons(&r));
    assert_eq!(mine_qpow(&node, t0() + 60), Submitted::Extended);
    let r = stall::report(&node.lock().unwrap(), Some((1, 1)), now);
    assert_eq!(r["stalled"], false);
    assert_eq!(r["height"], 1);
    assert_eq!((&r["lanes"][1]["family"], &r["lanes"][1]["late"], &r["lanes"][1]["age"]), (&json!("qpow"), &json!(false), &json!(40)));
    assert_eq!((&r["anchors"][1]["tip_height"], &r["anchors"][1]["fresh"], &r["anchors"][1]["pooled_headers"]), (&json!(5003), &json!(true), &json!(0)));

    // A block the node refuses is remembered for its lane.
    let t = node.lock().unwrap().template(ProofFamily::QuantusQpow, "test", t0() + 90).unwrap();
    let q = z0_qpow::mine(z0_qpow::test_header(1, TreasuryParams::dev().quantus_rewards_preimage), [7; 32], &t.target_be, 1 << 24).unwrap();
    let bs = BlockSeal { seal: Seal::Qpow(q), anchors: None };
    assert!(node.lock().unwrap().submit(&t.header.to_bytes(), &bs.to_bytes(), &t.body_bytes(), t0() + 95).is_err());
    let r = stall::report(&node.lock().unwrap(), Some((1, 1)), now);
    assert_eq!(r["lanes"][1]["last_refused"]["time"], t0() + 95);
    assert!(r["lanes"][1]["last_refused"]["reason"].as_str().unwrap().starts_with("Qpow("), "{}", r["lanes"][1]["last_refused"]);

    // Three hours later nothing has moved: every lane is late and the anchor view is stale.
    let later = now + 3 * 3600;
    let r = stall::report(&node.lock().unwrap(), Some((1, 1)), later);
    assert_eq!(r["stalled"], true);
    assert_eq!((&r["anchors"][1]["fresh"], &r["lanes"][1]["late"]), (&json!(false), &json!(true)));
    let why = reasons(&r);
    assert!(why.iter().any(|s| s.starts_with("DOGE: the relayed tip is") && s.contains("limit 7200 s")), "{why:?}");
    assert!(why.iter().any(|s| s.starts_with("qpow: last refused block")), "{why:?}");
    let text = stall::render(&r);
    assert!(text.contains("STALLED") && text.contains("anchor   DOGE") && text.contains("STALE") && text.contains("why      qpow: last block"), "{text}");
}

#[test]
fn the_feed_takes_a_dogecoin_header_as_the_dogecoin_node_serialises_it() {
    use parent_fixtures::{bytes, info};
    // Dogecoin mainnet rules from the real block 6485094; the next block carries its parent
    // coinbase in segwit serialization.
    let mut p = params();
    let chains = &mut p.anchoring.as_mut().unwrap().chains;
    let (hash, cp) = info("doge", 6_485_094);
    chains[1].difficulty = DifficultyPins::Digishield { timespan: 60, pow_limit: "1e0fffff".into(), min_difficulty: None };
    chains[1].checkpoint = CheckpointPins {
        hash: display(hash),
        height: cp.height,
        time: cp.time,
        bits: format!("{:08x}", cp.bits),
        version: cp.version,
        next_difficulty: None,
        chainwork: "100".into(),
        history: (6_485_082..6_485_094u64)
            .map(|h| info("doge", h).1)
            .map(|a| HistoryPins { height: a.height, time: a.time, bits: format!("{:08x}", a.bits), version: a.version })
            .collect(),
    };
    chains[1].floor_bits = "1e0fffff".into();
    let (node, _) = Node::open_with(&dir("feed"), p).unwrap();
    let node = Mutex::new(node);

    let wire = bytes("header", "doge", 6_485_095);
    let fed = call(&node, "submitparentheaders", json!({"chain": ID_DOGE, "headers_hex": [hex::encode(&wire)]}));
    assert_eq!((&fed["accepted"], fed["refused"].as_array().unwrap().len()), (&json!(1), 0), "{fed}");
    // The template relays it in the relay encoding, and the block is accepted.
    let t = node.lock().unwrap().template(ProofFamily::QuantusQpow, "test", rpc::now()).unwrap();
    let relay_form = canonical_header(HeaderFormat::DogeAuxPow, &wire).unwrap();
    assert!(relay_form.len() < wire.len());
    assert_eq!(t.relay.iter().find(|b| b.chain == ID_DOGE).unwrap().headers, vec![relay_form]);
    assert_eq!(mine_qpow(&node, rpc::now()), Submitted::Extended);
    let state = call(&node, "getanchorstate", json!({}));
    assert_eq!(state["chains"][1]["tip_height"], 6_485_095);
    assert_eq!(state["chains"][1]["tip_hash"], display(info("doge", 6_485_095).0));
}

#[test]
fn mining_info_gives_each_family_its_difficulty() {
    let (node, _) = Node::open_with(&dir("mininginfo"), params()).unwrap();
    let node = Mutex::new(node);
    let r = call(&node, "getmininginfo", json!({}));
    let fams = r["families"].as_array().unwrap();
    assert_eq!(fams.len(), 3);
    assert_eq!(r["height"], 0);
    for f in fams {
        let hashes = f["expected_hashes"].as_f64().unwrap();
        assert!(hashes >= 1.0, "{f}");
        assert!((f["difficulty"].as_f64().unwrap() * 4_294_967_296.0 - hashes).abs() <= hashes * 1e-12);
        assert!(f["spacing_seconds"].as_u64().unwrap() > 0);
        assert_eq!(f["target_hex"].as_str().unwrap().len(), 64);
    }
    assert_eq!(fams[2]["family"], "scrypt");
}

//! node_load: memory and time of a node on a dev chain with large payment blocks.
//!
//!   node_load gen DIR BLOCKS EVERY PROOF_BYTES [FULL_HEIGHTS]   build a chain
//!   node_load open DIR                                         replay it, report, exit
//!   node_load serve DIR P2P_ADDR [RPC_ADDR]                    replay, serve peers (and RPC)
//!   node_load sync DIR SOURCE_DIR PEER HEIGHT [STEADY_SECS]    sync from PEER, report
//!
//! `gen` puts one payment in every EVERY-th block and 9 in each of FULL_HEIGHTS (comma list),
//! each with a proof of PROOF_BYTES bytes. Payments are verified by a stand-in that accepts a
//! proof only if it starts with a hash of the statement and its ledger context (not a proof
//! system); `Z0_LOAD_VERIFY_MS` makes each check spin that long, like a real verifier.
//! Reports are JSON lines on stdout.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};
use z0_ledger::PaymentProofVerifier;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ProofFamily, ECASH};
use z0_mining::treasury::TreasuryParams;
use z0_mining::{Seal, U320};
use z0_node::node::{process_memory, submit_payment};
use z0_node::p2p::Network;
use z0_node::transport::Identity;
use z0_node::{rpc, NetworkParams, Node};
use z0_relation::{output_encryption_context, Digest64, PaymentOutput, PaymentStatement, TransportContext, WalletKeys};

const STEP: u64 = 300;

struct Tagged(u64);

fn tag(statement: &[u8], c: &TransportContext) -> Digest64 {
    let mut h = Sha3_512::new();
    h.update(b"z0.node-load.proof");
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    h.finalize().into()
}

impl PaymentProofVerifier for Tagged {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        let start = Instant::now();
        let ok = p.len() >= 64 && p[..64] == tag(s, c);
        let mut x = 0u64;
        while start.elapsed() < Duration::from_millis(self.0) {
            x = x.wrapping_add(std::hint::black_box(p.len() as u64));
        }
        std::hint::black_box(x);
        ok.then_some(()).ok_or_else(|| "proof not bound to this context".into())
    }
}

fn verify_ms() -> u64 {
    std::env::var("Z0_LOAD_VERIFY_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(0)
}

fn open(dir: &Path, initial: NetworkParams) -> (Node, f64, usize, Option<u64>) {
    let t = Instant::now();
    let (node, report) = Node::open_with_verifier(dir, initial, Arc::new(Tagged(verify_ms()))).expect("open");
    (node, t.elapsed().as_secs_f64(), report.replayed, report.checkpoint)
}

fn mib(b: u64) -> f64 {
    (b as f64 / 1048576.0 * 10.0).round() / 10.0
}

fn report(what: &str, node: &Node, extra: Value) {
    let (rss, peak) = process_memory();
    let mut v = json!({"what": what, "height": node.height(), "rss_mib": mib(rss), "peak_mib": mib(peak), "memory": node.memory()});
    if let (Some(o), Value::Object(e)) = (v.as_object_mut(), extra) {
        o.extend(e);
    }
    println!("{v}");
}

fn seal(t: &z0_node::node::TemplateInfo) -> Seal {
    let target = U320::from_le_bytes(&t.header.target);
    let script = TreasuryParams::dev().sha256d_script;
    Seal::AuxPow(mine_with(t.commitment, 0x7A30, &target, None, 1, move |root, size, nonce| {
        build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").unwrap()
    }))
}

fn digest(parts: &[&[u8]]) -> Digest64 {
    let mut h = Sha3_512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn payment(node: &Mutex<Node>, key: &[u8], n: u64, proof_bytes: usize) -> (Vec<u8>, Vec<u8>) {
    let n_le = n.to_le_bytes();
    let (c, anchor, ctx) = {
        let g = node.lock().unwrap();
        let l = g.chain().ledger();
        let anchor = l.note_root_at(l.branch_final_height(l.tip_height())).unwrap();
        (l.params().clone(), anchor, l.expected_context(anchor))
    };
    let outputs = (0..2u8)
        .map(|i| {
            let commitment = digest(&[b"commitment", &n_le, &[i]]);
            let ectx = output_encryption_context(c.chain_id, c.protocol_version, c.validation_tag, 0, &commitment).unwrap();
            PaymentOutput { commitment, envelope: z0_crypto::seal(key, &ectx, &[7u8; 410]).unwrap() }
        })
        .collect();
    let statement = PaymentStatement {
        chain_id: c.chain_id,
        protocol_version: c.protocol_version,
        validation_tag: c.validation_tag,
        anchor,
        input_nullifiers: (0..2u8).map(|i| digest(&[b"nullifier", &n_le, &[i]])).collect(),
        outputs,
        native_fee: z0_core::Amount::from_atomic(1),
        attachment: None,
    }
    .canonical_bytes()
    .unwrap();
    let mut proof = tag(&statement, &ctx).to_vec();
    let fill = digest(&[b"fill", &n_le]);
    while proof.len() < proof_bytes {
        let take = (proof_bytes - proof.len()).min(64);
        proof.extend_from_slice(&fill[..take]);
    }
    (statement, proof)
}

fn gen(dir: &Path, blocks: u64, every: u64, proof_bytes: usize, full: &[u64]) {
    let _ = std::fs::remove_dir_all(dir);
    let t0 = rpc::now() - (blocks + 20) * STEP;
    let mut p = NetworkParams::dev(t0);
    p.sha256d_target_bits = 250;
    let node = Mutex::new(open(dir, p).0);
    let key = WalletKeys::generate().unwrap().recipient_key().public_key().to_vec();
    let (mut n, mut proofs, start) = (0u64, 0u64, Instant::now());
    for h in 1..=blocks {
        let k = if full.contains(&h) { 9 } else if every > 0 && h % every == 0 { 1 } else { 0 };
        for _ in 0..k {
            n += 1;
            let (s, pr) = payment(&node, &key, n, proof_bytes);
            submit_payment(&node, s, pr, None, z0_ledger::DEFAULT_PROOF_SUITE).expect("payment admitted");
        }
        let time = t0 + h * STEP;
        let t = node.lock().unwrap().template(ProofFamily::Sha256dAuxPow, "miner", time).unwrap();
        assert_eq!(t.body.payments.len(), k as usize, "template at {h}");
        proofs += k;
        let s = seal(&t);
        node.lock().unwrap().submit(&t.header.to_bytes(), &s.to_bytes(), &t.body_bytes(), time).unwrap();
        if h % 100 == 0 {
            eprintln!("gen: height {h}, {proofs} proofs, {:.0} s", start.elapsed().as_secs_f64());
        }
    }
    let g = node.lock().unwrap();
    report("gen", &g, json!({"proofs": proofs, "secs": start.elapsed().as_secs_f64()}));
}

fn sampler(peak: Arc<Mutex<u64>>) {
    std::thread::spawn(move || loop {
        let rss = process_memory().0;
        let mut p = peak.lock().unwrap();
        *p = (*p).max(rss);
        drop(p);
        std::thread::sleep(Duration::from_millis(200));
    });
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).cloned().unwrap_or_else(|| panic!("missing argument {i} (see the module docs)"));
    match arg(0).as_str() {
        "gen" => {
            let full: Vec<u64> = args.get(5).map(|s| s.split(',').filter_map(|x| x.parse().ok()).collect()).unwrap_or_default();
            gen(&PathBuf::from(arg(1)), arg(2).parse().unwrap(), arg(3).parse().unwrap(), arg(4).parse().unwrap(), &full);
        }
        "open" => {
            let (node, secs, replayed, checkpoint) = open(&PathBuf::from(arg(1)), NetworkParams::dev(0));
            report("open", &node, json!({"open_secs": secs, "replayed": replayed, "checkpoint": checkpoint}));
        }
        "serve" => {
            let (node, secs, replayed, checkpoint) = open(&PathBuf::from(arg(1)), NetworkParams::dev(0));
            report("serve-open", &node, json!({"open_secs": secs, "replayed": replayed, "checkpoint": checkpoint}));
            let node = Arc::new(Mutex::new(node));
            let net = Network::with_identity(node.clone(), rpc::now, Identity::generate().unwrap());
            net.listen(&arg(2)).expect("listen");
            if let Some(addr) = args.get(3).cloned() {
                let token = std::env::var("Z0_LOAD_TOKEN").expect("Z0_LOAD_TOKEN");
                std::thread::spawn(move || rpc::serve_with(node, &addr, token, Some(net)).expect("rpc"));
            }
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        "sync" => {
            let (dir, source) = (PathBuf::from(arg(1)), PathBuf::from(arg(2)));
            let target: u64 = arg(4).parse().unwrap();
            let steady: u64 = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(60);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::copy(source.join("network.json"), dir.join("network.json")).unwrap();
            let peak = Arc::new(Mutex::new(0u64));
            sampler(peak.clone());
            let (node, secs, _, _) = open(&dir, NetworkParams::dev(0));
            report("sync-open", &node, json!({"open_secs": secs}));
            let node = Arc::new(Mutex::new(node));
            let net = Network::with_identity(node.clone(), rpc::now, Identity::generate().unwrap());
            net.connect(arg(3)).expect("connect");
            let start = Instant::now();
            let mut last = 0;
            loop {
                std::thread::sleep(Duration::from_millis(500));
                let h = node.lock().unwrap().height();
                if h / 100 != last / 100 {
                    let rss = process_memory().0;
                    println!("{}", json!({"what": "sync-progress", "height": h, "secs": start.elapsed().as_secs_f64(), "rss_mib": mib(rss), "peak_mib": mib(*peak.lock().unwrap())}));
                }
                last = h;
                if h >= target {
                    break;
                }
            }
            let synced = start.elapsed().as_secs_f64();
            report("synced", &node.lock().unwrap(), json!({"sync_secs": synced, "sampled_peak_mib": mib(*peak.lock().unwrap())}));
            std::thread::sleep(Duration::from_secs(steady));
            report("steady", &node.lock().unwrap(), json!({"sampled_peak_mib": mib(*peak.lock().unwrap())}));
            std::process::exit(0);
        }
        other => panic!("unknown mode {other} (see the module docs)"),
    }
}

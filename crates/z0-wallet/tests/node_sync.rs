//! End to end: an embedded z0 node mines blocks paying the wallet's capability (via the
//! node's own `getblocktemplate` RPC), and the wallet finds exactly its 60% miner notes, both
//! through the RPC handler in-process and over HTTP with the bearer token.
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use z0_mining::treasury::TreasuryParams;
use z0_mining::Seal;
use z0_node::{rpc, Node};
use z0_wallet::node::unwrap_response;
use z0_wallet::{sync, HttpNode, KdfParams, NodeRpc, NoteRole, Wallet, WalletError};

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0wallet-it-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// The node's RPC handler called in-process (same code path as the HTTP server).
struct InProcess<'a>(&'a Mutex<Node>);

impl NodeRpc for InProcess<'_> {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        unwrap_response(rpc::handle(self.0, &json!({"method": method, "params": params})))
    }
}

/// Mine one QPoW block through `getblocktemplate` / `submitblock` paying `payout`.
fn mine(node: &Mutex<Node>, payout: &str) {
    let t = rpc::handle(node, &json!({"method": "getblocktemplate", "params": {"family": "qpow", "payout": payout}}));
    let r = &t["result"];
    assert!(r.is_object(), "{t}");
    let commitment: [u8; 32] = hex::decode(r["commitment_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let target: [u8; 32] = hex::decode(r["target_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let height = r["height"].as_u64().unwrap();
    let seal = Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(height as u8, TreasuryParams::dev().quantus_rewards_preimage), commitment, &target, 1 << 24).unwrap());
    let sub = rpc::handle(
        node,
        &json!({"method": "submitblock", "params": {"header_hex": r["header_hex"], "body_hex": r["body_hex"], "seal_hex": hex::encode(seal.to_bytes())}}),
    );
    assert_eq!(sub["result"], "extended", "{sub}");
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[test]
fn wallet_finds_its_mined_rewards() {
    let d = dir("e2e");
    // The node is created with the current time as genesis (template times follow it).
    let node = Arc::new(Mutex::new(Node::open_with(&d.join("node"), z0_node::NetworkParams::dev(rpc::now() - 3600)).unwrap().0));
    let pass = b"integration passphrase";
    let wallet = Wallet::create("z0-dev", pass, KdfParams::insecure_for_tests()).unwrap();
    let wallet_path = d.join("wallet.json");
    wallet.save_new(&wallet_path).unwrap();

    // Blocks 1, 2, 4 pay the wallet; block 3 pays a dev label.
    let cap = wallet.capability_hex().to_string();
    for payout in [cap.as_str(), cap.as_str(), "someone-else", cap.as_str()] {
        mine(&node, payout);
    }

    // Expected miner shares from the ledger's own issuance accounting.
    let expected: Vec<(u64, u64)> = {
        let n = node.lock().unwrap();
        [1u64, 2, 4]
            .iter()
            .map(|&h| {
                let issued = n.chain().ledger().issued_at(h - 1).unwrap();
                let (miner, staking, dev) = z0_ledger::issuance::block_split(h, issued).unwrap();
                // 60/30/10 of the block budget.
                assert_eq!(miner, 6 * dev);
                assert_eq!(staking, 3 * dev);
                (h, miner)
            })
            .collect()
    };

    // 1) In-process RPC handler.
    let mut w = Wallet::open(&wallet_path, pass).unwrap();
    let r = sync(&mut w, &mut InProcess(&node)).unwrap();
    assert_eq!((r.tip_height, r.scanned_blocks, r.new_notes, r.forged_ignored, r.rewound_blocks), (4, 5, 3, 0, 0));
    let got: Vec<(u64, u64)> = w.scan().notes.iter().map(|n| (n.height, n.amount)).collect();
    assert_eq!(got, expected);
    assert!(w.scan().notes.iter().all(|n| n.role == NoteRole::Miner && n.index == 0));
    let bal = w.balance();
    assert_eq!(bal.total, expected.iter().map(|e| e.1).sum::<u64>());
    assert_eq!((bal.miner, bal.development, bal.staking), (bal.total, 0, 0));
    assert_eq!((bal.mature, bal.immature, bal.tip), (0, bal.total, 4));
    w.save(&wallet_path).unwrap();
    // Reload and resync: nothing new, same notes.
    let mut w2 = Wallet::open(&wallet_path, pass).unwrap();
    assert_eq!(sync(&mut w2, &mut InProcess(&node)).unwrap().scanned_blocks, 0);
    assert_eq!(w2.scan(), w.scan());

    // 2) Over HTTP with the bearer token, from a fresh copy of the wallet.
    let port = free_port();
    let token = "test-token-0123456789".to_string();
    {
        let (node, token) = (node.clone(), token.clone());
        std::thread::spawn(move || rpc::serve(node, &format!("127.0.0.1:{port}"), token));
    }
    let url = format!("http://127.0.0.1:{port}");
    let mut fresh = Wallet::from_bytes(&wallet.to_bytes().unwrap(), pass).unwrap();
    let mut client = HttpNode::new(&url, &token);
    let mut tries = 0;
    let r = loop {
        match sync(&mut fresh, &mut client) {
            Err(WalletError::Node(e)) if e.contains("cannot reach") && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            other => break other.unwrap(),
        }
    };
    assert_eq!(r.new_notes, 3);
    assert_eq!(fresh.scan(), w.scan());
    // Wrong token is refused.
    let mut bad = HttpNode::new(&url, "wrong");
    assert!(matches!(sync(&mut fresh, &mut bad), Err(WalletError::Node(e)) if e.contains("unauthorized")));

    // A wallet for another network is refused by the chain check.
    let mut other = Wallet::create("z0-dev-other", pass, KdfParams::insecure_for_tests()).unwrap();
    assert!(matches!(sync(&mut other, &mut InProcess(&node)), Err(WalletError::WrongChain { .. })));
}

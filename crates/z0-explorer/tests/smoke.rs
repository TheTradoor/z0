//! Explorer JSON smoke test against an embedded node: every API path answers, the numbers
//! match the node, payments show no amounts or parties, search finds blocks, commitments,
//! nullifiers and payment proofs, and the HTTP server serves the page and the API.
mod common;

use std::sync::Arc;

use serde_json::Value;
use z0_explorer::{Explorer, NodeFactory};
use z0_wallet::payproof::{Creator, PaymentProof};
use z0_wallet::{KdfParams, NodeRpc, Wallet};

#[test]
fn explorer_api_smoke() {
    let d = std::env::temp_dir().join(format!("z0explorer-smoke-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let node = common::open(&d.join("node"), common::T0);
    for _ in 0..25 {
        common::mine(&node, "someone-else", common::T0, 60);
    }
    let w = Wallet::create("z0-dev", b"smoke passphrase", KdfParams::insecure_for_tests()).unwrap();
    let outs = common::submit_payment(&node, &[(w.capability().to_vec(), 4_242_424), (w.capability().to_vec(), 1)], 1_000);
    assert_eq!(common::mine(&node, &w.capability_hex().to_string(), common::T0, 60), 1);
    let pay_height = node.lock().unwrap().height();
    let shared = node.clone();
    let factory: NodeFactory = Arc::new(move || Box::new(common::Shared(shared.clone())) as Box<dyn NodeRpc>);
    let ex = Explorer::new(factory);
    let ok = |path: &str, query: &str| -> Value {
        let (status, v) = ex.api(path, query);
        assert_eq!(status, 200, "{path}?{query}: {v}");
        v
    };

    let s = ok("/api/summary", "");
    assert_eq!(s["height"].as_u64().unwrap(), pay_height);
    assert_eq!(s["supply"]["max_supply"].as_u64().unwrap(), 63_000_000 * 100_000_000);
    assert_eq!(s["supply"]["consistent"], true);
    assert_eq!(s["supply"]["issued"].as_u64().unwrap(), node.lock().unwrap().chain().ledger().total_issued());
    let blocks = ok("/api/blocks", "count=5");
    assert_eq!(blocks["blocks"].as_array().unwrap().len(), 5);
    assert_eq!(blocks["blocks"][0]["payments"], 1);
    let b = ok(&format!("/api/block/{pay_height}"), "");
    let text = b.to_string();
    assert!(text.contains(&hex::encode(outs[0].0)), "output commitments are public");
    assert!(!text.contains("4242424"), "payment amounts are never shown");
    assert_eq!(b["payments"][0]["fee"], 1_000);
    assert!(b["payments"][0].get("amount").is_none());
    // The coinbase is public by design: its miner note names the wallet's address.
    assert!(b["rewards"].as_array().unwrap().iter().any(|r| r["role"] == "miner" && r["address"] == w.address()));
    assert_eq!(ok(&format!("/api/block/{}", b["id"].as_str().unwrap()), "")["height"].as_u64(), Some(pay_height));
    let iss = ok("/api/issuance", "points=10");
    assert_eq!(iss["points"].as_array().unwrap().last().unwrap()["issued"], s["supply"]["issued"]);
    let dev = ok("/api/devfund", "count=3");
    assert_eq!((dev["receipts"].as_u64(), dev["list"].as_array().unwrap().len()), (Some(pay_height), 3));
    ok("/api/staking", "");
    ok("/api/supply", "");
    // Search: height, block id, commitment, nullifier, payment proof, garbage.
    assert_eq!(ok("/api/search", "q=3")["block"]["height"], 3);
    assert_eq!(ok("/api/search", &format!("q={}", b["id"].as_str().unwrap()))["type"], "block");
    let c = ok("/api/search", &format!("q={}", hex::encode(outs[0].0)));
    assert_eq!((c["type"].clone(), c["status"]["height"].as_u64()), (Value::from("commitment"), Some(pay_height)));
    let nf = b["payments"][0]["nullifiers"][0].as_str().unwrap();
    let n = ok(&format!("/api/tx/{nf}"), "");
    assert_eq!((n["type"].clone(), n["status"]["height"].as_u64()), (Value::from("nullifier"), Some(pay_height)));
    let proof = PaymentProof { creator: Creator::Sender, chain_id: w.chain_id(), height: pay_height, opening: outs[0].1.clone(), capability: w.capability().to_vec() }.encode();
    let p = ok("/api/search", &format!("q={proof}"));
    assert_eq!((p["proof"]["valid"].clone(), p["proof"]["amount"].as_u64()), (Value::Bool(true), Some(4_242_424)));
    let mut wrong = PaymentProof::decode(&proof).unwrap();
    wrong.height -= 1;
    assert_eq!(ok("/api/search", &format!("q={}", wrong.encode()))["proof"]["valid"], false);
    assert_eq!(ex.api("/api/search", "q=hello").0, 400);
    assert_eq!(ex.api("/api/nope", "").0, 400);

    // The server-rendered pages, against the real node's answers.
    assert_eq!(ex.sync().unwrap() as u64, pay_height + 1);
    let page = |path: &str| match ex.get(path, "") {
        z0_explorer::Reply::Html(200, body) => body,
        z0_explorer::Reply::Html(status, body) => panic!("{path}: {status}: {body}"),
        _ => panic!("{path}: not a page"),
    };
    for path in ["/", "/blocks", "/mining", "/staking", "/supply", "/treasury", "/network", "/api"] {
        let body = page(path);
        assert!(body.contains("<nav class=\"pill\"") && body.contains(">DEV</span>"), "{path}");
        assert!(!body.contains("<script"), "{path}");
    }
    let body = page(&format!("/block/{pay_height}"));
    assert!(body.contains(&w.address()) && body.contains(">Miner<") && body.contains("Staking budget"));
    assert!(!body.contains("4242424") && !body.contains("4,242,424"), "payment amounts are never shown");
    // The payment's id is searchable through the history store; its page has public facts only.
    let pid = b["payments"][0]["id"].as_str().unwrap();
    assert_eq!(ok("/api/search", &format!("q={pid}"))["type"], "payment");
    let body = page(&format!("/tx/{pid}"));
    assert!(body.contains("Private payment") && body.contains("0.00001") && !body.contains("4242424"));
    assert!(matches!(ex.get("/search", &format!("q={pay_height}")), z0_explorer::Reply::Redirect(to) if to == format!("/block/{pay_height}")));
    assert_eq!(ok("/api/page/home", "")["tip"]["height"].as_u64(), Some(pay_height));
    // Against the real node every documented endpoint with an example request has an example
    // response (the dev has no staking checkpoints, so getcheckpoint has no request at all).
    let docs = ok("/api/docs", "");
    for e in docs["endpoints"].as_array().unwrap() {
        assert_eq!(e["example_request"].is_null(), e["example_response"].is_null(), "{}", e["path"]);
    }
    assert!(docs["endpoints"].as_array().unwrap().iter().filter(|e| !e["example_response"].is_null()).count() >= 22);
    assert_eq!(ok("/api/page/supply", "")["issued"], s["supply"]["issued"]);

    // Over HTTP.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let shared = node.clone();
    let factory: NodeFactory = Arc::new(move || Box::new(common::Shared(shared.clone())) as Box<dyn NodeRpc>);
    std::thread::spawn(move || z0_explorer::serve(Arc::new(Explorer::new(factory)), &format!("127.0.0.1:{port}")));
    let base = format!("http://127.0.0.1:{port}");
    let get = |path: &str| {
        for _ in 0..50 {
            match ureq::get(&format!("{base}{path}")).call() {
                Ok(r) => return r,
                Err(ureq::Error::Transport(_)) => std::thread::sleep(std::time::Duration::from_millis(100)),
                Err(e) => panic!("{path}: {e}"),
            }
        }
        panic!("server did not start");
    };
    let page = get("/").into_string().unwrap();
    assert!(page.contains("z0 explorer") && page.contains("Network pulse"));
    assert!(get("/classic").into_string().unwrap().contains("z0 explorer"));
    assert!(get("/supply").header("Content-Security-Policy").unwrap().contains("default-src 'none'"));
    let r = get("/api/supply");
    assert!(r.header("Content-Security-Policy").is_some());
    let v: Value = r.into_json().unwrap();
    assert_eq!(v["issued"], s["supply"]["issued"]);
    assert!(matches!(ureq::post(&format!("{base}/api/supply")).call(), Err(ureq::Error::Status(405, _))));
    let _ = std::fs::remove_dir_all(&d);
}

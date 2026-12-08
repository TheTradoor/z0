//! Wallet send with a REAL payment-air proof (suite PA2-V1, CPU), end to end on a local node
//! (feature `payment-air`). Ignored by default; about 2-4 minutes:
//!   Z0_PA2_PROVER=/path/to/payment-air/target/release/pa2-prover
//!   Z0_PA2_KEYS=<dir from `payment-air/examples/export_keys v1 <dir> 1x2`>
//!   Z0_PA2_MANIFEST=<the manifest digest it printed>
//!   cargo test -p z0-node --features payment-air --test wallet_send_pa2 -- --include-ignored --nocapture
//!
//! The same file with a zero-knowledge suite (`Z0_PA2_KIND`, default `pa2-d2-pqzk` without the
//! `payment-air` feature; the pqzk `pa2-prover` from payment-air/pqzk and a dev-maturity key
//! package of that kind, e.g. `export_keys d2 <dir> --maturity 10080 1x2`):
//!   cargo test --release -p z0-node --features pqzk --test wallet_send_pa2_pqzk -- --include-ignored --nocapture
//!
//! `Z0_NOTE_VERSION=3`: the dev network has note version 3 (as main), the key package must be a
//! `note 3` one (`export_keys d2 <dir> --maturity 10080 --note 3 1x2`), and under a `pa2-d2...`
//! kind both wallets get the d2 owner binding from `pa2-prover binding` (as a main wallet).
//!
//! A normal dev node (no OpenVM verifier at all) whose network.json registers suite 2 = PA2-V1
//! (payment-air, v1 semantics: today's notes) from height 0. Block 1's miner note pays wallet A;
//! 10080 more blocks make it mature. A builds the payment (1 input -> B + change) from the node's
//! witness RPCs, checks its key manifest against `getpaymentsuites`, `pa2-prover` proves it on the
//! CPU (first use: proving-key generation, cached), A submits it as suite 2, it is mined (the
//! ledger verifies again through the suite registry), A sees the note spent and finds its change,
//! B finds the payment, and both become spendable after finality.
#![cfg(any(feature = "payment-air", feature = "pqzk"))]
mod wallet_flow;

use std::env;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

use wallet_flow::*;
use z0_node::params::PaymentSuitePins;
use z0_node::Node;
use z0_wallet::{check_suite, prove, sync, Pa2Config, ProverConfig};

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

#[test]
#[ignore = "real payment-air proof on the CPU (see the module docs)"]
fn wallet_sends_with_a_payment_air_proof() {
    let d = dir("pa2");
    let keys = PathBuf::from(var("Z0_PA2_KEYS"));
    let manifest = var("Z0_PA2_MANIFEST");
    let kind = env::var("Z0_PA2_KIND").unwrap_or_else(|_| if cfg!(feature = "payment-air") { "pa2-v1" } else { "pa2-d2-pqzk" }.into());
    let params_id = z0_node::params::payment_kind_params_id(&kind).unwrap_or_else(|| panic!("Z0_PA2_KIND {kind}: not a payment kind"));
    let note_version: u16 = env::var("Z0_NOTE_VERSION").ok().map(|v| v.parse().expect("Z0_NOTE_VERSION 2 or 3")).unwrap_or(2);
    let wallet_kind = kind.clone();
    let mut p = params();
    if note_version == 3 {
        p.note_version = Some(3);
        p = p.with_dev_development();
    }
    p.payment_suites = vec![PaymentSuitePins {
        suite: 2,
        name: kind.to_ascii_uppercase(),
        kind: kind.clone(),
        protocol_version: None,
        activation_height: 0,
        sunset_height: None,
        keys: keys.to_string_lossy().into_owned(),
        manifest_sha3_512: manifest.clone(),
        params_id: params_id.into(),
    }];
    let node = Mutex::new(Node::open_with(&d.join("node"), p).unwrap().0);
    assert!(node.lock().unwrap().payments_enabled(), "suite 2 only");
    let cfg = ProverConfig {
        nice: None,
        work_dir: Some(d.clone()),
        ..ProverConfig::pa2(Pa2Config { exe: var("Z0_PA2_PROVER").into(), suite: 2, kind, keys, manifest_sha3_512: manifest, cache: d.join("pa2-cache") })
    };
    cfg.check().unwrap();
    check_suite(&cfg, &mut InProcess(&node)).expect("the wallet's manifest is the node's");

    let (a_path, b_path) = (d.join("a.json"), d.join("b.json"));
    let (mut a, mut b) = if note_version == 3 {
        let exe = PathBuf::from(var("Z0_PA2_PROVER"));
        let binding = |pk: &[u8]| z0_wallet::prover::owner_binding(&exe, &wallet_kind, pk);
        let make = |path: &std::path::Path| {
            let form = if wallet_kind.starts_with("pa2-d2") { z0_wallet::CapabilityForm::V3(Some((wallet_kind.as_str(), &binding))) } else { z0_wallet::CapabilityForm::V3(None) };
            let (w, _) = z0_wallet::Wallet::create_with_phrase_as("z0-dev", PASS, z0_wallet::KdfParams::insecure_for_tests(), form).unwrap();
            w.save_new(path).unwrap();
            w
        };
        (make(&a_path), make(&b_path))
    } else {
        (wallet(&a_path), wallet(&b_path))
    };
    let mined = mature_chain(&node, &a, 10_081);
    eprintln!("mined 10081 blocks in {mined:?}");
    sync(&mut a, &mut InProcess(&node)).unwrap();
    let input = a.scan().notes[0].amount;
    assert_eq!(a.balance().spendable, input);

    let cancel = AtomicBool::new(false);
    let sent = send_and_submit_suite(&node, &mut a, &a_path, &b, input / 3, 2, 2, &mut |prepared| {
        let out = prove(&cfg, &prepared.prover_input, &mut |_| {}, &cancel).unwrap();
        assert_eq!(out.proof_suite, 2);
        eprintln!("payment-air proof: {} bytes in {:.1} s (incl. first-use keygen)", out.proof.len(), out.elapsed.as_secs_f64());
        out.proof
    });
    eprintln!("prove step {:?} (reference {}, {} outputs)", sent.prove_time, sent.prepared.reference_height, sent.prepared.outputs.len());
    let t = std::time::Instant::now();
    assert_eq!(mine(&node, "someone-else"), 1, "the template carries the payment");
    eprintln!("block with the suite-2 payment connected in {:?} (the ledger verifies again)", t.elapsed());
    check_after_mining(&node, &mut a, &mut b, &sent, input);
    settle(&node, &mut a, &mut b);
    eprintln!("A: {:?}\nB: {:?}", a.balance(), b.balance());
    let _ = std::fs::remove_dir_all(&d);
}

//! network.json `payment_suites`: parsing, the pre-suite
//! file format, and start-up refusals.

use z0_node::node::Node;
use z0_node::params::{NetworkParams, PaymentSuitePins};

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("z0-suites-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn pins(suite: u16) -> PaymentSuitePins {
    PaymentSuitePins {
        suite,
        name: "PA2-D2".into(),
        kind: "pa2-d2".into(),
        protocol_version: None,
        activation_height: 10,
        sunset_height: None,
        keys: "pa2-d2".into(),
        manifest_sha3_512: "ab".repeat(64),
        params_id: "upstream-100bit-ls20".into(),
    }
}

#[test]
fn pre_suite_network_json_is_unchanged() {
    let p = NetworkParams::dev(1_700_000_000);
    let json = serde_json::to_string(&p).unwrap();
    assert!(!json.contains("payment_suites"), "no suites = no key: existing files keep their bytes");
    let back: NetworkParams = serde_json::from_str(&json).unwrap();
    assert!(back.payment_suites.is_empty());
    assert_eq!(back, p);
}

#[test]
fn suite_pins_parse_and_check() {
    let mut p = NetworkParams::dev(1_700_000_000);
    p.payment_suites = vec![pins(2)];
    let json = serde_json::to_string_pretty(&p).unwrap();
    let back: NetworkParams = serde_json::from_str(&json).unwrap();
    assert_eq!(back.payment_suites, vec![pins(2)]);
    assert!(pins(2).check().is_ok());
    assert!(pins(1).check().is_err(), "suite 1 is `payments`");
    assert!(PaymentSuitePins { kind: "groth16".into(), ..pins(2) }.check().is_err());
    assert!(PaymentSuitePins { sunset_height: Some(10), ..pins(2) }.check().is_err());
    assert!(PaymentSuitePins { manifest_sha3_512: "zz".into(), ..pins(2) }.check().is_err());
    assert!(PaymentSuitePins { params_id: "pq128".into(), ..pins(2) }.check().is_err());
}

#[test]
fn invalid_suite_refuses_to_start() {
    let dir = tmp("invalid");
    let mut p = NetworkParams::dev(1_700_000_000);
    p.payment_suites = vec![pins(1)];
    let err = Node::open_with(&dir, p).err().expect("refused");
    assert!(format!("{err:?}").contains("reserved"), "{err:?}");
}

#[cfg(not(feature = "payment-air"))]
#[test]
fn suite_without_the_feature_refuses_to_start() {
    let dir = tmp("nofeature");
    let mut p = NetworkParams::dev(1_700_000_000);
    p.payment_suites = vec![pins(2)];
    let err = Node::open_with(&dir, p).err().expect("refused");
    assert!(format!("{err:?}").contains("payment-air"), "{err:?}");
}

/// A z0d built without `pqzk` cannot check main proofs, so it refuses the main payment suite
/// instead of starting on a network whose blocks it would not verify.
#[cfg(not(feature = "pqzk"))]
#[test]
fn the_main_suite_without_pqzk_refuses_to_start() {
    let dir = tmp("nopqzk");
    let mut p = NetworkParams::dev(1_700_000_000);
    let (suite, kind) = z0_node::profile::rules::PAYMENT_SUITE;
    p.payment_suites = vec![PaymentSuitePins { suite, kind: kind.into(), params_id: z0_node::profile::rules::PARAMS_ID.into(), ..pins(suite) }];
    let err = Node::open_with(&dir, p).err().expect("refused");
    assert!(format!("{err:?}").contains("without the `pqzk` feature"), "{err:?}");
}

/// With the feature: a real key directory (`Z0_PA2_KEYS`, made by payment-air
/// `examples/export_keys`) and its manifest digest (`Z0_PA2_MANIFEST`).
#[cfg(feature = "payment-air")]
#[test]
#[ignore]
fn pinned_payment_air_suite_loads() {
    let keys = std::env::var("Z0_PA2_KEYS").expect("Z0_PA2_KEYS");
    let digest = std::env::var("Z0_PA2_MANIFEST").expect("Z0_PA2_MANIFEST");
    let dir = tmp("feature");
    let mut p = NetworkParams::dev(1_700_000_000);
    p.payment_suites = vec![PaymentSuitePins { keys: keys.clone(), manifest_sha3_512: digest.clone(), ..pins(2) }];
    let (node, _) = Node::open_with(&dir, p).expect("suite loads");
    assert!(node.payments_enabled());
    assert_eq!(node.payment_suites().len(), 1);
    assert_eq!(node.payment_suites()[0].suite, 2);
    let node = std::sync::Mutex::new(node);
    let r = z0_node::rpc::handle(&node, &serde_json::json!({"method": "getpaymentsuites"}));
    let s2 = &r["result"]["suites"][1];
    assert_eq!((s2["suite"].as_u64(), s2["kind"].as_str(), s2["manifest_sha3_512"].as_str()), (Some(2), Some("pa2-d2"), Some(digest.to_ascii_lowercase().as_str())));
    assert_eq!(s2["active_next"], false, "activation 10, next block 1");
    assert_eq!(s2["params_id"], "upstream-100bit-ls20", "wallets match their prover against it");
    let dir = tmp("feature-bad");
    let mut p = NetworkParams::dev(1_700_000_000);
    p.payment_suites = vec![PaymentSuitePins { keys, manifest_sha3_512: "cd".repeat(64), ..pins(2) }];
    let err = Node::open_with(&dir, p).err().expect("wrong manifest digest refused");
    assert!(format!("{err:?}").contains("manifest digest"), "{err:?}");
}

#[test]
fn getpaymentsuites_lists_suite_one() {
    let dir = tmp("rpc");
    let node = std::sync::Mutex::new(Node::open_with(&dir, NetworkParams::dev(1_700_000_000)).unwrap().0);
    let r = z0_node::rpc::handle(&node, &serde_json::json!({"method": "getpaymentsuites"}));
    let suites = r["result"]["suites"].as_array().expect("suites");
    assert_eq!(suites.len(), 1);
    assert_eq!(suites[0]["suite"], 1);
    assert_eq!(suites[0]["kind"], "openvm");
    assert_eq!(suites[0]["active_next"], false, "no payments pins on a fresh dev node");
    assert_eq!(r["result"]["next_height"], 1);
}

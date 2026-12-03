//! Genesis-bound validation tag (main and test) and the protocol activation table.

use z0_node::params::{NetworkParams, PaymentSuitePins, ProtocolActivation, DEV_VALIDATION_TAG};
use z0_node::profile::ProfilePins;

fn with_profile(name: &str, genesis_time: u64) -> NetworkParams {
    let mut p = NetworkParams::dev(genesis_time);
    p.network = format!("z0-{name}");
    p.profile = Some(ProfilePins { name: name.into(), launch_reserve: "aa".into(), founders: ["bb".into(), "cc".into()], dev_options: vec![] });
    p.payment_suites = vec![PaymentSuitePins {
        suite: 2,
        name: "PA2-MAIN".into(),
        kind: "pa2-v1".into(),
        protocol_version: None,
        activation_height: 0,
        sunset_height: None,
        keys: "/srv/z0/pa2-main".into(),
        manifest_sha3_512: "11".repeat(64),
        params_id: "upstream-100bit-ls20".into(),
    }];
    p
}

#[test]
fn dev_keeps_the_dev_tag() {
    let p = NetworkParams::dev(1_800_000_000);
    assert_eq!(p.validation_tag(), DEV_VALIDATION_TAG);
    assert_eq!(p.chain().validation_tag, DEV_VALIDATION_TAG);
    // A dev network with mainnet rules is still dev.
    assert_eq!(with_profile("dev", 1_800_000_000).validation_tag(), DEV_VALIDATION_TAG);
}

#[test]
fn main_and_test_tags_are_bound_to_their_genesis() {
    let main = with_profile("main", 1_800_000_000);
    let tag = main.validation_tag();
    assert_ne!(tag, DEV_VALIDATION_TAG);
    assert_eq!(main.chain().validation_tag, tag);
    // Deterministic, and every genesis value changes it.
    assert_eq!(with_profile("main", 1_800_000_000).validation_tag(), tag);
    assert_ne!(with_profile("test", 1_800_000_000).validation_tag(), tag);
    assert_ne!(with_profile("main", 1_800_000_001).validation_tag(), tag, "genesis time");
    let mut other = with_profile("main", 1_800_000_000);
    other.profile.as_mut().unwrap().founders[1] = "cd".into();
    assert_ne!(other.validation_tag(), tag, "a founder capability");
    let mut other = with_profile("main", 1_800_000_000);
    other.payment_suites[0].manifest_sha3_512 = "12".repeat(64);
    assert_ne!(other.validation_tag(), tag, "a suite key pin");
    // Local paths are not consensus: another key directory keeps the tag.
    let mut other = with_profile("main", 1_800_000_000);
    other.payment_suites[0].keys = "C:/z0/keys/pa2-main".into();
    assert_eq!(other.validation_tag(), tag, "the key directory is local");
    // The JSON round trip (genesis.json on disk) keeps it.
    let back: NetworkParams = serde_json::from_slice(&serde_json::to_vec_pretty(&main).unwrap()).unwrap();
    assert_eq!(back.validation_tag(), tag);
}

#[test]
fn protocol_activation_table() {
    let v1 = ProtocolActivation { version: 1, height: 0 };
    // Default: version 1 from genesis.
    let mut p = NetworkParams::dev(1_800_000_000);
    assert_eq!(p.protocol_activations(), vec![v1]);
    assert_eq!((p.protocol_version_at(0), p.protocol_version_at(u64::MAX)), (1, 1));
    assert!(p.check_protocol().is_ok());
    // A dev table that starts elsewhere, or does not rise, is refused.
    p.protocol = Some(vec![ProtocolActivation { version: 1, height: 5 }]);
    assert!(p.check_protocol().unwrap_err().contains("start with version 1 at height 0"));
    p.protocol = Some(vec![v1, ProtocolActivation { version: 1, height: 10 }]);
    assert!(p.check_protocol().unwrap_err().contains("rise strictly"));
    // A version this z0d does not implement stops it with the height to upgrade by.
    p.protocol = Some(vec![v1, ProtocolActivation { version: 2, height: 100_000 }]);
    let e = p.check_protocol().unwrap_err();
    assert!(e.contains("protocol version 2 activates at height 100000") && e.contains("install a release"), "{e}");
    assert_eq!((p.protocol_version_at(99_999), p.protocol_version_at(100_000)), (1, 2));
    // The table is not part of the tag: announcing an activation keeps the genesis tag.
    let mut main = with_profile("main", 1_800_000_000);
    let tag = main.validation_tag();
    assert_eq!(main.protocol_activations(), vec![v1], "main uses the compiled table");
    main.protocol = Some(vec![v1]);
    assert_eq!(main.validation_tag(), tag);
    assert!(main.check_protocol().unwrap_err().contains("compiled into z0d"));
}

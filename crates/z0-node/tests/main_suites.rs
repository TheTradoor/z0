//! The mainnet suite packages (PA2-MAIN and SA2-MAIN): the pins written in `profile::rules` are
//! the packages' own, main and test take them (`z0d genesis` and every start), and z0d loads
//! both on a dev network with mainnet rules (the payment maturity check and the stake
//! relation-parameter check accept them; the payment keys of dev rules are refused). Both are
//! the note version 3 packages; the note version 2 ones are refused.
//!
//! Needs z0d's `pqzk` feature (the packages are kinds `pa2-d2-pqzk` / `sa2-pqzk`) and the key
//! packages in `$Z0_SUITE_PACKAGES/{pa2-main-note3,sa2-main-note3,pa2-main,sa2-main,pa2-v1}`
//! (default `suites` next to the project checkout): `pa2-main` and `sa2-main` are note version 2 packages
//! (only their manifests are read), `pa2-v1` a payment package of dev maturity (10,080) of the
//! same kind:
//!   cargo test -p z0-node --features pqzk --test main_suites -- --ignored

use std::path::PathBuf;

use serde_json::json;
use z0_node::anchoring::{approved_registry, AnchoringPins};
use z0_node::params::dev_capability_for;
use z0_node::profile::{self, rules, GenesisOptions, Profile};
use z0_node::{rpc, Node};

/// A deterministic capability of the note version of mainnet rules (3).
fn dev_capability(chain: [u8; 32], label: &str) -> Vec<u8> {
    dev_capability_for(chain, label, rules::NOTE_VERSION)
}

fn keys(package: &str) -> String {
    let base = std::env::var("Z0_SUITE_PACKAGES").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../../suites").into());
    format!("{base}/{package}")
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0node-mainsuites-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn chain_of(name: &str) -> [u8; 32] {
    let mut c = [0u8; 32];
    c[..name.len()].copy_from_slice(name.as_bytes());
    c
}

/// A dev network with mainnet rules (`z0-dev`) that a node can run here: Dogecoin anchoring
/// only (`regtest-parents`) and QPoW without Quantus anchors.
fn dev_options(pa2: &str, sa2: &str) -> GenesisOptions {
    let mut chains = approved_registry(0);
    chains.retain(|c| c.id == z0_node::anchoring::ID_DOGE);
    GenesisOptions {
        genesis_time: rpc::now() - 3600,
        premine: hex::encode(dev_capability(chain_of("z0-dev"), "test-wallet")),
        anchoring: Some(AnchoringPins { required_from: 0, dev_qpow_unanchored: true, chains }),
        dev_options: vec!["no-quantus-anchor".into(), "regtest-parents".into()],
        pa2_keys: Some(pa2.into()),
        sa2_keys: Some(sa2.into()),
        ..GenesisOptions::default()
    }
}

/// A stand-in owner treasury for the SHA256d and Scrypt parents (P2SH, test value).
const AUX_TREASURY: &str = "a914000102030405060708090a0b0c0d0e0f1011121387";

/// Every genesis value of `profile` (main or test), with wallet-style capabilities and the
/// approved registry with synthetic checkpoints.
fn main_options(profile: Profile, pa2: &str, sa2: &str) -> GenesisOptions {
    let chain = chain_of(profile.default_network());
    let cap = |label: &str| Some(hex::encode(dev_capability(chain, label)));
    let mut a = AnchoringPins { required_from: 0, dev_qpow_unanchored: false, chains: approved_registry(0) };
    for (i, c) in a.chains.iter_mut().enumerate() {
        c.checkpoint.hash = format!("{:02x}", 0x11 * (i as u8 + 1)).repeat(32);
        c.checkpoint.height = 1_000_000;
        c.checkpoint.time = rpc::now() - 7200;
        c.checkpoint.chainwork = "0100000000".into();
    }
    a.chains[2].checkpoint.next_difficulty = Some("020000".into());
    GenesisOptions {
        genesis_time: rpc::now() - 3600,
        premine: cap("launch-reserve-wallet").unwrap(),
        founders: [cap("founder-wallet-1"), cap("founder-wallet-2")],
        development: cap("development-wallet"),
        pa2_keys: Some(pa2.into()),
        sa2_keys: Some(sa2.into()),
        anchoring: Some(a),
        governance_keys: owner_keys(),
        aux_treasury: Some(AUX_TREASURY.into()),
        initial_hashrate: [Some(1e6); 3],
        ..GenesisOptions::default()
    }
}

#[test]
#[ignore]
fn main_and_test_take_pa2_main_and_sa2_main() {
    let (pa2, sa2) = (keys("pa2-main-note3"), keys("sa2-main-note3"));
    let (pay, stake) = profile::main_suites(Profile::Main).unwrap();
    assert_eq!((pay.manifest_sha3_512.as_str(), stake.manifest_sha3_512.as_str()), (rules::PA2_MAIN.manifest_sha3_512, rules::SA2_MAIN.manifest_sha3_512));
    assert_eq!(profile::main_suites(Profile::Test).unwrap(), (pay, stake));
    assert!(profile::main_suites(Profile::Dev).is_none());
    for p in [Profile::Main, Profile::Test] {
        let params = profile::genesis_params(p, &main_options(p, &pa2, &sa2)).unwrap();
        assert_eq!(params.payment_suites[0].manifest_sha3_512, rules::PA2_MAIN.manifest_sha3_512, "the package is the one this build pins");
        assert_eq!(params.stake_suites[0].manifest_sha3_512, rules::SA2_MAIN.manifest_sha3_512);
        assert_eq!((params.payment_suites[0].name.as_str(), params.stake_suites[0].name.as_str()), ("PA2-MAIN", "SA2-MAIN"));
        profile::check_packages(&params).unwrap();
        assert_eq!(params.note_version, Some(3));
        // The note version 2 packages are refused by the genesis tool.
        let mut o = main_options(p, &keys("pa2-main"), &sa2);
        assert!(profile::genesis_params(p, &o).unwrap_err().contains("note version 2"));
        o.pa2_keys = Some(pa2.clone());
        o.sa2_keys = Some(keys("sa2-main"));
        assert!(profile::genesis_params(p, &o).unwrap_err().contains("note version 2"));
        // Any other package is refused, even with the right maturity line.
        let mut other = params.clone();
        other.payment_suites[0].manifest_sha3_512 = "00".repeat(64);
        assert!(profile::check_packages(&other).unwrap_err().contains("PA2-MAIN"));
        let mut other = params.clone();
        other.stake_suites[0].manifest_sha3_512 = "00".repeat(64);
        assert!(profile::check_packages(&other).unwrap_err().contains("SA2-MAIN"));
    }
}

#[test]
#[ignore]
fn a_mainnet_rules_node_loads_pa2_main_and_sa2_main() {
    let (pa2, sa2) = (keys("pa2-main-note3"), keys("sa2-main-note3"));
    let p = profile::genesis_params(Profile::Dev, &dev_options(&pa2, &sa2)).unwrap();
    assert_eq!((p.payment_suites[0].name.as_str(), p.stake_suites[0].name.as_str()), ("PA2-MAIN", "SA2-MAIN"));
    let d = dir("load");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join(Profile::Dev.file()), serde_json::to_vec_pretty(&p).unwrap()).unwrap();
    let (node, _) = Node::open(&d, rpc::now()).expect("both mainnet packages load");
    assert!(node.payments_enabled() && node.stake_enabled());
    assert_eq!((node.payment_suites().len(), node.stake_suites().len()), (1, 1));
    let node = std::sync::Mutex::new(node);
    let s = rpc::handle(&node, &json!({"method": "getpaymentsuites"}))["result"].clone();
    let s2 = s["suites"].as_array().unwrap().iter().find(|x| x["suite"] == 2).unwrap().clone();
    assert_eq!((s2["name"].as_str(), s2["manifest_sha3_512"].as_str(), s2["active_next"].as_bool()), (Some("PA2-MAIN"), Some(rules::PA2_MAIN.manifest_sha3_512), Some(true)));
    let st = rpc::handle(&node, &json!({"method": "getstakesuites"}))["result"]["suites"][0].clone();
    assert_eq!((st["name"].as_str(), st["manifest_sha3_512"].as_str()), (Some("SA2-MAIN"), Some(rules::SA2_MAIN.manifest_sha3_512)));
    drop(node);

    // The payment keys of dev rules (maturity 10,080): the genesis tool refuses them, and a
    // node whose network.json names them refuses to start.
    let dev_keys = keys("pa2-v1");
    assert!(profile::genesis_params(Profile::Dev, &dev_options(&dev_keys, &sa2)).unwrap_err().contains("pa2-main"));
    let mut q = p.clone();
    q.payment_suites[0].keys = dev_keys.clone();
    q.payment_suites[0].manifest_sha3_512 = {
        use sha3::{Digest, Sha3_512};
        hex::encode(Sha3_512::digest(std::fs::read(PathBuf::from(&dev_keys).join("manifest.txt")).unwrap()))
    };
    let d2 = dir("dev-keys");
    std::fs::create_dir_all(&d2).unwrap();
    std::fs::write(d2.join(Profile::Dev.file()), serde_json::to_vec_pretty(&q).unwrap()).unwrap();
    let err = Node::open(&d2, rpc::now()).err().expect("dev payment keys refused under mainnet rules");
    assert!(format!("{err:?}").contains("maturity"), "{err:?}");
    let _ = (std::fs::remove_dir_all(&d), std::fs::remove_dir_all(&d2));
}

/// Every AIR of every key of both pinned packages is required, so no
/// proof can leave one out (conservation, equivocation tag, ...).
#[test]
#[ignore]
fn pinned_packages_require_every_air() {
    for (package, pin) in [("pa2-main-note3", rules::PA2_MAIN.manifest_sha3_512), ("sa2-main-note3", rules::SA2_MAIN.manifest_sha3_512)] {
        let dir = PathBuf::from(keys(package));
        let manifest = std::fs::read(dir.join("manifest.txt")).unwrap();
        assert_eq!(payment_air_zk::suite::sha3_hex(&manifest), pin, "{package} is the pinned package");
        let mut n = 0;
        for line in String::from_utf8(manifest).unwrap().lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            let Some(file) = f.last().filter(|x| x.ends_with(".bin")) else { continue };
            let bytes = std::fs::read(dir.join(file)).unwrap();
            assert_eq!(&payment_air_zk::suite::sha3_hex(&bytes), f[f.len() - 2]);
            let vk = payment_air_zk::suite::decode_vk(&bytes).unwrap();
            let optional: Vec<usize> = vk.inner.per_air.iter().enumerate().filter(|(_, a)| !a.is_required).map(|(i, _)| i).collect();
            assert!(optional.is_empty(), "{package} {file}: optional AIRs {optional:?}");
            payment_air_zk::verifier::required_airs(&vk).unwrap();
            n += 1;
        }
        assert!(n > 0, "{package}: no key");
    }
}

/// Three governance keys that are not the deterministic dev keys (seeds 0x51..0x53).
fn owner_keys() -> Vec<String> {
    (0x51..=0x53u8).map(|i| hex::encode(z0_crypto::AuthorizationKey::from_backup_seed(zeroize::Zeroizing::new([i; 32])).unwrap().public_key())).collect()
}

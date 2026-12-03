//! Print a dev network `network.json`.
//!
//! Usage: cargo run -p z0-node --example dev_network_json -- [--name z0-dev] --genesis <unix>
//!        [--sha256d-bits 250] [--pa2-keys DIR] [--sa2-keys DIR] [--finality-activation 1440]
//!
//! A dev network is any name outside `z0`, `z0-main*`, `z0-dev*` and `z0-test*` (addresses
//! `z0dev1...`; `is_dev()` is false, so payout labels and dev-only switches are refused). The
//! values are the dev's (windows, depth finality 20, two PoW families: SHA256d and QPoW) except:
//! the network name (so its own chain id), the genesis time (the caller back-dates it, see
//! `dev_miner`), the SHA256d initial target, and suites 2 (PA2-V1 payments, SA2-V1 stake) from
//! height 0 and S2a finality at `--finality-activation` when key directories are given. The
//! development fund is the deterministic capability derived from the chain id (anyone can derive
//! it: dev only). Each manifest pin is the SHA3-512 of the key directory's `manifest.txt`.
use sha3::{Digest, Sha3_512};
use z0_node::params::{FinalityPins, PaymentSuitePins};
use z0_node::stake_suites::StakeSuitePins;

fn manifest_pin(dir: &str) -> String {
    let m = std::fs::read(std::path::Path::new(dir).join("manifest.txt")).unwrap_or_else(|e| panic!("{dir}/manifest.txt: {e}"));
    hex::encode(Sha3_512::digest(&m))
}

fn main() {
    let (mut name, mut genesis, mut bits, mut pa2, mut sa2, mut act) = ("z0-dev".to_string(), None, 250u32, None, None, 1440u64);
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().expect("flag value");
        match k.as_str() {
            "--name" => name = v,
            "--genesis" => genesis = Some(v.parse::<u64>().expect("genesis")),
            "--sha256d-bits" => bits = v.parse().expect("bits"),
            "--pa2-keys" => pa2 = Some(v),
            "--sa2-keys" => sa2 = Some(v),
            "--finality-activation" => act = v.parse().expect("height"),
            _ => panic!("unknown flag {k}"),
        }
    }
    let mut p = z0_node::NetworkParams::dev(genesis.expect("--genesis <unix time>"));
    assert!(!name.starts_with("z0-dev") && !name.starts_with("z0-test") && !name.starts_with("z0-main") && name != "z0", "not a dev network name: {name}");
    p.network = name;
    p.sha256d_target_bits = bits;
    p.qpow_target_bits = bits;
    p.scrypt_target_bits = None;
    let mut p = p.with_dev_development();
    if let Some(d) = &pa2 {
        p.payment_suites = vec![PaymentSuitePins {
            suite: 2,
            name: "PA2-V1".into(),
            kind: "pa2-v1".into(),
            protocol_version: None,
            activation_height: 0,
            sunset_height: None,
            keys: d.clone(),
            manifest_sha3_512: manifest_pin(d),
            params_id: "upstream-100bit-ls20".into(),
        }];
    }
    if let Some(d) = &sa2 {
        p.stake_suites = vec![StakeSuitePins {
            suite: 2,
            name: "SA2-V1".into(),
            kind: "sa2-v1".into(),
            protocol_version: None,
            activation_height: 0,
            sunset_height: None,
            keys: d.clone(),
            manifest_sha3_512: manifest_pin(d),
            params_id: "upstream-100bit-ls20".into(),
        }];
        p.finality = Some(FinalityPins::dev(act));
    }
    println!("{}", serde_json::to_string_pretty(&p).unwrap());
}

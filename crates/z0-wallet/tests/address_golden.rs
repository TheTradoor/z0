//! Seed to address vectors of main and test (testdata/address-golden.json): the same 24 words
//! give these exact strings in every release. The d2 owner bindings in the file come from
//! `pa2-prover binding`; payment-air tests/mldsa_d2.rs pins the same values.
//!
//! Regenerate only for a deliberate new address form (a new note version):
//! Z0_GOLDEN_WRITE=<file> Z0_PA2_PROVER=<pa2-prover> cargo test -p z0-wallet --test address_golden

use serde_json::{json, Map, Value};
use sha3::{Digest, Sha3_256};
use z0_wallet::address::short::ShortAddress;
use z0_wallet::address::AddressError;
use z0_wallet::subaddress::TagKey;
use z0_wallet::{AddressForm, CapabilityForm, KdfParams, Wallet, WalletError};

const PASS: &[u8] = b"golden vector passphrase";
const NETWORKS: [&str; 2] = ["z0-main", "z0-test"];
const KIND: &str = z0_wallet::node::MAIN_PAYMENT_KIND;

fn h(b: &[u8]) -> String {
    hex::encode(Sha3_256::digest(b))
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../testdata/address-golden.json")).unwrap()
}

fn phrases() -> Vec<(&'static str, String)> {
    vec![("zero", format!("{} art", ["abandon"; 23].join(" "))), ("0x42", z0_wallet::mnemonic::entropy_to_mnemonic(&[0x42; 32]).unwrap().to_string())]
}

/// The pinned bindings by key hash, as a binder.
fn pinned(v: &Value) -> impl Fn(&[u8]) -> Result<[u8; 64], WalletError> + '_ {
    move |pk| {
        let id = h(pk);
        v["seeds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["ml_dsa_pk_sha3_256"] == id.as_str())
            .and_then(|s| hex::decode(s["d2_binding"].as_str()?).ok()?.try_into().ok())
            .ok_or_else(|| WalletError::Format(format!("no pinned binding for key {id}")))
    }
}

fn network_vector(w: &mut Wallet, keys: &z0_wallet::WalletKeys) -> Value {
    let chain = w.chain_id();
    let short = ShortAddress::of_capability(&chain, w.capability());
    let mut tagged = Vec::new();
    for _ in 0..3 {
        let a = w.new_address(Some(keys), "").unwrap();
        tagged.push(json!({"index": a.index, "tag": a.tag, "short": w.short_address(a.index).unwrap()}));
    }
    let tag_key = TagKey::from_kem_seed(keys.recipient_key().export_backup_seed().as_slice());
    let tags: Vec<Value> = (1..=5u32).map(|i| json!([i, hex::encode(tag_key.tag(i))])).collect();
    json!({
        "chain_id": hex::encode(chain),
        "capability_sha3_256": h(w.capability()),
        "address": w.address(),
        "handle": hex::encode(short.handle),
        "short": w.short_address(0).unwrap(),
        "tagged": tagged,
        "tags": tags,
    })
}

fn compute(binder: &dyn Fn(&[u8]) -> Result<[u8; 64], WalletError>) -> Value {
    let mut seeds = Vec::new();
    for (name, phrase) in phrases() {
        let mut nets = Map::new();
        let mut keys_part = None;
        for net in NETWORKS {
            let mut w = Wallet::restore_from_phrase_as(net, &phrase, PASS, KdfParams::insecure_for_tests(), 0, CapabilityForm::V3(Some((KIND, binder)))).unwrap();
            let keys = w.unlock(PASS).unwrap();
            let pk = keys.authorization_key().public_key();
            keys_part.get_or_insert_with(|| {
                json!({
                    "ml_dsa_pk_sha3_256": h(&pk),
                    "ml_kem_pk_sha3_256": h(&keys.recipient_key().public_key()),
                    "nullifier_secret_sha3_256": h(keys.nullifier_secret().export_backup().as_slice()),
                    "d2_binding": hex::encode(binder(&pk).unwrap()),
                })
            });
            nets.insert(net.into(), network_vector(&mut w, &keys));
        }
        let mut s = keys_part.unwrap();
        s["name"] = json!(name);
        s["phrase"] = json!(phrase);
        s["networks"] = Value::Object(nets);
        seeds.push(s);
    }
    json!({"form": {"note_version": 3, "binding": KIND}, "seeds": seeds})
}

#[test]
fn seeds_give_the_pinned_addresses() {
    if let Some(out) = std::env::var_os("Z0_GOLDEN_WRITE") {
        let exe = std::path::PathBuf::from(std::env::var_os("Z0_PA2_PROVER").expect("Z0_PA2_PROVER"));
        let check = z0_wallet::recovery::keys_from_entropy(&[0; 32]).unwrap().authorization_key().public_key();
        eprintln!("check binding {}", hex::encode(z0_wallet::prover::owner_binding(&exe, KIND, &check).unwrap()));
        let v = compute(&|pk: &[u8]| z0_wallet::prover::owner_binding(&exe, KIND, pk));
        std::fs::write(out, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
        return;
    }
    let want = vectors();
    let got = compute(&pinned(&want));
    assert_eq!(got["form"], want["form"]);
    for (g, w) in got["seeds"].as_array().unwrap().iter().zip(want["seeds"].as_array().unwrap()) {
        for k in ["name", "phrase", "ml_dsa_pk_sha3_256", "ml_kem_pk_sha3_256", "nullifier_secret_sha3_256", "d2_binding"] {
            assert_eq!(g[k], w[k], "{} {k}", w["name"]);
        }
        for net in NETWORKS {
            let (g, w2) = (&g["networks"][net], &w["networks"][net]);
            for k in ["chain_id", "capability_sha3_256", "address", "handle", "short", "tagged", "tags"] {
                assert_eq!(g[k], w2[k], "{} {net} {k}", w["name"]);
            }
        }
    }
    assert_eq!(got, want);
}

#[test]
fn vector_shape_and_networks() {
    let v = vectors();
    let zero = &v["seeds"][0];
    assert_eq!(zero["d2_binding"], z0_wallet::store::MAIN_CHECK_BINDING, "the binder check value is the zero phrase's binding");
    assert_eq!(serde_json::from_value::<AddressForm>(v["form"].clone()).unwrap(), AddressForm::main());
    for s in v["seeds"].as_array().unwrap() {
        let main = s["networks"]["z0-main"]["address"].as_str().unwrap();
        let test = s["networks"]["z0-test"]["address"].as_str().unwrap();
        assert!(main.starts_with("z01") && test.starts_with("z0t1"));
        assert_eq!((main.len(), test.len()), (2873, 2874));
        let chain = |n: &str| z0_wallet::chain_id_for_network(n);
        assert_eq!(hex::encode(Sha3_256::digest(z0_wallet::address::decode(main, chain("z0-main")).unwrap())), s["networks"]["z0-main"]["capability_sha3_256"]);
        assert!(matches!(z0_wallet::address::decode(main, chain("z0-test")), Err(AddressError::WrongNetwork { .. })));
        assert!(matches!(z0_wallet::address::decode(test, chain("z0-main")), Err(AddressError::WrongNetwork { .. })));
        for net in NETWORKS {
            let n = &s["networks"][net];
            let short = n["short"].as_str().unwrap();
            let other = if net == "z0-main" { "z0-test" } else { "z0-main" };
            assert!(ShortAddress::decode(short, &chain(other)).is_err());
            let d = ShortAddress::decode(short, &chain(net)).unwrap();
            assert_eq!((hex::encode(d.handle), d.tag), (n["handle"].as_str().unwrap().to_string(), None));
            for t in n["tagged"].as_array().unwrap() {
                let d = ShortAddress::decode(t["short"].as_str().unwrap(), &chain(net)).unwrap();
                assert_eq!(hex::encode(d.tag.unwrap()), t["tag"].as_str().unwrap());
                assert_eq!(hex::encode(d.handle), n["handle"].as_str().unwrap());
            }
        }
        // The tags do not depend on the network; the handle and the address do.
        assert_eq!(s["networks"]["z0-main"]["tags"], s["networks"]["z0-test"]["tags"]);
        assert_ne!(s["networks"]["z0-main"]["handle"], s["networks"]["z0-test"]["handle"]);
    }
}

#[test]
fn tags_are_a_permutation() {
    for (_, phrase) in phrases() {
        let keys = z0_wallet::recovery::keys_from_entropy(&z0_wallet::mnemonic::phrase_to_entropy(&phrase).unwrap()).unwrap();
        let key = TagKey::from_kem_seed(keys.recipient_key().export_backup_seed().as_slice());
        for i in (1..=5).chain([1000, 65_535, 65_536, (1 << 31) - 1]) {
            assert_eq!(key.index(key.tag(i)), i);
        }
    }
}

#[test]
fn other_forms_are_refused_not_another_address() {
    let v = vectors();
    let binder = pinned(&v);
    let (_, phrase) = &phrases()[0];
    let sha3 = |pk: &[u8]| -> Result<[u8; 64], WalletError> { Ok(Sha3_256::digest(pk).iter().chain(Sha3_256::digest(pk).iter()).copied().collect::<Vec<u8>>().try_into().unwrap()) };
    for net in NETWORKS {
        for form in [CapabilityForm::V2, CapabilityForm::V3(None), CapabilityForm::V3(Some(("pa2-v1-pqzk", &binder))), CapabilityForm::V3(Some((KIND, &sha3)))] {
            assert!(Wallet::restore_from_phrase_as(net, phrase, PASS, KdfParams::insecure_for_tests(), 0, form).is_err(), "{net} {}", form.form());
        }
        let w = Wallet::restore_from_phrase_as(net, phrase, PASS, KdfParams::insecure_for_tests(), 0, CapabilityForm::V3(Some((KIND, &binder)))).unwrap();
        assert_eq!(w.address(), v["seeds"][0]["networks"][net]["address"].as_str().unwrap());
    }
}

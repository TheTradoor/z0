//! `z0-wallet create` and `restore` without form options take the address form of the
//! network: from the node, else from the rules of main and test, and never a version 2 address
//! there by default.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};
use z0_wallet::Wallet;

const PASS: &str = "cli form passphrase";
const BINDING: [u8; 64] = [0x5a; 64];

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0wallet-cli-form-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("rpc-token"), "token").unwrap();
    d
}

/// A node answering `getinfo` with `info` and `getpaymentsuites` with `suites`.
fn node(info: Value, suites: Value) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut len = 0;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let req: Value = serde_json::from_slice(&body).unwrap();
            let answer = match req["method"].as_str() {
                Some("getinfo") => json!({"result": info}),
                Some("getpaymentsuites") => json!({"result": suites}),
                _ => json!({"error": "unknown method"}),
            }
            .to_string();
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
        }
    });
    url
}

fn info(network: &str, note_version: Option<u16>) -> Value {
    let mut v = json!({"network": network, "chain_id": hex::encode(z0_wallet::chain_id_for_network(network)), "protocol_version": 1, "height": 10});
    if let Some(n) = note_version {
        v["note_version"] = json!(n);
    }
    v
}

fn d2_suites() -> Value {
    json!({"suites": [{"suite": 1, "kind": "pa2-v1-pqzk", "active_next": false}, {"suite": 2, "kind": "pa2-d2-pqzk", "active_next": true}]})
}

/// A stand-in for `pa2-prover binding`: the pinned binding for the check key, a fixed one for
/// every other key.
fn binding_prover(d: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let check = z0_wallet::recovery::keys_from_entropy(&[0; 32]).unwrap().authorization_key().public_key();
    let p = d.join("fake-pa2-prover");
    let script = format!(
        "#!/bin/sh\ntest \"$1 $2 $3\" = \"binding --kind pa2-d2-pqzk\" || exit 3\nif [ \"$5\" = \"{}\" ]; then echo '{{\"binding\":\"{}\"}}'; else echo '{{\"binding\":\"{}\"}}'; fi\n",
        hex::encode(check),
        z0_wallet::store::MAIN_CHECK_BINDING,
        hex::encode(BINDING)
    );
    std::fs::write(&p, script).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn wallet_cli(d: &Path, prover: Option<&Path>, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_z0-wallet"));
    c.args(args).current_dir(d).env("Z0_WALLET_PASSPHRASE", PASS).env("PATH", d).env_remove("Z0_PA2_PROVER");
    if let Some(p) = prover {
        c.env("Z0_PA2_PROVER", p);
    }
    c.output().unwrap()
}

fn ok(o: &Output) -> String {
    assert!(o.status.success(), "stdout {} stderr {}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn phrase_of(stdout: &str) -> String {
    let words: Vec<&str> = stdout.split_whitespace().skip_while(|w| *w != "1.").filter(|w| !w.ends_with('.')).take(24).collect();
    assert_eq!(words.len(), 24, "{stdout}");
    words.join(" ")
}

fn is_d2_v3(w: &Wallet) -> bool {
    let cap = w.capability();
    w.is_tagged() && cap.windows(35).any(|x| x == b"z0.relation.recipient-capability.v3") && cap.windows(64).any(|x| x == BINDING)
}

#[test]
fn create_and_restore_without_options_take_version_3_from_the_node() {
    let d = dir("v3");
    let prover = binding_prover(&d);
    let url = node(info("z0-test", Some(3)), d2_suites());
    let node_args = ["--node", url.as_str(), "--token-file", "rpc-token"];

    let out = ok(&wallet_cli(&d, Some(&prover), &[&["--wallet", "w.json", "create", "--network", "z0-test"][..], &node_args].concat()));
    assert!(out.contains("note version: 3"), "{out}");
    let w = Wallet::open(&d.join("w.json"), PASS.as_bytes()).unwrap();
    assert!(is_d2_v3(&w), "a version 3 address with the d2 binding");
    // Both forms at creation, the short one marked as not usable yet.
    let short = w.short_address(0).unwrap();
    let n = short.len();
    assert!(out.contains(&format!("{}\nshort address ({n} characters, not usable yet, it needs a registration):\n{short}\n", w.address())), "{out}");
    let shown = ok(&wallet_cli(&d, None, &[&["--wallet", "w.json", "address"][..], &node_args].concat()));
    assert!(shown.contains(&format!("{}\nshort address ({n} characters, this network has no address registry):\n{short}\n", w.address())), "{shown}");

    std::fs::write(d.join("phrase"), phrase_of(&out)).unwrap();
    let out = ok(&wallet_cli(&d, Some(&prover), &[&["--wallet", "r.json", "restore", "--phrase-file", "phrase", "--network", "z0-test"][..], &node_args].concat()));
    assert!(out.contains("note version: 3"), "{out}");
    let r = Wallet::open(&d.join("r.json"), PASS.as_bytes()).unwrap();
    assert_eq!(r.capability(), w.capability(), "the restore makes the same address");

    // A node that does not report its note version is version 3 on test.
    let quiet = node(info("z0-test", None), json!({"suites": []}));
    ok(&wallet_cli(&d, Some(&prover), &["--wallet", "q.json", "create", "--network", "z0-test", "--node", &quiet, "--token-file", "rpc-token"]));
    assert!(is_d2_v3(&Wallet::open(&d.join("q.json"), PASS.as_bytes()).unwrap()));

    // A node of another network is not asked for this one's form.
    let o = wallet_cli(&d, Some(&prover), &["--wallet", "x.json", "create", "--network", "z0-main", "--node", &url, "--token-file", "rpc-token"]);
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("the node is on network z0-test, not z0-main"));
    assert!(!d.join("x.json").exists());
    std::fs::remove_dir_all(&d).ok();
}

#[test]
fn main_without_a_node_takes_the_rules_and_refuses_without_a_prover() {
    let d = dir("offline");
    let prover = binding_prover(&d);
    let gone = format!("http://{}", TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap());
    let args = |file: &'static str| ["--wallet", file, "create", "--network", "z0-main", "--node", gone.as_str(), "--token-file", "rpc-token"].map(String::from);

    let out = ok(&wallet_cli(&d, Some(&prover), &args("w.json").each_ref().map(String::as_str)));
    assert!(out.contains("note version: 3"), "{out}");
    assert!(is_d2_v3(&Wallet::open(&d.join("w.json"), PASS.as_bytes()).unwrap()));

    // No prover anywhere: refused, and no version 2 wallet instead.
    let beside = Path::new(env!("CARGO_BIN_EXE_z0-wallet")).with_file_name("pa2-prover");
    if !beside.exists() {
        let o = wallet_cli(&d, None, &args("none.json").each_ref().map(String::as_str));
        let e = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && e.contains("no pa2-prover was found") && e.contains("--binding-prover"), "{e}");
        assert!(!d.join("none.json").exists());
    }
    // A prover that fails: refused as well.
    let o = wallet_cli(&d, Some(&d.join("missing-prover")), &args("bad.json").each_ref().map(String::as_str));
    assert!(!o.status.success());
    assert!(!d.join("bad.json").exists());

    // Another form is refused even when asked for.
    for (file, extra) in [("v2.json", ["--note-version", "2"]), ("k.json", ["--binding-kind", "pa2-d2"])] {
        let mut explicit = args(file).to_vec();
        explicit.extend(extra.map(String::from));
        let o = wallet_cli(&d, Some(&prover), &explicit.iter().map(String::as_str).collect::<Vec<_>>());
        let e = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && e.contains("fixed by its rules"), "{e}");
        assert!(!d.join(file).exists());
    }
    std::fs::remove_dir_all(&d).ok();
}

fn after<'a>(out: &'a str, label: &str) -> &'a str {
    let i = out.find(label).unwrap_or_else(|| panic!("{label} in {out}"));
    out[i..].lines().nth(1).unwrap()
}

/// The mainnet address of a test wallet's words, offline, is the address a wallet restored on
/// main shows when connected to a main node, and the golden vector of these words.
#[test]
fn offline_main_address_is_the_connected_one() {
    let d = dir("offline-main");
    let prover = binding_prover(&d);
    let gone = format!("http://{}", TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap());
    std::fs::write(d.join("phrase"), format!("{} art", ["abandon"; 23].join(" "))).unwrap();
    let test_node = node(info("z0-test", Some(3)), d2_suites());
    ok(&wallet_cli(&d, Some(&prover), &["--wallet", "t.json", "restore", "--phrase-file", "phrase", "--network", "z0-test", "--node", &test_node, "--token-file", "rpc-token"]));

    let offline = |net: &str| ok(&wallet_cli(&d, Some(&prover), &["--wallet", "t.json", "address", "--network", net, "--node", &gone, "--token-file", "rpc-token"]));
    let main = offline("main");
    let (address, short, cap) = (after(&main, "address ("), after(&main, "short address ("), after(&main, "capability ("));
    assert_eq!(offline("z0-main"), main);
    let hex_only = ok(&wallet_cli(&d, Some(&prover), &["--wallet", "t.json", "address", "--network", "main", "--hex"]));
    assert_eq!(hex_only.trim(), cap);

    let main_node = node(info("z0-main", Some(3)), d2_suites());
    ok(&wallet_cli(&d, Some(&prover), &["--wallet", "m.json", "restore", "--phrase-file", "phrase", "--network", "z0-main", "--node", &main_node, "--token-file", "rpc-token"]));
    let m = Wallet::open(&d.join("m.json"), PASS.as_bytes()).unwrap();
    assert_eq!((address, short, cap), (m.address().as_str(), m.short_address(0).unwrap().as_str(), m.capability_hex()));
    let shown = ok(&wallet_cli(&d, None, &["--wallet", "m.json", "address", "--node", &main_node, "--token-file", "rpc-token"]));
    assert!(shown.contains(&format!("\n{address}\n")), "{shown}");

    let golden: Value = serde_json::from_str(include_str!("../testdata/address-golden.json")).unwrap();
    assert_eq!(address, golden["seeds"][0]["networks"]["z0-main"]["address"].as_str().unwrap());
    let test = offline("test");
    assert_eq!(after(&test, "address ("), Wallet::open(&d.join("t.json"), PASS.as_bytes()).unwrap().address());
    assert_eq!(after(&test, "address ("), golden["seeds"][0]["networks"]["z0-test"]["address"].as_str().unwrap());

    let o = wallet_cli(&d, Some(&prover), &["--wallet", "t.json", "address", "--network", "z0-dev"]);
    assert!(!o.status.success());
    std::fs::remove_dir_all(&d).ok();
}

/// A restore against nodes that list other suites: the address of the words or an error,
/// never another address.
#[test]
fn restore_gives_the_same_address_whatever_suites_the_node_lists() {
    let d = dir("suites");
    let prover = binding_prover(&d);
    let gone = format!("http://{}", TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap());
    std::fs::write(d.join("phrase"), format!("{} art", ["abandon"; 23].join(" "))).unwrap();
    let restore = |file: &str, url: &str| {
        wallet_cli(&d, Some(&prover), &["--wallet", file, "restore", "--phrase-file", "phrase", "--network", "z0-test", "--node", url, "--token-file", "rpc-token"])
    };
    ok(&restore("ref.json", &gone));
    let want = Wallet::open(&d.join("ref.json"), PASS.as_bytes()).unwrap();
    assert_eq!(want.address_form(), Some(&z0_wallet::AddressForm::main()));

    let suite = |n: u64, kind: &str, active: bool| json!({"suite": n, "kind": kind, "active_next": active});
    let same = [
        ("none", json!({"suites": []})),
        ("broken", json!("not a suite list")),
        ("d2", d2_suites()),
        ("renamed", json!({"suites": [suite(2, "pa2-d2-pqzk", true), suite(3, "pa2-d2-pqzk-v2", true)]})),
        ("newer", json!({"suites": [suite(2, "pa2-d2-pqzk", true), suite(3, "pa3-x-pqzk", true)]})),
        ("v1 newest", json!({"suites": [suite(2, "pa2-d2-pqzk", true), suite(3, "pa2-v1-pqzk", true)]})),
        ("sunset", json!({"suites": [suite(2, "pa2-d2-pqzk", false), suite(3, "pa2-d2-pqzk-k3", true)]})),
    ];
    for (i, (case, suites)) in same.into_iter().enumerate() {
        let file = format!("same{i}.json");
        ok(&restore(&file, &node(info("z0-test", Some(3)), suites)));
        let r = Wallet::open(&d.join(&file), PASS.as_bytes()).unwrap();
        assert_eq!((r.address(), r.address_form()), (want.address(), want.address_form()), "{case}");
    }
    let refused = [
        ("only a new kind", json!({"suites": [suite(2, "pa2-d2-pqzk", false), suite(3, "pa3-x-pqzk", true)]})),
        ("only v1", json!({"suites": [suite(1, "pa2-v1-pqzk", true)]})),
        ("unnamed", json!({"suites": [{"suite": 4, "active_next": true}]})),
    ];
    for (i, (case, suites)) in refused.into_iter().enumerate() {
        let file = format!("refused{i}.json");
        let o = restore(&file, &node(info("z0-test", Some(3)), suites));
        let e = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && e.contains("proves the pa2-d2-pqzk owner binding"), "{case}: {e}");
        assert!(!d.join(&file).exists(), "{case}");
    }
    let o = restore("v2node.json", &node(info("z0-test", Some(2)), json!({"suites": []})));
    assert!(!o.status.success() && !d.join("v2node.json").exists());
    std::fs::remove_dir_all(&d).ok();
}

#[test]
fn a_dev_network_keeps_version_2() {
    let d = dir("dev");
    let url = node(info("z0-dev", None), json!({"suites": []}));
    let out = ok(&wallet_cli(&d, None, &["--wallet", "w.json", "create", "--network", "z0-dev", "--node", &url, "--token-file", "rpc-token"]));
    assert!(out.contains("note version: 2"), "{out}");
    let w = Wallet::open(&d.join("w.json"), PASS.as_bytes()).unwrap();
    assert!(!w.is_tagged());
    std::fs::write(d.join("phrase"), phrase_of(&out)).unwrap();
    ok(&wallet_cli(&d, None, &["--wallet", "r.json", "restore", "--phrase-file", "phrase", "--network", "z0-dev", "--node", &url, "--token-file", "rpc-token"]));
    assert_eq!(Wallet::open(&d.join("r.json"), PASS.as_bytes()).unwrap().capability(), w.capability());

    // No node at all: still version 2 on dev.
    let gone = format!("http://{}", TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap());
    ok(&wallet_cli(&d, None, &["--wallet", "o.json", "create", "--network", "z0-dev", "--node", &gone, "--token-file", "rpc-token"]));
    assert!(!Wallet::open(&d.join("o.json"), PASS.as_bytes()).unwrap().is_tagged());
    std::fs::remove_dir_all(&d).ok();
}

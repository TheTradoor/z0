//! Print a DEV `network.json` (with the deterministic dev development capability).
//! Usage: cargo run --example default_network_json -- <genesis_time>
fn main() {
    let genesis: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).expect("usage: default_network_json <genesis_time>");
    println!("{}", serde_json::to_string_pretty(&z0_node::NetworkParams::dev(genesis)).unwrap());
}

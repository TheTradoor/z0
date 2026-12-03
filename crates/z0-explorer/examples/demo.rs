//! A throwaway dev network served by the explorer, for screenshots and manual checks:
//! `cargo run -p z0-explorer --example demo -- [listen address]` (default 127.0.0.1:9950).
//! The node uses easy PoW and the TEST DOUBLE payment verifier; nothing here is a real network.
#[path = "../tests/common/mod.rs"]
mod common;

use std::sync::Arc;

use z0_explorer::{serve, Explorer, NodeFactory};
use z0_wallet::{KdfParams, NodeRpc, Wallet};

fn main() {
    let listen = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:9950".into());
    let dir = std::env::temp_dir().join(format!("z0explorer-demo-{}", std::process::id()));
    let blocks = 360u64;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let t0 = now - 60 * (blocks + 2);
    let node = common::open(&dir, t0);
    let pools: Vec<Wallet> = (0..3).map(|_| Wallet::create("z0-dev", b"demo passphrase", KdfParams::insecure_for_tests()).unwrap()).collect();
    let shop = Wallet::create("z0-dev", b"demo passphrase", KdfParams::insecure_for_tests()).unwrap();
    for h in 1..=blocks {
        if h > 40 && h % 7 == 0 {
            for k in 0..(h % 3 + 1) {
                common::submit_payment(&node, &[(shop.capability().to_vec(), 1_000_000 * (k + 1)), (pools[0].capability().to_vec(), 0)], [0, 1_000, 10_000][(h % 3) as usize]);
            }
        }
        let payout = pools[(h % 3) as usize].capability_hex().to_string();
        common::mine(&node, &payout, t0, 60);
    }
    eprintln!("demo chain at height {}; explorer on http://{listen}", node.lock().unwrap().height());
    let factory: NodeFactory = Arc::new(move || Box::new(common::Shared(node.clone())) as Box<dyn NodeRpc>);
    serve(Arc::new(Explorer::new(factory)), &listen).unwrap();
}

//! z0d killed (SIGKILL) at random points while it appends blocks and writes checkpoints: every
//! restart must give the state a clean full replay of the block store gives.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use z0_mining::treasury::TreasuryParams;
use z0_mining::parents::ProofFamily;
use z0_mining::{Seal, Submitted};
use z0_node::Node;

const T0: u64 = 1_900_000_000;

fn params() -> z0_node::NetworkParams {
    let mut p = z0_node::NetworkParams::dev(T0);
    p.qpow_target_bits = 250;
    p
}

fn mine(node: &mut Node) -> Submitted {
    let time = T0 + 60 * (node.height() + 1);
    let t = node.template(ProofFamily::QuantusQpow, "crash", time).unwrap();
    let preimage = TreasuryParams::dev().quantus_rewards_preimage;
    let seal = Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(t.height as u8, preimage), t.commitment, &t.target_be, 1 << 24).unwrap());
    node.submit(&t.header.to_bytes(), &seal.to_bytes(), &Node::encode_body(&t.body), time).unwrap()
}

/// The process that gets killed: mines on the node in `Z0_CRASH_DIR` until it dies.
#[test]
fn crash_child() {
    let Some(dir) = std::env::var_os("Z0_CRASH_DIR") else { return };
    let (mut node, _) = Node::open_with(Path::new(&dir), params()).unwrap();
    node.set_checkpoint_every(2);
    loop {
        assert_eq!(mine(&mut node), Submitted::Extended);
    }
}

fn state(dir: &Path) -> (u64, z0_ledger::BlockId, z0_relation::Digest64, Option<u64>) {
    let (node, report) = Node::open_with(dir, params()).unwrap();
    let l = node.chain().ledger();
    (l.tip_height(), l.tip_id(), l.state_digest(), report.checkpoint)
}

#[test]
fn killed_mid_write_restarts_to_the_state_of_a_full_replay() {
    let dir: PathBuf = std::env::temp_dir().join(format!("z0node-crash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut from_checkpoint = 0;
    let mut last = 0;
    for round in 0..8u64 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash_child", "--nocapture", "--test-threads=1"])
            .env("Z0_CRASH_DIR", &dir)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(900 + 311 * round));
        child.kill().unwrap();
        child.wait().unwrap();
        let (height, tip, digest, checkpoint) = state(&dir);
        assert!(height >= last, "round {round}: height {height} after {last}");
        last = height;
        from_checkpoint += usize::from(checkpoint.is_some());
        // The restart just above wrote a fresh checkpoint: drop it and replay everything.
        let _ = std::fs::remove_file(dir.join(z0_node::checkpoint::CHECKPOINT_FILE));
        let (h2, tip2, digest2, none) = state(&dir);
        assert_eq!((h2, tip2, digest2, none), (height, tip, digest, None), "round {round}");
    }
    assert!(last >= 20, "only {last} blocks mined");
    assert!(from_checkpoint >= 4, "{from_checkpoint} restarts used a checkpoint");
    let _ = std::fs::remove_dir_all(&dir);
}

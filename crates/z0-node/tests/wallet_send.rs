//! The wallet send flow end to end against an embedded z0d, with the context-bound TEST DOUBLE
//! verifier as suite 1 (it accepts a "proof" only if it equals SHA3-512(statement ||
//! ledger-derived context), so it still checks the wallet proved against exactly the context the
//! ledger uses). Everything else is real: the reward note matures for 10080 real blocks, the
//! wallet builds the full private witness from the node's witness RPCs and the pinned relation
//! accepts it natively (`evaluate_transport_payment` inside `prepare_send`), the payment is admitted,
//! mined, seen spent, and both outputs are found by trial decryption. Then B spends the payment
//! note it received (an ORDINARY origin, no maturity), after a pending send of it expired.
//! The same flow with a real PA2 proof is `wallet_send_pa2.rs`.
mod wallet_flow;

use std::sync::{Arc, Mutex};
use std::time::Instant;

use sha3::{Digest, Sha3_512};
use wallet_flow::*;
use z0_ledger::PaymentProofVerifier;
use z0_node::Node;
use z0_relation::TransportContext;
use z0_wallet::{prepare_send, receive, record_pending, submit, sync, KdfParams, SendRequest, Submitted, Wallet};

struct ContextBound;
fn proof_for(statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.test-proof");
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    h.finalize().to_vec()
}
impl PaymentProofVerifier for ContextBound {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        (p == proof_for(s, c).as_slice()).then_some(()).ok_or_else(|| "proof not bound to this context".into())
    }
}

#[test]
fn wallet_sends_receives_and_spends_received_notes() {
    let d = dir("double");
    let node = Mutex::new(Node::open_with_verifier(&d.join("node"), params(), Arc::new(ContextBound)).unwrap().0);
    let (a_path, b_path) = (d.join("a.json"), d.join("b.json"));
    let (mut a, mut b) = (wallet(&a_path), wallet(&b_path));
    let mut rpc = InProcess(&node);

    // Not mature yet: nothing to spend.
    mature_chain(&node, &a, 100);
    sync(&mut a, &mut rpc).unwrap();
    assert_eq!(a.scan().notes.len(), 1);
    let keys = a.unlock(PASS).unwrap();
    let req = SendRequest { recipient: b.capability().to_vec(), label: String::new(), amount: 1000, fee: FEE };
    let e = prepare_send(&a, &keys, &mut rpc, &req).unwrap_err().to_string();
    assert!(e.contains("insufficient spendable funds"), "{e}");
    drop(keys);

    let t = Instant::now();
    while node.lock().unwrap().height() < 10_081 {
        mine(&node, "someone-else");
    }
    eprintln!("mined to 10081 in {:?}", t.elapsed());
    sync(&mut a, &mut rpc).unwrap();
    let input = a.scan().notes[0].amount;
    assert_eq!(a.balance().spendable, input, "mature at 10081 and below the anchor height");

    let amount = input / 3;
    let sent = send_and_submit(&node, &mut a, &a_path, &b, amount, 3, &mut |p| proof_for(&p.statement, &p.context));
    assert_eq!(sent.prepared.outputs.len(), 2, "recipient + change");
    assert_eq!(sent.prepared.reference_height, 10_081);
    // Locked while pending; a second send finds nothing to spend.
    assert_eq!((a.balance().pending_out, a.balance().spendable), (input, 0));
    let keys = a.unlock(PASS).unwrap();
    assert!(prepare_send(&a, &keys, &mut rpc, &req).is_err());
    drop(keys);
    assert_eq!(mine(&node, "someone-else"), 1, "the payment is mined 4 blocks after its reference height");
    check_after_mining(&node, &mut a, &mut b, &sent, input);
    settle(&node, &mut a, &mut b);

    // Restore B from its backup (sealed keys + public capability only) into a new encrypted
    // file: no scan state is restored. A rescan from genesis finds nothing by itself (B has no
    // reward notes); trial decryption with the keys re-finds the received payment.
    let (backup, recovery) = b.export_backup(PASS).unwrap();
    let r_path = d.join("b-restored.json");
    Wallet::restore(&backup, recovery, b"restored passphrase", KdfParams::insecure_for_tests()).unwrap().save_new(&r_path).unwrap();
    let (mut r, kr) = Wallet::open_with_keys(&r_path, b"restored passphrase").unwrap();
    assert!(r.scan().notes.is_empty() && r.scan().cursor().is_none());
    sync(&mut r, &mut rpc).unwrap();
    assert!(r.scan().notes.is_empty(), "payment notes are not visible without trial decryption");
    let rr = receive(&mut r, &kr, &mut rpc).unwrap();
    assert_eq!((rr.new_notes, rr.received), (1, amount), "restore + rescan + receive re-finds the payment");
    assert_eq!(r.balance(), b.balance());
    assert_eq!(r.scan().notes, b.scan().notes);
    r.save(&r_path).unwrap();
    assert_eq!(Wallet::open(&r_path, b"restored passphrase").unwrap().scan(), r.scan());
    drop(kr);

    // B spends its received (ordinary) note back to A, exactly (fee 0, no change)... after first
    // letting a recorded-but-never-mined send of it expire and release the note. Shape padding:
    // still 1 -> 2, the second output a zero-value note to B itself, which the relation accepts
    // (`prepare_send` runs it natively) and the ledger connects.
    let kb = b.unlock(PASS).unwrap();
    let back = SendRequest { recipient: a.capability().to_vec(), label: "A".into(), amount, fee: 0 };
    let p = prepare_send(&b, &kb, &mut rpc, &back).unwrap();
    assert_eq!((p.outputs.len(), p.change), (2, 0), "exact amount: recipient + zero-value change");
    assert_eq!(z0_relation::PaymentStatement::from_bytes(&p.statement).unwrap().outputs.len(), 2);
    let tip = node.lock().unwrap().height();
    let fake = Submitted { id: "00".repeat(64), reference_height: tip, valid_until_height: tip + 2 };
    record_pending(&mut b, &p, &fake, 0);
    assert_eq!(b.balance().spendable, 0);
    mine(&node, "someone-else");
    assert_eq!(sync(&mut b, &mut rpc).unwrap().expired_pending, 0);
    mine(&node, "someone-else");
    assert_eq!(sync(&mut b, &mut rpc).unwrap().expired_pending, 1, "tip reached valid_until_height unmined: released");
    assert_eq!(b.balance().spendable, amount);
    let p = prepare_send(&b, &kb, &mut rpc, &back).unwrap();
    let s = submit(&mut rpc, &p, &proof_for(&p.statement, &p.context)).unwrap();
    record_pending(&mut b, &p, &s, 0);
    assert_eq!(mine(&node, "someone-else"), 1);
    assert_eq!(sync(&mut b, &mut rpc).unwrap().spent_notes, 1);
    assert_eq!(b.balance().total, 0);
    let rb = receive(&mut b, &kb, &mut rpc).unwrap();
    assert_eq!((rb.new_notes, rb.received, b.balance().total), (0, 0, 0), "B's zero-value padding output is not tracked");
    sync(&mut a, &mut rpc).unwrap();
    let ka = a.unlock(PASS).unwrap();
    let r = receive(&mut a, &ka, &mut rpc).unwrap();
    assert_eq!((r.new_notes, r.received), (1, amount));
    assert_eq!(a.balance().total, input - FEE, "the input minus the fee came back");
    // Reloading the wallet file keeps everything (pending, nullifiers, payment notes).
    a.save(&a_path).unwrap();
    let reloaded = Wallet::open(&a_path, PASS).unwrap();
    assert_eq!(reloaded.scan(), a.scan());
    let _ = std::fs::remove_dir_all(&d);
}

//! The finality voting duty (`z0_wallet::vote_duty`) against a scripted node: the journal
//! refuses double and surround votes (also after reopening), a copy of it on another machine is
//! refused, and two installations paired with the same bond never both vote (only the
//! registered installation's key votes).

use serde_json::{json, Value};
use z0_ledger::finality::{key_id, VoteLink};
use z0_wallet::node::NodeRpc;
use z0_wallet::vote_duty::{JournalRefusal, VoteDuty, VoteJournal, VoterBond};
use z0_wallet::WalletError;
use zeroize::Zeroizing;

const CHAIN: [u8; 32] = [7; 32];

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("z0-vote-duty-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn link(period: u64, s: u64, t: u64, id: u8) -> VoteLink {
    VoteLink { sig_suite: 1, period, source_slot: s, source_id: [1; 64], target_slot: t, target_id: [id; 64] }
}

fn bond() -> VoterBond {
    VoterBond { label: 0, voting_seed: Zeroizing::new([3; 32]), stake_secret: Zeroizing::new([4; 32]) }
}

#[test]
fn journal_refuses_double_and_surround_votes_across_restarts() {
    let d = tmp("journal");
    let p = d.join("w.votes");
    let kid = [9u8; 64];
    {
        let mut j = VoteJournal::open_or_create(&p, CHAIN).unwrap();
        assert!(VoteJournal::open_or_create(&p, CHAIN).is_err(), "locked");
        assert_eq!(j.reserve(&link(5, 10, 12, 1), &kid).unwrap(), Ok(()));
        assert_eq!(j.reserve(&link(5, 10, 12, 1), &kid).unwrap(), Ok(()), "the same link again");
        assert_eq!(j.reserve(&link(5, 11, 12, 2), &kid).unwrap(), Err(JournalRefusal::DoubleVote));
        assert_eq!(j.reserve(&link(5, 12, 13, 1), &kid).unwrap(), Ok(()), "consecutive links are honest");
    }
    let mut j = VoteJournal::open_or_create(&p, CHAIN).unwrap();
    assert_eq!(j.records().len(), 2);
    assert_eq!(j.reserve(&link(5, 9, 14, 1), &kid).unwrap(), Err(JournalRefusal::SurroundVote), "9 -> 14 surrounds 10 -> 12");
    assert_eq!(j.reserve(&link(5, 11, 12, 3), &kid).unwrap(), Err(JournalRefusal::DoubleVote), "after a restart too");
    assert_eq!(j.reserve(&link(5, 11, 12, 3), &[8; 64]).unwrap(), Ok(()), "another key");
    std::fs::remove_dir_all(&d).ok();
}

#[test]
fn journal_refuses_a_surround_across_its_own_key_change() {
    let d = tmp("keychange");
    let p = d.join("w.votes");
    let (b, other) = ([1u8; 32], [2u8; 32]);
    let (k240, k241) = ([9u8; 64], [10u8; 64]);
    {
        let mut j = VoteJournal::open_or_create(&p, CHAIN).unwrap();
        assert_eq!(j.reserve_for(&link(240, 1441, 1442, 1), &k240, &b).unwrap(), Ok(()));
    }
    let mut j = VoteJournal::open_or_create(&p, CHAIN).unwrap();
    let outer = link(241, 1440, 1446, 1);
    assert_eq!(j.reserve_for(&outer, &k241, &b).unwrap(), Err(JournalRefusal::SurroundVote), "the next period's key, after a restart");
    assert_eq!(j.reserve(&outer, &k241).unwrap(), Ok(()), "without the bond only the key's own records count");
    assert_eq!(j.reserve_for(&link(241, 1440, 1447, 1), &[11; 64], &other).unwrap(), Ok(()), "another bond");
    assert_eq!(j.reserve_for(&link(242, 1442, 1452, 1), &[12; 64], &b).unwrap(), Ok(()), "a consecutive link is honest");
    std::fs::remove_dir_all(&d).ok();
}

#[test]
fn journal_writes_are_atomic_and_damage_fails_closed() {
    let d = tmp("atomic");
    let p = d.join("w.votes");
    let kid = [9u8; 64];
    let installation = {
        let mut j = VoteJournal::open_or_create(&p, CHAIN).unwrap();
        for t in 1..=20 {
            assert_eq!(j.reserve(&link(5, t - 1, t, 1), &kid).unwrap(), Ok(()));
        }
        j.installation()
    };
    let good = std::fs::read(&p).unwrap();
    assert!(good.ends_with(b"\n"));
    let names: Vec<String> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(names.iter().all(|n| n == "w.votes" || n == "w.votes.lock"), "no temporary file left: {names:?}");

    // A crash before the rename leaves a stray temporary file: the journal is the old one.
    std::fs::write(d.join("w.votes.tmp-1"), b"{\"torn").unwrap();
    {
        let mut j = VoteJournal::open_or_create(&p, CHAIN).unwrap();
        assert_eq!((j.records().len(), j.installation()), (20, installation));
        assert_eq!(j.reserve(&link(5, 6, 7, 2), &kid).unwrap(), Err(JournalRefusal::DoubleVote));
    }

    // Damage anywhere is refused, never read past.
    let first_nl = good.iter().position(|b| *b == b'\n').unwrap();
    let torn_tail = [&good[..], b"{\"period\":5,\"key"].concat();
    let mut torn_middle = good.clone();
    torn_middle.splice(first_nl + 10..first_nl + 15, b"#####".iter().copied());
    for (what, bytes) in [("torn tail", torn_tail), ("torn middle", torn_middle), ("empty", vec![]), ("no final newline", good[..first_nl].to_vec())] {
        std::fs::write(&p, &bytes).unwrap();
        let e = VoteJournal::open_or_create(&p, CHAIN).err().unwrap_or_else(|| panic!("{what}: opened"));
        assert!(e.to_string().contains("damaged"), "{what}: {e}");
        assert_eq!(std::fs::read(&p).unwrap(), bytes, "{what}: left as it was");
    }

    // Restored: everything is back.
    std::fs::write(&p, &good).unwrap();
    assert_eq!(VoteJournal::open_or_create(&p, CHAIN).unwrap().records().len(), 20);
    std::fs::remove_dir_all(&d).ok();
}

#[test]
fn a_journal_copied_to_another_machine_does_not_vote() {
    let d = tmp("host");
    let p = d.join("w.votes");
    let kid = [9u8; 64];
    let (here, there) = (Some([1u8; 32]), Some([2u8; 32]));
    {
        let mut j = VoteJournal::open_on(&p, CHAIN, None).unwrap();
        assert_eq!(j.reserve(&link(5, 10, 12, 1), &kid).unwrap(), Ok(()));
    }
    // A journal without a host is bound to the first machine that opens it.
    let installation = VoteJournal::open_on(&p, CHAIN, here).unwrap().installation();
    let bound = std::fs::read(&p).unwrap();
    let e = VoteJournal::open_on(&p, CHAIN, there).err().expect("opened on another machine");
    assert!(e.to_string().contains("another machine"), "{e}");
    assert_eq!(std::fs::read(&p).unwrap(), bound, "left as it was");
    let mut j = VoteJournal::open_on(&p, CHAIN, here).unwrap();
    assert_eq!((j.installation(), j.records().len()), (installation, 1));
    assert_eq!(j.reserve(&link(5, 11, 12, 2), &kid).unwrap(), Err(JournalRefusal::DoubleVote));
    drop(j);
    // Moved aside, the other machine starts a new installation: other session keys.
    std::fs::rename(&p, d.join("w.votes.old")).unwrap();
    let fresh = VoteJournal::open_on(&p, CHAIN, there).unwrap();
    assert_ne!(fresh.installation(), installation);
    assert!(fresh.records().is_empty());
    std::fs::remove_dir_all(&d).ok();
}

/// A node with one vote target and a voter set of the given key ids.
struct Scripted {
    link: VoteLink,
    keys: Vec<String>,
    submitted: Vec<Value>,
}

impl NodeRpc for Scripted {
    fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
        match method {
            "getvotetarget" => Ok(json!({"link_hex": hex::encode(self.link.to_bytes())})),
            "getvotekeys" => Ok(json!({"period": self.link.period, "keys": self.keys.iter().enumerate().map(|(i, k)| json!({"index": i, "key_id": k, "ejected": false})).collect::<Vec<_>>()})),
            "submitvote" => {
                self.submitted.push(params);
                Ok(json!({}))
            }
            m => Err(WalletError::Node(format!("unexpected {m}"))),
        }
    }
}

#[test]
fn only_the_registered_installation_votes() {
    let d = tmp("two");
    let mut a = VoteDuty::new(CHAIN, VoteJournal::open_or_create(&d.join("a.votes"), CHAIN).unwrap());
    let mut b = VoteDuty::new(CHAIN, VoteJournal::open_or_create(&d.join("b.votes"), CHAIN).unwrap());
    let l = link(240, 1440, 1441, 1);
    let (ka, kb) = (a.session_public_key(&bond(), 240), b.session_public_key(&bond(), 240));
    assert_ne!(ka, kb, "installations derive different session keys from one bundle");
    // The chain registered installation A's key (one registration per bond and period).
    let mut node = Scripted { link: l, keys: vec![hex::encode([0u8; 64]), hex::encode(key_id(&ka))], submitted: vec![] };
    let ra = a.step(&mut node, &[bond()]).unwrap();
    let rb = b.step(&mut node, &[bond()]).unwrap();
    assert_eq!(ra.bonds, vec![(0, "voted".to_string())]);
    assert_eq!(rb.bonds, vec![(0, "not registered by this installation".to_string())]);
    assert_eq!(node.submitted.len(), 1);
    assert_eq!(node.submitted[0]["key_index"], json!(1));
    assert!(b.journal().records().is_empty(), "B reserved nothing");
    // A target for the same slot on another branch: A refuses (journal), nothing is sent.
    node.link = link(240, 1440, 1441, 2);
    let ra = a.step(&mut node, &[bond()]).unwrap();
    assert!(ra.bonds[0].1.contains("DoubleVote"), "{:?}", ra.bonds);
    assert_eq!(node.submitted.len(), 1);
    std::fs::remove_dir_all(&d).ok();
}

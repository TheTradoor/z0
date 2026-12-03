//! Local journal tests only. No signing, proving, consensus opt-in or entropy is used.
#![cfg(unix)]

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha3::{Digest, Sha3_256};
use z0_wallet::stake_history::{
    HistoryError, HistoryTip, ReservationKey, SigningReservation, StakeHistory, MAX_HISTORY_ENTRIES,
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let id = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("z0-stake-history-{}-{id}", std::process::id()));
        // Never remove an existing directory to make a test pass.
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> PathBuf {
        self.0.join("history")
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key() -> ReservationKey {
    ReservationKey {
        chain_id: [1; 32],
        duty_id: [2; 32],
        epoch: 42,
        bond_commitment: [3; 64],
    }
}

fn open(path: &Path, tip: HistoryTip) -> StakeHistory {
    StakeHistory::open(path, Some(tip)).unwrap()
}

// Deterministic public fixture digests. Production callers must derive both values from
// the original bond witness and canonical statement, as required by the journal API.
fn reserve(
    history: &mut StakeHistory,
    key: ReservationKey,
    checkpoint: [u8; 64],
) -> Result<SigningReservation, HistoryError> {
    history.reserve(key, key.bond_commitment, checkpoint, checkpoint)
}

#[test]
fn restart_refuses_conflicting_checkpoint_and_preserves_idempotency() {
    let directory = Directory::new();
    let path = directory.path();
    let mut history = StakeHistory::create_new(&path).unwrap();
    let receipt = reserve(&mut history, key(), [4; 64]).unwrap();
    assert_eq!(receipt.key(), key());
    assert_eq!(receipt.checkpoint_id(), [4; 64]);
    let length = fs::metadata(&path).unwrap().len();
    assert_eq!(reserve(&mut history, key(), [4; 64]).unwrap(), receipt);
    assert!(matches!(reserve(&mut history, key(), [5; 64]), Err(HistoryError::Conflict)));
    assert_eq!(fs::metadata(&path).unwrap().len(), length);
    drop(history);

    let mut reopened = open(&path, receipt.tip());
    assert_eq!(reserve(&mut reopened, key(), [4; 64]).unwrap(), receipt);
    assert!(matches!(reserve(&mut reopened, key(), [5; 64]), Err(HistoryError::Conflict)));
    assert_eq!(fs::metadata(&path).unwrap().len(), length);
}

#[test]
fn chain_duty_epoch_and_bond_each_separate_reservations() {
    let directory = Directory::new();
    let path = directory.path();
    let mut history = StakeHistory::create_new(&path).unwrap();
    reserve(&mut history, key(), [4; 64]).unwrap();
    let variants = [
        ReservationKey { chain_id: [5; 32], ..key() },
        ReservationKey { duty_id: [5; 32], ..key() },
        ReservationKey { epoch: 43, ..key() },
        ReservationKey { bond_commitment: [5; 64], ..key() },
    ];
    for variant in variants {
        reserve(&mut history, variant, [6; 64]).unwrap();
    }
    let tip = history.tip();
    assert_eq!(tip.entries, 5);
    drop(history);
    let mut reopened = open(&path, tip);
    for variant in variants {
        reserve(&mut reopened, variant, [6; 64]).unwrap();
        assert!(matches!(reserve(&mut reopened, variant, [4; 64]), Err(HistoryError::Conflict)));
    }
    assert!(matches!(reserve(&mut reopened, key(), [6; 64]), Err(HistoryError::Conflict)));
}

#[test]
fn complete_unacknowledged_records_are_kept_on_recovery() {
    let directory = Directory::new();
    let path = directory.path();
    let mut history = StakeHistory::create_new(&path).unwrap();
    let earlier = reserve(&mut history, key(), [4; 64]).unwrap().tip();
    let later_key = ReservationKey { epoch: 43, ..key() };
    let later = reserve(&mut history, later_key, [5; 64]).unwrap().tip();
    drop(history);

    // A crash can occur after fsync and before the caller persists the returned tip.
    let mut reopened = open(&path, earlier);
    assert_eq!(reopened.tip(), later);
    assert!(matches!(reserve(&mut reopened, later_key, [6; 64]), Err(HistoryError::Conflict)));
}

#[test]
fn unknown_freshness_missing_file_and_creation_overwrite_are_refused() {
    let directory = Directory::new();
    let path = directory.path();
    assert!(matches!(StakeHistory::open(&path, None), Err(HistoryError::FreshnessRequired)));
    assert!(matches!(
        StakeHistory::open(&path, Some(HistoryTip::empty())),
        Err(HistoryError::Io(_))
    ));
    assert!(!path.exists());
    let history = StakeHistory::create_new(&path).unwrap();
    assert!(matches!(StakeHistory::create_new(&path), Err(HistoryError::Io(_))));
    drop(history);
    assert!(matches!(StakeHistory::open(&path, None), Err(HistoryError::FreshnessRequired)));
}

#[test]
fn trusted_tip_detects_complete_record_rollback_and_wrong_prefix() {
    let directory = Directory::new();
    let path = directory.path();
    let mut history = StakeHistory::create_new(&path).unwrap();
    let old_bytes = fs::read(&path).unwrap();
    let latest = reserve(&mut history, key(), [4; 64]).unwrap().tip();
    drop(history);
    let full_bytes = fs::read(&path).unwrap();

    fs::write(&path, &old_bytes).unwrap();
    assert!(matches!(
        StakeHistory::open(&path, Some(latest)),
        Err(HistoryError::FreshnessMismatch)
    ));
    // An old anchor and an old file together are indistinguishable from old valid state.
    // This is why the freshness anchor must have independent trusted storage.
    drop(open(&path, HistoryTip::empty()));

    fs::write(&path, full_bytes).unwrap();
    let mut wrong_tip = latest;
    wrong_tip.digest[0] ^= 1;
    assert!(matches!(
        StakeHistory::open(&path, Some(wrong_tip)),
        Err(HistoryError::FreshnessMismatch)
    ));
}

#[test]
fn every_partial_header_or_record_is_refused_without_repair() {
    let directory = Directory::new();
    let path = directory.path();
    let mut history = StakeHistory::create_new(&path).unwrap();
    let header_length = fs::metadata(&path).unwrap().len() as usize;
    reserve(&mut history, key(), [4; 64]).unwrap();
    drop(history);
    let bytes = fs::read(&path).unwrap();

    for length in 0..bytes.len() {
        if length == header_length {
            continue; // A complete prefix requires an independent tip to detect rollback.
        }
        fs::write(&path, &bytes[..length]).unwrap();
        assert!(matches!(
            StakeHistory::open(&path, Some(HistoryTip::empty())),
            Err(HistoryError::Corrupt)
        ), "accepted partial file of length {length}");
        assert_eq!(fs::read(&path).unwrap(), bytes[..length]);
    }
}

#[test]
fn checksum_header_and_trailing_garbage_damage_are_refused() {
    let directory = Directory::new();
    let path = directory.path();
    let mut history = StakeHistory::create_new(&path).unwrap();
    let header_length = fs::metadata(&path).unwrap().len() as usize;
    reserve(&mut history, key(), [4; 64]).unwrap();
    drop(history);
    let bytes = fs::read(&path).unwrap();

    for index in [0, header_length, header_length + 64, bytes.len() - 1] {
        let mut damaged = bytes.clone();
        damaged[index] ^= 1;
        fs::write(&path, &damaged).unwrap();
        assert!(matches!(
            StakeHistory::open(&path, Some(HistoryTip::empty())),
            Err(HistoryError::Corrupt)
        ));
        assert_eq!(fs::read(&path).unwrap(), damaged);
    }
    let mut trailing = bytes;
    trailing.push(0);
    fs::write(&path, &trailing).unwrap();
    assert!(matches!(
        StakeHistory::open(&path, Some(HistoryTip::empty())),
        Err(HistoryError::Corrupt)
    ));
}

#[test]
fn canonical_hash_does_not_allow_duplicate_bonds_or_vote_aliases_on_disk() {
    let directory = Directory::new();
    let path = directory.path();
    let mut history = StakeHistory::create_new(&path).unwrap();
    let header_length = fs::metadata(&path).unwrap().len() as usize;
    let tip = reserve(&mut history, key(), [4; 64]).unwrap().tip();
    drop(history);
    let bytes = fs::read(&path).unwrap();
    for alias_bond in [false, true] {
        fs::write(&path, &bytes).unwrap();
        let mut payload = bytes[header_length..bytes.len() - 32].to_vec();
        if alias_bond {
            // Preserve the vote nullifier while changing the actual bond commitment.
            payload[72] ^= 1;
        }
        let mut hash = Sha3_256::new();
        hash.update(b"z0.wallet.stake-history-record.v1");
        hash.update(tip.digest);
        hash.update(2u64.to_be_bytes());
        hash.update(&payload);
        let check: [u8; 32] = hash.finalize().into();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&payload).unwrap();
        file.write_all(&check).unwrap();
        file.sync_all().unwrap();
        drop(file);
        assert!(matches!(StakeHistory::open(&path, Some(tip)), Err(HistoryError::Corrupt)));
    }
}

#[test]
fn oversized_file_is_refused_before_record_allocation() {
    let directory = Directory::new();
    let path = directory.path();
    let mut history = StakeHistory::create_new(&path).unwrap();
    let header_length = fs::metadata(&path).unwrap().len();
    reserve(&mut history, key(), [4; 64]).unwrap();
    let record_length = fs::metadata(&path).unwrap().len() - header_length;
    drop(history);
    let file = OpenOptions::new().write(true).open(&path).unwrap();
    let oversized = header_length + record_length * MAX_HISTORY_ENTRIES as u64 + 1;
    file.set_len(oversized).unwrap();
    drop(file);
    assert!(matches!(
        StakeHistory::open(&path, Some(HistoryTip::empty())),
        Err(HistoryError::LimitExceeded)
    ));
    assert_eq!(fs::metadata(&path).unwrap().len(), oversized);
}

#[test]
fn exclusive_ownership_blocks_other_threads_and_path_aliases_until_drop() {
    let directory = Directory::new();
    let path = directory.path();
    let mut history = StakeHistory::create_new(&path).unwrap();
    let tip = reserve(&mut history, key(), [4; 64]).unwrap().tip();
    assert!(matches!(StakeHistory::open(&path, Some(tip)), Err(HistoryError::Busy)));
    let alias = directory.0.join("alias");
    fs::hard_link(&path, &alias).unwrap();
    assert!(matches!(StakeHistory::open(&alias, Some(tip)), Err(HistoryError::Busy)));
    let other_path = path.clone();
    std::thread::spawn(move || {
        assert!(matches!(StakeHistory::open(&other_path, Some(tip)), Err(HistoryError::Busy)));
    }).join().unwrap();
    drop(history);
    drop(open(&alias, tip));
    drop(open(&path, tip));
}

#[test]
fn symlinks_and_nonregular_files_are_refused() {
    let directory = Directory::new();
    let path = directory.path();
    let history = StakeHistory::create_new(&path).unwrap();
    drop(history);
    let alias = directory.0.join("symlink");
    std::os::unix::fs::symlink(&path, &alias).unwrap();
    assert!(matches!(
        StakeHistory::open(&alias, Some(HistoryTip::empty())),
        Err(HistoryError::Corrupt)
    ));
    assert!(matches!(
        StakeHistory::open(&directory.0, Some(HistoryTip::empty())),
        Err(HistoryError::Corrupt)
    ));
}

#[test]
fn creation_permissions_are_private_and_existing_empty_files_are_corrupt() {
    use std::os::unix::fs::PermissionsExt;
    let directory = Directory::new();
    let path = directory.path();
    let history = StakeHistory::create_new(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    drop(history);
    let mut file = OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(0).unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    drop(file);
    assert!(matches!(
        StakeHistory::open(&path, Some(HistoryTip::empty())),
        Err(HistoryError::Corrupt)
    ));
}


#[test]
fn full_signing_message_and_vote_nullifier_are_fixed_across_restart() {
    let directory = Directory::new();
    let path = directory.path();
    let mut history = StakeHistory::create_new(&path).unwrap();
    let receipt = history.reserve(key(), [7; 64], [4; 64], [8; 64]).unwrap();
    assert_eq!(receipt.vote_nullifier(), [7; 64]);
    assert_eq!(receipt.authorization_message(), [8; 64]);
    let length = fs::metadata(&path).unwrap().len();
    assert!(matches!(
        history.reserve(key(), [7; 64], [4; 64], [9; 64]),
        Err(HistoryError::Conflict)
    ));
    assert!(matches!(
        history.reserve(key(), [9; 64], [4; 64], [8; 64]),
        Err(HistoryError::Conflict)
    ));
    drop(history);
    let mut reopened = open(&path, receipt.tip());
    assert_eq!(reopened.reserve(key(), [7; 64], [4; 64], [8; 64]).unwrap(), receipt);
    assert!(matches!(
        reopened.reserve(key(), [7; 64], [4; 64], [9; 64]),
        Err(HistoryError::Conflict)
    ));
    assert!(matches!(
        reopened.reserve(key(), [9; 64], [4; 64], [8; 64]),
        Err(HistoryError::Conflict)
    ));
    assert_eq!(fs::metadata(&path).unwrap().len(), length);
}

#[test]
fn shared_vote_nullifier_cannot_sign_through_a_different_bond() {
    let directory = Directory::new();
    let path = directory.path();
    let mut history = StakeHistory::create_new(&path).unwrap();
    let receipt = history.reserve(key(), [7; 64], [4; 64], [8; 64]).unwrap();
    let alias = ReservationKey { bond_commitment: [9; 64], ..key() };
    for checkpoint in [[4; 64], [5; 64]] {
        assert!(matches!(
            history.reserve(alias, [7; 64], checkpoint, [8; 64]),
            Err(HistoryError::AliasConflict)
        ));
    }
    drop(history);
    let mut reopened = open(&path, receipt.tip());
    assert!(matches!(
        reopened.reserve(alias, [7; 64], [5; 64], [9; 64]),
        Err(HistoryError::AliasConflict)
    ));
    for separate in [
        ReservationKey { chain_id: [9; 32], ..alias },
        ReservationKey { duty_id: [9; 32], ..alias },
        ReservationKey { epoch: 43, ..alias },
    ] {
        reopened.reserve(separate, [7; 64], [5; 64], [9; 64]).unwrap();
    }
}

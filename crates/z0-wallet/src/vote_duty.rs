//! The finality voting duty (S2a, `docs/finality-design.md` section 5.6 and "Delegated voting").
//!
//! Separate from the full wallet: it needs only
//! * the node RPCs `getvotetarget`, `getvotekeys`, `submitvote` (and `getfinality` for status),
//! * per bond a [`VoterBond`]: the voting seed and the stake secret (never the spending key),
//! * its own journal file.
//!
//! The same code runs in the wallet's staking daemon, on the staker's own always-on node, or in
//! a light `z0-voter` (header/checkpoint follower, 1 vCPU, <= 1 GB). The signing path holds one
//! ML-DSA-87 key at a time (peak RSS of the whole process measured at about 14 MB with 56 keys).
//!
//! # Session keys and the one-signer rule
//!
//! The session key of a bond for key period q is derived from the bond's voting seed and stake
//! secret, the chain, q and the journal's random installation id:
//! `seed = SHA3-256(len-framed "z0.wallet.finality-session.v1", k, voting seed, chain, q, install)`.
//! The chain accepts one registration per bond and period (its vote nullifier), so for every
//! period at most one installation's key is in the voter set. Before signing, the duty looks its
//! own derived key up in `getvotekeys`; a period registered by another machine (or by this
//! machine before a restore) has a different key, and the duty does not vote in it. Two
//! machines paired with the same bundle therefore never both vote: the one whose registration
//! landed votes, the other reports `registered elsewhere`. Copying a journal file (and with it
//! the installation id) to a second machine defeats this, which is why pairing never transfers
//! the journal.
//!
//! # Anti-double-sign journal
//!
//! Every link is reserved in the journal (rewritten atomically and fsynced) before it is
//! signed. A link that would be a double vote (same target slot, another link) or a surround
//! vote (`s1 < s2 < t2 < t1`) against an earlier record of the same key is refused forever,
//! also after a crash, a reorg or a restart; re-signing the same link is allowed (the message
//! is the same; ML-DSA is hedged, so the signature bytes differ, and the chain counts the
//! message once). The journal is locked (`<journal>.lock`): one duty per journal. A damaged
//! journal is refused.
//!
//! # Registrations proven ahead
//!
//! A light voter proves nothing. The wallet, whenever it is online, proves the registrations of
//! every key period the next block may register for (up to `registration_lead_periods`, one
//! day by default) and puts them in the [`RegistrationQueue`]. The voter releases each one on
//! its own: at a height drawn uniformly at random (independently per period) between the
//! period's first registration height and its `deadline_height` (the last block that can carry a
//! registration proven with that epoch's context), along the Dandelion stem. Publishing early
//! links nothing by itself: each registration has its own session key, vote nullifier, duty and
//! throwaway claim. Releasing a bond's registrations together would link them by timing, which
//! is what the independent random release heights prevent.
//!
//! Being offline is never an offence: a period without a registration or a vote only loses that
//! period's vote.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use z0_ledger::finality::{key_id, VoteLink, VoteSigner};
use z0_relation::{ChainId, Digest64};
use zeroize::Zeroizing;

use crate::node::NodeRpc;
use crate::WalletError;

const SESSION_DOMAIN: &[u8] = b"z0.wallet.finality-session.v1";
const JOURNAL_FORMAT: &str = "z0-vote-journal";
const JOURNAL_VERSION: u32 = 1;

/// What a voter needs of one bond (the pairing bundle's content). No spending key.
pub struct VoterBond {
    /// Wallet-local label (bond index).
    pub label: u32,
    pub voting_seed: Zeroizing<[u8; 32]>,
    pub stake_secret: Zeroizing<[u8; 32]>,
}

/// The session key seed of `bond` for key period `period` on this installation.
pub fn session_seed(bond: &VoterBond, chain: &ChainId, period: u64, installation: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    for p in [SESSION_DOMAIN, bond.stake_secret.as_slice(), bond.voting_seed.as_slice(), chain.as_slice(), &period.to_be_bytes(), installation.as_slice()] {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    Zeroizing::new(h.finalize().into())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Header {
    format: String,
    version: u32,
    chain: String,
    installation: String,
}

/// One reserved link of one session key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteRecord {
    pub period: u64,
    pub key_id: String,
    pub source_slot: u64,
    pub target_slot: u64,
    /// The signed message (hex): equal messages are the same vote.
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalRefusal {
    DoubleVote,
    SurroundVote,
}

/// The locked anti-double-sign journal of votes, rewritten atomically on every change.
pub struct VoteJournal {
    path: PathBuf,
    _lock: File,
    chain: ChainId,
    installation: [u8; 32],
    records: Vec<VoteRecord>,
}

fn jerr(m: impl std::fmt::Display) -> WalletError {
    WalletError::Format(format!("vote journal: {m}"))
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".lock");
    path.with_file_name(name)
}

impl VoteJournal {
    /// Open `path`, or create it with a fresh random installation id. A damaged journal is
    /// refused.
    pub fn open_or_create(path: &Path, chain: ChainId) -> Result<Self, WalletError> {
        let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(lock_path(path))?;
        if lock.try_lock().is_err() {
            return Err(jerr("locked: another voting duty uses this journal"));
        }
        let mut j = Self { path: path.to_path_buf(), _lock: lock, chain, installation: [0; 32], records: vec![] };
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                getrandom::fill(&mut j.installation).map_err(|e| jerr(format!("entropy: {e}")))?;
                j.write(&[])?;
                return Ok(j);
            }
            Err(e) => return Err(jerr(format!("unreadable: {e}"))),
        };
        let damaged = |why: String| jerr(format!("{} is damaged ({why}); refusing to vote with it", path.display()));
        let text = std::str::from_utf8(&bytes).map_err(|_| damaged("not text".into()))?;
        let body = text.strip_suffix('\n').ok_or_else(|| damaged("empty or incomplete last line".into()))?;
        let mut lines = body.split('\n');
        let header: Header = serde_json::from_str(lines.next().unwrap_or_default()).map_err(|e| damaged(format!("header: {e}")))?;
        if header.format != JOURNAL_FORMAT || header.version != JOURNAL_VERSION || header.chain != hex::encode(chain) {
            return Err(jerr("wrong format, version or chain"));
        }
        j.installation = hex::decode(&header.installation).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| jerr("installation id"))?;
        for (i, line) in lines.enumerate() {
            j.records.push(serde_json::from_str(line).map_err(|e| damaged(format!("record {}: {e}", i + 1)))?);
        }
        Ok(j)
    }

    /// Atomically replace the file with the header and `records`.
    fn write(&self, records: &[VoteRecord]) -> Result<(), WalletError> {
        let h = Header { format: JOURNAL_FORMAT.into(), version: JOURNAL_VERSION, chain: hex::encode(self.chain), installation: hex::encode(self.installation) };
        let mut out = serde_json::to_string(&h).expect("header serializes");
        out.push('\n');
        for r in records {
            out.push_str(&serde_json::to_string(r).expect("record serializes"));
            out.push('\n');
        }
        crate::store::write_private(&self.path, out.as_bytes())
    }

    pub fn installation(&self) -> [u8; 32] {
        self.installation
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn records(&self) -> &[VoteRecord] {
        &self.records
    }

    /// Check `link` for key `kid` against every earlier record of that key, and reserve it.
    pub fn reserve(&mut self, link: &VoteLink, kid: &Digest64) -> Result<Result<(), JournalRefusal>, WalletError> {
        let message = hex::encode(link.message(&self.chain));
        let kid = hex::encode(kid);
        let (s2, t2) = (link.source_slot, link.target_slot);
        for r in self.records.iter().filter(|r| r.key_id == kid && r.period == link.period) {
            if r.message == message {
                return Ok(Ok(())); // the same vote again
            }
            let (s1, t1) = (r.source_slot, r.target_slot);
            if t1 == t2 {
                return Ok(Err(JournalRefusal::DoubleVote));
            }
            if (s1 < s2 && t2 < t1) || (s2 < s1 && t1 < t2) {
                return Ok(Err(JournalRefusal::SurroundVote));
            }
        }
        let r = VoteRecord { period: link.period, key_id: kid, source_slot: s2, target_slot: t2, message };
        self.records.push(r);
        if let Err(e) = self.write(&self.records) {
            self.records.pop();
            return Err(e);
        }
        Ok(Ok(()))
    }
}

/// A registration proven ahead (public statement and its proof), waiting for its release height.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRegistration {
    pub bond: u32,
    pub period: u64,
    pub statement_hex: String,
    pub proof_hex: String,
    pub deadline_height: u64,
    pub release_height: u64,
    #[serde(default)]
    pub submitted_height: Option<u64>,
    /// Stake proof suite of `proof_hex` (absent in older queue files = 1).
    #[serde(default = "suite_one", skip_serializing_if = "is_suite_one")]
    pub proof_suite: u16,
}

fn suite_one() -> u16 {
    z0_ledger::DEFAULT_STAKE_PROOF_SUITE
}

fn is_suite_one(s: &u16) -> bool {
    *s == z0_ledger::DEFAULT_STAKE_PROOF_SUITE
}

/// Registrations proven ahead, released one by one (file `<wallet>.registrations`, 0600).
pub struct RegistrationQueue {
    path: PathBuf,
    items: Vec<PendingRegistration>,
}

fn uniform(lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    let mut b = [0u8; 8];
    let r = if getrandom::fill(&mut b).is_ok() { u64::from_be_bytes(b) } else { 0 };
    lo + r % (hi - lo + 1)
}

impl RegistrationQueue {
    pub fn open(path: &Path) -> Result<Self, WalletError> {
        let items = match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| WalletError::Format(format!("registration queue: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(e.into()),
        };
        Ok(Self { path: path.to_path_buf(), items })
    }

    pub fn items(&self) -> &[PendingRegistration] {
        &self.items
    }

    pub fn contains(&self, bond: u32, period: u64) -> bool {
        self.items.iter().any(|i| i.bond == bond && i.period == period)
    }

    fn save(&self) -> Result<(), WalletError> {
        crate::store::write_private(&self.path, &serde_json::to_vec(&self.items).expect("queue serializes"))
    }

    /// Queue a proven registration, released at a random height in `[earliest, deadline]`.
    #[allow(clippy::too_many_arguments)]
    pub fn push(&mut self, bond: u32, period: u64, statement: &[u8], proof: &[u8], earliest: u64, deadline: u64) -> Result<(), WalletError> {
        self.push_suite(bond, period, statement, proof, z0_ledger::DEFAULT_STAKE_PROOF_SUITE, earliest, deadline)
    }

    /// As [`Self::push`] for a proof of stake suite `proof_suite`.
    #[allow(clippy::too_many_arguments)]
    pub fn push_suite(&mut self, bond: u32, period: u64, statement: &[u8], proof: &[u8], proof_suite: u16, earliest: u64, deadline: u64) -> Result<(), WalletError> {
        if self.contains(bond, period) {
            return Ok(());
        }
        let release_height = uniform(earliest, deadline);
        self.items.push(PendingRegistration {
            bond,
            period,
            statement_hex: hex::encode(statement),
            proof_hex: hex::encode(proof),
            deadline_height: deadline,
            release_height,
            submitted_height: None,
            proof_suite,
        });
        self.save()
    }

    /// Submit every registration due for the next block; drop those whose session key is on
    /// chain or whose deadline passed. Returns (released, dropped as expired).
    pub fn release(&mut self, rpc: &mut dyn NodeRpc, key_on_chain: impl Fn(&mut dyn NodeRpc, &PendingRegistration) -> bool) -> Result<(usize, usize), WalletError> {
        let height = rpc.call("getblockcount", json!({}))?.as_u64().unwrap_or(0);
        let next = height + 1;
        let (mut released, mut expired) = (0, 0);
        let mut keep = vec![];
        for mut it in std::mem::take(&mut self.items) {
            if key_on_chain(rpc, &it) {
                continue;
            }
            if next > it.deadline_height {
                expired += 1;
                continue;
            }
            let resubmit = it.submitted_height.is_some_and(|h| next > h + 10);
            if next >= it.release_height && (it.submitted_height.is_none() || resubmit) {
                let r = rpc.call(
                    "submitattestation",
                    crate::stake::with_suite(json!({"statement_hex": it.statement_hex, "proof_hex": it.proof_hex}), it.proof_suite),
                );
                match r {
                    Ok(_) => released += 1,
                    Err(WalletError::Node(m)) if m.contains("already pending") || m.contains("conflicts") || m.contains("VoteNullifierUsed") => {}
                    Err(e) => {
                        self.items = keep.into_iter().chain(std::iter::once(it)).collect();
                        self.save()?;
                        return Err(e);
                    }
                }
                it.submitted_height = Some(height);
            }
            keep.push(it);
        }
        self.items = keep;
        self.save()?;
        Ok((released, expired))
    }
}

/// The session key id a queued registration publishes (to see whether it is on chain).
pub fn registration_key_id(it: &PendingRegistration) -> Option<Digest64> {
    let bytes = hex::decode(&it.statement_hex).ok()?;
    let s = z0_stake::AttestationStatement::from_bytes(&bytes).ok()?;
    Some(key_id(&s.session_public_key))
}

/// Whether the session key of `it` is in its period's voter set.
pub fn registered_on_chain(rpc: &mut dyn NodeRpc, it: &PendingRegistration) -> bool {
    let Some(kid) = registration_key_id(it).map(hex::encode) else { return false };
    let Ok(keys) = rpc.call("getvotekeys", json!({"period": it.period})) else { return false };
    keys.get("keys").and_then(Value::as_array).is_some_and(|ks| ks.iter().any(|k| k.get("key_id").and_then(Value::as_str) == Some(kid.as_str())))
}

/// What one duty step did, per bond.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VoteReport {
    pub target: Option<(u64, u64, u64)>,
    /// Registrations released from the queue this step, and dropped as expired.
    pub released: usize,
    pub expired: usize,
    /// (bond label, status): `voted`, `pending`, `not registered by this installation` (no
    /// registration, or another machine's), `ejected`, `refused: ...`, `not accepted: ...`.
    pub bonds: Vec<(u32, String)>,
}

/// The voting duty of a set of bonds against one node.
pub struct VoteDuty {
    chain: ChainId,
    journal: VoteJournal,
    queue: Option<RegistrationQueue>,
}

impl VoteDuty {
    pub fn new(chain: ChainId, journal: VoteJournal) -> Self {
        Self { chain, journal, queue: None }
    }

    /// Release pre-proven registrations from `queue` before voting.
    pub fn with_queue(mut self, queue: RegistrationQueue) -> Self {
        self.queue = Some(queue);
        self
    }

    pub fn queue(&self) -> Option<&RegistrationQueue> {
        self.queue.as_ref()
    }

    pub fn queue_mut(&mut self) -> Option<&mut RegistrationQueue> {
        self.queue.as_mut()
    }

    pub fn journal(&self) -> &VoteJournal {
        &self.journal
    }

    /// The session public key of `bond` for `period` (what its registration must carry).
    pub fn session_public_key(&self, bond: &VoterBond, period: u64) -> Vec<u8> {
        VoteSigner::from_seed(&session_seed(bond, &self.chain, period, &self.journal.installation)).public_key()
    }

    /// The session key seed of `bond` for `period` (the registration's session key).
    pub fn session_seed(&self, bond: &VoterBond, period: u64) -> Zeroizing<[u8; 32]> {
        session_seed(bond, &self.chain, period, &self.journal.installation)
    }

    /// Sign the node's current vote target with every bond whose key of the target's period is
    /// this installation's registered key.
    pub fn step(&mut self, rpc: &mut dyn NodeRpc, bonds: &[VoterBond]) -> Result<VoteReport, WalletError> {
        let mut rep = VoteReport::default();
        if let Some(q) = self.queue.as_mut() {
            (rep.released, rep.expired) = q.release(rpc, registered_on_chain)?;
        }
        let t = rpc.call("getvotetarget", json!({}))?;
        if t.is_null() {
            return Ok(rep);
        }
        let bad = || WalletError::Format("node response: vote target".into());
        let link = VoteLink::from_bytes(&hex::decode(t.get("link_hex").and_then(Value::as_str).ok_or_else(bad)?).map_err(|_| bad())?).ok_or_else(bad)?;
        rep.target = Some((link.period, link.source_slot, link.target_slot));
        let keys = rpc.call("getvotekeys", json!({"period": link.period}))?;
        let keys = keys.get("keys").and_then(Value::as_array).cloned().unwrap_or_default();
        for b in bonds {
            let signer = VoteSigner::from_seed(&session_seed(b, &self.chain, link.period, &self.journal.installation));
            let kid = key_id(&signer.public_key());
            let kid_hex = hex::encode(kid);
            let Some(k) = keys.iter().find(|k| k.get("key_id").and_then(Value::as_str) == Some(kid_hex.as_str())) else {
                rep.bonds.push((b.label, "not registered by this installation".into()));
                continue;
            };
            if k.get("ejected").and_then(Value::as_bool) == Some(true) {
                rep.bonds.push((b.label, "ejected".into()));
                continue;
            }
            let index = k.get("index").and_then(Value::as_u64).ok_or_else(bad)?;
            match self.journal.reserve(&link, &kid)? {
                Ok(()) => {}
                Err(r) => {
                    rep.bonds.push((b.label, format!("refused: {r:?} against this journal")));
                    continue;
                }
            }
            let sig = signer.sign(&self.chain, &link).map_err(|e| WalletError::Keys(format!("vote signature: {e:?}")))?;
            let r = rpc.call("submitvote", json!({"link_hex": hex::encode(link.to_bytes()), "key_index": index, "signature_hex": hex::encode(sig)}));
            let status = match r {
                Ok(_) => "voted".to_string(),
                Err(WalletError::Node(m)) if m.contains("already pending") || m.contains("AlreadyCounted") => "pending".to_string(),
                Err(e) => format!("not accepted: {e}"),
            };
            rep.bonds.push((b.label, status));
        }
        Ok(rep)
    }
}

//! Peer networking: an encrypted, authenticated transport carrying JSON messages.
//!
//! Transport (`crate::transport`): every connection starts with a hybrid X25519 + ML-KEM-1024
//! handshake; both nodes then prove their long-term ML-DSA-87 identity (`<datadir>/p2p-identity`)
//! over the handshake transcript, and all messages travel in AES-256-GCM records with
//! per-direction keys, counter nonces and periodic rekeying. Any identity may connect (z0 is
//! permissionless); identities are logged on first use (TOFU) and an operator MAY pin the identity
//! of an outbound peer (`host:port#<fingerprint>`, or `peers[].pubkey` in z0d.json), which is then
//! refused on a mismatch. A peer speaking another transport version is refused cleanly at the
//! first bytes; pre-transport nodes cannot talk to this one (the whole network upgrades together).
//!
//! Outbound connections can go through a SOCKS5 proxy (`--proxy`, e.g. Tor at 127.0.0.1:9050);
//! host names, including `.onion` addresses, are then resolved by the proxy (`crate::socks`).
//!
//! Sync is Bitcoin-style: on connect both sides say `Hello` (network, genesis, height). A node
//! that is behind sends `GetBlocks` with a locator; the peer answers with up to 500 best-chain
//! blocks after the first shared locator entry, and the receiver validates each through full
//! consensus. Newly accepted blocks are relayed to all other peers as `NewBlock`. `Blocks`
//! batches are also bounded by bytes (`more` tells the receiver to ask again).
//!
//! Payments are relayed Dandelion++-style (`crate::dandelion`): a payment this node admitted from
//! its RPC, or received as `NewStemPayment`, goes to ONE stem relay peer (per epoch, outbound) or,
//! when the stem ends here, is fluffed as `NewPayment` to every peer. A stem payment
//! not seen fluffed before its embargo timer fires is fluffed by this node. A receiving node runs
//! full admission (including proof verification) and relays only what it admitted. A refused
//! payment does not disconnect the peer: payments go stale with every new tip.
//!
//! Stake transactions (bond creations and exits, attestations, equivocation evidence; P5) use the
//! same machinery with their own messages, `NewStemStake` and `NewStake` (kind byte, hex statement
//! and proof, reference height). Every hop runs full stake admission (`Node::submit_stake`: the
//! ledger check against the next block, proof included) and relays only what it admitted.
//! Attestations and bond operations from this node's RPC start on the stem, so a staker's IP is
//! not trivially linked to its bonds; evidence is fluffed at once.
//!
//! A peer whose blocks fork below our finalized height (DEV depth finality) is NOT
//! disconnected: those blocks are refused, logged once per connection, and not requested again
//! on that connection, so a peer on a deeper fork cannot cause a reconnect/ban loop.
//!
//! A peer that sends a consensus-invalid block, a malformed message or a record that fails
//! authentication is disconnected; nothing invalid is stored. Records are at most 1 MiB, each
//! authenticated before the next is read.
//!
//! Denial-of-service limits (see also docs/deployment.md):
//! * message cap ([`message_cap`]): twice the consensus block byte limit (hex) plus
//!   [`MESSAGE_MARGIN`], 80 MiB on main and test (32 MiB blocks); a `Blocks` answer carries at
//!   most half of that in stored bytes. Dev networks without a block limit keep 64 MiB, or
//!   1.5 GiB with payments enabled (dev proofs of hundreds of MB);
//! * inbound connections ([`PeerLimits`]): at most 64, 4 per address (IPv4, or IPv6 /64) and
//!   8 per subnet (IPv4 /24, IPv6 /48), counted from the TCP accept, before the handshake.
//!   Loopback is exempt from the address and subnet caps (a Tor hidden service forwards from
//!   127.0.0.1), not from the total;
//! * send queues: bounded per peer by messages and by bytes (twice the message cap); a peer
//!   that does not read its answers fills its queue and is disconnected;
//! * rates per peer: `GetBlocks` answers at [`PeerLimits::serve_rate`] bytes per second (the
//!   peer waits), proof bytes to verify at [`PeerLimits::proof_rate`] (beyond: the
//!   transaction is dropped unverified);
//! * misbehaviour score per address (loopback: per identity), decaying 10 points a minute:
//!   an invalid proof scores 100 (25 if its reference height is within [`REORG_SLACK`] blocks
//!   of the tip, where an honest peer on another branch can fail our context), an invalid block
//!   or a malformed or oversized message 50. At 100 the peer is disconnected and its address
//!   banned for [`PeerLimits::ban_duration`] (inbound connections refused; configured
//!   outbound peers are still dialed).
//!
//! Open (stated plainly): no peer discovery, no header-first sync, and message sizes and timing
//! are visible to a network observer.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use z0_ledger::{LedgerError, PaymentTx, StakeKind, StakeReject, StakeTx};
use z0_mining::{ChainError, Submitted};

use z0_relation::Digest64;

use crate::dandelion::{Dandelion, DandelionParams, Route};
use crate::mempool::{payment_id, PaymentId, PaymentRefusal};
use crate::node::{submit_payment, submit_stake, Node, NodeError};
use crate::public_rpc::ClientKey;
use crate::staking::{stake_id, StakeRefusal};
use crate::store::StoredBlock;
use crate::transport::{self, CipherState, Fingerprint, Identity, RekeyLimits, SecureConn};

/// Message cap of a dev network without a block byte limit.
pub const MAX_MESSAGE: u32 = 64 * 1024 * 1024;
/// Message cap of a dev network without a block byte limit, with payments enabled.
pub const MAX_MESSAGE_PAYMENTS: u32 = 1536 * 1024 * 1024;
/// Room in the message cap beyond twice the block byte limit: header, seal (AuxPoW coinbase,
/// anchors) and JSON framing, hex-encoded.
pub const MESSAGE_MARGIN: u32 = 16 * 1024 * 1024;
pub const BATCH: usize = 500;
/// Stored bytes per `Blocks` answer at most (at least one block is always sent); further
/// bounded so the hex answer fits the message cap ([`batch_bytes`]).
pub const BATCH_BYTES: usize = 256 * 1024 * 1024;
/// Reference heights this close to the tip may differ on an honest peer's branch: an invalid
/// proof there scores less ([`SCORE_INVALID_PROOF_NEAR_TIP`]).
pub const REORG_SLACK: u64 = 6;

/// The message cap of a network: with a consensus block byte limit `b` (main, test), `2b` (the
/// hex block) plus [`MESSAGE_MARGIN`]; without one, the dev caps.
pub fn message_cap(max_block_bytes: Option<usize>, payments: bool) -> u32 {
    match max_block_bytes {
        Some(b) => (2 * b as u64 + u64::from(MESSAGE_MARGIN)).min(u64::from(MAX_MESSAGE_PAYMENTS)) as u32,
        None if payments => MAX_MESSAGE_PAYMENTS,
        None => MAX_MESSAGE,
    }
}

/// Stored bytes per `Blocks` answer under the message cap `max_message` (hex doubles them).
pub fn batch_bytes(max_message: u32) -> usize {
    ((max_message.saturating_sub(MESSAGE_MARGIN) / 2) as usize).clamp(1, BATCH_BYTES)
}

/// Connection and rate limits of the peer network (module docs). `Default` is z0d's.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PeerLimits {
    /// Inbound connections at once (handshaking ones included).
    pub max_inbound: usize,
    /// Inbound connections per address (IPv4 address, IPv6 /64), loopback exempt.
    pub max_inbound_per_ip: usize,
    /// Inbound connections per subnet (IPv4 /24, IPv6 /48), loopback exempt.
    pub max_inbound_per_subnet: usize,
    /// Messages queued for one peer before it is disconnected as too slow.
    pub send_queue_messages: usize,
    /// Bytes queued for one peer before it is disconnected (`None`: twice the message cap).
    pub send_queue_bytes: Option<usize>,
    /// Stored bytes per second of `GetBlocks` answers per peer (the peer waits beyond).
    pub serve_rate: f64,
    /// Proof bytes per second each peer may have this node verify, and the burst (`None`:
    /// twice the largest message). Beyond, its transactions are dropped unverified.
    pub proof_rate: f64,
    pub proof_burst: Option<f64>,
    /// Misbehaviour score that disconnects and bans.
    pub ban_score: u32,
    pub ban_duration: Duration,
}

impl Default for PeerLimits {
    fn default() -> Self {
        Self {
            max_inbound: 64,
            max_inbound_per_ip: 4,
            max_inbound_per_subnet: 8,
            send_queue_messages: 1024,
            send_queue_bytes: None,
            serve_rate: 32.0 * 1024.0 * 1024.0,
            proof_rate: 4.0 * 1024.0 * 1024.0,
            proof_burst: None,
            ban_score: 100,
            ban_duration: Duration::from_secs(24 * 3600),
        }
    }
}

/// Misbehaviour points (module docs).
pub const SCORE_INVALID_PROOF: u32 = 100;
pub const SCORE_INVALID_PROOF_NEAR_TIP: u32 = 25;
pub const SCORE_INVALID_BLOCK: u32 = 50;
pub const SCORE_MALFORMED: u32 = 50;
/// Points forgotten per second (10 a minute).
const SCORE_DECAY_PER_SEC: f64 = 1.0 / 6.0;
const MAX_TRACKED: usize = 65_536;
/// Identities remembered for trust-on-first-use logging.
const MAX_KNOWN_IDENTITIES: usize = 4096;

/// Who a misbehaviour score and a ban apply to: the address (IPv4, IPv6 /64), or the identity
/// for loopback connections (Tor and local proxies share 127.0.0.1).
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum BanKey {
    Addr(ClientKey),
    Identity(Fingerprint),
}

fn ban_key(addr: Option<SocketAddr>, identity: &Fingerprint) -> BanKey {
    match addr {
        Some(a) if !a.ip().is_loopback() => BanKey::Addr(ClientKey::of(a.ip())),
        _ => BanKey::Identity(*identity),
    }
}

/// Misbehaviour scores and bans.
#[derive(Default)]
struct Conduct {
    scores: HashMap<BanKey, (f64, Instant)>,
    banned: HashMap<BanKey, Instant>,
}

impl Conduct {
    fn is_banned(&mut self, key: &BanKey, now: Instant) -> bool {
        match self.banned.get(key) {
            Some(until) if *until > now => true,
            Some(_) => {
                self.banned.remove(key);
                false
            }
            None => false,
        }
    }

    /// Add `points` to `key`'s decaying score; true when it reaches `limits.ban_score` (the key
    /// is then banned and its score cleared).
    fn add(&mut self, key: BanKey, points: u32, limits: &PeerLimits, now: Instant) -> bool {
        if self.scores.len() >= MAX_TRACKED && !self.scores.contains_key(&key) {
            self.scores.retain(|_, (s, at)| *s - now.duration_since(*at).as_secs_f64() * SCORE_DECAY_PER_SEC > 0.0);
            if self.scores.len() >= MAX_TRACKED {
                self.scores.clear();
            }
        }
        let (score, at) = self.scores.entry(key).or_insert((0.0, now));
        *score = (*score - now.duration_since(*at).as_secs_f64() * SCORE_DECAY_PER_SEC).max(0.0) + f64::from(points);
        *at = now;
        if *score < f64::from(limits.ban_score) {
            return false;
        }
        self.scores.remove(&key);
        if self.banned.len() >= MAX_TRACKED {
            self.banned.retain(|_, until| *until > now);
        }
        if self.banned.len() < MAX_TRACKED {
            self.banned.insert(key, now + limits.ban_duration);
        }
        true
    }
}

/// The subnet of an address for the inbound caps: IPv4 /24, IPv6 /48.
fn subnet(ip: IpAddr) -> [u8; 16] {
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4,
            None => {
                let mut o = v6.octets();
                o[6..].fill(0);
                return o;
            }
        },
    };
    let mut o = v4.to_ipv6_mapped().octets();
    o[15] = 0;
    o
}

/// The address and subnet keys an inbound connection counts against (none for loopback).
type InboundKeys = Option<(ClientKey, [u8; 16])>;

/// Open inbound connections, in total and per address and subnet.
#[derive(Default)]
struct InboundCount {
    total: usize,
    per_ip: HashMap<ClientKey, usize>,
    per_subnet: HashMap<[u8; 16], usize>,
}

impl InboundCount {
    /// Take a slot for a connection from `ip` (`None`: unknown address), if the limits allow.
    fn take(&mut self, ip: Option<IpAddr>, limits: &PeerLimits) -> Option<InboundKeys> {
        if self.total >= limits.max_inbound {
            return None;
        }
        let keys = ip.filter(|ip| !ip.is_loopback()).map(|ip| (ClientKey::of(ip), subnet(ip)));
        if let Some((k, n)) = &keys {
            if self.per_ip.get(k).copied().unwrap_or(0) >= limits.max_inbound_per_ip
                || self.per_subnet.get(n).copied().unwrap_or(0) >= limits.max_inbound_per_subnet
            {
                return None;
            }
            *self.per_ip.entry(*k).or_default() += 1;
            *self.per_subnet.entry(*n).or_default() += 1;
        }
        self.total += 1;
        Some(keys)
    }

    fn give_back(&mut self, keys: InboundKeys) {
        self.total = self.total.saturating_sub(1);
        if let Some((k, n)) = keys {
            if let Some(c) = self.per_ip.get_mut(&k) {
                *c -= 1;
                if *c == 0 {
                    self.per_ip.remove(&k);
                }
            }
            if let Some(c) = self.per_subnet.get_mut(&n) {
                *c -= 1;
                if *c == 0 {
                    self.per_subnet.remove(&n);
                }
            }
        }
    }
}

/// One inbound connection's slot; given back when the connection ends.
struct InboundSlot {
    count: Arc<Mutex<InboundCount>>,
    keys: InboundKeys,
}

impl Drop for InboundSlot {
    fn drop(&mut self) {
        self.count.lock().unwrap_or_else(|e| e.into_inner()).give_back(self.keys);
    }
}

/// A token bucket (bytes per second).
struct Rate {
    tokens: f64,
    last: Instant,
    rate: f64,
    burst: f64,
}

impl Rate {
    fn new(rate: f64, burst: f64) -> Self {
        Self { tokens: burst, last: Instant::now(), rate, burst }
    }

    fn refill(&mut self) {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * self.rate).min(self.burst);
        self.last = now;
    }

    /// Take `n` if available (anything above the burst counts as a full burst).
    fn try_take(&mut self, n: f64) -> bool {
        self.refill();
        let n = n.min(self.burst);
        if self.tokens < n {
            return false;
        }
        self.tokens -= n;
        true
    }

    /// Take `n` (possibly into debt) and return how long to wait for the debt to be repaid.
    fn take_debt(&mut self, n: f64) -> Duration {
        self.refill();
        self.tokens -= n;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64((-self.tokens / self.rate).min(60.0))
        }
    }
}

/// A peer's bounded send queue: messages and bytes. A peer whose queue is full does
/// not read what it asked for (or cannot keep up); it is disconnected instead of buffered.
#[derive(Clone)]
struct PeerTx {
    tx: SyncSender<(Msg, usize)>,
    queued: Arc<AtomicUsize>,
    max_bytes: usize,
    conn: Arc<TcpStream>,
}

impl PeerTx {
    /// Queue `m`; false (and the peer is disconnected) if its queue is full or it is gone.
    fn send(&self, m: Msg) -> bool {
        let size = m.wire_size();
        let before = self.queued.fetch_add(size, Ordering::SeqCst);
        // One message always fits an empty queue (the message cap bounds it).
        if before > 0 && before + size > self.max_bytes {
            self.queued.fetch_sub(size, Ordering::SeqCst);
            self.disconnect();
            return false;
        }
        if self.tx.try_send((m, size)).is_err() {
            self.queued.fetch_sub(size, Ordering::SeqCst);
            self.disconnect();
            return false;
        }
        true
    }

    fn disconnect(&self) {
        let _ = self.conn.shutdown(std::net::Shutdown::Both);
    }
}
/// Time allowed for the transport handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// TCP connect timeout, direct and through the proxy (Tor circuits take a while).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireBlock {
    pub header: String,
    pub seal: String,
    pub body: String,
}

impl WireBlock {
    pub fn from_stored(b: &StoredBlock) -> Self {
        Self { header: hex::encode(&b.header), seal: hex::encode(&b.seal), body: hex::encode(&b.body) }
    }
    fn bytes(&self) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        Some((hex::decode(&self.header).ok()?, hex::decode(&self.seal).ok()?, hex::decode(&self.body).ok()?))
    }
}

fn default_suite() -> u16 {
    z0_ledger::DEFAULT_PROOF_SUITE
}

fn is_default_suite(s: &u16) -> bool {
    *s == z0_ledger::DEFAULT_PROOF_SUITE
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Msg {
    Hello { network: String, genesis: String, height: u64 },
    GetBlocks { locator: Vec<String> },
    Blocks {
        blocks: Vec<WireBlock>,
        /// The batch was cut by the byte bound; ask again.
        #[serde(default)]
        more: bool,
    },
    NewBlock { block: WireBlock },
    /// A payment the sender admitted, FLUFF phase (broadcast): hex statement and proof, and its
    /// reference height.
    NewPayment {
        statement: String,
        proof: String,
        reference_height: u64,
        /// Absent on the wire for suite 1 (pre-suite messages are unchanged).
        #[serde(default = "default_suite", skip_serializing_if = "is_default_suite")]
        proof_suite: u16,
    },
    /// A payment the sender admitted, Dandelion STEM phase (sent to one peer only). Same fields
    /// as `NewPayment`.
    NewStemPayment {
        statement: String,
        proof: String,
        reference_height: u64,
        #[serde(default = "default_suite", skip_serializing_if = "is_default_suite")]
        proof_suite: u16,
    },
    /// A stake transaction the sender admitted, FLUFF phase (broadcast): kind byte
    /// (1 bond create, 2 bond exit, 3 attestation, 4 evidence), hex statement and proof, and the
    /// reference height (0 for attestations and evidence).
    NewStake {
        kind: u8,
        statement: String,
        proof: String,
        reference_height: u64,
        /// Stake proof suite; absent on the wire for suite 1 (pre-suite messages are unchanged).
        #[serde(default = "default_stake_suite", skip_serializing_if = "is_default_stake_suite")]
        proof_suite: u16,
    },
    /// A stake transaction the sender admitted, Dandelion STEM phase. Same fields as `NewStake`.
    NewStemStake {
        kind: u8,
        statement: String,
        proof: String,
        reference_height: u64,
        #[serde(default = "default_stake_suite", skip_serializing_if = "is_default_stake_suite")]
        proof_suite: u16,
    },
}

fn default_stake_suite() -> u16 {
    z0_ledger::DEFAULT_STAKE_PROOF_SUITE
}

fn is_default_stake_suite(s: &u16) -> bool {
    *s == z0_ledger::DEFAULT_STAKE_PROOF_SUITE
}

impl Msg {
    /// Approximate encoded size (hex strings plus framing), for send-queue accounting.
    fn wire_size(&self) -> usize {
        const FRAME: usize = 128;
        let block = |b: &WireBlock| b.header.len() + b.seal.len() + b.body.len() + FRAME;
        FRAME
            + match self {
                Msg::Hello { network, genesis, .. } => network.len() + genesis.len(),
                Msg::GetBlocks { locator } => locator.iter().map(|l| l.len() + 4).sum(),
                Msg::Blocks { blocks, .. } => blocks.iter().map(block).sum(),
                Msg::NewBlock { block: b } => block(b),
                Msg::NewPayment { statement, proof, .. }
                | Msg::NewStemPayment { statement, proof, .. }
                | Msg::NewStake { statement, proof, .. }
                | Msg::NewStemStake { statement, proof, .. } => statement.len() + proof.len(),
            }
    }

    fn stake(tx: &StakeTx, stem: bool) -> Self {
        let (kind, statement, proof, reference_height) = (tx.kind as u8, hex::encode(&tx.statement), hex::encode(&tx.proof), tx.reference_height);
        let proof_suite = tx.proof_suite;
        if stem {
            Msg::NewStemStake { kind, statement, proof, reference_height, proof_suite }
        } else {
            Msg::NewStake { kind, statement, proof, reference_height, proof_suite }
        }
    }
}

fn decode_stake(kind: u8, statement: &str, proof: &str, reference_height: u64, proof_suite: u16) -> Option<StakeTx> {
    Some(StakeTx { kind: StakeKind::from_byte(kind)?, statement: hex::decode(statement).ok()?, proof: hex::decode(proof).ok()?, reference_height, proof_suite })
}

fn encode_msg(m: &Msg, max: u32) -> std::io::Result<Vec<u8>> {
    let json = serde_json::to_vec(m).map_err(std::io::Error::other)?;
    if json.len() as u64 > max as u64 {
        return Err(std::io::Error::other("message too large"));
    }
    Ok(json)
}

fn decode_msg(bytes: &[u8]) -> std::io::Result<Msg> {
    serde_json::from_slice(bytes).map_err(std::io::Error::other)
}

/// A configured outbound peer: `host:port`, optionally pinned to an identity fingerprint
/// (written `host:port#<64 hex>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTarget {
    pub addr: String,
    pub pin: Option<Fingerprint>,
}

impl PeerTarget {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (addr, pin) = match s.split_once('#') {
            Some((a, f)) => (a, Some(transport::parse_fingerprint(f)?)),
            None => (s, None),
        };
        crate::socks::split_host_port(addr).map_err(|e| e.to_string())?;
        Ok(Self { addr: addr.to_string(), pin })
    }
}

impl std::fmt::Display for PeerTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.pin {
            Some(p) => write!(f, "{}#{}", self.addr, hex::encode(p)),
            None => f.write_str(&self.addr),
        }
    }
}

type PeerId = u64;

/// A connected peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: PeerId,
    pub addr: Option<SocketAddr>,
    /// The configured address this node dialed (outbound), as written.
    pub target: Option<String>,
    pub outbound: bool,
    /// The peer's authenticated identity.
    pub identity: Fingerprint,
}

struct Peer {
    info: PeerInfo,
    tx: PeerTx,
}

type PeerList = Arc<Mutex<Vec<Peer>>>;

struct DandelionState {
    d: Dandelion<PeerId>,
    timer_running: bool,
}

/// Outcome of offering one block to the node.
enum Offer {
    New,
    Known,
    Orphan,
    Later,
    /// Forks at or below our finalized height (or its parent was pruned by finality).
    BelowFinality(String),
    /// Consensus-invalid or malformed: the sender is to blame.
    Invalid(String),
    /// This node failed (store write, poisoned): disconnect, nobody to blame.
    Failed(String),
}

#[derive(Clone)]
pub struct Network {
    node: Arc<Mutex<Node>>,
    peers: PeerList,
    next_id: Arc<Mutex<PeerId>>,
    now: fn() -> u64,
    max_message: u32,
    /// Stored bytes per `Blocks` answer.
    batch_bytes: usize,
    limits: Arc<Mutex<PeerLimits>>,
    inbound: Arc<Mutex<InboundCount>>,
    conduct: Arc<Mutex<Conduct>>,
    identity: Arc<Identity>,
    proxy: Arc<Mutex<Option<String>>>,
    rekey: RekeyLimits,
    dandelion: Arc<Mutex<DandelionState>>,
    /// Identities seen per address (trust on first use: logged, changes warned about).
    known: Arc<Mutex<HashMap<String, Fingerprint>>>,
}

impl Network {
    /// A network with a fresh in-memory identity (tests, embedding). z0d uses
    /// [`Network::with_identity`] with `<datadir>/p2p-identity`.
    pub fn new(node: Arc<Mutex<Node>>, now: fn() -> u64) -> Self {
        Self::with_identity(node, now, Identity::generate().expect("operating system entropy"))
    }

    pub fn with_identity(node: Arc<Mutex<Node>>, now: fn() -> u64, identity: Identity) -> Self {
        let max_message = {
            let n = node.lock().unwrap();
            message_cap(n.chain().ledger().block_limits().max_block_bytes, n.payments_enabled())
        };
        Self {
            node,
            peers: Arc::new(Mutex::new(Vec::new())),
            next_id: Arc::new(Mutex::new(1)),
            now,
            max_message,
            batch_bytes: batch_bytes(max_message),
            limits: Arc::new(Mutex::new(PeerLimits::default())),
            inbound: Arc::new(Mutex::new(InboundCount::default())),
            conduct: Arc::new(Mutex::new(Conduct::default())),
            identity: Arc::new(identity),
            proxy: Arc::new(Mutex::new(None)),
            rekey: RekeyLimits::default(),
            dandelion: Arc::new(Mutex::new(DandelionState { d: Dandelion::new(DandelionParams::default()), timer_running: false })),
            known: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn node(&self) -> &Arc<Mutex<Node>> {
        &self.node
    }

    /// The largest message this node reads or sends.
    pub fn max_message(&self) -> u32 {
        self.max_message
    }

    /// Replace the connection and rate limits (applies to new connections).
    pub fn set_limits(&self, limits: PeerLimits) {
        *self.limits.lock().unwrap() = limits;
    }

    pub fn limits(&self) -> PeerLimits {
        *self.limits.lock().unwrap()
    }

    /// Banned addresses and identities (expired bans not counted).
    pub fn banned_count(&self) -> usize {
        let now = Instant::now();
        self.conduct.lock().unwrap().banned.values().filter(|until| **until > now).count()
    }

    /// Whether inbound connections from `ip` are refused (a ban on its address).
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        !ip.is_loopback() && self.conduct.lock().unwrap().is_banned(&BanKey::Addr(ClientKey::of(ip)), Instant::now())
    }

    /// Score misbehaviour of the peer behind `key`; true when it is to be disconnected (and its
    /// address or identity is now banned).
    fn misbehaved(&self, id: PeerId, key: BanKey, points: u32, why: &str) -> bool {
        let limits = self.limits();
        let banned = self.conduct.lock().unwrap().add(key, points, &limits, Instant::now());
        if banned {
            eprintln!("z0d: peer {id} banned for {} h: {why}", limits.ban_duration.as_secs() / 3600);
        }
        banned
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Route outbound connections to configured peers through this SOCKS5 proxy (`None`: direct).
    pub fn set_proxy(&self, proxy: Option<String>) {
        *self.proxy.lock().unwrap() = proxy;
    }

    pub fn proxy(&self) -> Option<String> {
        self.proxy.lock().unwrap().clone()
    }

    pub fn set_dandelion(&self, params: DandelionParams) {
        self.dandelion.lock().unwrap().d.set_params(params);
    }

    pub fn dandelion_params(&self) -> DandelionParams {
        *self.dandelion.lock().unwrap().d.params()
    }

    /// Whether this node holds `id` on the stem (embargo timer running).
    pub fn is_embargoed(&self, id: &PaymentId) -> bool {
        self.dandelion.lock().unwrap().d.is_embargoed(id)
    }

    pub fn peer_count(&self) -> usize {
        self.peers.lock().unwrap().len()
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        self.peers.lock().unwrap().iter().map(|p| p.info.clone()).collect()
    }

    /// Accept peers on `addr` in a background thread; returns the bound address. Every inbound
    /// connection runs the responder handshake (any identity is accepted, and logged).
    pub fn listen(&self, addr: &str) -> std::io::Result<SocketAddr> {
        let listener = TcpListener::bind(addr)?;
        let local = listener.local_addr()?;
        let net = self.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    // Out of file descriptors and the like: back off instead of spinning.
                    thread::sleep(Duration::from_millis(50));
                    continue;
                };
                let peer = stream.peer_addr().ok();
                // Bans and inbound caps apply before the (costly) handshake.
                if peer.is_some_and(|p| net.is_banned(p.ip())) {
                    continue;
                }
                let limits = net.limits();
                let Some(keys) = net.inbound.lock().unwrap().take(peer.map(|p| p.ip()), &limits) else { continue };
                let slot = InboundSlot { count: net.inbound.clone(), keys };
                let net = net.clone();
                thread::spawn(move || {
                    if let Err(e) = net.accept(stream, slot) {
                        if let Some(p) = peer {
                            eprintln!("z0d: inbound {p} refused: {e}");
                        }
                    }
                });
            }
        });
        Ok(local)
    }

    fn accept(&self, mut stream: TcpStream, slot: InboundSlot) -> std::io::Result<()> {
        stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let session = transport::handshake_responder(&mut stream, &self.identity, self.rekey)?;
        let addr = stream.peer_addr().ok();
        if self.conduct.lock().unwrap().is_banned(&ban_key(addr, &session.peer), Instant::now()) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return Err(std::io::Error::other("banned"));
        }
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        if let Some(a) = addr {
            self.note_identity(&a.ip().to_string(), &session.peer, false);
        }
        self.start_peer(stream, session.send, session.recv, addr, None, false, session.peer, Some(slot));
        Ok(())
    }

    /// Trust on first use: log a new identity for `key`, warn when it changes.
    fn note_identity(&self, key: &str, id: &Fingerprint, outbound: bool) {
        let mut known = self.known.lock().unwrap();
        let dir = if outbound { "outbound" } else { "inbound" };
        // Bounded: beyond the limit new identities are logged, not remembered.
        if known.len() >= MAX_KNOWN_IDENTITIES && !known.contains_key(key) {
            eprintln!("z0d: {dir} peer {key} identity {} (not remembered: identity table full)", hex::encode(id));
            return;
        }
        match known.insert(key.to_string(), *id) {
            None => eprintln!("z0d: {dir} peer {key} identity {} (first use, not pinned)", hex::encode(id)),
            Some(old) if old != *id => eprintln!(
                "z0d: WARNING {dir} peer {key} identity changed from {} to {} (not pinned; accepted)",
                hex::encode(old),
                hex::encode(id)
            ),
            _ => {}
        }
    }

    /// Whether a peer at `addr` is currently connected.
    pub fn is_connected(&self, addr: &SocketAddr) -> bool {
        self.peers.lock().unwrap().iter().any(|p| p.info.addr.as_ref() == Some(addr))
    }

    /// Whether the configured outbound peer `target` (as written) is connected.
    pub fn is_connected_target(&self, target: &str) -> bool {
        self.peers.lock().unwrap().iter().any(|p| p.info.target.as_deref() == Some(target))
    }

    /// Keep `targets` (`host:port` or `host:port#<fingerprint>`) connected: every `every`, redial
    /// any that is not connected (e.g. after it restarted). Runs in a background thread.
    pub fn maintain(&self, targets: Vec<String>, every: Duration) {
        let parsed = targets
            .iter()
            .filter_map(|t| match PeerTarget::parse(t) {
                Ok(p) => Some(p),
                Err(e) => {
                    eprintln!("z0d: ignoring peer {t:?}: {e}");
                    None
                }
            })
            .collect();
        self.maintain_peers(parsed, every);
    }

    pub fn maintain_peers(&self, targets: Vec<PeerTarget>, every: Duration) {
        let net = self.clone();
        thread::spawn(move || {
            let mut last_error: HashMap<String, String> = HashMap::new();
            loop {
                for t in &targets {
                    if net.is_connected_target(&t.addr) {
                        continue;
                    }
                    match net.connect_target(t) {
                        Ok(_) => {
                            last_error.remove(&t.addr);
                        }
                        Err(e) => {
                            let e = e.to_string();
                            if last_error.get(&t.addr) != Some(&e) {
                                eprintln!("z0d: peer {}: {e}", t.addr);
                                last_error.insert(t.addr.clone(), e);
                            }
                        }
                    }
                }
                thread::sleep(every);
            }
        });
    }

    /// Dial `addr` directly (never through the proxy), unpinned. Returns the peer's identity.
    pub fn connect(&self, addr: impl ToSocketAddrs) -> std::io::Result<Fingerprint> {
        let addr = addr.to_socket_addrs()?.next().ok_or_else(|| std::io::Error::other("no address"))?;
        let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
        self.dial(stream, addr.to_string(), None)
    }

    /// Dial a configured peer: through the proxy if one is set (the proxy resolves names,
    /// `.onion` included), directly otherwise. A pinned peer must present that identity.
    pub fn connect_target(&self, t: &PeerTarget) -> std::io::Result<Fingerprint> {
        let stream = match self.proxy() {
            Some(proxy) => crate::socks::connect(&proxy, &t.addr, PROXY_CONNECT_TIMEOUT)?,
            None => {
                if crate::socks::is_onion(&t.addr) {
                    return Err(std::io::Error::other("a .onion peer needs --proxy (Tor's SOCKS port)"));
                }
                let addr = t.addr.to_socket_addrs()?.next().ok_or_else(|| std::io::Error::other("no address"))?;
                TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?
            }
        };
        self.dial(stream, t.addr.clone(), t.pin)
    }

    fn dial(&self, mut stream: TcpStream, target: String, pin: Option<Fingerprint>) -> std::io::Result<Fingerprint> {
        stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let session = match transport::handshake_initiator(&mut stream, &self.identity, pin.as_ref(), self.rekey) {
            Ok(s) => s,
            Err(e) => {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return Err(e.into());
            }
        };
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        if pin.is_none() {
            self.note_identity(&target, &session.peer, true);
        }
        let peer = session.peer;
        let addr = stream.peer_addr().ok();
        self.start_peer(stream, session.send, session.recv, addr, Some(target), true, peer, None);
        Ok(peer)
    }

    /// Relay a block this node accepted (from RPC or a peer) to every peer except `except`.
    pub fn relay(&self, block: &StoredBlock, except: Option<PeerId>) {
        let msg = Msg::NewBlock { block: WireBlock::from_stored(block) };
        for p in self.peers.lock().unwrap().iter() {
            if Some(p.info.id) != except {
                p.tx.send(msg.clone());
            }
        }
    }

    /// FLUFF: broadcast a payment this node admitted to every peer except `except`.
    pub fn relay_payment(&self, statement: &[u8], proof: &[u8], reference_height: u64, proof_suite: u16, except: Option<PeerId>) {
        let msg = Msg::NewPayment { statement: hex::encode(statement), proof: hex::encode(proof), reference_height, proof_suite };
        for p in self.peers.lock().unwrap().iter() {
            if Some(p.info.id) != except {
                p.tx.send(msg.clone());
            }
        }
    }

    /// Relay a payment this node admitted from its own RPC: along the Dandelion stem, or fluffed
    /// at once when there is no outbound peer or Dandelion is off.
    pub fn announce_payment(&self, id: PaymentId, statement: &[u8], proof: &[u8], reference_height: u64, proof_suite: u16) {
        self.route_payment(id, statement, proof, reference_height, proof_suite, None);
    }

    fn outbound_ids(&self) -> Vec<PeerId> {
        self.peers.lock().unwrap().iter().filter(|p| p.info.outbound).map(|p| p.info.id).collect()
    }

    fn route_payment(&self, id: PaymentId, statement: &[u8], proof: &[u8], reference_height: u64, proof_suite: u16, from: Option<PeerId>) {
        let outbound = self.outbound_ids();
        let route = self.dandelion.lock().unwrap().d.route(Instant::now(), &outbound, from);
        match route {
            Route::Fluff => self.fluff(id, statement, proof, reference_height, proof_suite, from),
            Route::Stem(relay) => {
                // Embargo first, so a template made meanwhile does not include it.
                self.node.lock().unwrap().set_payment_embargo(&id, true);
                let msg = Msg::NewStemPayment { statement: hex::encode(statement), proof: hex::encode(proof), reference_height, proof_suite };
                let sent = self.peers.lock().unwrap().iter().find(|p| p.info.id == relay).is_some_and(|p| p.tx.send(msg));
                if !sent {
                    return self.fluff(id, statement, proof, reference_height, proof_suite, from);
                }
                let start_timer = {
                    let mut st = self.dandelion.lock().unwrap();
                    st.d.embargo(id, Instant::now());
                    !std::mem::replace(&mut st.timer_running, true)
                };
                if start_timer {
                    self.spawn_embargo_timer();
                }
            }
        }
    }

    /// End the stem here: release the payment for templates and broadcast it.
    fn fluff(&self, id: PaymentId, statement: &[u8], proof: &[u8], reference_height: u64, proof_suite: u16, except: Option<PeerId>) {
        self.dandelion.lock().unwrap().d.clear(&id);
        self.node.lock().unwrap().set_payment_embargo(&id, false);
        self.relay_payment(statement, proof, reference_height, proof_suite, except);
    }

    /// FLUFF: broadcast a stake transaction this node admitted to every peer except `except`.
    pub fn relay_stake(&self, tx: &StakeTx, except: Option<PeerId>) {
        let msg = Msg::stake(tx, false);
        for p in self.peers.lock().unwrap().iter() {
            if Some(p.info.id) != except {
                p.tx.send(msg.clone());
            }
        }
    }

    /// Relay a stake transaction this node admitted from its own RPC: attestations and bond
    /// operations along the Dandelion stem (or fluffed at once without an outbound peer or with
    /// Dandelion off); equivocation evidence is always fluffed at once.
    pub fn announce_stake(&self, id: Digest64, tx: &StakeTx) {
        if matches!(tx.kind, StakeKind::Evidence | StakeKind::VoteEvidence) {
            return self.fluff_stake(id, tx, None);
        }
        self.route_stake(id, tx, None);
    }

    fn route_stake(&self, id: Digest64, tx: &StakeTx, from: Option<PeerId>) {
        let outbound = self.outbound_ids();
        let route = self.dandelion.lock().unwrap().d.route(Instant::now(), &outbound, from);
        match route {
            Route::Fluff => self.fluff_stake(id, tx, from),
            Route::Stem(relay) => {
                self.node.lock().unwrap().set_stake_embargo(&id, true);
                let msg = Msg::stake(tx, true);
                let sent = self.peers.lock().unwrap().iter().find(|p| p.info.id == relay).is_some_and(|p| p.tx.send(msg));
                if !sent {
                    return self.fluff_stake(id, tx, from);
                }
                let start_timer = {
                    let mut st = self.dandelion.lock().unwrap();
                    if tx.kind == StakeKind::VoteBatch {
                        use crate::votes::{FAST_EMBARGO_BASE, FAST_EMBARGO_MAX, FAST_EMBARGO_MEAN_EXTRA};
                        st.d.embargo_short(id, Instant::now(), FAST_EMBARGO_BASE, FAST_EMBARGO_MEAN_EXTRA, FAST_EMBARGO_MAX);
                    } else {
                        st.d.embargo(id, Instant::now());
                    }
                    !std::mem::replace(&mut st.timer_running, true)
                };
                if start_timer {
                    self.spawn_embargo_timer();
                }
            }
        }
    }

    /// End the stem here: release the stake transaction for templates and broadcast it.
    fn fluff_stake(&self, id: Digest64, tx: &StakeTx, except: Option<PeerId>) {
        self.dandelion.lock().unwrap().d.clear(&id);
        self.node.lock().unwrap().set_stake_embargo(&id, false);
        self.relay_stake(tx, except);
    }

    /// Whether this node holds the stake transaction `id` on the stem.
    pub fn is_stake_embargoed(&self, id: &Digest64) -> bool {
        self.dandelion.lock().unwrap().d.is_embargoed(id)
    }

    /// Fluff every stem payment whose embargo expired; exits when none is left.
    fn spawn_embargo_timer(&self) {
        let net = self.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_millis(200));
            let expired = {
                let mut st = net.dandelion.lock().unwrap();
                let e = st.d.expired(Instant::now());
                if e.is_empty() && st.d.embargoed_count() == 0 {
                    st.timer_running = false;
                    return;
                }
                e
            };
            for id in expired {
                let (payment, stake) = {
                    let n = net.node.lock().unwrap();
                    (n.mempool().get(&id).cloned(), n.pooled_stake(&id))
                };
                if let Some(tx) = payment {
                    eprintln!("z0d: payment {} not seen fluffed before its embargo ended: fluffing it", &hex::encode(id)[..16]);
                    net.fluff(id, &tx.statement, &tx.proof, tx.reference_height, tx.proof_suite, None);
                } else if let Some(tx) = stake {
                    eprintln!("z0d: stake transaction {} not seen fluffed before its embargo ended: fluffing it", &hex::encode(id)[..16]);
                    net.fluff_stake(id, &tx, None);
                }
            }
        });
    }

    fn hello(&self) -> Msg {
        let n = self.node.lock().unwrap();
        Msg::Hello { network: n.params().network.clone(), genesis: hex::encode(n.chain().ledger().genesis_id()), height: n.height() }
    }

    fn get_blocks(&self) -> Msg {
        Msg::GetBlocks { locator: self.node.lock().unwrap().locator().iter().map(hex::encode).collect() }
    }

    fn offer(&self, b: &WireBlock) -> (Offer, Option<StoredBlock>) {
        let Some((header, seal, body)) = b.bytes() else { return (Offer::Invalid("bad hex".into()), None) };
        // Decode outside the node lock: a known block sent again costs no lock time.
        let Some(id) = crate::node::block_id_of(&header, &body) else { return (Offer::Invalid("block does not decode".into()), None) };
        let mut n = self.node.lock().unwrap();
        if n.has_block(&id) {
            return (Offer::Known, None);
        }
        match n.submit(&header, &seal, &body, (self.now)()) {
            Ok(Submitted::ReorgRejected(LedgerError::AtOrBelowFinalized)) => {
                (Offer::BelowFinality("reorganization below the finalized height".into()), None)
            }
            Ok(Submitted::ReorgRejected(e)) => (Offer::Invalid(format!("{e:?}")), None),
            // The ledger pruned the parent (a competing block at or below the finalized height)
            // or the block itself is at or below it.
            Err(NodeError::Rejected(ChainError::Ledger(e @ (LedgerError::AtOrBelowFinalized | LedgerError::UnknownParent)))) => {
                (Offer::BelowFinality(format!("{e:?}")), None)
            }
            Ok(_) => (Offer::New, Some(StoredBlock { header, seal, body })),
            Err(NodeError::Rejected(ChainError::UnknownParent)) => (Offer::Orphan, None),
            Err(NodeError::Rejected(ChainError::Deferred)) => (Offer::Later, None),
            Err(e @ (NodeError::Rejected(_) | NodeError::BadEncoding(_))) => (Offer::Invalid(format!("{e:?}")), None),
            Err(e) => (Offer::Failed(format!("{e:?}")), None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_peer(
        &self,
        stream: TcpStream,
        mut send: CipherState,
        mut recv: CipherState,
        addr: Option<SocketAddr>,
        target: Option<String>,
        outbound: bool,
        identity: Fingerprint,
        slot: Option<InboundSlot>,
    ) {
        let id = {
            let mut n = self.next_id.lock().unwrap();
            *n += 1;
            *n
        };
        let limits = self.limits();
        let (Ok(mut writer), Ok(conn)) = (stream.try_clone(), stream.try_clone()) else { return };
        let (sender, rx) = sync_channel::<(Msg, usize)>(limits.send_queue_messages.max(1));
        let queued = Arc::new(AtomicUsize::new(0));
        let max_bytes = limits.send_queue_bytes.unwrap_or(2 * self.max_message as usize);
        let tx = PeerTx { tx: sender, queued: queued.clone(), max_bytes, conn: Arc::new(conn) };
        let max = self.max_message;
        thread::spawn(move || {
            for (m, size) in rx {
                let ok = encode_msg(&m, max).and_then(|bytes| transport::write_message(&mut writer, &mut send, &bytes));
                drop(m);
                queued.fetch_sub(size, Ordering::SeqCst);
                if ok.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown(std::net::Shutdown::Both);
        });
        tx.send(self.hello());
        let key = ban_key(addr, &identity);
        let info = PeerInfo { id, addr, target, outbound, identity };
        self.peers.lock().unwrap().push(Peer { info, tx: tx.clone() });
        let net = self.clone();
        thread::spawn(move || {
            let _slot = slot;
            let mut reader = stream;
            let reason = net.serve_peer(id, key, &mut reader, &mut recv, &tx);
            net.peers.lock().unwrap().retain(|p| p.info.id != id);
            let _ = reader.shutdown(std::net::Shutdown::Both);
            let _ = reason;
        });
    }

    /// Score an invalid proof with reference height `r` (0: none, the context is deep state).
    fn invalid_proof(&self, id: PeerId, key: BanKey, r: u64, what: &str) -> bool {
        let tip = self.node.lock().unwrap().height();
        let points = if r != 0 && r + REORG_SLACK > tip { SCORE_INVALID_PROOF_NEAR_TIP } else { SCORE_INVALID_PROOF };
        self.misbehaved(id, key, points, what)
    }

    /// Log (once per connection) that a peer is on a fork below our finalized height.
    fn note_fork(&self, id: PeerId, below_finality: &mut bool, why: &str) {
        if !*below_finality {
            let finalized = self.node.lock().unwrap().finalized_height();
            eprintln!("z0d: peer {id} is on a fork below finalized height {finalized} ({why}); refusing its blocks");
        }
        *below_finality = true;
    }

    /// Message loop for one peer. Returns the disconnect reason.
    fn serve_peer(&self, id: PeerId, key: BanKey, s: &mut TcpStream, recv: &mut CipherState, tx: &PeerTx) -> String {
        // Set once the peer is known to be on a fork below our finality.
        let mut below_finality = false;
        let limits = self.limits();
        let mut serve = Rate::new(limits.serve_rate, 4.0 * self.batch_bytes as f64);
        let mut proofs = Rate::new(limits.proof_rate, limits.proof_burst.unwrap_or(2.0 * self.max_message as f64));
        // Proof bytes this peer may have verified now (hex halves): false drops the transaction.
        let mut may_verify = |proof_hex: &str| proofs.try_take((proof_hex.len() / 2) as f64);
        loop {
            let msg = match transport::read_message(s, recv, self.max_message) {
                Ok(bytes) => match decode_msg(&bytes) {
                    Ok(m) => m,
                    Err(e) => {
                        self.misbehaved(id, key, SCORE_MALFORMED, "malformed message");
                        return format!("decode: {e}");
                    }
                },
                Err(e) => {
                    // A clean close is not misbehaviour; an oversized or forged message is.
                    if matches!(e.kind(), std::io::ErrorKind::InvalidData | std::io::ErrorKind::Other) {
                        self.misbehaved(id, key, SCORE_MALFORMED, &format!("bad message: {e}"));
                    }
                    return format!("read: {e}");
                }
            };
            match msg {
                Msg::Hello { network, genesis, height } => {
                    let (ours, our_height) = {
                        let n = self.node.lock().unwrap();
                        ((n.params().network.clone(), hex::encode(n.chain().ledger().genesis_id())), n.height())
                    };
                    if (network, genesis) != ours {
                        return "different network or genesis".into();
                    }
                    if height > our_height {
                        tx.send(self.get_blocks());
                    }
                }
                Msg::GetBlocks { locator } => {
                    let ids: Vec<_> = locator.iter().filter_map(|h| hex::decode(h).ok()?.try_into().ok()).take(64).collect();
                    // Only the positions under the lock; the blocks are read after it.
                    let ((refs, more), reader) = {
                        let n = self.node.lock().unwrap();
                        (n.refs_after(&ids, BATCH, self.batch_bytes), n.block_reader())
                    };
                    // Rate per peer: a peer asking faster than `serve_rate` waits.
                    let wait = serve.take_debt(refs.iter().map(|r| r.len as f64).sum());
                    if !wait.is_zero() {
                        thread::sleep(wait);
                    }
                    let mut blocks = Vec::with_capacity(refs.len());
                    for r in refs {
                        match reader.read(r) {
                            Ok(b) => blocks.push(WireBlock::from_stored(&b)),
                            Err(e) => {
                                eprintln!("z0d: block store read failed: {e}");
                                break;
                            }
                        }
                    }
                    if !tx.send(Msg::Blocks { blocks, more }) {
                        return "send queue full".into();
                    }
                }
                Msg::Blocks { blocks, more } => {
                    if blocks.len() > BATCH {
                        self.misbehaved(id, key, SCORE_MALFORMED, "oversized batch");
                        return "oversized batch".into();
                    }
                    let mut refused = false;
                    for b in &blocks {
                        match self.offer(b) {
                            (Offer::New, Some(stored)) => self.relay(&stored, Some(id)),
                            (Offer::BelowFinality(why), _) => {
                                self.note_fork(id, &mut below_finality, &why);
                                refused = true;
                                break;
                            }
                            (Offer::Invalid(why), _) => {
                                self.misbehaved(id, key, SCORE_INVALID_BLOCK, &format!("invalid block: {why}"));
                                return format!("invalid block: {why}");
                            }
                            (Offer::Failed(why), _) => return format!("block not stored: {why}"),
                            _ => {}
                        }
                    }
                    if !refused && (blocks.len() == BATCH || (more && !blocks.is_empty())) {
                        tx.send(self.get_blocks());
                    }
                }
                Msg::NewBlock { block } => match self.offer(&block) {
                    (Offer::New, Some(stored)) => self.relay(&stored, Some(id)),
                    (Offer::Orphan, _) => {
                        if !below_finality {
                            tx.send(self.get_blocks());
                        }
                    }
                    (Offer::BelowFinality(why), _) => self.note_fork(id, &mut below_finality, &why),
                    (Offer::Invalid(why), _) => {
                        self.misbehaved(id, key, SCORE_INVALID_BLOCK, &format!("invalid block: {why}"));
                        return format!("invalid block: {why}");
                    }
                    (Offer::Failed(why), _) => return format!("block not stored: {why}"),
                    _ => {}
                },
                Msg::NewPayment { statement, proof, reference_height, proof_suite } => {
                    if !may_verify(&proof) {
                        continue;
                    }
                    let (Ok(statement), Ok(proof)) = (hex::decode(&statement), hex::decode(&proof)) else {
                        self.misbehaved(id, key, SCORE_MALFORMED, "bad payment hex");
                        return "bad payment hex".into();
                    };
                    match submit_payment(&self.node, statement.clone(), proof.clone(), Some(reference_height), proof_suite) {
                        Ok((pid, _)) => self.fluff(pid, &statement, &proof, reference_height, proof_suite, Some(id)),
                        // Seen fluffed while we hold it on the stem: the stem is over, fluff too.
                        Err(PaymentRefusal::Duplicate) => {
                            let pid = payment_id(&PaymentTx { statement, proof, reference_height, proof_suite });
                            if self.is_embargoed(&pid) {
                                let tx = self.node.lock().unwrap().mempool().get(&pid).cloned();
                                if let Some(tx) = tx {
                                    self.fluff(pid, &tx.statement, &tx.proof, tx.reference_height, tx.proof_suite, Some(id));
                                }
                            }
                        }
                        Err(PaymentRefusal::Proof(e)) => {
                            if self.invalid_proof(id, key, reference_height, &format!("invalid payment proof: {e}")) {
                                return "invalid payment proofs".into();
                            }
                        }
                        // Stale, conflicting, full: payments go stale with every tip; no blame.
                        Err(_) => {}
                    }
                }
                Msg::NewStemPayment { statement, proof, reference_height, proof_suite } => {
                    if !may_verify(&proof) {
                        continue;
                    }
                    let (Ok(statement), Ok(proof)) = (hex::decode(&statement), hex::decode(&proof)) else {
                        self.misbehaved(id, key, SCORE_MALFORMED, "bad payment hex");
                        return "bad payment hex".into();
                    };
                    match submit_payment(&self.node, statement.clone(), proof.clone(), Some(reference_height), proof_suite) {
                        Ok((pid, _)) => self.route_payment(pid, &statement, &proof, reference_height, proof_suite, Some(id)),
                        Err(PaymentRefusal::Proof(e)) => {
                            if self.invalid_proof(id, key, reference_height, &format!("invalid payment proof: {e}")) {
                                return "invalid payment proofs".into();
                            }
                        }
                        Err(_) => {}
                    }
                }
                Msg::NewStake { kind, statement, proof, reference_height, proof_suite } => {
                    if !may_verify(&proof) {
                        continue;
                    }
                    let Some(stake) = decode_stake(kind, &statement, &proof, reference_height, proof_suite) else {
                        self.misbehaved(id, key, SCORE_MALFORMED, "bad stake transaction encoding");
                        return "bad stake transaction encoding".into();
                    };
                    // The proof is verified outside the node lock.
                    let admitted = submit_stake(&self.node, stake.clone());
                    match admitted {
                        Ok((sid, _)) => self.fluff_stake(sid, &stake, Some(id)),
                        // Seen fluffed while we hold it on the stem: the stem is over, fluff too.
                        Err(StakeRefusal::Duplicate) => {
                            let sid = stake_id(&stake);
                            if self.is_stake_embargoed(&sid) {
                                self.fluff_stake(sid, &stake, Some(id));
                            }
                        }
                        Err(StakeRefusal::Invalid(StakeReject::Proof(e))) => {
                            if self.invalid_proof(id, key, reference_height, &format!("invalid stake proof: {e}")) {
                                return "invalid stake proofs".into();
                            }
                        }
                        // Refused (stale, conflicting): not relayed. Stake transactions go stale
                        // with every tip, so such a refusal does not disconnect the peer.
                        Err(_) => {}
                    }
                }
                Msg::NewStemStake { kind, statement, proof, reference_height, proof_suite } => {
                    if !may_verify(&proof) {
                        continue;
                    }
                    let Some(stake) = decode_stake(kind, &statement, &proof, reference_height, proof_suite) else {
                        self.misbehaved(id, key, SCORE_MALFORMED, "bad stake transaction encoding");
                        return "bad stake transaction encoding".into();
                    };
                    match submit_stake(&self.node, stake.clone()) {
                        Ok((sid, _)) => {
                            if matches!(stake.kind, StakeKind::Evidence | StakeKind::VoteEvidence) {
                                self.fluff_stake(sid, &stake, Some(id));
                            } else {
                                self.route_stake(sid, &stake, Some(id));
                            }
                        }
                        Err(StakeRefusal::Invalid(StakeReject::Proof(e))) => {
                            if self.invalid_proof(id, key, reference_height, &format!("invalid stake proof: {e}")) {
                                return "invalid stake proofs".into();
                            }
                        }
                        Err(_) => {}
                    }
                }
            }
        }
    }
}

/// A bare transport connection speaking `Msg` (tests and tools): no node behind it.
pub struct PeerConn {
    conn: SecureConn<TcpStream>,
}

impl PeerConn {
    /// Dial `addr` and run the initiator handshake with `identity`.
    pub fn dial(addr: SocketAddr, identity: &Identity, pin: Option<&Fingerprint>) -> std::io::Result<Self> {
        let mut s = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
        s.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let session = transport::handshake_initiator(&mut s, identity, pin, RekeyLimits::default())?;
        s.set_read_timeout(None)?;
        Ok(Self { conn: session.into_conn(s) })
    }

    /// Accept one connection on `listener` and run the responder handshake.
    pub fn accept(listener: &TcpListener, identity: &Identity) -> std::io::Result<Self> {
        let (mut s, _) = listener.accept()?;
        s.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let session = transport::handshake_responder(&mut s, identity, RekeyLimits::default())?;
        s.set_read_timeout(None)?;
        Ok(Self { conn: session.into_conn(s) })
    }

    pub fn peer(&self) -> Fingerprint {
        self.conn.peer
    }

    pub fn send(&mut self, m: &Msg) -> std::io::Result<()> {
        let bytes = encode_msg(m, MAX_MESSAGE_PAYMENTS)?;
        self.conn.send(&bytes)
    }

    /// Send raw bytes as one message (malformed-message tests).
    pub fn send_raw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.conn.send(bytes)
    }

    pub fn recv(&mut self) -> std::io::Result<Msg> {
        decode_msg(&self.conn.recv(MAX_MESSAGE_PAYMENTS)?)
    }

    pub fn stream(&mut self) -> &mut TcpStream {
        self.conn.stream()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_targets_parse() {
        let fp = [0xab; 32];
        let t = PeerTarget::parse(&format!("10.0.0.1:9931#{}", hex::encode(fp))).unwrap();
        assert_eq!((t.addr.as_str(), t.pin), ("10.0.0.1:9931", Some(fp)));
        assert_eq!(PeerTarget::parse(&t.to_string()).unwrap(), t);
        assert_eq!(PeerTarget::parse("x.onion:9931").unwrap().pin, None);
        assert!(PeerTarget::parse("10.0.0.1:9931#abcd").is_err());
        assert!(PeerTarget::parse("10.0.0.1").is_err());
    }

    #[test]
    fn stake_messages_round_trip() {
        let tx = StakeTx { kind: StakeKind::Attestation, statement: vec![1, 2], proof: vec![3], reference_height: 0, proof_suite: z0_ledger::DEFAULT_STAKE_PROOF_SUITE };
        let stem = Msg::stake(&tx, true);
        let s = serde_json::to_string(&stem).unwrap();
        assert!(s.starts_with("{\"NewStemStake\""));
        // suite 1 is absent on the wire (pre-suite messages unchanged)
        assert!(!s.contains("proof_suite"), "{s}");
        let Msg::NewStemStake { kind, statement, proof, reference_height, proof_suite } = decode_msg(s.as_bytes()).unwrap() else { panic!() };
        assert_eq!(decode_stake(kind, &statement, &proof, reference_height, proof_suite), Some(tx.clone()));
        assert!(serde_json::to_string(&Msg::stake(&tx, false)).unwrap().starts_with("{\"NewStake\""));
        assert_eq!(decode_stake(9, "01", "02", 0, 1), None, "unknown kind");
        // another suite travels and decodes
        let tx2 = StakeTx { proof_suite: 2, ..tx.clone() };
        let s2 = serde_json::to_string(&Msg::stake(&tx2, false)).unwrap();
        assert!(s2.contains("\"proof_suite\":2"), "{s2}");
        let Msg::NewStake { kind, statement, proof, reference_height, proof_suite } = decode_msg(s2.as_bytes()).unwrap() else { panic!() };
        assert_eq!(decode_stake(kind, &statement, &proof, reference_height, proof_suite), Some(tx2));
    }

    #[test]
    fn message_cap_follows_the_block_limit() {
        // Main and test: 32 MiB blocks, hex-encoded, plus the margin: 80 MiB, not 1.5 GiB.
        let main = message_cap(Some(crate::profile::rules::MAX_BLOCK_BYTES), true);
        assert_eq!(main, 80 << 20);
        assert_eq!(message_cap(Some(crate::profile::rules::MAX_BLOCK_BYTES), false), main);
        // A full block's answer (hex) fits the cap with room for header and seal.
        assert_eq!(batch_bytes(main), crate::profile::rules::MAX_BLOCK_BYTES);
        assert!(2 * (crate::profile::rules::MAX_BLOCK_BYTES + (4 << 20)) < main as usize);
        // A full payment proof travels too.
        assert!(2 * crate::profile::rules::PAYMENT_PROOF_BYTES + 2 * z0_relation::MAX_STATEMENT_BYTES < main as usize);
        // Dev rules (no block limit) keep the dev caps; their answers fit them.
        assert_eq!((message_cap(None, false), message_cap(None, true)), (MAX_MESSAGE, MAX_MESSAGE_PAYMENTS));
        assert_eq!(batch_bytes(MAX_MESSAGE), 24 << 20);
        assert_eq!(batch_bytes(MAX_MESSAGE_PAYMENTS), BATCH_BYTES);
    }

    #[test]
    fn inbound_slots_per_address_subnet_and_total() {
        let limits = PeerLimits { max_inbound: 5, max_inbound_per_ip: 2, max_inbound_per_subnet: 3, ..PeerLimits::default() };
        let mut c = InboundCount::default();
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let a = c.take(ip("192.0.2.1"), &limits).unwrap();
        c.take(ip("192.0.2.1"), &limits).unwrap();
        assert!(c.take(ip("192.0.2.1"), &limits).is_none(), "per address");
        c.take(ip("192.0.2.2"), &limits).unwrap();
        assert!(c.take(ip("192.0.2.3"), &limits).is_none(), "per /24");
        // IPv6: one /64 is one address.
        c.take(ip("2001:db8:0:1::1"), &limits).unwrap();
        c.take(ip("2001:db8:0:1::2"), &limits).unwrap();
        assert!(c.take(ip("2001:db8:0:1::3"), &limits).is_none());
        // Total; loopback is exempt from the address caps only.
        assert!(c.take(ip("127.0.0.1"), &limits).is_none(), "total");
        c.give_back(a);
        assert_eq!(c.take(ip("127.0.0.1"), &limits), Some(None));
        assert!(c.take(ip("198.51.100.1"), &limits).is_none());
    }

    #[test]
    fn misbehaviour_bans_at_the_threshold_and_decays() {
        let limits = PeerLimits::default();
        let mut c = Conduct::default();
        let key = BanKey::Identity([7; 32]);
        let t = Instant::now();
        assert!(!c.add(key, SCORE_INVALID_PROOF_NEAR_TIP, &limits, t));
        assert!(!c.add(key, SCORE_INVALID_BLOCK, &limits, t));
        // Ten minutes later 100 points have decayed: the 75 are gone.
        assert!(!c.add(key, SCORE_INVALID_BLOCK, &limits, t + Duration::from_secs(600)));
        assert!(!c.is_banned(&key, t + Duration::from_secs(600)));
        assert!(c.add(key, SCORE_INVALID_PROOF, &limits, t + Duration::from_secs(601)));
        assert!(c.is_banned(&key, t + Duration::from_secs(602)));
        assert!(!c.is_banned(&key, t + Duration::from_secs(601) + limits.ban_duration), "bans expire");
    }

    #[test]
    fn a_peer_that_does_not_read_is_dropped_when_its_queue_is_full() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let (sender, _rx) = sync_channel(4);
        let tx = PeerTx { tx: sender, queued: Arc::new(AtomicUsize::new(0)), max_bytes: 1000, conn: Arc::new(client.try_clone().unwrap()) };
        let msg = |n: usize| Msg::NewPayment { statement: "00".into(), proof: "ab".repeat(n), reference_height: 0, proof_suite: 1 };
        // One message always fits an empty queue, even above the byte bound.
        assert!(tx.send(msg(2000)));
        // Nobody drains the queue (the peer does not read): the next one is refused and the
        // connection is shut down.
        assert!(!tx.send(msg(10)));
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(std::io::Read::read(&mut server, &mut buf).unwrap(), 0, "connection closed");
        // By message count as well.
        let (sender, _rx) = sync_channel(1);
        let tx = PeerTx { tx: sender, queued: Arc::new(AtomicUsize::new(0)), max_bytes: usize::MAX, conn: Arc::new(client) };
        assert!(tx.send(msg(1)));
        assert!(!tx.send(msg(1)));
    }

    #[test]
    fn stem_messages_are_a_separate_variant() {
        let fluff = Msg::NewPayment { statement: "00".into(), proof: "11".into(), reference_height: 3, proof_suite: 1 };
        let stem = Msg::NewStemPayment { statement: "00".into(), proof: "11".into(), reference_height: 3, proof_suite: 1 };
        let (f, s) = (serde_json::to_string(&fluff).unwrap(), serde_json::to_string(&stem).unwrap());
        assert!(f.starts_with("{\"NewPayment\"") && s.starts_with("{\"NewStemPayment\""));
        assert_eq!(decode_msg(s.as_bytes()).unwrap(), stem);
    }
}

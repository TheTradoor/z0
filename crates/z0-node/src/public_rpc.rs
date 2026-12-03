//! Public light-wallet RPC: `z0d --public-rpc <addr:port>` (off by default).
//!
//! A second listener, beside the token-authenticated local RPC ([`crate::rpc`]), for light
//! wallets that have no node of their own. It needs no token and serves only what such a wallet
//! needs ([`PUBLIC_METHODS`]): chain info, blocks for local scanning, the witness paths of a
//! spend, address resolution, the public bond registry, and payment submission. Everything else
//! (mining, block and header submission, peers, mempool listing, staking duties, votes,
//! governance and anchoring) answers `{"error": "method not available on the public RPC"}`.
//!
//! Same request shape as the local RPC (`POST`, `{"method": ..., "params": {...}}`, answer
//! `{"result": ...}` or `{"error": ...}`), with these protections so one client cannot hurt the
//! node:
//! * connections: at most [`PublicRpcConfig::max_connections`] at once (beyond: `503` and close),
//!   at most [`PublicRpcConfig::max_per_ip`] requests in flight per client (`429`);
//! * rate: a token bucket per client (IPv4 address, IPv6 /64) and one for the whole listener;
//!   every method has a cost ([`method_cost`]), witness lookups and submissions cost more;
//!   `429` with `Retry-After` when empty. A token is taken before the body is read (the cost of
//!   a `submitpayment` for a large body), the rest after it; answers also cost by size (one
//!   token per [`ANSWER_BYTES_PER_TOKEN`] answered and per [`STORED_BYTES_PER_TOKEN`] of
//!   blocks read), charged afterwards as debt;
//! * size: headers at most 16 KiB; a body at most [`PublicRpcConfig::max_request`] (sized for
//!   one payment of the chain's largest payment proof); a body above
//!   [`PublicRpcConfig::max_small_request`] must be a `submitpayment` and takes one of
//!   [`PublicRpcConfig::large_slots`], at most one per client (`503` when all are busy, `429`
//!   when the client holds one); `getblocks` answers at most [`PUBLIC_GETBLOCKS`] (fewer blocks
//!   and `more: true` beyond, the blocks decoded without the node lock), and any answer above
//!   [`PublicRpcConfig::max_response`] is refused;
//! * time: headers within [`PublicRpcConfig::header_timeout`], the body at a rate of at least
//!   [`PublicRpcConfig::min_body_rate`], every read and write stall at most
//!   [`PublicRpcConfig::io_timeout`]; one request per connection (`Connection: close`).
//!
//! Plain HTTP only: for public use put it behind a TLS reverse proxy (nginx, caddy) and pass
//! `--public-rpc-trust-proxy`, so the client address is taken from `X-Forwarded-For` /
//! `X-Real-IP` when (and only when) the connection comes from loopback. docs/deployment.md.
//!
//! Privacy for the wallet: the node sees which blocks are fetched (everyone fetches all of them)
//! and, through the witness methods, a set of commitments that contains the notes about to be
//! spent; the z0 wallet mixes decoys into that set (`z0_wallet::light`). It never sees keys.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::node::Node;
use crate::p2p::Network;
use crate::rpc;

/// The methods the public listener serves; every other method is refused.
pub const PUBLIC_METHODS: &[&str] = &[
    // Chain information.
    "getinfo",
    "getblockcount",
    "getpaymentsuites",
    "getstakesuites",
    "getstakinginfo",
    // Blocks for local scanning (trial decryption happens in the wallet).
    "getblocks",
    // Witness paths of a spend (read-only).
    "getanchors",
    "getnotepath",
    "getoriginpath",
    "getpaymentcontext",
    "getspendwitness",
    "isspent",
    // Addresses, payment status, the public bond registry.
    "resolveaddress",
    "getregistrybucket",
    "gettxstatus",
    "getbond",
    "getbonds",
    // Submission.
    "submitpayment",
];

/// The refusal for a method that is not in [`PUBLIC_METHODS`].
pub const NOT_PUBLIC: &str = "method not available on the public RPC";

/// `getblocks` bounds on the public listener: 200 blocks and 32 MiB of stored
/// blocks per answer; the answer size bound is [`PublicRpcConfig::max_response`]. A wallet
/// asking for more gets fewer blocks (`more: true`) and asks again from there.
pub const PUBLIC_GETBLOCKS: rpc::GetBlocksLimits = rpc::GetBlocksLimits { max_count: 200, max_stored_bytes: 32 << 20, max_answer_bytes: 24 << 20 };
/// Answer bytes per rate-limit token.
pub const ANSWER_BYTES_PER_TOKEN: usize = 1 << 20;
/// Stored block bytes read per rate-limit token.
pub const STORED_BYTES_PER_TOKEN: usize = 4 << 20;

pub fn is_public(method: &str) -> bool {
    PUBLIC_METHODS.contains(&method)
}

/// Rate-limit tokens a request of `method` takes.
pub fn method_cost(method: &str, params: &Value) -> f64 {
    match method {
        "submitpayment" => 30.0,
        // One full note-tree and origin-tree path per commitment.
        "getspendwitness" => 4.0 + 4.0 * params.get("commitments").and_then(Value::as_array).map_or(1, Vec::len).min(64) as f64,
        "getnotepath" | "getoriginpath" => 4.0,
        "getblocks" if params.get("statements").and_then(Value::as_bool) == Some(true) => 3.0,
        "getblocks" | "getanchors" | "getpaymentcontext" | "isspent" | "getbonds" => 2.0,
        _ => 1.0,
    }
}

/// Handle one request on the public listener: refuse anything outside [`PUBLIC_METHODS`],
/// otherwise answer exactly as the local RPC does. Only `submitpayment` sees the P2P network
/// (to relay the payment); `getinfo` reports no peers.
pub fn handle_public(node: &Mutex<Node>, request: &Value, net: Option<&Network>) -> Value {
    handle_public_bounded(node, request, net, PUBLIC_GETBLOCKS.max_answer_bytes).0
}

/// As [`handle_public`], with `getblocks` bounded by [`PUBLIC_GETBLOCKS`] and answers of at
/// most `max_answer` bytes. Returns the answer and the stored block bytes it read.
pub fn handle_public_bounded(node: &Mutex<Node>, request: &Value, net: Option<&Network>, max_answer: usize) -> (Value, usize) {
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    if !is_public(method) {
        return (json!({ "error": NOT_PUBLIC }), 0);
    }
    if method == "getblocks" {
        let params = request.get("params").cloned().unwrap_or(json!({}));
        let limits = rpc::GetBlocksLimits { max_answer_bytes: max_answer.min(PUBLIC_GETBLOCKS.max_answer_bytes), ..PUBLIC_GETBLOCKS };
        return match rpc::get_blocks_limited(node, &params, limits) {
            Ok((v, stored)) => (json!({ "result": v }), stored),
            Err(e) => (json!({ "error": e }), 0),
        };
    }
    let relay = if method == "submitpayment" { net } else { None };
    (rpc::handle_with(node, request, relay), 0)
}

/// Limits of the public listener. [`PublicRpcConfig::for_node`] gives the defaults.
#[derive(Clone, Debug)]
pub struct PublicRpcConfig {
    /// Take the client address from `X-Forwarded-For` / `X-Real-IP` on loopback connections
    /// (behind a local TLS proxy). Never set it when the listener is reachable directly.
    pub trust_proxy: bool,
    pub max_connections: usize,
    pub max_per_ip: usize,
    /// Tokens per second refilled per client, and the bucket size.
    pub rate_per_sec: f64,
    pub burst: f64,
    /// Tokens per second for the whole listener, and its bucket size.
    pub global_rate_per_sec: f64,
    pub global_burst: f64,
    pub max_request: u64,
    pub max_small_request: u64,
    pub large_slots: usize,
    pub max_response: usize,
    pub header_timeout: Duration,
    pub io_timeout: Duration,
    /// Bytes per second a body must arrive at, at least (the body deadline is
    /// `header_timeout + length / min_body_rate`).
    pub min_body_rate: u64,
}

/// Largest request header block.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

impl Default for PublicRpcConfig {
    fn default() -> Self {
        Self {
            trust_proxy: false,
            max_connections: 256,
            max_per_ip: 8,
            rate_per_sec: 20.0,
            burst: 80.0,
            global_rate_per_sec: 1000.0,
            global_burst: 2000.0,
            max_request: 1024 * 1024,
            max_small_request: 1024 * 1024,
            large_slots: 4,
            max_response: 24 * 1024 * 1024,
            header_timeout: Duration::from_secs(10),
            io_timeout: Duration::from_secs(30),
            min_body_rate: 64 * 1024,
        }
    }
}

impl PublicRpcConfig {
    /// Defaults for `node`: with payments enabled, a request may carry one payment of the
    /// largest payment proof the chain admits (hex, plus the statement); without, 1 MiB.
    pub fn for_node(node: &Node) -> Self {
        let mut c = Self::default();
        if node.payments_enabled() || !node.params().payment_suites.is_empty() {
            let limits = node.chain().ledger().block_limits();
            // Chains that pin a proof size (main, test) bound it; a dev chain without a pin
            // gets 256 MiB of proof (raise it with --public-rpc-max-request-mib).
            let proof = limits.payment_proof_bytes.iter().map(|(_, n)| *n as u64).max().unwrap_or(128 * 1024 * 1024);
            let statement = z0_relation::MAX_STATEMENT_BYTES as u64;
            c.max_request = (2 * proof + 2 * statement + 64 * 1024).min(rpc::MAX_REQUEST_PAYMENTS);
        }
        c
    }
}

/// Client identity for limits: an IPv4 address, or the /64 of an IPv6 address.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct ClientKey([u8; 16]);

impl ClientKey {
    pub fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self(v4.to_ipv6_mapped().octets()),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self(v4.to_ipv6_mapped().octets()),
                None => {
                    let mut o = v6.octets();
                    o[8..].fill(0);
                    Self(o)
                }
            },
        }
    }
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(burst: f64, now: Instant) -> Self {
        Self { tokens: burst, last: now }
    }

    fn refill(&mut self, rate: f64, burst: f64, now: Instant) {
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * rate).min(burst);
        self.last = now;
    }
}

struct Client {
    bucket: Bucket,
    in_flight: usize,
    /// Large-request slots this client holds (at most one).
    large: usize,
}

/// Per-client and global request limits (token buckets and in-flight counts).
pub struct Limiter {
    cfg: PublicRpcConfig,
    clients: Mutex<HashMap<ClientKey, Client>>,
    global: Mutex<Bucket>,
}

/// Why a request was refused by the [`Limiter`].
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    TooManyInFlight,
    /// Seconds until enough tokens are back.
    RateLimited(u64),
}

const MAX_TRACKED_CLIENTS: usize = 100_000;

impl Limiter {
    pub fn new(cfg: PublicRpcConfig) -> Self {
        let now = Instant::now();
        let global = Mutex::new(Bucket::new(cfg.global_burst, now));
        Self { cfg, clients: Mutex::new(HashMap::new()), global }
    }

    /// Start a request of `key`; pair with [`Limiter::leave`].
    pub fn enter(&self, key: ClientKey) -> Result<(), Refusal> {
        let now = Instant::now();
        let mut map = self.clients.lock().unwrap();
        if map.len() >= MAX_TRACKED_CLIENTS && !map.contains_key(&key) {
            // Forget idle clients whose bucket is full again.
            let (rate, burst) = (self.cfg.rate_per_sec, self.cfg.burst);
            map.retain(|_, c| {
                c.bucket.refill(rate, burst, now);
                c.in_flight > 0 || c.large > 0 || c.bucket.tokens < burst
            });
            if map.len() >= MAX_TRACKED_CLIENTS {
                return Err(Refusal::RateLimited(1));
            }
        }
        let c = map.entry(key).or_insert_with(|| Client { bucket: Bucket::new(self.cfg.burst, now), in_flight: 0, large: 0 });
        if c.in_flight >= self.cfg.max_per_ip {
            return Err(Refusal::TooManyInFlight);
        }
        c.in_flight += 1;
        Ok(())
    }

    pub fn leave(&self, key: ClientKey) {
        if let Some(c) = self.clients.lock().unwrap().get_mut(&key) {
            c.in_flight = c.in_flight.saturating_sub(1);
        }
    }

    /// Take the client's one large-request slot; false if it holds it already.
    /// Pair with [`Limiter::release_large`].
    pub fn take_large(&self, key: ClientKey) -> bool {
        let now = Instant::now();
        let mut map = self.clients.lock().unwrap();
        let c = map.entry(key).or_insert_with(|| Client { bucket: Bucket::new(self.cfg.burst, now), in_flight: 0, large: 0 });
        if c.large >= 1 {
            return false;
        }
        c.large += 1;
        true
    }

    pub fn release_large(&self, key: ClientKey) {
        if let Some(c) = self.clients.lock().unwrap().get_mut(&key) {
            c.large = c.large.saturating_sub(1);
        }
    }

    /// Charge `cost` after the work is done: the client's bucket may go into debt (down to
    /// minus one burst), so its next requests wait.
    pub fn debit(&self, key: ClientKey, cost: f64) {
        let now = Instant::now();
        if let Some(c) = self.clients.lock().unwrap().get_mut(&key) {
            c.bucket.refill(self.cfg.rate_per_sec, self.cfg.burst, now);
            c.bucket.tokens = (c.bucket.tokens - cost).max(-self.cfg.burst);
        }
        let mut g = self.global.lock().unwrap();
        g.refill(self.cfg.global_rate_per_sec, self.cfg.global_burst, now);
        g.tokens = (g.tokens - cost).max(-self.cfg.global_burst);
    }

    /// Take `cost` tokens from `key`'s bucket and from the global one.
    pub fn charge(&self, key: ClientKey, cost: f64) -> Result<(), Refusal> {
        let now = Instant::now();
        let mut map = self.clients.lock().unwrap();
        let c = map.entry(key).or_insert_with(|| Client { bucket: Bucket::new(self.cfg.burst, now), in_flight: 0, large: 0 });
        c.bucket.refill(self.cfg.rate_per_sec, self.cfg.burst, now);
        // A cost above the bucket size is charged as a full bucket.
        let cost_here = cost.min(self.cfg.burst);
        if c.bucket.tokens < cost_here {
            return Err(Refusal::RateLimited(((cost_here - c.bucket.tokens) / self.cfg.rate_per_sec).ceil().max(1.0) as u64));
        }
        let mut g = self.global.lock().unwrap();
        g.refill(self.cfg.global_rate_per_sec, self.cfg.global_burst, now);
        let cost_global = cost.min(self.cfg.global_burst);
        if g.tokens < cost_global {
            return Err(Refusal::RateLimited(((cost_global - g.tokens) / self.cfg.global_rate_per_sec).ceil().max(1.0) as u64));
        }
        g.tokens -= cost_global;
        c.bucket.tokens -= cost_here;
        Ok(())
    }
}

/// A running public listener.
pub struct PublicRpc {
    pub addr: SocketAddr,
}

struct Shared {
    node: Arc<Mutex<Node>>,
    net: Option<Network>,
    cfg: PublicRpcConfig,
    limiter: Limiter,
    connections: AtomicUsize,
    large: AtomicUsize,
}

/// Bind `addr` and serve the public RPC on a background thread.
pub fn spawn(node: Arc<Mutex<Node>>, addr: &str, cfg: PublicRpcConfig, net: Option<Network>) -> std::io::Result<PublicRpc> {
    let listener = TcpListener::bind(addr)?;
    let local = listener.local_addr()?;
    let shared = Arc::new(Shared { node, net, limiter: Limiter::new(cfg.clone()), cfg, connections: AtomicUsize::new(0), large: AtomicUsize::new(0) });
    std::thread::Builder::new().name("public-rpc".into()).spawn(move || accept_loop(listener, shared))?;
    Ok(PublicRpc { addr: local })
}

fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            // Out of file descriptors and the like: back off instead of spinning.
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        if shared.connections.fetch_add(1, Ordering::SeqCst) >= shared.cfg.max_connections {
            shared.connections.fetch_sub(1, Ordering::SeqCst);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
            let _ = respond(&stream, 503, &json!({"error": "busy"}), &[]);
            continue;
        }
        let s = shared.clone();
        let spawned = std::thread::Builder::new().name("public-rpc-conn".into()).stack_size(256 * 1024).spawn(move || {
            connection(&s, stream);
            s.connections.fetch_sub(1, Ordering::SeqCst);
        });
        if spawned.is_err() {
            shared.connections.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

fn status_text(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        200 => "OK",
        400 => "Bad Request",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn respond(stream: &TcpStream, code: u16, body: &Value, extra: &[(&str, String)]) -> std::io::Result<()> {
    respond_text(stream, code, &body.to_string(), extra)
}

fn respond_text(mut stream: &TcpStream, code: u16, body: &str, extra: &[(&str, String)]) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n",
        status_text(code),
        body.len()
    );
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

/// The parsed request head.
struct Head {
    method: String,
    content_length: Option<u64>,
    chunked: bool,
    expect_continue: bool,
    forwarded_for: Option<String>,
    real_ip: Option<String>,
}

/// Read the header block (up to the blank line) within `deadline`; returns the head and the
/// body bytes already read.
fn read_head(stream: &mut TcpStream, deadline: Instant) -> Result<(Head, Vec<u8>), (u16, &'static str)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err((431, "request headers too large"));
        }
        if Instant::now() > deadline {
            return Err((400, "request headers too slow"));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err((400, "connection closed")),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return Err((400, "request headers too slow")),
        }
    };
    let text = std::str::from_utf8(&buf[..end]).map_err(|_| (400, "bad request headers"))?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    if !parts.nth(1).is_some_and(|v| v.starts_with("HTTP/1.")) {
        return Err((400, "bad request line"));
    }
    let mut head = Head { method, content_length: None, chunked: false, expect_continue: false, forwarded_for: None, real_ip: None };
    for line in lines {
        let Some((k, v)) = line.split_once(':') else { return Err((400, "bad header")) };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                let n = v.parse().map_err(|_| (400, "bad content-length"))?;
                if head.content_length.is_some_and(|m| m != n) {
                    return Err((400, "conflicting content-length"));
                }
                head.content_length = Some(n);
            }
            "transfer-encoding" => head.chunked = true,
            "expect" => head.expect_continue = v.eq_ignore_ascii_case("100-continue"),
            "x-forwarded-for" => head.forwarded_for = Some(v.to_string()),
            "x-real-ip" => head.real_ip = Some(v.to_string()),
            _ => {}
        }
    }
    Ok((head, buf[end + 4..].to_vec()))
}

/// The client address: the TCP peer, or (trusted proxy, loopback peer) the address the proxy
/// reports: the last `X-Forwarded-For` entry (the one the proxy appended), else `X-Real-IP`.
fn client_ip(peer: IpAddr, head: &Head, trust_proxy: bool) -> IpAddr {
    if !trust_proxy || !peer.is_loopback() {
        return peer;
    }
    let forwarded = head.forwarded_for.as_deref().and_then(|f| f.rsplit(',').next()).and_then(|s| s.trim().parse().ok());
    forwarded.or_else(|| head.real_ip.as_deref().and_then(|s| s.trim().parse().ok())).unwrap_or(peer)
}

/// Releases a large-request slot (the listener's and the client's) when dropped.
struct LargeSlot<'a>(&'a AtomicUsize, &'a Limiter, ClientKey);

impl Drop for LargeSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
        self.1.release_large(self.2);
    }
}

/// Serve one connection, then close it gracefully: stop sending, and read away (briefly,
/// boundedly) what the client still sends, so a refused client receives the answer instead of
/// a reset.
fn connection(shared: &Shared, mut stream: TcpStream) {
    serve_one(shared, &mut stream);
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut sink = [0u8; 16 * 1024];
    let mut drained = 0usize;
    while drained < 1024 * 1024 && Instant::now() < deadline {
        match stream.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => drained += n,
        }
    }
}

fn serve_one(shared: &Shared, stream: &mut TcpStream) {
    let cfg = &shared.cfg;
    let _ = stream.set_read_timeout(Some(cfg.io_timeout.min(cfg.header_timeout)));
    let _ = stream.set_write_timeout(Some(cfg.io_timeout));
    let _ = stream.set_nodelay(true);
    let Ok(peer) = stream.peer_addr() else { return };
    let start = Instant::now();
    let (head, mut body) = match read_head(stream, start + cfg.header_timeout) {
        Ok(v) => v,
        Err((code, why)) => {
            let _ = respond(&stream, code, &json!({ "error": why }), &[]);
            return;
        }
    };
    if head.method != "POST" {
        let _ = respond(&stream, 405, &json!({"error": "POST a JSON request {\"method\": ..., \"params\": {...}}"}), &[("Allow", "POST".into())]);
        return;
    }
    if head.chunked {
        let _ = respond(&stream, 411, &json!({"error": "send a Content-Length (no chunked bodies)"}), &[]);
        return;
    }
    let Some(length) = head.content_length else {
        let _ = respond(&stream, 411, &json!({"error": "Content-Length required"}), &[]);
        return;
    };
    if length > cfg.max_request {
        let _ = respond(&stream, 413, &json!({"error": "request too large"}), &[]);
        return;
    }
    let key = ClientKey::of(client_ip(peer.ip(), &head, cfg.trust_proxy));
    if shared.limiter.enter(key).is_err() {
        let _ = respond(&stream, 429, &json!({"error": "too many requests in flight from this address"}), &[("Retry-After", "1".into())]);
        return;
    }
    struct Leave<'a>(&'a Limiter, ClientKey);
    impl Drop for Leave<'_> {
        fn drop(&mut self) {
            self.0.leave(self.1);
        }
    }
    let _leave = Leave(&shared.limiter, key);
    // Rate before the body is read: a large body can only be a payment and pays
    // for one now; any other request pays one token now and the rest of its cost later.
    let large = length > cfg.max_small_request;
    let prepaid = if large { method_cost("submitpayment", &Value::Null) } else { 1.0 };
    if let Err(Refusal::RateLimited(secs)) = shared.limiter.charge(key, prepaid) {
        let _ = respond(&stream, 429, &json!({"error": "rate limited"}), &[("Retry-After", secs.to_string())]);
        return;
    }
    // A large body can only be a payment: hold one of the few large slots while it is read
    // and handled, so memory stays bounded; one per client, so one client cannot hold them all.
    let _slot = if large {
        if !shared.limiter.take_large(key) {
            let _ = respond(&stream, 429, &json!({"error": "one large request at a time per client"}), &[("Retry-After", "5".into())]);
            return;
        }
        if shared.large.fetch_add(1, Ordering::SeqCst) >= cfg.large_slots {
            shared.large.fetch_sub(1, Ordering::SeqCst);
            shared.limiter.release_large(key);
            let _ = respond(&stream, 503, &json!({"error": "busy: too many large requests, try again shortly"}), &[("Retry-After", "5".into())]);
            return;
        }
        Some(LargeSlot(&shared.large, &shared.limiter, key))
    } else {
        None
    };
    if head.expect_continue && stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() {
        return;
    }
    // Body: at least `min_body_rate` bytes per second, every stall at most `io_timeout`.
    let _ = stream.set_read_timeout(Some(cfg.io_timeout));
    let deadline = Instant::now() + cfg.header_timeout + Duration::from_secs(length / cfg.min_body_rate.max(1));
    body.truncate(length as usize);
    body.reserve(length as usize - body.len());
    let mut chunk = vec![0u8; 64 * 1024];
    while (body.len() as u64) < length {
        if Instant::now() > deadline {
            let _ = respond(&stream, 400, &json!({"error": "request body too slow"}), &[]);
            return;
        }
        let want = chunk.len().min((length - body.len() as u64) as usize);
        match stream.read(&mut chunk[..want]) {
            Ok(0) | Err(_) => return,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
        let _ = respond(&stream, 400, &json!({"error": "bad request"}), &[]);
        return;
    };
    drop(body);
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    if length > cfg.max_small_request && method != "submitpayment" {
        let _ = respond(&stream, 413, &json!({"error": "request too large"}), &[]);
        return;
    }
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    let rest = if is_public(method) { method_cost(method, &params) - prepaid } else { 0.0 };
    if rest > 0.0 {
        if let Err(Refusal::RateLimited(secs)) = shared.limiter.charge(key, rest) {
            let _ = respond(&stream, 429, &json!({"error": "rate limited"}), &[("Retry-After", secs.to_string())]);
            return;
        }
    }
    let max_answer = cfg.max_response.saturating_sub(64 * 1024).max(1);
    let (answer, stored_read) = handle_public_bounded(&shared.node, &request, shared.net.as_ref(), max_answer);
    let answer = answer.to_string();
    // Size costs, charged as debt now that they are known.
    let by_size = (answer.len() / ANSWER_BYTES_PER_TOKEN + stored_read / STORED_BYTES_PER_TOKEN) as f64;
    if by_size > 0.0 {
        shared.limiter.debit(key, by_size);
    }
    if answer.len() > cfg.max_response {
        let _ = respond(&stream, 200, &json!({"error": "answer too large for the public RPC: ask for fewer blocks"}), &[]);
        return;
    }
    let _ = respond_text(&stream, 200, &answer, &[]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_keys_group_ipv6_by_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::2".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ClientKey::of(a), ClientKey::of(b));
        assert_ne!(ClientKey::of(a), ClientKey::of(c));
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(ClientKey::of(v4), ClientKey::of(mapped));
    }

    #[test]
    fn limiter_buckets_and_in_flight() {
        let cfg = PublicRpcConfig { rate_per_sec: 0.001, burst: 10.0, max_per_ip: 2, ..PublicRpcConfig::default() };
        let l = Limiter::new(cfg);
        let k = ClientKey::of("192.0.2.1".parse().unwrap());
        let other = ClientKey::of("192.0.2.2".parse().unwrap());
        assert!(l.enter(k).is_ok() && l.enter(k).is_ok());
        assert_eq!(l.enter(k), Err(Refusal::TooManyInFlight));
        l.leave(k);
        assert!(l.enter(k).is_ok());
        assert!(l.charge(k, 6.0).is_ok());
        assert!(matches!(l.charge(k, 6.0), Err(Refusal::RateLimited(_))));
        assert!(l.charge(other, 6.0).is_ok(), "buckets are per client");
    }

    #[test]
    fn one_large_slot_per_client_and_debt_after_the_answer() {
        let cfg = PublicRpcConfig { rate_per_sec: 0.001, burst: 10.0, ..PublicRpcConfig::default() };
        let l = Limiter::new(cfg);
        let k = ClientKey::of("192.0.2.1".parse().unwrap());
        let other = ClientKey::of("192.0.2.2".parse().unwrap());
        assert!(l.take_large(k));
        assert!(!l.take_large(k), "one large request at a time per client");
        assert!(l.take_large(other));
        l.release_large(k);
        assert!(l.take_large(k));
        // A large answer leaves the client in debt: its next request waits.
        assert!(l.charge(k, 1.0).is_ok());
        l.debit(k, 30.0);
        assert!(matches!(l.charge(k, 1.0), Err(Refusal::RateLimited(_))));
        assert!(l.charge(other, 1.0).is_ok());
    }

    #[test]
    fn proxy_address_only_from_loopback() {
        let head = Head { method: "POST".into(), content_length: Some(1), chunked: false, expect_continue: false, forwarded_for: Some("203.0.113.9, 198.51.100.4".into()), real_ip: None };
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let remote: IpAddr = "192.0.2.50".parse().unwrap();
        assert_eq!(client_ip(lo, &head, true), "198.51.100.4".parse::<IpAddr>().unwrap());
        assert_eq!(client_ip(lo, &head, false), lo);
        assert_eq!(client_ip(remote, &head, true), remote, "a remote peer cannot claim an address");
    }
}

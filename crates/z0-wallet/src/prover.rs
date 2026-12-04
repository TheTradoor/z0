//! Running the external OpenVM prover (`z0-openvm-prover`, pipeline/prover).
//!
//! The wallet does not link OpenVM: it writes the private prover input to a fresh directory
//! readable only by the user, runs
//! `z0-openvm-prover <openvm.toml> <guest.vmexe> <input.json> <log_stacked_height>
//! <segment_max_memory> <out_dir>` (optionally under `nice`), reports progress from the prover's
//! log, and reads `<out_dir>/app.proof`. The input file holds the spend witness (note opening,
//! nullifier secret, signature); it is overwritten with zeros and removed when proving ends,
//! fails or is cancelled.
//!
//! Cost: a 1-input payment takes about 20 minutes and 4.3 GB of RAM on a 20-core machine (one
//! proof at a time). The prover and the guest must be the operator's reviewed build: the node
//! accepts only proofs of the pinned program (docs/payments.md).
//!
//! Alternatively ([`Pa2Config`], `ProverConfig::pa2`), the payment-air prover `pa2-prover` (a
//! payment suite >= 2, payment-air DESIGN 17), run as `pa2-prover serve`: one server per wallet
//! process, started on the first proof and fed over its stdin/stdout pipes (the raw
//! input bytes go through the pipe, never to disk; JSON progress lines; a proof self-checked
//! against the suite's pinned keys). The server keeps the loaded proving key, so later proofs of
//! the same shape skip loading it. [`check_suite`] compares the wallet's key manifest with the
//! node's before proving.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use zeroize::Zeroizing;

use crate::WalletError;

/// Expected duration of one 1-input proof (dev machine), for progress estimates.
pub const EXPECTED_PROVE_SECS: u64 = 20 * 60;

fn default_log_stacked_height() -> u32 {
    20
}

fn default_segment_max_memory() -> u64 {
    1 << 30
}

fn default_nice() -> Option<i32> {
    Some(10)
}

/// Where the prover and the pinned guest live (settings; `z0-wallet send --prover ...`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProverConfig {
    /// `z0-openvm-prover` executable.
    #[serde(default)]
    pub prover: PathBuf,
    /// The guest's `openvm.toml`.
    #[serde(default)]
    pub openvm_toml: PathBuf,
    /// The pinned guest program (`z0-openvm-payment-guest.vmexe`).
    #[serde(default)]
    pub vmexe: PathBuf,
    #[serde(default = "default_log_stacked_height")]
    pub log_stacked_height: u32,
    #[serde(default = "default_segment_max_memory")]
    pub segment_max_memory: u64,
    /// Run under `nice -n <value>` (unix). `None`: normal priority.
    #[serde(default = "default_nice")]
    pub nice: Option<i32>,
    /// Directory for the temporary input/output (default: the system temp directory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_dir: Option<PathBuf>,
    /// Where the payment-air prover runs (`pa2-prover serve --device`): `auto` (absent: the GPU
    /// when the shape fits its memory, else the CPU), `gpu` or `cpu`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Use the payment-air prover for this payment suite instead of the OpenVM prover. Absent
    /// (older settings files): the OpenVM prover, suite 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pa2: Option<Pa2Config>,
}

/// The payment-air prover (`pa2-prover`) and the suite it proves for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pa2Config {
    /// `pa2-prover` executable.
    pub exe: PathBuf,
    /// Suite id (network.json `payment_suites[].suite`).
    pub suite: u16,
    /// The suite kind as the node names it: `pa2-v1` (today's notes), `pa2-d2`, or a later
    /// payment-air kind such as `pa2-d2-pqzk`. It is passed to `pa2-prover serve --kind` and
    /// compared with the node's suite; the wallet has no list of its own.
    pub kind: String,
    /// The suite's key directory (`manifest.txt` + verifying keys), as pinned by the node.
    pub keys: PathBuf,
    /// SHA3-512 of `manifest.txt` (must equal the node's pin; [`check_suite`]).
    pub manifest_sha3_512: String,
    /// Proving-key cache (generated on first use of a shape, checked against the manifest).
    pub cache: PathBuf,
}

impl Default for ProverConfig {
    /// Not configured (empty paths), default proving parameters.
    fn default() -> Self {
        Self::new(PathBuf::new(), PathBuf::new(), PathBuf::new())
    }
}

impl ProverConfig {
    pub fn new(prover: PathBuf, openvm_toml: PathBuf, vmexe: PathBuf) -> Self {
        Self {
            prover,
            openvm_toml,
            vmexe,
            log_stacked_height: default_log_stacked_height(),
            segment_max_memory: default_segment_max_memory(),
            nice: default_nice(),
            work_dir: None,
            device: None,
            pa2: None,
        }
    }

    /// The payment-air prover for `pa2` (the OpenVM paths stay empty).
    pub fn pa2(pa2: Pa2Config) -> Self {
        Self { pa2: Some(pa2), ..Self::default() }
    }

    /// All three paths set (does not touch the file system), or a payment-air prover.
    pub fn is_configured(&self) -> bool {
        if let Some(p) = &self.pa2 {
            return !p.exe.as_os_str().is_empty() && !p.keys.as_os_str().is_empty();
        }
        !self.prover.as_os_str().is_empty() && !self.openvm_toml.as_os_str().is_empty() && !self.vmexe.as_os_str().is_empty()
    }

    /// The payment suite this configuration proves for.
    pub fn proof_suite(&self) -> u16 {
        self.pa2.as_ref().map_or(z0_ledger::DEFAULT_PROOF_SUITE, |p| p.suite)
    }

    /// The three files exist (OpenVM), or the payment-air prover, keys and manifest do.
    pub fn check(&self) -> Result<(), WalletError> {
        if let Some(p) = &self.pa2 {
            if !p.exe.is_file() {
                return Err(WalletError::Format(format!("pa2-prover not found: {}", p.exe.display())));
            }
            if !p.keys.join("manifest.txt").is_file() {
                return Err(WalletError::Format(format!("no manifest.txt in the suite key directory {}", p.keys.display())));
            }
            if !is_pa2_kind(&p.kind) || p.suite < 2 {
                return Err(WalletError::Format(format!("bad payment-air suite {} ({})", p.suite, p.kind)));
            }
            if !matches!(self.device.as_deref(), None | Some("auto" | "gpu" | "cpu")) {
                return Err(WalletError::Format("prover device must be auto, gpu or cpu".into()));
            }
            let d = p.manifest_sha3_512.trim();
            if d.len() != 128 || !d.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(WalletError::Format("manifest_sha3_512 must be 128 hex characters".into()));
            }
            return Ok(());
        }
        if !self.is_configured() {
            return Err(WalletError::Format("the prover is not configured (prover, openvm.toml and vmexe paths)".into()));
        }
        for (what, p) in [("prover", &self.prover), ("openvm.toml", &self.openvm_toml), ("vmexe", &self.vmexe)] {
            if !p.is_file() {
                return Err(WalletError::Format(format!("{what} not found: {}", p.display())));
            }
        }
        Ok(())
    }
}

/// A progress report while the prover runs.
#[derive(Clone, Debug, PartialEq)]
pub struct ProveProgress {
    pub elapsed: Duration,
    /// Rough fraction 0..1 from the elapsed time against [`EXPECTED_PROVE_SECS`] (capped at 0.99).
    pub estimate: f64,
    /// The prover's last log line (no secrets: it logs timings and segment counts).
    pub last_line: String,
}

/// A finished proof.
#[derive(Debug)]
pub struct ProofOutput {
    pub proof: Vec<u8>,
    pub elapsed: Duration,
    /// The payment suite the proof is for (1 = OpenVM).
    pub proof_suite: u16,
}

/// The owner key binding a payment-air suite kind proves for an ML-DSA-87 public key
/// (`<exe> binding --kind <kind> --public-key <hex>`, which prints `{"binding":"<128 hex>"}`).
/// A wallet for a note version 3 chain with a `pa2-d2...` suite puts it in its capability
/// ([`crate::CapabilityForm::V3`]); the key is public, nothing secret is passed.
pub fn owner_binding(exe: &Path, kind: &str, public_key: &[u8]) -> Result<[u8; 64], WalletError> {
    if !is_pa2_kind(kind) {
        return Err(WalletError::Format(format!("bad payment-air suite kind {kind}")));
    }
    let out = Command::new(exe)
        .args(["binding", "--kind", kind, "--public-key", &hex::encode(public_key)])
        .output()
        .map_err(|e| WalletError::Format(format!("{}: {e}", exe.display())))?;
    if !out.status.success() {
        return Err(WalletError::Format(format!("{} binding: {}", exe.display(), String::from_utf8_lossy(&out.stderr).trim())));
    }
    serde_json::from_slice::<serde_json::Value>(&out.stdout)
        .ok()
        .and_then(|v| v.get("binding").and_then(|b| b.as_str()).and_then(|h| hex::decode(h).ok()))
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| WalletError::Format(format!("{} binding: expected {{\"binding\": 64-byte hex}}", exe.display())))
}

/// A payment-air suite kind: `pa2-` and a name of lower-case letters, digits and dashes. Which
/// kinds exist is the node's business ([`check_suite`]) and the prover's (`serve --kind`).
pub fn is_pa2_kind(kind: &str) -> bool {
    kind.strip_prefix("pa2-").is_some_and(|rest| !rest.is_empty() && rest.len() <= 32 && rest.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
}

/// The payment-air options an operator may leave to the node (`z0-wallet-rpc --pa2-*`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pa2Options {
    /// `pa2-prover` executable.
    pub exe: PathBuf,
    /// The suite's key directory.
    pub keys: PathBuf,
    /// Proving-key cache (default: `pa2-cache` next to the key directory).
    pub cache: Option<PathBuf>,
    /// Suite id; `None`: the newest payment-air suite the node accepts in the next block.
    pub suite: Option<u16>,
    /// Suite kind; `None`: the node's kind for that suite.
    pub kind: Option<String>,
    /// Key manifest digest; `None`: the node's pin for that suite (`pa2-prover` then checks the
    /// key directory against it). Give it to pin the keys independently of the node.
    pub manifest_sha3_512: Option<String>,
}

impl Pa2Options {
    /// Whether [`Self::resolve`] has to ask the node.
    pub fn needs_node(&self) -> bool {
        self.suite.is_none() || self.kind.is_none() || self.manifest_sha3_512.is_none()
    }

    /// Fill what is not set from the node's `getpaymentsuites`. What is set stays as given, and
    /// [`check_suite`] compares it with the node before every proof.
    pub fn resolve(&self, rpc: &mut dyn crate::NodeRpc) -> Result<Pa2Config, WalletError> {
        let cache = self.cache.clone().unwrap_or_else(|| self.keys.parent().unwrap_or(&self.keys).join("pa2-cache"));
        if let (Some(suite), Some(kind), Some(m)) = (self.suite, &self.kind, &self.manifest_sha3_512) {
            return Ok(Pa2Config { exe: self.exe.clone(), suite, kind: kind.clone(), keys: self.keys.clone(), manifest_sha3_512: m.clone(), cache });
        }
        let v = rpc.call("getpaymentsuites", serde_json::json!({}))?;
        let suites = v.get("suites").and_then(|s| s.as_array()).ok_or_else(|| WalletError::Format("getpaymentsuites: bad answer".into()))?;
        let id = |s: &serde_json::Value| s.get("suite").and_then(|x| x.as_u64());
        let kind_of = |s: &serde_json::Value| s.get("kind").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let s = match self.suite {
            Some(n) => suites.iter().find(|s| id(s) == Some(u64::from(n))).ok_or_else(|| WalletError::Format(format!("the node has no payment suite {n}")))?,
            None => suites
                .iter()
                .filter(|s| is_pa2_kind(&kind_of(s)) && s.get("active_next").and_then(|x| x.as_bool()) == Some(true))
                .filter(|s| self.kind.as_ref().is_none_or(|k| *k == kind_of(s)))
                .max_by_key(|s| id(s))
                .ok_or_else(|| WalletError::Format("the node accepts no payment-air suite in the next block (getpaymentsuites); pass --pa2-suite to name one".into()))?,
        };
        let suite = id(s).and_then(|n| u16::try_from(n).ok()).ok_or_else(|| WalletError::Format("getpaymentsuites: bad suite id".into()))?;
        let manifest = match &self.manifest_sha3_512 {
            Some(m) => m.clone(),
            None => s.get("manifest_sha3_512").and_then(|x| x.as_str()).ok_or_else(|| WalletError::Format(format!("the node reports no key manifest for payment suite {suite}")))?.to_string(),
        };
        Ok(Pa2Config { exe: self.exe.clone(), suite, kind: self.kind.clone().unwrap_or_else(|| kind_of(s)), keys: self.keys.clone(), manifest_sha3_512: manifest, cache })
    }
}

/// Compare the payment-air configuration with the node's suites (`getpaymentsuites`): the suite
/// must exist with the same kind and manifest digest and accept the next block. Nothing to check
/// for the OpenVM prover.
pub fn check_suite(cfg: &ProverConfig, rpc: &mut dyn crate::NodeRpc) -> Result<(), WalletError> {
    let Some(p) = &cfg.pa2 else { return Ok(()) };
    let v = rpc.call("getpaymentsuites", serde_json::json!({}))?;
    let suites = v.get("suites").and_then(|s| s.as_array()).ok_or_else(|| WalletError::Format("getpaymentsuites: bad answer".into()))?;
    let s = suites
        .iter()
        .find(|s| s.get("suite").and_then(|x| x.as_u64()) == Some(p.suite as u64))
        .ok_or_else(|| WalletError::Format(format!("the node has no payment suite {}", p.suite)))?;
    if s.get("kind").and_then(|x| x.as_str()) != Some(p.kind.as_str()) {
        return Err(WalletError::Format(format!("payment suite {} is not of kind {} on the node", p.suite, p.kind)));
    }
    if s.get("manifest_sha3_512").and_then(|x| x.as_str()) != Some(p.manifest_sha3_512.trim().to_ascii_lowercase().as_str()) {
        return Err(WalletError::Format(format!("payment suite {}: the node pins another key manifest than this wallet", p.suite)));
    }
    if s.get("active_next").and_then(|x| x.as_bool()) != Some(true) {
        return Err(WalletError::Format(format!("payment suite {} is not active for the next block", p.suite)));
    }
    // the prover build must use the suite's parameter set (from the node, not a constant here,
    // so a new parameter set is a new suite and needs no wallet change)
    let want = s
        .get("params_id")
        .and_then(|x| x.as_str())
        .ok_or_else(|| WalletError::Format(format!("the node does not report params_id for payment suite {} (update z0d)", p.suite)))?;
    let info = prover_info(p)?;
    if info.params_id != want {
        return Err(WalletError::Format(format!(
            "pa2-prover proves params {} but payment suite {} uses {want}",
            info.params_id, p.suite
        )));
    }
    Ok(())
}

/// What `pa2-prover info` reports about its build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pa2Info {
    pub backend: String,
    pub zeroize_on_free: bool,
    pub params_id: String,
}

/// Run `pa2-prover info` and check the build is safe to hand witness data to: a CUDA build must
/// zero freed device memory (`zeroize_on_free`; the CUDA prover reports it only if
/// the feature is compiled in and its runtime probe passes).
pub fn prover_info(p: &Pa2Config) -> Result<Pa2Info, WalletError> {
    let out = Command::new(&p.exe)
        .arg("info")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| WalletError::Format(format!("cannot start pa2-prover {}: {e}", p.exe.display())))?;
    let line = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = line
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str(l).ok())
        .ok_or_else(|| WalletError::Format("pa2-prover info: no JSON answer".into()))?;
    if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
        return Err(WalletError::Format(format!("pa2-prover info: {e}")));
    }
    let info = Pa2Info {
        backend: v.get("backend").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        zeroize_on_free: v.get("zeroize_on_free").and_then(|x| x.as_bool()) == Some(true),
        params_id: v.get("params_id").and_then(|x| x.as_str()).unwrap_or("").to_string(),
    };
    match info.backend.as_str() {
        "cpu" => {}
        "cuda" if info.zeroize_on_free => {}
        "cuda" => {
            return Err(WalletError::Format(
                "pa2-prover is a CUDA build that does not zero freed device memory; refusing to give it the payment witness".into(),
            ))
        }
        b => return Err(WalletError::Format(format!("pa2-prover reports an unknown backend `{b}`"))),
    }
    Ok(info)
}

/// The raw input inside the OpenVM prover input (`{"input":["0x01<hex>"]}`).
fn transport_bytes(prover_input: &[u8]) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    let (pre, post) = (b"{\"input\":[\"0x01".as_slice(), b"\"]}".as_slice());
    if prover_input.len() < pre.len() + post.len() || !prover_input.starts_with(pre) || !prover_input.ends_with(post) {
        return Err(WalletError::Format("unexpected prover input framing".into()));
    }
    let hexpart = &prover_input[pre.len()..prover_input.len() - post.len()];
    let mut out = Zeroizing::new(vec![0u8; hexpart.len() / 2]);
    hex::decode_to_slice(hexpart, &mut out).map_err(|_| WalletError::Format("prover input hex".into()))?;
    Ok(out)
}

/// Expected duration of one payment-air proof on the CPU, for progress estimates.
pub const PA2_EXPECTED_PROVE_SECS: u64 = 60;

/// How long a starting `pa2-prover serve` may take to check its manifest and report ready.
const PA2_READY_SECS: u64 = 120;

/// The running `pa2-prover serve` of this wallet process (payment-air DESIGN 17): started on the
/// first payment-air proof and kept for the next ones, so the proving key and its preprocessed
/// data are loaded once per session. The channel is the server's stdin/stdout pipes (no network
/// port); the server exits when the wallet closes its stdin, which the operating system does
/// when the wallet process ends. [`stop_pa2_server`] stops it explicitly.
static PA2_SERVER: std::sync::Mutex<Option<Pa2Server>> = std::sync::Mutex::new(None);

struct Pa2Server {
    /// The configuration it was started with (a different one restarts it).
    key: (Pa2Config, Option<i32>, Option<String>),
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    /// Its stdout, line by line (progress, `ready`, `proof`, `error`; no secrets).
    lines: mpsc::Receiver<String>,
}

impl Drop for Pa2Server {
    fn drop(&mut self) {
        // stdin closes with the struct, which ends an idle server; a proof in progress is killed
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Stop the payment-air prover server, if one runs (wallet shutdown, settings change).
pub fn stop_pa2_server() {
    *PA2_SERVER.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn start_pa2_server(
    cfg: &ProverConfig,
    p: &Pa2Config,
    progress: &mut dyn FnMut(&ProveProgress),
    cancel: &AtomicBool,
    started: Instant,
) -> Result<Pa2Server, WalletError> {
    let mut cmd = match cfg.nice {
        Some(n) if cfg!(unix) => {
            let mut c = Command::new("nice");
            c.arg("-n").arg(n.to_string()).arg(&p.exe);
            c
        }
        _ => Command::new(&p.exe),
    };
    cmd.arg("serve")
        .arg("--kind")
        .arg(&p.kind)
        .arg("--keys")
        .arg(&p.keys)
        .arg("--manifest")
        .arg(p.manifest_sha3_512.trim())
        .arg("--cache")
        .arg(&p.cache)
        .args(cfg.device.iter().flat_map(|d| ["--device", d.as_str()]))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|e| WalletError::Format(format!("cannot start pa2-prover {}: {e}", p.exe.display())))?;
    let (stdin, stdout) = match (child.stdin.take(), child.stdout.take()) {
        (Some(i), Some(o)) => (i, o),
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(WalletError::Format("pa2-prover: no pipes".into()));
        }
    };
    let (tx, lines) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let server = Pa2Server { key: (p.clone(), cfg.nice, cfg.device.clone()), child, stdin, lines };
    let deadline = Instant::now() + Duration::from_secs(PA2_READY_SECS);
    loop {
        match server.lines.recv_timeout(Duration::from_millis(250)) {
            Ok(line) => {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
                    return Err(WalletError::Format(format!("pa2-prover serve: {e}")));
                }
                if v.get("ready").and_then(|r| r.as_bool()) != Some(true) {
                    continue;
                }
                // checked before any witness byte is sent: a CUDA build must zero freed device
                // memory (zeroize-on-free)
                return match v.get("backend").and_then(|b| b.as_str()) {
                    Some("cpu") => Ok(server),
                    Some("cuda") if v.get("zeroize_on_free").and_then(|z| z.as_bool()) == Some(true) => Ok(server),
                    Some("cuda") => Err(WalletError::Format(
                        "pa2-prover is a CUDA build that does not zero freed device memory; refusing to give it the payment witness".into(),
                    )),
                    b => Err(WalletError::Format(format!("pa2-prover reports an unknown backend {b:?}"))),
                };
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if cancel.load(Ordering::Relaxed) {
                    return Err(WalletError::Format("proving cancelled".into()));
                }
                if Instant::now() > deadline {
                    return Err(WalletError::Format(format!("pa2-prover serve did not become ready within {PA2_READY_SECS} s")));
                }
                let elapsed = started.elapsed();
                let estimate = (elapsed.as_secs_f64() / PA2_EXPECTED_PROVE_SECS as f64).min(0.99);
                progress(&ProveProgress { elapsed, estimate, last_line: "pa2-prover: starting".into() });
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(WalletError::Format("pa2-prover serve exited before it was ready".into()));
            }
        }
    }
}

/// Payment-air proof through this process's `pa2-prover serve` (started on first use). The
/// input goes to the server over its stdin pipe and never touches the disk; the
/// request buffer is zeroed after sending, and the server zeroes its copy after the proof.
fn prove_pa2(cfg: &ProverConfig, p: &Pa2Config, input: &[u8], progress: &mut dyn FnMut(&ProveProgress), cancel: &AtomicBool) -> Result<ProofOutput, WalletError> {
    cfg.check()?;
    let dev_net = transport_bytes(input)?;
    let started = Instant::now();
    let mut guard = PA2_SERVER.lock().unwrap_or_else(|e| e.into_inner());
    let key = (p.clone(), cfg.nice, cfg.device.clone());
    if guard.as_mut().is_some_and(|s| s.key != key || !matches!(s.child.try_wait(), Ok(None))) {
        *guard = None;
    }
    if guard.is_none() {
        *guard = Some(start_pa2_server(cfg, p, progress, cancel, started)?);
    }
    let Some(server) = guard.as_mut() else { unreachable!("started above") };
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut request = Zeroizing::new(String::with_capacity(6 + 2 * dev_net.len() + 1));
    request.push_str("prove ");
    for b in dev_net.iter() {
        request.push(HEX[(b >> 4) as usize] as char);
        request.push(HEX[(b & 15) as usize] as char);
    }
    request.push('\n');
    drop(dev_net);
    let sent = server.stdin.write_all(request.as_bytes()).and_then(|_| server.stdin.flush());
    drop(request);
    if let Err(e) = sent {
        *guard = None;
        return Err(WalletError::Format(format!("pa2-prover serve: {e}")));
    }
    let mut last_line = String::from("pa2-prover: witness");
    loop {
        match server.lines.recv_timeout(Duration::from_millis(250)) {
            Ok(line) => {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                if let Some(h) = v.get("proof").and_then(|x| x.as_str()) {
                    let proof = hex::decode(h).map_err(|_| WalletError::Format("pa2-prover: proof is not hex".into()))?;
                    return Ok(ProofOutput { proof, elapsed: started.elapsed(), proof_suite: p.suite });
                }
                if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
                    return Err(WalletError::Format(format!("pa2-prover failed: {e}")));
                }
                if let Some(ph) = v.get("phase").and_then(|e| e.as_str()) {
                    last_line = match ph {
                        "cpu_fallback" => "pa2-prover: this payment does not fit the GPU memory, proving on the CPU".into(),
                        ph => format!("pa2-prover: {ph}"),
                    };
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if cancel.load(Ordering::Relaxed) {
                    *guard = None;
                    return Err(WalletError::Format("proving cancelled".into()));
                }
                let elapsed = started.elapsed();
                let estimate = (elapsed.as_secs_f64() / PA2_EXPECTED_PROVE_SECS as f64).min(0.99);
                progress(&ProveProgress { elapsed, estimate, last_line: last_line.clone() });
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                *guard = None;
                return Err(WalletError::Format(format!("pa2-prover exited during the proof ({last_line})")));
            }
        }
    }
}

/// Temporary private directory, wiped and removed on drop.
struct WorkDir(PathBuf);

impl WorkDir {
    fn create(base: &Path) -> Result<Self, WalletError> {
        let mut tag = [0u8; 8];
        getrandom::fill(&mut tag).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
        let dir = base.join(format!("z0-wallet-prove-{}-{}", std::process::id(), hex::encode(tag)));
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let input = self.0.join("input.json");
        if let Ok(meta) = std::fs::metadata(&input) {
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&input) {
                let zeros = vec![0u8; 1 << 16];
                let mut left = meta.len();
                while left > 0 {
                    let n = left.min(zeros.len() as u64) as usize;
                    if f.write_all(&zeros[..n]).is_err() {
                        break;
                    }
                    left -= n as u64;
                }
                let _ = f.sync_all();
            }
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The prover logs with terminal colours; keep the text.
fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI: ESC [ ... final byte in @..~
            if chars.next() == Some('[') {
                for d in chars.by_ref() {
                    if ('@'..='~').contains(&d) {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), WalletError> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Run the prover on `input` (the `PreparedSend::prover_input` bytes). Calls `progress` about
/// once a second; returns `Err` with "cancelled" if `cancel` becomes true (the prover is killed).
pub fn prove(cfg: &ProverConfig, input: &[u8], progress: &mut dyn FnMut(&ProveProgress), cancel: &AtomicBool) -> Result<ProofOutput, WalletError> {
    if let Some(p) = &cfg.pa2 {
        return prove_pa2(cfg, p, input, progress, cancel);
    }
    cfg.check()?;
    let base = cfg.work_dir.clone().unwrap_or_else(std::env::temp_dir);
    let work = WorkDir::create(&base)?;
    let input_path = work.0.join("input.json");
    let out_dir = work.0.join("out");
    write_private_file(&input_path, input)?;

    let args: Vec<std::ffi::OsString> = vec![
        cfg.openvm_toml.clone().into(),
        cfg.vmexe.clone().into(),
        input_path.clone().into(),
        cfg.log_stacked_height.to_string().into(),
        cfg.segment_max_memory.to_string().into(),
        out_dir.clone().into(),
    ];
    let mut cmd = match cfg.nice {
        Some(n) if cfg!(unix) => {
            let mut c = Command::new("nice");
            c.arg("-n").arg(n.to_string()).arg(&cfg.prover);
            c
        }
        _ => Command::new(&cfg.prover),
    };
    cmd.args(&args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|e| WalletError::Format(format!("cannot start the prover {}: {e}", cfg.prover.display())))?;
    let (tx, rx) = mpsc::channel::<String>();
    for stream in [child.stderr.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>), child.stdout.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>)]
        .into_iter()
        .flatten()
    {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                if tx.send(strip_ansi(&line)).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    let mut last_line = String::new();
    let mut tail: Vec<String> = Vec::new();
    let status = loop {
        while let Ok(line) = rx.try_recv() {
            tail.push(line.clone());
            if tail.len() > 20 {
                tail.remove(0);
            }
            last_line = line;
        }
        if cancel.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(WalletError::Format("proving cancelled".into()));
        }
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                let elapsed = started.elapsed();
                let estimate = (elapsed.as_secs_f64() / EXPECTED_PROVE_SECS as f64).min(0.99);
                progress(&ProveProgress { elapsed, estimate, last_line: last_line.clone() });
                std::thread::sleep(Duration::from_millis(1000));
            }
        }
    };
    // Drain what is left of the log.
    while let Ok(line) = rx.recv_timeout(Duration::from_millis(200)) {
        tail.push(line);
        if tail.len() > 20 {
            tail.remove(0);
        }
    }
    if !status.success() {
        return Err(WalletError::Format(format!("the prover failed ({status}); last output:\n{}", tail.join("\n"))));
    }
    let proof = std::fs::read(out_dir.join("app.proof")).map_err(|e| WalletError::Format(format!("prover finished but app.proof is missing: {e}")))?;
    Ok(ProofOutput { proof, elapsed: started.elapsed(), proof_suite: z0_ledger::DEFAULT_PROOF_SUITE })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_lines_lose_colours() {
        assert_eq!(strip_ansi("\u{1b}[2m12:00\u{1b}[0m \u{1b}[32m INFO\u{1b}[0m prove_segment{idx=3}"), "12:00  INFO prove_segment{idx=3}");
        assert_eq!(strip_ansi("plain"), "plain");
    }

    #[test]
    fn config_checks_and_defaults() {
        let c: ProverConfig = serde_json::from_str("{}").unwrap();
        assert!(!c.is_configured());
        assert_eq!((c.log_stacked_height, c.segment_max_memory, c.nice), (20, 1 << 30, Some(10)));
        assert!(c.check().is_err());
        let c = ProverConfig::new("/nonexistent/p".into(), "/nonexistent/t".into(), "/nonexistent/v".into());
        assert!(c.is_configured());
        assert!(c.check().unwrap_err().to_string().contains("prover not found"));
    }

    /// A fake "prover" (a shell script) exercises the process handling: the input file is
    /// private, app.proof is read back, failures report the log, cancel kills it, and the work
    /// directory is removed every time.
    #[cfg(unix)]
    #[test]
    fn runs_an_external_prover() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("z0-wallet-prover-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let script = |name: &str, body: &str| {
            let p = d.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        // $3 = input.json, $6 = out dir.
        let ok = script("ok.sh", "test \"$(stat -c %a \"$3\")\" = 600 || exit 3\necho segment 1 >&2\nmkdir -p \"$6\" && cp \"$3\" \"$6/app.proof\"");
        let fail = script("fail.sh", "echo boom >&2; exit 2");
        let slow = script("slow.sh", "sleep 30");
        let (toml, vmexe) = (script("t", ""), script("v", ""));
        let work = d.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let cfg = |p: &Path| ProverConfig { work_dir: Some(work.clone()), nice: None, ..ProverConfig::new(p.into(), toml.clone(), vmexe.clone()) };
        let no = AtomicBool::new(false);
        let out = prove(&cfg(&ok), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap();
        assert_eq!(out.proof, b"{\"input\":[\"0x01ab\"]}");
        let e = prove(&cfg(&fail), b"x", &mut |_| {}, &no).unwrap_err().to_string();
        assert!(e.contains("boom"), "{e}");
        let cancel = AtomicBool::new(false);
        let mut calls = 0;
        let e = prove(&cfg(&slow), b"x", &mut |_| {
            calls += 1;
            cancel.store(true, Ordering::Relaxed);
        }, &cancel)
        .unwrap_err()
        .to_string();
        assert!(e.contains("cancelled") && calls >= 1, "{e}");
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0, "work directories removed");
        // With nice.
        let mut c = cfg(&ok);
        c.nice = Some(5);
        assert!(prove(&c, b"y", &mut |_| {}, &no).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn old_settings_keep_the_openvm_prover() {
        // a settings file from before the pa2 backend
        let c: ProverConfig = serde_json::from_str(r#"{"prover":"/p","openvm_toml":"/t","vmexe":"/v"}"#).unwrap();
        assert!(c.pa2.is_none());
        assert_eq!(c.proof_suite(), 1);
        assert!(!serde_json::to_string(&c).unwrap().contains("pa2"), "unchanged serialization");
        let p = Pa2Config { exe: "/x".into(), suite: 2, kind: "pa2-v1".into(), keys: "/k".into(), manifest_sha3_512: "ab".repeat(64), cache: "/c".into() };
        let c = ProverConfig::pa2(p.clone());
        assert!(c.is_configured());
        assert_eq!(c.proof_suite(), 2);
        let back: ProverConfig = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(back, c);
        assert!(c.check().unwrap_err().to_string().contains("pa2-prover not found"));
    }

    #[test]
    fn payment_air_kinds_are_the_nodes_to_name() {
        for k in ["pa2-v1", "pa2-d2", "pa2-d2-pqzk", "pa2-main2"] {
            assert!(is_pa2_kind(k), "{k}");
        }
        for k in ["", "pa2-", "openvm", "pa2", "pa2-D2", "pa2-d2 --device gpu", "groth16"] {
            assert!(!is_pa2_kind(k), "{k}");
        }
        // `check` accepts a kind this wallet has never heard of (it fails later, on the missing
        // executable): a new suite kind needs no wallet change.
        let c = ProverConfig::pa2(Pa2Config { exe: "/x".into(), suite: 3, kind: "pa2-d2-pqzk".into(), keys: "/k".into(), manifest_sha3_512: "ab".repeat(64), cache: "/c".into() });
        assert!(c.check().unwrap_err().to_string().contains("pa2-prover not found"));
        let bad = ProverConfig::pa2(Pa2Config { kind: "openvm".into(), ..c.pa2.clone().unwrap() });
        assert!(bad.check().is_err());
    }

    #[test]
    fn unset_payment_air_options_come_from_the_node() {
        let (m2, m3, m4) = ("ab".repeat(64), "cd".repeat(64), "ef".repeat(64));
        let mut node = Suites(serde_json::json!({"next_height": 9, "suites": [
            {"suite": 1, "kind": "openvm", "active_next": true},
            {"suite": 2, "kind": "pa2-v1", "manifest_sha3_512": m2, "params_id": "p1", "active_next": true},
            {"suite": 3, "kind": "pa2-d2-pqzk", "manifest_sha3_512": m3, "params_id": "pq128-zk", "active_next": true},
            {"suite": 4, "kind": "pa2-next", "manifest_sha3_512": m4, "params_id": "x", "active_next": false}
        ]}));
        let base = Pa2Options { exe: "/opt/pa2-prover".into(), keys: "/keys/suite".into(), ..Pa2Options::default() };
        assert!(base.needs_node());
        // Nothing named: the newest suite the node accepts next (not the one still to activate).
        let c = base.resolve(&mut node).unwrap();
        assert_eq!((c.suite, c.kind.as_str(), c.manifest_sha3_512.as_str()), (3, "pa2-d2-pqzk", m3.as_str()));
        assert_eq!(c.cache, PathBuf::from("/keys/pa2-cache"));
        // A kind named: the newest active suite of that kind.
        let c = Pa2Options { kind: Some("pa2-v1".into()), ..base.clone() }.resolve(&mut node).unwrap();
        assert_eq!((c.suite, c.manifest_sha3_512.as_str()), (2, m2.as_str()));
        // A suite named: that one, even before it is active (the check before proving refuses it).
        let c = Pa2Options { suite: Some(4), cache: Some("/c".into()), ..base.clone() }.resolve(&mut node).unwrap();
        assert_eq!((c.suite, c.kind.as_str(), c.cache), (4, "pa2-next", PathBuf::from("/c")));
        assert!(Pa2Options { suite: Some(9), ..base.clone() }.resolve(&mut node).unwrap_err().to_string().contains("no payment suite 9"));
        // An operator's own manifest pin is kept (and compared with the node before proving).
        let own = Pa2Options { manifest_sha3_512: Some("12".repeat(64)), ..base.clone() }.resolve(&mut node).unwrap();
        assert_eq!((own.suite, own.manifest_sha3_512), (3, "12".repeat(64)));
        // Everything named: the node is not asked.
        struct Never;
        impl crate::NodeRpc for Never {
            fn call(&mut self, m: &str, _: serde_json::Value) -> Result<serde_json::Value, WalletError> {
                panic!("asked the node for {m}")
            }
        }
        let all = Pa2Options { suite: Some(2), kind: Some("pa2-v1".into()), manifest_sha3_512: Some(m2.clone()), ..base.clone() };
        assert!(!all.needs_node());
        assert_eq!(all.resolve(&mut Never).unwrap().suite, 2);
        // A node with only the OpenVM suite.
        let mut old = Suites(serde_json::json!({"next_height": 9, "suites": [{"suite": 1, "kind": "openvm", "active_next": true}]}));
        assert!(base.resolve(&mut old).unwrap_err().to_string().contains("no payment-air suite"));
    }

    #[test]
    fn transport_input_framing() {
        assert_eq!(&*transport_bytes(b"{\"input\":[\"0x01abcd\"]}").unwrap(), &[0xab, 0xcd]);
        assert!(transport_bytes(b"{\"input\":[\"0x02abcd\"]}").is_err());
        assert!(transport_bytes(b"{\"input\":[\"0x01abc\"]}").is_err());
    }

    struct Suites(serde_json::Value);
    impl crate::NodeRpc for Suites {
        fn call(&mut self, method: &str, _: serde_json::Value) -> Result<serde_json::Value, WalletError> {
            assert_eq!(method, "getpaymentsuites");
            Ok(self.0.clone())
        }
    }

    #[test]
    fn suite_must_match_the_node() {
        let d = "cd".repeat(64);
        let cfg = ProverConfig::pa2(Pa2Config { exe: "/x".into(), suite: 2, kind: "pa2-v1".into(), keys: "/k".into(), manifest_sha3_512: d.to_uppercase(), cache: "/c".into() });
        let node = |kind: &str, digest: &str, active: bool| {
            Suites(serde_json::json!({"next_height": 9, "suites": [
                {"suite": 1, "kind": "openvm", "active_next": false},
                {"suite": 2, "kind": kind, "manifest_sha3_512": digest, "active_next": active}
            ]}))
        };
        // everything matches up to the prover build (/x does not exist)
        assert!(check_suite(&cfg, &mut node("pa2-v1", &d, true)).unwrap_err().to_string().contains("params_id"));
        assert!(check_suite(&cfg, &mut node("pa2-d2", &d, true)).unwrap_err().to_string().contains("kind"));
        assert!(check_suite(&cfg, &mut node("pa2-v1", &"ef".repeat(64), true)).unwrap_err().to_string().contains("manifest"));
        assert!(check_suite(&cfg, &mut node("pa2-v1", &d, false)).unwrap_err().to_string().contains("not active"));
        let other = ProverConfig::pa2(Pa2Config { suite: 3, ..cfg.pa2.clone().unwrap() });
        assert!(check_suite(&other, &mut node("pa2-v1", &d, true)).unwrap_err().to_string().contains("no payment suite 3"));
        assert!(check_suite(&ProverConfig::default(), &mut node("x", "y", false)).is_ok(), "OpenVM: nothing to check");
    }

    /// A fake `pa2-prover serve` (a shell script speaking the stdin/stdout protocol): gets the
    /// raw bytes over the pipe, answers with JSON lines; one server serves several
    /// proofs; errors come from its `{"error": ..}` line.
    #[cfg(unix)]
    #[test]
    fn runs_a_pa2_prover() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("z0-pa2-fake-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("keys")).unwrap();
        std::fs::write(d.join("keys/manifest.txt"), "").unwrap();
        let script = |name: &str, body: &str| {
            let p = d.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let info = |backend: &str, z: bool| {
            let j = format!("\"backend\":\"{backend}\",\"zeroize_on_free\":{z},\"params_id\":\"p1\"");
            format!("if [ \"$1\" = info ]; then echo '{{{j}}}'; exit 0; fi\ntest \"$1\" = serve || exit 2\necho $$ >> \"$0.starts\"\necho \"$*\" > \"$0.args\"\necho '{{\"ready\":true,{j}}}'")
        };
        // each request: the proof is the input itself
        let ok = script("ok.sh", &format!("{}\nwhile read -r cmd hex; do echo '{{\"phase\":\"prove\",\"elapsed_s\":0.1}}'; echo \"{{\\\"proof\\\":\\\"$hex\\\"}}\"; done", info("cpu", false)));
        let fail = script("fail.sh", &format!("{}\nwhile read -r cmd hex; do echo '{{\"error\":\"shape 3x3 is not in the pinned manifest\"}}'; done", info("cuda", true)));
        let unsafe_gpu = script("unsafe.sh", &format!("{}\nwhile read -r cmd hex; do touch \"$0.ran\"; done", info("cuda", false)));
        let work = d.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let cfg = |p: &Path| ProverConfig {
            work_dir: Some(work.clone()),
            nice: None,
            ..ProverConfig::pa2(Pa2Config { exe: p.into(), suite: 2, kind: "pa2-v1".into(), keys: d.join("keys"), manifest_sha3_512: "ab".repeat(64), cache: d.join("cache") })
        };
        let starts = |p: &Path| std::fs::read_to_string(p.with_extension("sh.starts")).map_or(0, |s| s.lines().count());
        let no = AtomicBool::new(false);
        let out = prove(&cfg(&ok), b"{\"input\":[\"0x01abcd\"]}", &mut |_| {}, &no).unwrap();
        assert_eq!(out.proof, vec![0xab, 0xcd], "the prover gets the raw bytes");
        assert_eq!(out.proof_suite, 2);
        let out = prove(&cfg(&ok), b"{\"input\":[\"0x01ef\"]}", &mut |_| {}, &no).unwrap();
        assert_eq!(out.proof, vec![0xef]);
        assert_eq!(starts(&ok), 1, "one server for the session");
        let e = prove(&cfg(&fail), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap_err().to_string();
        assert!(e.contains("not in the pinned manifest"), "{e}");
        let e = prove(&cfg(&fail), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap_err().to_string();
        assert!(e.contains("not in the pinned manifest"), "{e}");
        assert_eq!(starts(&fail), 1, "a failed proof keeps the server");
        // back to the first configuration: a new server; stopping ends the session
        prove(&cfg(&ok), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap();
        assert_eq!(starts(&ok), 2);
        stop_pa2_server();
        prove(&cfg(&ok), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap();
        assert_eq!(starts(&ok), 3);
        let args = || std::fs::read_to_string(ok.with_extension("sh.args")).unwrap();
        assert!(!args().contains("--device"), "no device set: the prover's default (auto)");
        // the device choice goes to the server, and a different one restarts it
        let on_cpu = ProverConfig { device: Some("cpu".into()), ..cfg(&ok) };
        prove(&on_cpu, b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap();
        assert!(args().contains("--device cpu"), "{}", args());
        assert_eq!(starts(&ok), 4);
        let bad = ProverConfig { device: Some("xpu".into()), ..cfg(&ok) };
        assert!(prove(&bad, b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap_err().to_string().contains("auto, gpu or cpu"));
        // a CUDA build without zeroize-on-free never gets the witness
        let e = prove(&cfg(&unsafe_gpu), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap_err().to_string();
        assert!(e.contains("does not zero freed device memory"), "{e}");
        std::thread::sleep(Duration::from_millis(200));
        assert!(!unsafe_gpu.with_extension("sh.ran").exists(), "no request reached the unsafe build");
        stop_pa2_server();
        assert!(std::fs::read_dir(&work).unwrap().count() == 0, "nothing written to the work directory");
        // params_id from the node: the suite check compares it with the prover's
        let node = |params: Option<&str>| {
            let mut s = serde_json::json!({"suite": 2, "kind": "pa2-v1", "manifest_sha3_512": "ab".repeat(64), "active_next": true});
            if let Some(p) = params {
                s["params_id"] = serde_json::json!(p);
            }
            Suites(serde_json::json!({"next_height": 1, "suites": [s]}))
        };
        assert!(check_suite(&cfg(&ok), &mut node(Some("p1"))).is_ok());
        assert!(check_suite(&cfg(&ok), &mut node(Some("pq128-zk"))).unwrap_err().to_string().contains("uses pq128-zk"));
        assert!(check_suite(&cfg(&ok), &mut node(None)).unwrap_err().to_string().contains("params_id"));
        assert!(check_suite(&cfg(&unsafe_gpu), &mut node(Some("p1"))).unwrap_err().to_string().contains("does not zero freed device memory"));
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0, "work directories removed");
        let _ = std::fs::remove_dir_all(&d);
    }
}
